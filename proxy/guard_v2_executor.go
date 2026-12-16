package proxy

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const guardV2BlockReasonCode = "prompt_policy_v2_block"

const guardV2DegradedReasonCode = "guard_v2_degraded"

var guardV2DegradedTotal atomic.Uint64

// RecordGuardV2Degraded counts external review outages once per request/frame.
func RecordGuardV2Degraded(c *gin.Context) {
	if state := promptRequestSecurityState(c); state != nil && !state.guardV2Degraded {
		state.guardV2Degraded = true
		guardV2DegradedTotal.Add(1)
	}
}

// GuardV2DegradedCount is process-local and contains no request data.
func GuardV2DegradedCount() uint64 { return guardV2DegradedTotal.Load() }

// CheckImagePrompt is only for Image Studio's already parsed text fields.
// Generic media endpoints must still attest the full input via body/text.
func (ctrl *GuardV2Control) CheckImagePrompt(c *gin.Context, cfg promptfilter.Config, prompt, style string) (blocked, incomplete bool) {
	if ctrl == nil || !cfg.Enabled || (c != nil && promptRequestSecurityState(c).localOnly) {
		return false, false
	}
	selected := ctrl.current.Load()
	if selected == nil {
		return false, false
	}
	in := guardV2Input{RequestID: uuid.NewString(), Segments: []guardV2Segment{{Source: "prompt", Text: prompt}}}
	if strings.TrimSpace(style) != "" {
		in.Segments = append(in.Segments, guardV2Segment{Source: "style", Text: style})
	}
	eval := selected.executor.evaluate(c, &cfg, in)
	return eval.Decision.ReasonCode == guardV2BlockReasonCode, eval.Decision.ReasonCode == promptReviewUnavailableReasonCode
}

type guardV2Executor struct {
	policy guardV2Policy
	check  guardV2Check
}

// Preserve the pre-mapping body even without signature or conversation checks.
func (h *Handler) captureGuardV2Ingress(c *gin.Context, body []byte) {
	if h.requestGuardV2(c) != nil {
		setIngressRequestBodyIfAbsent(c, body)
	}
}

func (e *guardV2Executor) body(c *gin.Context, cfg *promptfilter.Config, body []byte, endpoint string) promptGuardEvaluation {
	id := uuid.NewString()
	in, scope := guardV2Project(id, body, endpoint)
	if scope == guardV2IncompleteScope {
		return *promptReviewUnavailable(cfg)
	}
	original := ingressRequestBody(c, nil)
	if len(in.Images) != 0 && (original == nil || c == nil || c.Request == nil || c.Request.Method != http.MethodPost) {
		return *promptReviewUnavailable(cfg)
	}
	// Model mapping may change JSON, but not the reviewed text or ordered
	// image bytes. Compare even when the rewrite appears to be text-only.
	if original != nil && !bytes.Equal(original, body) {
		before, originalScope := guardV2Project(id, original, endpoint)
		if originalScope != scope || !slices.Equal(before.Segments, in.Segments) || !slices.EqualFunc(before.Images, in.Images, bytes.Equal) {
			return *promptReviewUnavailable(cfg)
		}
	}
	return e.evaluateProjection(c, cfg, in, scope)
}

func (e *guardV2Executor) evaluateProjection(c *gin.Context, cfg *promptfilter.Config, in guardV2Input, scope guardV2Scope) promptGuardEvaluation {
	switch scope {
	case guardV2ReviewScope:
		return e.evaluate(c, cfg, in)
	case guardV2ToolOnlyScope:
		if len(in.Segments) == 0 && len(in.Images) == 0 {
			// WS needs an explicit routing action. Leave review and audit disabled;
			// the decision records non-applicability, not a successful check.
			return promptGuardEvaluation{
				Config:   *cfg,
				Decision: promptfilter.Decision{ReasonCode: "guard_v2_tool_not_applicable"},
				Verdict:  promptfilter.Verdict{Action: promptfilter.ActionAllow},
			}
		}
	}
	return *promptReviewUnavailable(cfg)
}

func (e *guardV2Executor) text(c *gin.Context, cfg *promptfilter.Config, text, endpoint string, segments []promptfilter.KeywordPreblockSegment) promptGuardEvaluation {
	// The prompt alone cannot attest coverage of a media or multipart request.
	if endpoint != "/v1/responses" || len(text) > 1<<20 {
		return *promptReviewUnavailable(cfg)
	}
	if c != nil && c.Request != nil && c.ContentType() != "" && c.ContentType() != "text/plain" {
		return *promptReviewUnavailable(cfg)
	}
	if original := ingressRequestBody(c, nil); original != nil && string(original) != text {
		return *promptReviewUnavailable(cfg)
	}
	if segments == nil {
		segments = []promptfilter.KeywordPreblockSegment{{Source: "prompt", Text: text}}
	}
	// Only accept known, complete projections of the supplied plain text.
	single := len(segments) == 1 && segments[0].Text == text
	styled := len(segments) == 2 && segments[0].Source == "prompt" && segments[1].Source == "style" &&
		AppendImageStyleToPrompt(segments[0].Text, segments[1].Text) == text
	if !single && !styled {
		return *promptReviewUnavailable(cfg)
	}
	in := guardV2Input{RequestID: uuid.NewString()}
	for _, s := range segments {
		switch s.Source {
		case "prompt", "style", "current_user", "instructions", "system", "developer":
			in.Segments = append(in.Segments, guardV2Segment{Source: s.Source, Text: s.Text})
		default:
			return *promptReviewUnavailable(cfg)
		}
	}
	return e.evaluate(c, cfg, in)
}

func guardV2DegradedEvaluation(cfg *promptfilter.Config) promptGuardEvaluation {
	return promptGuardEvaluation{
		Config:   *cfg,
		Decision: promptfilter.Decision{ReasonCode: guardV2DegradedReasonCode},
		Verdict:  promptfilter.Verdict{Action: promptfilter.ActionAllow},
	}
}

func (e *guardV2Executor) evaluate(c *gin.Context, cfg *promptfilter.Config, in guardV2Input) promptGuardEvaluation {
	remaining := 1 << 20
	for _, s := range in.Segments {
		remaining -= len(s.Text)
		if remaining < 0 || !utf8.ValidString(s.Text) || strings.TrimSpace(s.Text) == "" || promptInlineImageURL.MatchString(s.Text) {
			return *promptReviewUnavailable(cfg)
		}
	}
	switch runGuardV2(promptGuardRequestContext(c), e.policy, in, e.check).Action {
	case guardV2Allow:
		// Keep a recorded external outage distinct from a successful review.
		if state := promptRequestSecurityState(c); state != nil && state.guardV2Degraded {
			return guardV2DegradedEvaluation(cfg)
		}
		d := promptfilter.Decision{Enabled: true, Action: promptfilter.ActionAllow, WouldAction: promptfilter.ActionAllow}
		return promptGuardEvaluation{Config: *cfg, Decision: d, Verdict: d.LegacyVerdict()}
	case guardV2Degraded:
		RecordGuardV2Degraded(c)
		return guardV2DegradedEvaluation(cfg)
	case guardV2Block:
		blocked := promptRequestOnlyBlock(cfg, guardV2BlockReasonCode, 0)
		// The legacy audit writer feeds risk profiles even for non-strike
		// blocks. Keep the HTTP action and signed decision, not that writer.
		blocked.Verdict.Enabled = false
		return *blocked
	default:
		return *promptReviewUnavailable(cfg)
	}
}
