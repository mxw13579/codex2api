package proxy

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type promptGuardEvaluation struct {
	Config   promptfilter.Config
	Envelope promptfilter.RequestEnvelope // Independent evidence consumers only.
	Decision promptfilter.Decision
	Verdict  promptfilter.Verdict
}

const (
	promptKeywordBlockReasonCode  = "prompt_policy_keyword_block"
	promptTemplateBlockReasonCode = "prompt_policy_template_block"
	// Keep the historical reason code for incomplete external review.
	promptReviewUnavailableReasonCode = "prompt_template_review_unavailable"
	promptReviewUnavailableMessage    = "Prompt review temporarily unavailable. Please retry later."
	// Historical detector name used by conversation-lock eligibility checks.
	promptGuardDetectorExternalReview = "external_review"
)

func promptGuardRequestContext(c *gin.Context) context.Context {
	if c != nil && c.Request != nil {
		return c.Request.Context()
	}
	return context.Background()
}

func (h *Handler) evaluatePromptTemplate(c *gin.Context, cfg *promptfilter.Config, body []byte, text string) *promptGuardEvaluation {
	if !cfg.Enabled || !cfg.Advanced.TemplateBlockEnabled {
		return nil
	}
	startedAt := time.Now()
	var digests []string
	if body != nil {
		digests = promptfilter.TemplateDigests(jsonbody.View(body))
	} else {
		digests = promptfilter.TemplateTextDigests(text)
	}
	return h.evaluatePromptTemplateDigests(c, cfg, digests, time.Since(startedAt))
}

func promptReviewUnavailable(cfg *promptfilter.Config) *promptGuardEvaluation {
	return &promptGuardEvaluation{
		Config: *cfg,
		Decision: promptfilter.Decision{
			Enabled:    true,
			ReasonCode: promptReviewUnavailableReasonCode,
			Errors:     []string{promptReviewUnavailableMessage},
		},
		Verdict: promptfilter.Verdict{Enabled: true, ReviewError: promptReviewUnavailableMessage},
	}
}

func isPromptRequestOnlyBlock(reason string) bool {
	return reason == promptTemplateBlockReasonCode || reason == promptKeywordBlockReasonCode || reason == guardV2BlockReasonCode
}

// Only the current request is rejected. Retain no evidence for logging or learning.
func promptRequestOnlyBlock(cfg *promptfilter.Config, reason string, elapsed time.Duration) *promptGuardEvaluation {
	decision := promptfilter.Decision{
		Enabled:     true,
		Mode:        promptfilter.GuardModeEnforce,
		Profile:     promptfilter.BuiltinGuardProfile(cfg.Advanced.Guard.DefaultProfile).Name,
		Action:      promptfilter.ActionBlock,
		WouldAction: promptfilter.ActionBlock,
		ReasonCode:  reason,
	}
	if reason == promptTemplateBlockReasonCode || reason == promptKeywordBlockReasonCode {
		promptfilter.RecordGuardCheck(elapsed, true)
	}
	return &promptGuardEvaluation{Config: *cfg, Decision: decision, Verdict: decision.LegacyVerdict()}
}

// Plain text and multipart prompts do not pass through the JSON extractor.
// Keep fragments on opposite sides of inline image data in separate groups.
var promptInlineImageURL = regexp.MustCompile(`(?i)data:image/[^\s\p{Z}\x{85}\v]*`)

func promptKeywordTextSegments(segments []promptfilter.KeywordPreblockSegment) []promptfilter.KeywordPreblockSegment {
	var out []promptfilter.KeywordPreblockSegment
	for i, segment := range segments {
		if !strings.Contains(segment.Text, ":") || !promptInlineImageURL.MatchString(segment.Text) {
			if out != nil {
				out = append(out, segment)
			}
			continue
		}
		if out == nil {
			out = append(make([]promptfilter.KeywordPreblockSegment, 0, len(segments)), segments[:i]...)
		}
		for _, part := range promptInlineImageURL.Split(segment.Text, -1) {
			if part != "" {
				out = append(out, promptfilter.KeywordPreblockSegment{Source: segment.Source, Text: part})
			}
		}
	}
	if out != nil {
		return out
	}
	return segments
}

// Share JSON extraction while preserving each local check's input boundaries.
func (h *Handler) evaluateLivePromptPreblock(c *gin.Context, cfg *promptfilter.Config, body []byte, text string, segments []promptfilter.KeywordPreblockSegment) *promptGuardEvaluation {
	if !cfg.Enabled || !promptfilter.KeywordPreblockEnabled(*cfg) {
		return h.evaluatePromptTemplate(c, cfg, body, text)
	}
	state := promptRequestSecurityState(c)
	if state != nil && state.keywordChecked {
		return h.evaluatePromptTemplate(c, cfg, body, text)
	}
	var extraction time.Duration
	if body != nil && cfg.Advanced.TemplateBlockEnabled && (state == nil || state.keywordOriginalBody == nil) {
		start := time.Now()
		var digests []string
		digests, segments = promptfilter.TemplateDigestsAndKeywordSegments(jsonbody.View(body))
		extraction = time.Since(start)
		if evaluation := h.evaluatePromptTemplateDigests(c, cfg, digests, extraction); evaluation != nil {
			return evaluation
		}
	} else {
		// Templates include decoded portable history. Keywords must never see
		// gateway-generated instructions.
		if evaluation := h.evaluatePromptTemplate(c, cfg, body, text); evaluation != nil {
			return evaluation
		}
		start := time.Now()
		if body != nil {
			if state != nil && state.keywordOriginalBody != nil {
				body = state.keywordOriginalBody
			}
			segments = promptfilter.ExtractKeywordPreblockSegments(body)
		} else {
			if segments == nil {
				segments = []promptfilter.KeywordPreblockSegment{{Source: "prompt", Text: text}}
			}
			segments = promptKeywordTextSegments(segments)
		}
		extraction = time.Since(start)
	}
	return evaluatePromptKeywordSegments(state, cfg, segments, extraction)
}

func evaluatePromptKeywordSegments(state *promptRequestSecurityContext, cfg *promptfilter.Config, segments []promptfilter.KeywordPreblockSegment, extraction time.Duration) *promptGuardEvaluation {
	start := time.Now()
	hit := promptfilter.MatchKeywordPreblock(*cfg, segments)
	promptfilter.RecordKeywordPreblock(hit)
	if !hit.Matched || hit.Mode != promptfilter.KeywordPreblockModeBlock {
		if state != nil && state.sessionBodyMessages {
			state.keywordChecked = true
		}
		return nil
	}
	evaluation := promptRequestOnlyBlock(cfg, promptKeywordBlockReasonCode, extraction+time.Since(start))
	evaluation.Decision.PrimaryOrigin = promptfilter.SegmentOrigin(hit.Source)
	return evaluation
}

// Standalone search queries are independent turns, not a single joined prompt.
// Keep known queries eligible for prechecks even if V2 cannot cover the body.
func (h *Handler) evaluateAlphaSearchPreblock(c *gin.Context, cfg *promptfilter.Config, body []byte) *promptGuardEvaluation {
	keywords := promptfilter.KeywordPreblockEnabled(*cfg)
	if !keywords && !cfg.Advanced.TemplateBlockEnabled {
		return nil
	}
	start := time.Now()
	queries := jsonbody.GetView(body, "commands.search_query")
	if !queries.IsArray() {
		return nil
	}
	var digests []string
	var segments []promptfilter.KeywordPreblockSegment
	queries.ForEach(func(_, query gjson.Result) bool {
		q := query.Get("q")
		if q.Type == gjson.String {
			if cfg.Advanced.TemplateBlockEnabled {
				digests = append(digests, promptfilter.TemplateTextDigests(q.Str)...)
			}
			if keywords {
				segments = append(segments, promptfilter.KeywordPreblockSegment{Source: "current_user", Text: q.Str})
			}
		}
		return true
	})
	extraction := time.Since(start)
	if evaluation := h.evaluatePromptTemplateDigests(c, cfg, digests, extraction); evaluation != nil {
		return evaluation
	}
	if len(segments) == 0 {
		return nil
	}
	return evaluatePromptKeywordSegments(promptRequestSecurityState(c), cfg, promptKeywordTextSegments(segments), extraction)
}

// The connection/request selection is pinned separately from per-key scope,
// which is refreshed for every WS frame. No executor means prechecks only.
func (h *Handler) promptExternalExecutor(c *gin.Context, cfg promptfilter.Config) *guardV2Executor {
	if !cfg.Enabled || (c != nil && (promptRequestSecurityState(c).localOnly || c.GetBool("prompt_intelligence_internal"))) {
		return nil
	}
	return h.requestGuardV2(c)
}

func (h *Handler) evaluatePromptInput(c *gin.Context, cfg promptfilter.Config, body []byte, text, endpoint string, segments []promptfilter.KeywordPreblockSegment, transport promptfilter.Transport) *promptGuardEvaluation {
	if !cfg.Enabled {
		return nil
	}
	var preblock *promptGuardEvaluation
	if endpoint == "/v1/alpha/search" && transport == promptfilter.TransportHTTP {
		preblock = h.evaluateAlphaSearchPreblock(c, &cfg, body)
	} else {
		preblock = h.evaluateLivePromptPreblock(c, &cfg, body, text, segments)
	}
	if preblock != nil {
		return preblock
	}
	executor := h.promptExternalExecutor(c, cfg)
	if executor == nil {
		return nil
	}
	var evaluation promptGuardEvaluation
	switch {
	case transport == promptfilter.TransportWebSocket:
		in, scope := guardV2WSProject(body, endpoint)
		evaluation = executor.evaluateProjection(c, &cfg, in, scope)
	case body != nil:
		evaluation = executor.body(c, &cfg, body, endpoint)
	default:
		evaluation = executor.text(c, &cfg, text, endpoint, segments)
	}
	return &evaluation
}

// Used only by independent audit evidence extraction, never for dispatch.
func promptGuardReviewText(decision promptfilter.Decision, envelope promptfilter.RequestEnvelope) string {
	if candidate := strings.TrimSpace(decision.ReviewText); candidate != "" {
		if decision.ApplicationPromptKind != "" || decision.PrimaryOrigin == promptfilter.OriginApplicationCandidate || decision.PrimaryOrigin == promptfilter.OriginCurrentUser ||
			(decision.Action == promptfilter.ActionBlock && !decision.StrikeEligible && !decision.Terminal && (decision.PrimaryOrigin == promptfilter.OriginToolOutput || promptContextBlockDecision(decision))) {
			return candidate
		}
	}
	return envelopeCurrentUserText(envelope)
}

func envelopeCurrentUserText(envelope promptfilter.RequestEnvelope) string {
	parts := make([]string, 0, 2)
	for _, segment := range envelope.Segments {
		if segment.Origin == promptfilter.OriginCurrentUser || (segment.Origin == promptfilter.OriginHistory && segment.Linked) {
			if text := strings.TrimSpace(segment.Text); text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.Join(parts, "\n")
}
