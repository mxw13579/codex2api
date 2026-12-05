package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const promptRuleLearningEvidenceContextKey = "prompt_rule_learning_evidence"

type promptRuleLearningEvidence struct {
	EvaluationState string
	Text            string
	Endpoint        string
	Protocol        string
	Provider        string
	Model           string
	Action          string
	Mode            string
	Profile         string
	Score           int
	RawScore        int
	AuditScore      int
	AuditRawScore   int
	Threshold       int
	ReasonCode      string
	Reason          string
	PrimaryOrigin   string
	StrikeEligible  bool
	ReviewModel     string
	ReviewFlagged   bool
	ReviewError     string
	Matches         []promptfilter.Match
	Envelope        promptfilter.RequestEnvelope
	// SyncInspectedOrigins is the set of source layers the synchronous local
	// evaluation actually scanned (Decision.SyncInspectedOrigins). It lives only
	// in this in-memory snapshot and is never persisted.
	SyncInspectedOrigins promptfilter.GuardOriginSet
	// DeferredAudit holds the shadow-only auxiliary audit snapshot when
	// AsyncShadowAuxiliaryEnabled moved auxiliary segments off the synchronous
	// path. Only evaluated on the rare upstream-CYB error path so shadow tool
	// rounds report truthful local_detected / confirmed_miss comparisons.
	DeferredAudit *promptfilter.DeferredAudit
}

const (
	promptPolicyEvidenceQualityComplete     = "complete"
	promptPolicyEvidenceQualityContextOnly  = "context_only"
	promptPolicyEvidenceQualityInsufficient = "insufficient"
	promptPolicyLearningPromptRunes         = 20000
	promptPolicyLearningPromptBytes         = 20000
	promptPolicyLearningContextRunes        = 12000
	promptPolicyLearningContextBytes        = 12000
	promptPolicyLearningUpstreamErrorRunes  = 4000
	promptPolicyLearningUpstreamErrorBytes  = 4000
	promptPolicyLearningMetadataBytes       = 60 * 1024
)

type promptPolicyLearningContextSegment struct {
	Origin    string `json:"origin"`
	Role      string `json:"role,omitempty"`
	Text      string `json:"text"`
	Linked    bool   `json:"linked,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Trust     string `json:"trust,omitempty"`
}

type promptPolicyLearningBundle struct {
	Version       int                                  `json:"version"`
	Quality       string                               `json:"quality"`
	PromptText    string                               `json:"prompt_text,omitempty"`
	Context       []promptPolicyLearningContextSegment `json:"context,omitempty"`
	UpstreamError string                               `json:"upstream_error,omitempty"`
	Transport     string                               `json:"transport,omitempty"`
	StatusCode    int                                  `json:"status_code,omitempty"`
	AttemptIndex  int                                  `json:"attempt_index,omitempty"`
	ReviewModel   string                               `json:"review_model,omitempty"`
	ReviewFlagged bool                                 `json:"review_flagged,omitempty"`
	ReviewError   string                               `json:"review_error,omitempty"`
}

type upstreamCyberPolicyAttempt struct {
	Transport    string
	StatusCode   int
	AccountID    int64
	AttemptIndex int
}

type promptPolicyRoutingSnapshot struct {
	AccountName             string
	AccountPlatform         string
	AccountGroupIDs         []int64
	AccountGroupNames       []string
	APIKeyAllowedGroupIDs   []int64
	APIKeyAllowedGroupNames []string
}

func (h *Handler) capturePromptPolicyRoutingSnapshot(accountID, apiKeyID int64) promptPolicyRoutingSnapshot {
	if h == nil || h.store == nil {
		return promptPolicyRoutingSnapshot{}
	}
	snapshot := promptPolicyRoutingSnapshot{}
	if account := h.store.FindByID(accountID); account != nil {
		account.Mu().RLock()
		snapshot.AccountName = strings.TrimSpace(account.Email)
		snapshot.AccountPlatform = strings.TrimSpace(account.UpstreamType)
		account.Mu().RUnlock()
		if snapshot.AccountPlatform == "" {
			snapshot.AccountPlatform = database.UpstreamChannelCodex
		}
		snapshot.AccountGroupIDs = account.GroupIDSnapshot()
		snapshot.AccountGroupNames = h.store.ResolveGroupNames(snapshot.AccountGroupIDs)
	}
	snapshot.APIKeyAllowedGroupIDs = h.store.GetAPIKeyAllowedGroups(apiKeyID)
	snapshot.APIKeyAllowedGroupNames = h.store.ResolveGroupNames(snapshot.APIKeyAllowedGroupIDs)
	return snapshot
}

// capturePromptRuleLearningEvidence retains the immutable local decision that
// was synchronously applied before forwarding. Deferred shadow audits remain
// separate logs and never rewrite this snapshot.
func (h *Handler) capturePromptRuleLearningEvidence(c *gin.Context, endpoint, model string, evaluation promptGuardEvaluation) {
	if c == nil {
		return
	}
	text := strings.TrimSpace(promptGuardReviewText(evaluation.Decision, evaluation.Envelope))
	protocol := ""
	if evaluation.Envelope.Protocol != promptfilter.ProtocolUnknown {
		protocol = string(evaluation.Envelope.Protocol)
	}
	provider := ""
	if evaluation.Envelope.ModelFamily != promptfilter.ModelFamilyUnknown {
		provider = string(evaluation.Envelope.ModelFamily)
	}
	var deferredAudit *promptfilter.DeferredAudit
	if audit, ok := evaluation.Decision.DeferredAudit(); ok {
		auditCopy := audit
		deferredAudit = &auditCopy
	}
	c.Set(promptRuleLearningEvidenceContextKey, promptRuleLearningEvidence{
		EvaluationState: database.PromptPolicyEvaluationCompleted,
		Text:            text,
		Endpoint:        endpoint,
		Protocol:        protocol,
		Provider:        provider,
		Model:           model,
		Action:          evaluation.Verdict.Action,
		Mode:            evaluation.Verdict.Mode,
		Profile:         evaluation.Decision.Profile,
		Score:           evaluation.Verdict.Score,
		RawScore:        evaluation.Verdict.RawScore,
		AuditScore:      evaluation.Decision.AuditScore,
		AuditRawScore:   evaluation.Decision.AuditRawScore,
		Threshold:       evaluation.Verdict.Threshold,
		ReasonCode:      evaluation.Decision.ReasonCode,
		Reason:          evaluation.Decision.Reason,
		PrimaryOrigin:   string(evaluation.Decision.PrimaryOrigin),
		StrikeEligible:  evaluation.Decision.StrikeEligible,
		ReviewModel:     evaluation.Verdict.ReviewModel,
		ReviewFlagged:   evaluation.Verdict.ReviewFlagged,
		ReviewError:     evaluation.Verdict.ReviewError,
		Matches:         append([]promptfilter.Match(nil), evaluation.Verdict.Matched...),
		Envelope:        evaluation.Envelope,

		SyncInspectedOrigins: evaluation.Decision.SyncInspectedOrigins,
		DeferredAudit:        deferredAudit,
	})
}

func (h *Handler) enqueueUpstreamCyberPolicyEvidence(c *gin.Context, endpoint, model, errorCode string, body []byte, attempt upstreamCyberPolicyAttempt) (string, bool) {
	if h == nil || h.db == nil || c == nil {
		return "", false
	}
	requestCorrelationID := ensurePromptPolicyRequestCorrelationID(c)
	incidentID := uuid.NewString()
	captured, available := h.promptRuleLearningEvidenceForUpstreamFailure(c, endpoint, model)
	captured = resolvePromptPolicyDeferredEvidence(promptGuardRequestContext(c), captured, available)
	if endpoint == "" {
		endpoint = captured.Endpoint
	}
	if model == "" {
		model = captured.Model
	}
	audit := h.capturePromptFilterAuditContext(c)
	routing := h.capturePromptPolicyRoutingSnapshot(attempt.AccountID, audit.APIKeyID)
	protocol := captured.Protocol
	if audit.Protocol != "" {
		protocol = audit.Protocol
	}
	provider := captured.Provider
	if audit.Provider != "" {
		provider = audit.Provider
	}
	platform := promptPolicyPlatform(c)
	transport := strings.TrimSpace(attempt.Transport)
	if transport == "" {
		transport = string(promptfilter.TransportHTTP)
	}
	matchesJSON, _ := json.Marshal(captured.Matches)
	if len(matchesJSON) == 0 || string(matchesJSON) == "null" {
		matchesJSON = []byte("[]")
	}
	preview := promptfilter.RedactedPreview(captured.Text, 2000)
	checkText := promptfilter.RedactedPreview(captured.Text, promptFilterFullTextMaxRunes)
	learningSourceText := promptPolicyLearningSourceText(captured)
	learningPrompt := promptPolicyRedactedLearningText(learningSourceText, promptPolicyLearningPromptRunes, promptPolicyLearningPromptBytes)
	// Off-mode tool/history layers were skipped during extraction. A turn with
	// current-user text is fingerprinted from that text alone, so the hot path
	// keeps the evaluated envelope; only this rare upstream-CYB path re-extracts
	// (at most once per request) to keep the skipped tool/history context in the
	// learning evidence. The fingerprint below still comes from captured.
	learningEnvelope := captured.Envelope
	if available && promptPolicyEvidenceLayersSkipped(captured.Envelope) {
		if envelope, rebuilt := h.promptPolicyFullEvidenceEnvelope(c, endpoint, model, captured.Envelope.Transport); rebuilt {
			learningEnvelope = envelope
		}
	}
	learningContext, _ := promptPolicyLearningContext(learningEnvelope)
	// The incident fingerprint, the first-hit fingerprint cooldown and the
	// pre-forwarding cooldown check all derive from this one selection rule.
	fingerprint, evidenceQuality := promptPolicyEvidenceFingerprintAndQuality(captured)
	if fingerprint == "" {
		// Evidence without any extractable request text belongs to one operational
		// quarantine bucket. Using the request correlation ID here created one
		// permanently unlearnable candidate per CY incident.
		fingerprint = promptfilter.StableEvidenceFingerprint("cyber-insufficient", endpoint+"\x00"+protocol+"\x00"+provider+"\x00"+errorCode)
	}
	state := captured.EvaluationState
	if state == "" {
		state = database.PromptPolicyEvaluationUnavailable
	}
	outcome := promptPolicyLocalOutcome(captured)
	localComparison := promptPolicyLocalComparison(captured, available)
	incident := database.PromptPolicyIncidentInput{
		IncidentID:              incidentID,
		RequestCorrelationID:    requestCorrelationID,
		AttemptIndex:            attempt.AttemptIndex,
		Transport:               transport,
		Endpoint:                endpoint,
		Protocol:                protocol,
		Provider:                provider,
		Model:                   model,
		StatusCode:              attempt.StatusCode,
		AccountID:               attempt.AccountID,
		AccountName:             routing.AccountName,
		AccountPlatform:         routing.AccountPlatform,
		AccountGroupIDs:         routing.AccountGroupIDs,
		AccountGroupNames:       routing.AccountGroupNames,
		APIKeyID:                audit.APIKeyID,
		APIKeyName:              audit.APIKeyName,
		APIKeyMasked:            audit.APIKeyMasked,
		APIKeyAllowedGroupIDs:   routing.APIKeyAllowedGroupIDs,
		APIKeyAllowedGroupNames: routing.APIKeyAllowedGroupNames,
		Platform:                platform,
		NewAPIPolicyStatus:      audit.NewAPIPolicyStatus,
		NewAPIPlatform:          audit.NewAPIPlatform,
		NewAPIUserID:            audit.NewAPIUserID,
		NewAPIUserName:          audit.NewAPIUserName,
		NewAPIUserEmail:         audit.NewAPIUserEmail,
		NewAPIUserGroup:         audit.NewAPIUserGroup,
		NewAPIRequestID:         audit.NewAPIRequestID,
		SessionHash:             audit.SessionHash,
		ClientIPHash:            audit.ClientIPHash,
		SourceRef:               promptPolicySourceRef(c, requestCorrelationID),
		UpstreamErrorCode:       errorCode,
		UpstreamError:           promptfilter.RedactedPreview(promptfilter.RedactSensitive(string(body)), 8192),
		LocalEvaluationState:    state,
		LocalOutcome:            outcome,
		LocalAction:             captured.Action,
		LocalThreshold:          captured.Threshold,
		LocalMode:               captured.Mode,
		LocalPolicyProfile:      captured.Profile,
		LocalReasonCode:         captured.ReasonCode,
		LocalReason:             captured.Reason,
		LocalPrimaryOrigin:      captured.PrimaryOrigin,
		LocalStrikeEligible:     captured.StrikeEligible,
		LocalReviewModel:        captured.ReviewModel,
		LocalReviewFlagged:      captured.ReviewFlagged,
		LocalReviewError:        captured.ReviewError,
		LocalMatchedPatterns:    string(matchesJSON),
		PromptFingerprint:       fingerprint,
		PromptPreview:           preview,
		PromptText:              checkText,
		PromptAvailable:         available,
		LocalComparison:         localComparison,
		ObservedAt:              time.Now().UTC(),
	}
	if state == database.PromptPolicyEvaluationCompleted {
		incident.LocalScore = promptPolicyInt(captured.Score)
		incident.LocalRawScore = promptPolicyInt(captured.RawScore)
		incident.LocalAuditScore = promptPolicyInt(captured.AuditScore)
		incident.LocalAuditRawScore = promptPolicyInt(captured.AuditRawScore)
	}
	learningBundle := promptPolicyLearningBundle{
		Version: 1, Quality: evidenceQuality, PromptText: learningPrompt, Context: learningContext,
		UpstreamError: promptPolicyRedactedLearningText(promptfilter.RedactSensitive(string(body)), promptPolicyLearningUpstreamErrorRunes, promptPolicyLearningUpstreamErrorBytes),
		Transport:     transport, StatusCode: attempt.StatusCode, AttemptIndex: attempt.AttemptIndex,
		ReviewModel: captured.ReviewModel, ReviewFlagged: captured.ReviewFlagged,
		ReviewError: promptfilter.RedactedPreview(captured.ReviewError, 1000),
	}
	metadataFields := map[string]any{
		"incident_id": incidentID, "request_correlation_id": requestCorrelationID,
		"error_code": errorCode, "endpoint": endpoint, "local_evaluation_state": state,
		"local_outcome": outcome, "local_action": captured.Action, "local_score": incident.LocalScore,
		"local_audit_score": incident.LocalAuditScore, "local_reason_code": captured.ReasonCode,
		"local_matches": captured.Matches, "platform": platform, "prompt_available": available, "local_comparison": localComparison,
		"account_id": attempt.AccountID, "account_groups": routing.AccountGroupNames,
		"newapi_policy_status": audit.NewAPIPolicyStatus, "newapi_platform": audit.NewAPIPlatform,
		"newapi_channel_id": audit.NewAPIChannelID,
		"evidence_quality":  evidenceQuality, "learning_evidence": learningBundle,
	}
	metadata := marshalPromptPolicyEvidenceMetadata(metadataFields, learningBundle, len(captured.Matches))
	rationale := "上游返回 cyber_policy，等待归因和候选规则审核"
	if evidenceQuality == promptPolicyEvidenceQualityInsufficient {
		rationale = "上游返回 cyber_policy，但请求文本证据不足；仅归档并等待补证，不得用于自动学习"
	}
	candidate := database.PromptRuleCandidateInput{
		Fingerprint:   fingerprint,
		Kind:          database.PromptRuleCandidateKindEvidence,
		Source:        database.PromptRuleCandidateSourceUpstreamCyberPolicy,
		SamplePreview: preview,
		Rationale:     rationale,
	}
	evidence := database.PromptRuleCandidateEvidenceInput{
		SourceKind: database.PromptRuleCandidateSourceUpstreamCyberPolicy,
		SourceRef:  incident.SourceRef,
		SourceRefHash: promptfilter.StableEvidenceFingerprint(
			"cyber-incident", incidentID,
		),
		SamplePreview:          preview,
		MetadataJSON:           string(metadata),
		Protocol:               protocol,
		Provider:               provider,
		Model:                  model,
		APIKeyID:               audit.APIKeyID,
		APIKeyName:             audit.APIKeyName,
		PromptPolicyIncidentID: incidentID,
		ObservedAt:             incident.ObservedAt,
	}
	accepted := h.db.EnqueuePromptPolicyIncident(&incident, &candidate, &evidence)
	if accepted {
		if policy, subjectKey, trusted := h.promptRiskTrustPolicyForRequest(c); trusted {
			h.suspendPromptRiskTrustPolicy(policy, subjectKey, "上游返回 cyber_policy，恢复同步模型复核")
		}
	}
	return incidentID, accepted
}

// resolvePromptPolicyDeferredEvidence evaluates deferred shadow auxiliary
// segments on the rare upstream-CYB error path when the request carried no
// current-user prompt. This keeps async shadow mode off the latency-sensitive
// hot path while producing truthful local_detected / confirmed_miss comparisons
// for pure tool turns instead of mislabeling them evidence_unavailable.
func resolvePromptPolicyDeferredEvidence(ctx context.Context, captured promptRuleLearningEvidence, promptAvailable bool) promptRuleLearningEvidence {
	if captured.EvaluationState != database.PromptPolicyEvaluationCompleted || promptAvailable || captured.DeferredAudit == nil {
		return captured
	}
	deferred := defaultPromptGuardPipeline.EvaluateDeferred(ctx, *captured.DeferredAudit)
	captured.DeferredAudit = nil
	captured.SyncInspectedOrigins |= deferred.SyncInspectedOrigins
	if deferred.AuditScore > captured.AuditScore {
		captured.AuditScore = deferred.AuditScore
	}
	if deferred.AuditRawScore > captured.AuditRawScore {
		captured.AuditRawScore = deferred.AuditRawScore
	}
	deferredMatches := deferred.LegacyVerdict().Matched
	if len(deferredMatches) > 0 {
		seen := make(map[string]struct{}, len(captured.Matches)+len(deferredMatches))
		for _, match := range captured.Matches {
			seen[match.Name+"\x00"+match.Category] = struct{}{}
		}
		for _, match := range deferredMatches {
			key := match.Name + "\x00" + match.Category
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			captured.Matches = append(captured.Matches, match)
		}
	}
	if captured.PrimaryOrigin == "" && deferred.PrimaryOrigin != "" {
		captured.PrimaryOrigin = string(deferred.PrimaryOrigin)
	}
	if captured.ReasonCode == "" && deferred.ReasonCode != "" {
		captured.ReasonCode = deferred.ReasonCode
		if captured.Reason == "" {
			captured.Reason = deferred.Reason
		}
	}
	return captured
}

func promptPolicyLocalComparison(captured promptRuleLearningEvidence, promptAvailable bool) string {
	if captured.EvaluationState == database.PromptPolicyEvaluationLegacyUnknown {
		return database.PromptPolicyComparisonLegacyUnknown
	}
	if captured.EvaluationState != database.PromptPolicyEvaluationCompleted {
		return database.PromptPolicyComparisonNotComparable
	}
	if promptPolicyLocalOutcome(captured) != database.PromptPolicyOutcomeNoHit {
		return database.PromptPolicyComparisonLocalDetected
	}
	// A completed evaluation of a turn without current-user text (such as a
	// pure function_call_output round) is a real miss only when it synchronously
	// scanned the tool/history text the turn carried. Text in a layer that was
	// off or deferred to the async shadow audit was never checked before
	// forwarding, so such a turn keeps the evidence_unavailable classification.
	if !promptAvailable && !promptPolicyInspectedAuxiliaryText(captured) {
		return database.PromptPolicyComparisonEvidenceUnavailable
	}
	return database.PromptPolicyComparisonConfirmedMiss
}

// promptPolicyInspectedAuxiliaryText reports whether the captured envelope
// carries non-empty tool-argument, tool-output, or history text in a layer the
// synchronous local evaluation scanned.
func promptPolicyInspectedAuxiliaryText(captured promptRuleLearningEvidence) bool {
	inspected := captured.SyncInspectedOrigins
	for _, segment := range captured.Envelope.Segments {
		switch segment.Origin {
		case promptfilter.OriginToolArguments, promptfilter.OriginToolOutput, promptfilter.OriginHistory:
			if inspected.Has(segment.Origin) && strings.TrimSpace(segment.Text) != "" {
				return true
			}
		}
	}
	return false
}

// promptPolicyEnvelopeHasAuxiliaryText reports whether the envelope carries
// non-empty tool-argument, tool-output, or history text.
func promptPolicyEnvelopeHasAuxiliaryText(envelope promptfilter.RequestEnvelope) bool {
	for _, segment := range envelope.Segments {
		switch segment.Origin {
		case promptfilter.OriginToolArguments, promptfilter.OriginToolOutput, promptfilter.OriginHistory:
			if strings.TrimSpace(segment.Text) != "" {
				return true
			}
		}
	}
	return false
}

// promptPolicyLearningSourceText selects the direct prompt text of an
// upstream-CYB sample: current-user text, then an application candidate, then
// the captured text of an envelope without segments.
func promptPolicyLearningSourceText(captured promptRuleLearningEvidence) string {
	text := strings.TrimSpace(envelopeDirectCurrentUserText(captured.Envelope))
	if text == "" && captured.PrimaryOrigin == string(promptfilter.OriginApplicationCandidate) {
		text = strings.TrimSpace(captured.Text)
	}
	if text == "" && len(captured.Envelope.Segments) == 0 {
		text = strings.TrimSpace(captured.Text)
	}
	return text
}

// promptPolicyEvidenceFingerprintAndQuality is the single fingerprint rule for
// upstream-CYB evidence. It fingerprints the direct prompt when there is one;
// otherwise the client-supplied tool-call arguments and tool output (a pure
// function_call_output round identifies itself by its own tool text); otherwise
// the eligible learning context. It returns an empty fingerprint when nothing
// is extractable, i.e. when the incident belongs to the shared
// cyber-insufficient bucket, which must never be cooled.
func promptPolicyEvidenceFingerprintAndQuality(captured promptRuleLearningEvidence) (string, string) {
	if text := promptPolicyLearningSourceText(captured); text != "" {
		return promptfilter.PromptEvidenceFingerprint(text), promptPolicyEvidenceQualityComplete
	}
	if toolText := promptPolicyAuxiliaryFingerprintText(captured.Envelope); toolText != "" {
		return promptfilter.PromptEvidenceFingerprint(toolText), promptPolicyEvidenceQualityContextOnly
	}
	if _, contextText := promptPolicyLearningContext(captured.Envelope); strings.TrimSpace(contextText) != "" {
		return promptfilter.PromptEvidenceFingerprint(contextText), promptPolicyEvidenceQualityContextOnly
	}
	return "", promptPolicyEvidenceQualityInsufficient
}

// promptPolicyEvidenceFingerprintFor returns the fingerprint chosen by
// promptPolicyEvidenceFingerprintAndQuality. The incident's prompt_fingerprint,
// writing a first-hit fingerprint cooldown and checking one before forwarding
// all go through that rule, so the three can never disagree.
func promptPolicyEvidenceFingerprintFor(captured promptRuleLearningEvidence) string {
	fingerprint, _ := promptPolicyEvidenceFingerprintAndQuality(captured)
	return fingerprint
}

// promptPolicyAuxiliaryFingerprintText returns the redacted, bounded tool-call
// argument and tool-output text used to fingerprint a turn without a direct
// prompt. Server-injected template segments are excluded, matching the
// learning-context eligibility rule.
func promptPolicyAuxiliaryFingerprintText(envelope promptfilter.RequestEnvelope) string {
	parts := make([]string, 0, 4)
	remainingBytes := promptPolicyLearningPromptBytes
	for _, segment := range envelope.Segments {
		if remainingBytes <= 0 {
			break
		}
		if segment.Origin != promptfilter.OriginToolArguments && segment.Origin != promptfilter.OriginToolOutput {
			continue
		}
		if segment.Trust == promptfilter.SegmentTrustServerInjected || strings.TrimSpace(segment.Text) == "" {
			continue
		}
		text := promptPolicyRedactedLearningText(segment.Text, promptPolicyLearningPromptRunes, remainingBytes)
		if text == "" {
			continue
		}
		remainingBytes -= len(text)
		parts = append(parts, text)
	}
	return strings.Join(parts, "\n")
}

// promptPolicyEvidenceAuxiliaryOrigins are the auxiliary layers upstream-CYB
// evidence reads besides the current-user prompt: tool_arguments and
// tool_output fingerprint a turn without a direct prompt, and together with
// linked history they form the learning context. Skipping any other off layer
// (attachment_refs, ...) during extraction never triggers a re-extraction.
var promptPolicyEvidenceAuxiliaryOrigins = promptfilter.GuardOriginSet(0).
	With(promptfilter.OriginToolArguments).
	With(promptfilter.OriginToolOutput).
	With(promptfilter.OriginHistory)

// promptPolicyEvidenceLayersSkipped reports whether extraction skipped
// non-empty content of an evidence layer because that layer was off.
func promptPolicyEvidenceLayersSkipped(envelope promptfilter.RequestEnvelope) bool {
	return envelope.SkippedOffOrigins&promptPolicyEvidenceAuxiliaryOrigins != 0
}

// promptPolicyFullEvidenceEnvelope re-extracts every layer of the request body
// for upstream-CYB evidence. The result is cached in the request-local
// security state, keyed by the body buffer, so a request (or WebSocket frame,
// whose state is reset per frame) re-extracts at most once, and the
// post-evaluation fingerprint cooldown check, the first-hit cooldown record and
// the incident all read the same envelope and therefore the same fingerprint.
func (h *Handler) promptPolicyFullEvidenceEnvelope(c *gin.Context, endpoint, model string, transport promptfilter.Transport) (promptfilter.RequestEnvelope, bool) {
	if h == nil || h.store == nil || c == nil {
		return promptfilter.RequestEnvelope{}, false
	}
	body := ingressRequestBody(c, nil)
	if len(body) == 0 {
		if rawBody, hasRaw := c.Get("raw_body"); hasRaw {
			body, _ = rawBody.([]byte)
		}
	}
	if len(body) == 0 {
		return promptfilter.RequestEnvelope{}, false
	}
	state := promptRequestSecurityState(c)
	if state != nil && state.evidenceEnvelopeReady && sameRequestBodyBuffer(state.evidenceEnvelopeBody, body) {
		return state.evidenceEnvelope, true
	}
	cfg := h.promptFilterConfigForRequest(c)
	if transport == "" {
		transport = promptfilter.TransportHTTP
	}
	notePromptRequestEnvelopeBuild(c)
	envelope := promptfilter.BuildEnvelopeWithModelsAndPerformance(
		body, endpoint, model, model, transport, cfg.MaxTextLength, cfg.Advanced.Guard.Performance,
	)
	if state != nil {
		state.evidenceEnvelopeBody = body
		state.evidenceEnvelope = envelope
		state.evidenceEnvelopeReady = true
		state.evidenceEnvelopeRebuilds++
	}
	return envelope, true
}

func (h *Handler) promptRuleLearningEvidenceForUpstreamFailure(c *gin.Context, endpoint, model string) (promptRuleLearningEvidence, bool) {
	if raw, exists := c.Get(promptRuleLearningEvidenceContextKey); exists {
		if captured, ok := raw.(promptRuleLearningEvidence); ok {
			available := strings.TrimSpace(captured.Text) != ""
			// Off-mode auxiliary layers are skipped during envelope extraction. A
			// turn without current-user text is fingerprinted from its tool text, so
			// when an upstream CYB (or the fingerprint cooldown check) lands on such
			// a turn and extraction actually skipped tool or history content,
			// re-extract it once per request so the fingerprint and learning
			// context stay intact. With these layers on (production layers) the
			// evaluated envelope is used as is.
			if !available && promptPolicyEvidenceLayersSkipped(captured.Envelope) {
				if envelope, rebuilt := h.promptPolicyFullEvidenceEnvelope(c, endpoint, model, captured.Envelope.Transport); rebuilt {
					captured.Envelope = envelope
				}
			}
			return captured, available
		}
	}
	return h.capturePromptRuleLearningEvidenceOnUpstreamFailure(c, endpoint, model)
}

// capturePromptRuleLearningEvidenceOnUpstreamFailure is a rare-path fallback
// used only after CY when local evaluation did not run. It extracts and redacts
// the prompt without assigning a synthetic allow score. A turn without
// current-user text keeps its tool/history envelope as learning context, but
// still reports the prompt as unavailable.
func (h *Handler) capturePromptRuleLearningEvidenceOnUpstreamFailure(c *gin.Context, endpoint, model string) (promptRuleLearningEvidence, bool) {
	fallback := promptRuleLearningEvidence{
		EvaluationState: database.PromptPolicyEvaluationUnavailable,
		Endpoint:        endpoint,
		Model:           model,
	}
	if h == nil || h.store == nil || c == nil {
		return fallback, false
	}
	body := ingressRequestBody(c, nil)
	if len(body) == 0 {
		if raw, exists := c.Get("raw_body"); exists {
			body, _ = raw.([]byte)
		}
	}
	if len(body) == 0 {
		return fallback, false
	}
	cfg := h.promptFilterConfigForRequest(c)
	notePromptRequestEnvelopeBuild(c)
	envelope := promptfilter.BuildEnvelopeWithModelsAndPerformance(
		body, endpoint, model, model, promptfilter.TransportHTTP, cfg.MaxTextLength, cfg.Advanced.Guard.Performance,
	)
	text := strings.TrimSpace(envelopeCurrentUserText(envelope))
	if text == "" && !promptPolicyEnvelopeHasAuxiliaryText(envelope) {
		return fallback, false
	}
	fallback.EvaluationState = database.PromptPolicyEvaluationNotRun
	fallback.Text = text
	fallback.Envelope = envelope
	fallback.Mode = cfg.Mode
	fallback.Threshold = cfg.Threshold
	if envelope.Protocol != promptfilter.ProtocolUnknown {
		fallback.Protocol = string(envelope.Protocol)
	}
	if envelope.ModelFamily != promptfilter.ModelFamilyUnknown {
		fallback.Provider = string(envelope.ModelFamily)
	}
	return fallback, text != ""
}

func promptPolicyLearningContext(envelope promptfilter.RequestEnvelope) ([]promptPolicyLearningContextSegment, string) {
	segments := make([]promptPolicyLearningContextSegment, 0, 8)
	parts := make([]string, 0, 8)
	remainingBytes := promptPolicyLearningContextBytes
	for _, segment := range envelope.Segments {
		if remainingBytes <= 0 || len(segments) >= 8 || !promptPolicyLearningContextSegmentEligible(segment) {
			continue
		}
		text := promptPolicyRedactedLearningText(segment.Text, promptPolicyLearningContextRunes, remainingBytes)
		if text == "" {
			continue
		}
		remainingBytes -= len(text)
		segments = append(segments, promptPolicyLearningContextSegment{
			Origin: string(segment.Origin), Role: segment.Role, Text: text,
			Linked: segment.Linked, Truncated: segment.Truncated, Trust: string(segment.Trust),
		})
		parts = append(parts, string(segment.Origin)+": "+text)
	}
	return segments, strings.Join(parts, "\n")
}

func promptPolicyRedactedLearningText(text string, maxRunes, maxBytes int) string {
	value := strings.TrimSpace(promptfilter.RedactedPreview(text, maxRunes))
	if value == "" || maxBytes <= 0 {
		return ""
	}
	return promptPolicyTruncateBytes(value, maxBytes)
}

func promptPolicyTruncateBytes(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return strings.TrimSpace(value[:cut])
}

// marshalPromptPolicyEvidenceMetadata 收缩元数据直到编码后体积不超过
// promptPolicyLearningMetadataBytes。学习包各字段的预算是原始字节,而
// json.Marshal 会把 <>& 与控制字符转义成 \u00XX(最高 6 倍膨胀),原始
// 预算无法保证编码后大小;若不按编码结果复查,超限元数据会被下游 64 KiB
// 校验整体拒绝,进而丢掉整条事件记录。收缩顺序:match JSON → Prompt 文本
// 减半 → 上下文段逐段丢弃 → 错误文本,最终兜底丢弃学习包本身,保证事件
// 永远可持久化。
func marshalPromptPolicyEvidenceMetadata(fields map[string]any, bundle promptPolicyLearningBundle, matchCount int) []byte {
	encoded, _ := json.Marshal(fields)
	if len(encoded) <= promptPolicyLearningMetadataBytes {
		return encoded
	}
	delete(fields, "local_matches")
	fields["local_matches_count"] = matchCount
	encoded, _ = json.Marshal(fields)
	for len(encoded) > promptPolicyLearningMetadataBytes {
		switch {
		case len(bundle.PromptText) > 256:
			bundle.PromptText = promptPolicyTruncateBytes(bundle.PromptText, len(bundle.PromptText)/2)
		case len(bundle.Context) > 0:
			bundle.Context = bundle.Context[:len(bundle.Context)-1]
		case len(bundle.UpstreamError) > 256:
			bundle.UpstreamError = promptPolicyTruncateBytes(bundle.UpstreamError, len(bundle.UpstreamError)/2)
		case bundle.PromptText != "" || bundle.UpstreamError != "" || bundle.ReviewError != "":
			bundle.PromptText, bundle.UpstreamError, bundle.ReviewError = "", "", ""
		default:
			delete(fields, "learning_evidence")
			encoded, _ = json.Marshal(fields)
			return encoded
		}
		fields["learning_evidence"] = bundle
		encoded, _ = json.Marshal(fields)
	}
	return encoded
}

func promptPolicyLearningContextSegmentEligible(segment promptfilter.Segment) bool {
	if strings.TrimSpace(segment.Text) == "" || segment.Origin == promptfilter.OriginCurrentUser || segment.Origin == promptfilter.OriginApplicationCandidate {
		return false
	}
	switch segment.Origin {
	case promptfilter.OriginHistory:
		return segment.Linked
	case promptfilter.OriginToolOutput, promptfilter.OriginToolArguments, promptfilter.OriginSessionContext, promptfilter.OriginAttachmentContent:
		return segment.Trust != promptfilter.SegmentTrustServerInjected
	default:
		return false
	}
}

func promptPolicyLocalOutcome(captured promptRuleLearningEvidence) string {
	switch captured.Action {
	case promptfilter.ActionBlock:
		return database.PromptPolicyOutcomeBlock
	case promptfilter.ActionWarn:
		return database.PromptPolicyOutcomeWarn
	}
	if captured.EvaluationState == database.PromptPolicyEvaluationCompleted && (captured.AuditScore > 0 || len(captured.Matches) > 0) {
		return database.PromptPolicyOutcomeAuditHit
	}
	return database.PromptPolicyOutcomeNoHit
}

func promptPolicyPlatform(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if raw, exists := c.Get(newAPIPolicyMetaContextKey); exists {
		if policyContext, ok := raw.(verifiedNewAPIPolicyContext); ok && strings.TrimSpace(policyContext.Platform) != "" {
			return policyContext.Platform
		}
	}
	if raw, exists := c.Get(newAPIIdentityContextKey); exists {
		if identityContext, ok := raw.(verifiedNewAPIIdentityContext); ok {
			return identityContext.Platform
		}
	}
	return ""
}

func promptPolicySourceRef(c *gin.Context, fallback string) string {
	if c != nil {
		for _, name := range []string{"X-NewAPI-Request-ID", "X-Request-ID"} {
			if value := strings.TrimSpace(c.GetHeader(name)); value != "" {
				return value
			}
		}
	}
	return fallback
}

func promptPolicyInt(value int) *int {
	result := value
	return &result
}

func acceptedPromptPolicyIncidentID(incidentID string, accepted bool) string {
	if !accepted {
		return ""
	}
	return incidentID
}

func upstreamPromptPolicyTransport(stream, viaWebsocket bool) string {
	if viaWebsocket {
		return "websocket"
	}
	if stream {
		return "sse"
	}
	return "http"
}

// Record an abandoned stream attempt when it has real usage or a policy incident.
// Hidden model rounds are already included in usage; copy, never sum them again.
func (h *Handler) logStreamRetryUsage(c *gin.Context, input database.UsageLogInput, incidentID string, usage *UsageInfo) {
	if usage == nil && strings.TrimSpace(incidentID) == "" {
		return
	}
	if usage != nil {
		input.PromptTokens, input.CompletionTokens, input.TotalTokens = usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens
		input.InputTokens, input.OutputTokens, input.ReasoningTokens, input.CachedTokens = usage.InputTokens, usage.OutputTokens, usage.ReasoningTokens, usage.CachedTokens
		input.ImageInputTokens, input.ImageOutputTokens, input.CachedImageInputTokens = usage.ImageInputTokens, usage.ImageOutputTokens, usage.CachedImageInputTokens
		applyUsageCacheWritesToLog(&input, usage)
		tiers := resolveUsageServiceTiers(input.ActualServiceTier, input.RequestedServiceTier)
		input.ServiceTier, input.BillingServiceTier = tiers.ServiceTier, tiers.BillingServiceTier
		input.RequestedServiceTier, input.ActualServiceTier = tiers.RequestedServiceTier, tiers.ActualServiceTier
	}
	input.PromptPolicyIncidentID = incidentID
	input.IsRetryAttempt = true
	h.logUsageForRequest(c, &input)
}
