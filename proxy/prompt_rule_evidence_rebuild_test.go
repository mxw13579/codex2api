package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// promptToolResultTurnContentBody is promptToolResultTurnBody with the tool
// output sent as a content array, the Responses shape whose content objects
// reach the attachment-reference walk (so attachment_refs=off is reported as
// skipped on this request).
func promptToolResultTurnContentBody(t *testing.T, toolOutput string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []map[string]any{
			{"type": "function_call", "call_id": "call_synthetic_1", "name": "shell", "arguments": `{"command":["cat","synthetic-notes.txt"]}`},
			{"type": "function_call_output", "call_id": "call_synthetic_1", "output": []map[string]any{{"type": "input_text", "text": toolOutput}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal tool-result body: %v", err)
	}
	return body
}

// promptEvidenceToolTurnFingerprint is the fingerprint a pure tool-result
// round of promptToolResultTurnBody is keyed by.
func promptEvidenceToolTurnFingerprint(toolOutput string) string {
	return promptfilter.PromptEvidenceFingerprint(promptPolicyAuxiliaryFingerprintText(promptfilter.RequestEnvelope{Segments: []promptfilter.Segment{
		{Origin: promptfilter.OriginToolArguments, Text: `{"command":["cat","synthetic-notes.txt"]}`, Trust: promptfilter.SegmentTrustClientSupplied},
		{Origin: promptfilter.OriginToolOutput, Text: toolOutput, Trust: promptfilter.SegmentTrustClientSupplied},
	}}))
}

// openPromptFingerprintGate records one first-hit fingerprint cooldown on an
// unrelated session, which opens the process-wide fingerprint gate so every
// later request runs the post-evaluation fingerprint cooldown check.
func openPromptFingerprintGate(t *testing.T, handler *Handler) {
	t.Helper()
	metadata := promptLockSignedCYB(t, handler, "gate-seed", promptLockSessionB, promptRequestBody(t, "synthetic seed prompt that opens the cooldown gate"))
	if metadata.ConversationLocked {
		t.Fatal("seed CYB locked the conversation; want a first-hit fingerprint cooldown")
	}
	if !handler.promptConversationLocks().fingerprintGateOpen(context.Background(), handler.cache) {
		t.Fatal("fingerprint gate is still closed after the seed cooldown")
	}
}

// Production layers keep tool and history layers on (shadow). Only the
// attachment layers are off, and attachment_refs is reported as skipped on
// every request. That must not re-extract the envelope: neither the
// post-evaluation fingerprint cooldown check (gate open, TriggerCount 2), nor
// the incident, nor the first-hit cooldown record, nor the replay check.
func TestPromptPolicyEvidenceProductionLayersToolTurnNeverRebuildsEnvelope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		production := promptGuardV2ProductionLayerConfig()
		production.Advanced.Enforcement = cfg.Advanced.Enforcement
		production.Advanced.Enforcement.ConversationLockEnabled = true
		production.Advanced.Enforcement.ConversationLockTriggerCount = 2
		*cfg = production
	})
	openPromptFingerprintGate(t, handler)
	body := promptToolResultTurnContentBody(t, "synthetic tool output gamma")

	c, recorder := promptLockSigned(t, "production-tool-turn", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, c, recorder, body); code != "" {
		t.Fatalf("benign tool-result round was rejected locally: %q", code)
	}
	captured, ok := c.MustGet(promptRuleLearningEvidenceContextKey).(promptRuleLearningEvidence)
	if !ok {
		t.Fatal("local evaluation captured no learning evidence")
	}
	// The reported trigger: attachment_refs is skipped, the evidence layers are not.
	if !captured.Envelope.SkippedOffOrigins.Has(promptfilter.OriginAttachmentRefs) {
		t.Fatalf("precondition: attachment_refs not reported as skipped (set %b)", captured.Envelope.SkippedOffOrigins)
	}
	if promptPolicyEvidenceLayersSkipped(captured.Envelope) {
		t.Fatalf("production layers reported a skipped evidence layer (set %b)", captured.Envelope.SkippedOffOrigins)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 0 {
		t.Fatalf("post-evaluation fingerprint cooldown check rebuilt the envelope %d times, want 0", n)
	}

	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5")
	if want := promptEvidenceToolTurnFingerprint("synthetic tool output gamma"); recorded != want {
		t.Fatalf("recorded cooldown fingerprint = %q, want the tool-text fingerprint %q", recorded, want)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 0 {
		t.Fatalf("incident and first-hit cooldown rebuilt the envelope %d times, want 0", n)
	}

	replay, replayRecorder := promptLockSigned(t, "production-tool-turn-replay", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, replay, replayRecorder, body); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed tool-result round code = %q body=%s", code, replayRecorder.Body.String())
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(replay); n != 0 {
		t.Fatalf("replay check rebuilt the envelope %d times, want 0", n)
	}
}

// With the balanced profile and inherited layers the tool layers resolve to
// off, so the evaluated envelope of a pure tool-result round carries no tool
// text. The evidence envelope is then re-extracted exactly once per request
// and shared by the post-evaluation cooldown check, the incident and the
// first-hit cooldown record; the next request with the same content compares
// the same fingerprint and is cooled.
func TestPromptPolicyEvidenceOffToolLayersRebuildOncePerRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	openPromptFingerprintGate(t, handler)
	body := promptToolResultTurnBody(t, "synthetic tool output delta")
	other := promptToolResultTurnBody(t, "synthetic tool output epsilon")
	want := promptEvidenceToolTurnFingerprint("synthetic tool output delta")

	c, recorder := promptLockSigned(t, "off-tool-turn", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, c, recorder, body); code != "" {
		t.Fatalf("benign tool-result round was rejected locally: %q", code)
	}
	captured, _ := c.MustGet(promptRuleLearningEvidenceContextKey).(promptRuleLearningEvidence)
	if !promptPolicyEvidenceLayersSkipped(captured.Envelope) || promptPolicyEnvelopeHasAuxiliaryText(captured.Envelope) {
		t.Fatalf("precondition: off tool layers were extracted (set %b, segments %+v)", captured.Envelope.SkippedOffOrigins, captured.Envelope.Segments)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 1 {
		t.Fatalf("post-evaluation fingerprint cooldown check rebuilt the envelope %d times, want 1", n)
	}
	incidentID, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !accepted || incidentID == "" {
		t.Fatalf("incident enqueue accepted=%t id=%q", accepted, incidentID)
	}
	recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5")
	if recorded != want {
		t.Fatalf("recorded cooldown fingerprint = %q, want the tool-text fingerprint %q", recorded, want)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 1 {
		t.Fatalf("request rebuilt the envelope %d times across check, incident and cooldown record, want 1", n)
	}
	waitPromptFilterAuditIdle(t, db)
	incident, err := db.GetPromptPolicyIncident(context.Background(), incidentID)
	if err != nil {
		t.Fatalf("GetPromptPolicyIncident: %v", err)
	}
	if incident.PromptFingerprint != recorded {
		t.Fatalf("incident fingerprint = %q, cooldown fingerprint = %q", incident.PromptFingerprint, recorded)
	}

	replay, replayRecorder := promptLockSigned(t, "off-tool-turn-replay", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, replay, replayRecorder, body); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed tool-result round code = %q body=%s", code, replayRecorder.Body.String())
	}
	if compared := handler.promptConversationCooldownFingerprint(replay, body, "/v1/responses", "gpt-5.5"); compared != recorded {
		t.Fatalf("pre-forwarding fingerprint = %q, recorded = %q", compared, recorded)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(replay); n != 1 {
		t.Fatalf("replay request rebuilt the envelope %d times, want 1", n)
	}
	free, freeRecorder := promptLockSigned(t, "off-tool-turn-other", promptLockSessionA, other)
	if code := promptLockInspect(t, handler, free, freeRecorder, other); code != "" {
		t.Fatalf("different tool-result round code = %q", code)
	}
}

// A WebSocket connection reuses one gin context. The re-extracted evidence
// envelope belongs to its frame: a later frame with different tool output is
// never fingerprinted with the previous frame's evidence. An unsigned
// connection has no content cooldown, so replaying a rejected frame is
// forwarded (its session counts the CYB instead).
func TestPromptPolicyEvidenceRebuildIsFrameLocalOnWebSocket(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	first := promptToolResultTurnBody(t, "synthetic websocket tool output alpha")
	second := promptToolResultTurnBody(t, "synthetic websocket tool output beta")

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	c.Request.Header.Set("Session-ID", "codex-ws-evidence-session")
	c.Set(contextAPIKeyID, int64(101))
	frame := func(body []byte, eventID string) bool {
		t.Helper()
		// The per-turn boundary of handleResponsesWebSocket.
		releasePromptRequestFrameBody(c)
		resetPromptRequestSecurityFrame(c)
		capturePromptConversationSessionBody(c, body, false)
		resetPromptPolicyRequestCorrelationID(c)
		c.Set("raw_body", body)
		blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(c, nil, body, "/v1/responses", "gpt-5.5", eventID)
		return blocked
	}

	if frame(first, "ws-evidence-1") {
		t.Fatal("first tool-result frame was rejected locally")
	}
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if got, want := handler.promptConversationCooldownFingerprint(c, nil, "/v1/responses", "gpt-5.5"), promptEvidenceToolTurnFingerprint("synthetic websocket tool output alpha"); got != want {
		t.Fatalf("first frame fingerprint = %q, want %q", got, want)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 1 {
		t.Fatalf("first frame rebuilt the envelope %d times, want 1", n)
	}

	if frame(second, "ws-evidence-2") {
		t.Fatal("a different tool-result frame was rejected with the previous frame's fingerprint")
	}
	if got, want := handler.promptConversationCooldownFingerprint(c, nil, "/v1/responses", "gpt-5.5"), promptEvidenceToolTurnFingerprint("synthetic websocket tool output beta"); got != want {
		t.Fatalf("second frame fingerprint = %q, want its own tool-text fingerprint %q", got, want)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 1 {
		t.Fatalf("second frame rebuilt the envelope %d times, want 1", n)
	}
	if frame(first, "ws-evidence-3") {
		t.Fatal("replaying the rejected tool-result frame was cooled by content on an unsigned connection")
	}
}

// With the tool layers off (balanced + inherit) a turn that carries both a
// current-user prompt and tool content is fingerprinted from the prompt alone,
// as in d482b408, so the post-evaluation cooldown check keeps the evaluated
// envelope. Only the rare upstream-CYB path re-extracts, once, so the learning
// context of the incident keeps the skipped tool content.
func TestUpstreamCyberPolicyLearningContextKeepsOffToolLayersWithPrompt(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	openPromptFingerprintGate(t, handler)
	const prompt = "Please summarize the synthetic notes in two sentences."
	const toolOutput = "synthetic tool output zeta"
	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []map[string]any{
			{"type": "function_call", "call_id": "call_synthetic_1", "name": "shell", "arguments": `{"command":["cat","synthetic-notes.txt"]}`},
			{"type": "function_call_output", "call_id": "call_synthetic_1", "output": toolOutput},
			{"role": "user", "content": prompt},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, recorder := promptLockSigned(t, "prompt-with-off-tools", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, c, recorder, body); code != "" {
		t.Fatalf("benign prompt with tool content was rejected locally: %q", code)
	}
	captured, _ := c.MustGet(promptRuleLearningEvidenceContextKey).(promptRuleLearningEvidence)
	if !promptPolicyEvidenceLayersSkipped(captured.Envelope) || promptPolicyEnvelopeHasAuxiliaryText(captured.Envelope) {
		t.Fatalf("precondition: off tool layers were extracted (set %b, segments %+v)", captured.Envelope.SkippedOffOrigins, captured.Envelope.Segments)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 0 {
		t.Fatalf("post-evaluation cooldown check rebuilt the envelope %d times for a turn with a prompt, want 0", n)
	}

	incidentID, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !accepted || incidentID == "" {
		t.Fatalf("incident enqueue accepted=%t id=%q", accepted, incidentID)
	}
	want := promptfilter.PromptEvidenceFingerprint(prompt)
	if recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5"); recorded != want {
		t.Fatalf("cooldown fingerprint = %q, want the d482b408 prompt fingerprint %q", recorded, want)
	}
	if n := promptRequestEvidenceEnvelopeRebuildCount(c); n != 1 {
		t.Fatalf("upstream-CYB path rebuilt the envelope %d times, want 1", n)
	}
	waitPromptFilterAuditIdle(t, db)
	incident, err := db.GetPromptPolicyIncident(context.Background(), incidentID)
	if err != nil {
		t.Fatalf("GetPromptPolicyIncident: %v", err)
	}
	if !incident.PromptAvailable || incident.PromptFingerprint != want {
		t.Fatalf("incident available=%t fingerprint=%q, want available with %q", incident.PromptAvailable, incident.PromptFingerprint, want)
	}
	metadata := promptPolicyEvidenceMetadata(t, db, incident)
	found := map[string]bool{}
	for _, segment := range gjson.Get(metadata, "learning_evidence.context").Array() {
		origin := segment.Get("origin").String()
		switch {
		case origin == string(promptfilter.OriginToolOutput) && strings.Contains(segment.Get("text").String(), toolOutput):
			found[origin] = true
		case origin == string(promptfilter.OriginToolArguments) && strings.Contains(segment.Get("text").String(), "synthetic-notes.txt"):
			found[origin] = true
		}
	}
	if !found[string(promptfilter.OriginToolOutput)] || !found[string(promptfilter.OriginToolArguments)] {
		t.Fatalf("learning context lost the off tool layers: %s", gjson.Get(metadata, "learning_evidence.context").Raw)
	}
}
