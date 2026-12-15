package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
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

func assertPromptEvidenceBuilds(t *testing.T, c *gin.Context, want int) {
	t.Helper()
	if raw, _ := c.Get(promptRuleLearningEvidenceContextKey); raw != nil {
		t.Fatal("unexpected local evaluation snapshot")
	}
	if total, cached := promptRequestEnvelopeBuildCount(c), promptRequestEvidenceEnvelopeRebuildCount(c); total != want || cached != want {
		t.Fatalf("envelope builds: total=%d evidence=%d, want %d", total, cached, want)
	}
}

// Check the historical layer selection separately from the request path.
func historicalEvidenceEnvelope(handler *Handler, body []byte) promptfilter.RequestEnvelope {
	return promptfilter.BuildEnvelopeWithModelsAndConfig(body, "/v1/responses", "gpt-5.5", "gpt-5.5", promptfilter.TransportHTTP, handler.store.GetPromptFilterConfig())
}

// Opening the fingerprint gate requires one extraction, not a local score.
// The incident and cooldown must reuse it even with historical layer settings.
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
	assertPromptEvidenceBuilds(t, c, 1)
	historical := historicalEvidenceEnvelope(handler, body)
	if !historical.SkippedOffOrigins.Has(promptfilter.OriginAttachmentRefs) || promptPolicyEvidenceLayersSkipped(historical) {
		t.Fatalf("unexpected historical skipped origins: %b", historical.SkippedOffOrigins)
	}

	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5")
	if want := promptEvidenceToolTurnFingerprint("synthetic tool output gamma"); recorded != want {
		t.Fatalf("recorded cooldown fingerprint = %q, want the tool-text fingerprint %q", recorded, want)
	}
	assertPromptEvidenceBuilds(t, c, 1)

	replay, replayRecorder := promptLockSigned(t, "production-tool-turn-replay", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, replay, replayRecorder, body); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed tool-result round code = %q body=%s", code, replayRecorder.Body.String())
	}
	assertPromptEvidenceBuilds(t, replay, 1)
	if strings.Contains(replayRecorder.Body.String(), "synthetic tool output gamma") {
		t.Fatal("replay response exposed tool evidence")
	}
}

// Historical off layers must not suppress tool evidence. A degradation after
// the cooldown check changes the incident state, not the cached fingerprint.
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
	assertPromptEvidenceBuilds(t, c, 1)
	if historical := historicalEvidenceEnvelope(handler, body); !promptPolicyEvidenceLayersSkipped(historical) || promptPolicyEnvelopeHasAuxiliaryText(historical) {
		t.Fatal("precondition: historical tool layers were not off")
	}
	RecordGuardV2Degraded(c)
	incidentID, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !accepted || incidentID == "" {
		t.Fatalf("incident enqueue accepted=%t id=%q", accepted, incidentID)
	}
	recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5")
	if recorded != want {
		t.Fatalf("recorded cooldown fingerprint = %q, want the tool-text fingerprint %q", recorded, want)
	}
	assertPromptEvidenceBuilds(t, c, 1)
	waitPromptFilterAuditIdle(t, db)
	incident, err := db.GetPromptPolicyIncident(context.Background(), incidentID)
	if err != nil {
		t.Fatalf("GetPromptPolicyIncident: %v", err)
	}
	if incident.LocalEvaluationState != database.PromptPolicyEvaluationUnavailable || incident.LocalReasonCode != guardV2DegradedReasonCode || incident.LocalComparison != database.PromptPolicyComparisonNotComparable || incident.LocalScore != nil || incident.LocalAction != "" {
		t.Fatal("degraded incident was not recorded as unavailable and non-comparable")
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
	assertPromptEvidenceBuilds(t, replay, 1)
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
		assertPromptEvidenceBuilds(t, c, 0)
		return blocked
	}

	if frame(first, "ws-evidence-1") {
		t.Fatal("first tool-result frame was rejected locally")
	}
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if got, want := handler.promptConversationCooldownFingerprint(c, nil, "/v1/responses", "gpt-5.5"), promptEvidenceToolTurnFingerprint("synthetic websocket tool output alpha"); got != want {
		t.Fatalf("first frame fingerprint = %q, want %q", got, want)
	}
	assertPromptEvidenceBuilds(t, c, 1)

	if frame(second, "ws-evidence-2") {
		t.Fatal("a different tool-result frame was rejected with the previous frame's fingerprint")
	}
	if got, want := handler.promptConversationCooldownFingerprint(c, nil, "/v1/responses", "gpt-5.5"), promptEvidenceToolTurnFingerprint("synthetic websocket tool output beta"); got != want {
		t.Fatalf("second frame fingerprint = %q, want its own tool-text fingerprint %q", got, want)
	}
	assertPromptEvidenceBuilds(t, c, 1)
	if frame(first, "ws-evidence-3") {
		t.Fatal("replaying the rejected tool-result frame was cooled by content on an unsigned connection")
	}
}

// With the gate closed, only a real upstream rejection needs evidence.
// Tool context is retained, but the direct prompt determines the fingerprint.
func TestUpstreamCyberPolicyLearningContextKeepsOffToolLayersWithPrompt(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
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
	assertPromptEvidenceBuilds(t, c, 0)
	if historical := historicalEvidenceEnvelope(handler, body); !promptPolicyEvidenceLayersSkipped(historical) || promptPolicyEnvelopeHasAuxiliaryText(historical) {
		t.Fatal("precondition: historical tool layers were not off")
	}

	incidentID, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !accepted || incidentID == "" {
		t.Fatalf("incident enqueue accepted=%t id=%q", accepted, incidentID)
	}
	want := promptfilter.PromptEvidenceFingerprint(prompt)
	if recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5"); recorded != want {
		t.Fatalf("cooldown fingerprint = %q, want the d482b408 prompt fingerprint %q", recorded, want)
	}
	assertPromptEvidenceBuilds(t, c, 1)
	replay, replayRecorder := promptLockSigned(t, "prompt-with-off-tools-replay", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, replay, replayRecorder, body); code != promptFingerprintReplayReasonCode {
		t.Fatalf("mixed turn replay code = %q", code)
	}
	if strings.Contains(replayRecorder.Body.String(), prompt) || strings.Contains(replayRecorder.Body.String(), toolOutput) {
		t.Fatal("mixed turn replay response exposed evidence")
	}
	assertPromptEvidenceBuilds(t, replay, 1)
	waitPromptFilterAuditIdle(t, db)
	incident, err := db.GetPromptPolicyIncident(context.Background(), incidentID)
	if err != nil {
		t.Fatalf("GetPromptPolicyIncident: %v", err)
	}
	if incident.LocalEvaluationState != database.PromptPolicyEvaluationNotRun || incident.LocalComparison != database.PromptPolicyComparisonNotComparable || incident.LocalScore != nil || incident.LocalAction != "" {
		t.Fatal("unevaluated incident was not recorded as not-run and non-comparable")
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
