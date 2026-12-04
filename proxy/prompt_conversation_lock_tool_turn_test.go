package proxy

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// promptToolResultTurnBody builds a synthetic Codex tool-result round: one
// function_call and its function_call_output, with no current-user message.
func promptToolResultTurnBody(t *testing.T, toolOutput string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []map[string]any{
			{"type": "function_call", "call_id": "call_synthetic_1", "name": "shell", "arguments": `{"command":["cat","synthetic-notes.txt"]}`},
			{"type": "function_call_output", "call_id": "call_synthetic_1", "output": toolOutput},
		},
	})
	if err != nil {
		t.Fatalf("marshal tool-result body: %v", err)
	}
	return body
}

// A pure tool-result round has no current-user text. With TriggerCount=2 its
// first upstream CYB must cool the fingerprint taken from its own tool text
// (the same fingerprint the incident records), so resending the same tool
// result is stopped before forwarding while a different tool result passes.
func TestConversationLockTriggerCountTwoCoolsToolResultTurnFingerprint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	first := promptToolResultTurnBody(t, "synthetic tool output alpha")
	other := promptToolResultTurnBody(t, "synthetic tool output beta")

	// The real order: local inspection allows the round, then the upstream
	// answers cyber_policy.
	c, recorder := promptLockSigned(t, "tool-turn-first", promptLockSessionA, first)
	if code := promptLockInspect(t, handler, c, recorder, first); code != "" {
		t.Fatalf("benign tool-result round was rejected locally: %q", code)
	}
	incidentID, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !accepted || incidentID == "" {
		t.Fatalf("incident enqueue accepted=%t id=%q", accepted, incidentID)
	}
	metadata, delegated := newAPIUpstreamCyberPolicyDecision(c)
	if !delegated || metadata.ConversationLocked {
		t.Fatalf("first CYB delegated=%t locked=%t, want delegated and unlocked", delegated, metadata.ConversationLocked)
	}

	replay, replayRecorder := promptLockSigned(t, "tool-turn-replay", promptLockSessionA, first)
	if code := promptLockInspect(t, handler, replay, replayRecorder, first); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed tool-result round code = %q body=%s", code, replayRecorder.Body.String())
	}
	if scope := gjson.GetBytes(replayRecorder.Body.Bytes(), "error.details.restriction_scope").String(); scope != database.PromptConversationRestrictionScopeFingerprintReplay {
		t.Fatalf("replayed tool-result round scope = %q", scope)
	}
	free, freeRecorder := promptLockSigned(t, "tool-turn-other", promptLockSessionA, other)
	if code := promptLockInspect(t, handler, free, freeRecorder, other); code != "" {
		t.Fatalf("different tool-result round in the same session code = %q", code)
	}

	// Incident fingerprint, cooldown row and the pre-forwarding check agree.
	waitPromptFilterAuditIdle(t, db)
	incident, err := db.GetPromptPolicyIncident(context.Background(), incidentID)
	if err != nil {
		t.Fatalf("GetPromptPolicyIncident: %v", err)
	}
	insufficient := promptfilter.StableEvidenceFingerprint("cyber-insufficient", "/v1/responses\x00"+incident.Protocol+"\x00"+incident.Provider+"\x00cyber_policy")
	if incident.PromptFingerprint == "" || incident.PromptFingerprint == insufficient {
		t.Fatalf("tool-result incident fingerprint = %q, want a tool-text fingerprint", incident.PromptFingerprint)
	}
	waitPromptConversationLockPersisted(t, handler)
	row, err := db.GetActivePromptConversationLockBySessionHash(t.Context(), incident.PromptFingerprint)
	if err != nil || row.IdentityKind != database.PromptConversationLockIdentityFingerprintReplay || row.ReasonCode != promptFingerprintReplayReasonCode {
		t.Fatalf("fingerprint cooldown row for the incident fingerprint = %+v err=%v", row, err)
	}
	probe, _ := promptLockSigned(t, "tool-turn-probe", promptLockSessionA, first)
	if got := handler.promptConversationCooldownFingerprint(probe, first, "/v1/responses", "gpt-5.5"); got != incident.PromptFingerprint {
		t.Fatalf("pre-forwarding cooldown fingerprint = %q, incident fingerprint = %q", got, incident.PromptFingerprint)
	}
	// The legacy unsigned replay lock keeps its gate: no current-user text, no
	// replay fingerprint.
	if got := handler.promptConversationReplayFingerprint(probe, first, "/v1/responses", "gpt-5.5"); got != "" {
		t.Fatalf("legacy replay fingerprint for a tool-only round = %q, want none", got)
	}
}
