package proxy

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
)

func promptContextBlockRuntimeCounts(handler *Handler) (int, int, int) {
	runtime := handler.promptConversationLocks()
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return len(runtime.locks), len(runtime.users), runtime.fingerprintLocks
}

func assertNoPromptInputLocks(t *testing.T, handler *Handler) {
	t.Helper()
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatalf("input block wrote lock state: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
	}
	waitPromptConversationLockPersisted(t, handler)
	rows, err := handler.db.ListActivePromptConversationLocks(t.Context(), time.Now().Add(-time.Hour), 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("input block persisted lock rows = %+v err=%v", rows, err)
	}
}

func TestPromptKeywordBlockNeverLocksCodexSession(t *testing.T) {
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
	})
	body := []byte(`{"input":"` + keywordFixture + `"}`)
	benign := []byte(`{"input":"calendar"}`)
	const session = "keyword-block-codex-session"
	for range 2 {
		blocked, w := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, body)
		if code := promptLockInspect(t, handler, blocked, w, body); code != "prompt_blocked" || w.Code != http.StatusBadRequest {
			t.Fatalf("keyword block status=%d code=%q body=%s", w.Code, code, w.Body.String())
		}
	}
	free, w := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, benign)
	if handler.inspectPromptFilterOpenAI(free, benign, "/v1/responses", "gpt-5.5") {
		t.Fatalf("benign request blocked after keyword block: %s", w.Body.String())
	}
	assertNoPromptInputLocks(t, handler)

	// An explicit upstream refusal still locks this exact session.
	handler.logUpstreamCyberPolicy(free, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	locked, w := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, benign)
	if code := promptLockInspect(t, handler, locked, w, benign); code != promptConversationLockedReasonCode {
		t.Fatalf("request after upstream refusal code=%q body=%s", code, w.Body.String())
	}
	waitPromptConversationLockPersisted(t, handler)
}

func TestPromptV2BlockNeverLocksSignedConversationOrCoolsUser(t *testing.T) {
	handler, _ := newPromptConversationLockTestHandler(t)
	const result = `{"type":"function_call_output","call_id":"call_1","output":"ok"}`
	toolOnly := []byte(`{"input":[` + result + `]}`)
	mixed := []byte(`{"input":[` + result + `,{"role":"user","content":"fixture"}]}`)
	benign := []byte(`{"input":"calendar"}`)
	calls := 0
	handler.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		if len(req.Segments) != 1 || req.Segments[0].Source != "current_user" {
			t.Fatalf("unexpected review segments: %+v", req.Segments)
		}
		verdict := guardV2Pass
		switch req.Segments[0].Text {
		case "fixture":
			verdict = guardV2Violation
		case "calendar":
		default:
			t.Fatalf("unexpected review text: %+v", req.Segments)
		}
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: verdict}}, nil
	})
	tool, _ := promptLockSigned(t, "tool-only", promptLockSessionA, toolOnly)
	if handler.inspectPromptFilterOpenAI(tool, toolOnly, "/v1/responses", "gpt-5.5") || calls != 0 {
		t.Fatal("pure tool result was blocked or sent to review")
	}
	for _, id := range []string{"mixed-first", "mixed-repeat"} {
		blocked, w := promptLockSigned(t, id, promptLockSessionA, mixed)
		if !handler.inspectPromptFilterOpenAI(blocked, mixed, "/v1/responses", "gpt-5.5") {
			t.Fatal("mixed input violation was not enforced")
		}
		m := policyDecisionMetadataFromHeaders(w.Header())
		if w.Code != http.StatusBadRequest || m.ReasonCode != guardV2BlockReasonCode || m.StrikeEligible || m.DecisionID == "" {
			t.Fatalf("signed block status=%d decision=%+v", w.Code, m)
		}
	}
	for _, session := range []string{promptLockSessionA, promptLockSessionB} {
		c, w := promptLockSigned(t, "after-block-"+session, session, benign)
		if handler.inspectPromptFilterOpenAI(c, benign, "/v1/responses", "gpt-5.5") {
			t.Fatalf("session %s blocked after V2 denial: %s", session, w.Body.String())
		}
	}
	if calls != 4 {
		t.Fatalf("review calls=%d want 4", calls)
	}
	assertNoPromptInputLocks(t, handler)
}
