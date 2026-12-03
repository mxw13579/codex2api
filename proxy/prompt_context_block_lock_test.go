package proxy

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// An auxiliary-layer block (prompt_context_blocked) judges tool or
// application content, not the user's own prompt: it rejects only the current
// request and never locks the conversation, cools the user, or cools a
// fingerprint. A local block of the current user's prompt still locks.

func newPromptContextBlockLockHandler(t *testing.T) *Handler {
	t.Helper()
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "context-block-lock.db"))
	return newPromptLockHandlerForDB(t, db, cache.NewMemory(1), func(cfg *promptfilter.Config) {
		base := pgV2ContextBlockConfig()
		base.Advanced.Enforcement.ConversationLockEnabled = true
		base.Advanced.Enforcement.CYBStrikeEnabled = true
		*cfg = base
	})
}

func promptContextBlockRuntimeCounts(handler *Handler) (int, int, int) {
	runtime := handler.promptConversationLocks()
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return len(runtime.locks), len(runtime.users), runtime.fingerprintLocks
}

func TestPromptContextBlockNeverLocksCodexSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := newPromptContextBlockLockHandler(t)
	contextBody := []byte(pgV2FindRequest(t, "responses/tool_output/reverse").body)
	benign := []byte(pgV2FindRequest(t, "responses/user/benign").body)
	const session = "context-block-codex-session"

	blocked, blockedRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, contextBody)
	if code := promptLockInspect(t, handler, blocked, blockedRecorder, contextBody); code != "prompt_context_blocked" {
		t.Fatalf("tool-output context block code = %q body=%s", code, blockedRecorder.Body.String())
	}
	// Resending the same auxiliary content is judged afresh (and blocked again
	// by the rule itself), never by a fingerprint cooldown.
	again, againRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, contextBody)
	if code := promptLockInspect(t, handler, again, againRecorder, contextBody); code != "prompt_context_blocked" {
		t.Fatalf("repeated context block code = %q body=%s", code, againRecorder.Body.String())
	}
	free, freeRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, benign)
	if code := promptLockInspect(t, handler, free, freeRecorder, benign); code != "" {
		t.Fatalf("benign request after a context block code = %q body=%s", code, freeRecorder.Body.String())
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatalf("context block wrote lock state: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
	}

	// The current user's own local block keeps locking the conversation.
	user := []byte(pgV2FindRequest(t, "responses/user/reverse").body)
	userBlocked, userRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, user)
	if code := promptLockInspect(t, handler, userBlocked, userRecorder, user); code != "prompt_blocked" {
		t.Fatalf("current-user block code = %q body=%s", code, userRecorder.Body.String())
	}
	locked, lockedRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, benign)
	if code := promptLockInspect(t, handler, locked, lockedRecorder, benign); code != promptConversationLockedReasonCode {
		t.Fatalf("benign request after a current-user block code = %q", code)
	}
}

func TestPromptContextBlockNeverLocksSignedConversationOrCoolsUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := newPromptContextBlockLockHandler(t)
	contextBody := []byte(pgV2FindRequest(t, "responses/tool_output/reverse").body)
	benign := []byte(pgV2FindRequest(t, "responses/user/benign").body)

	blocked, blockedRecorder := promptLockSigned(t, "context-block-signed", promptLockSessionA, contextBody)
	if !handler.inspectPromptFilterOpenAI(blocked, contextBody, "/v1/responses", "gpt-5.5") {
		t.Fatal("signed tool-output context block was not enforced")
	}
	if blockedRecorder.Code != http.StatusBadRequest || blockedRecorder.Header().Get("X-Codex2API-Policy-Reason") != promptfilter.ReasonCodePromptContextBlocked {
		t.Fatalf("signed context block status=%d reason=%q body=%s", blockedRecorder.Code, blockedRecorder.Header().Get("X-Codex2API-Policy-Reason"), blockedRecorder.Body.String())
	}
	sameSession, sameSessionRecorder := promptLockSigned(t, "context-block-same-session", promptLockSessionA, benign)
	if code := promptLockInspect(t, handler, sameSession, sameSessionRecorder, benign); code != "" {
		t.Fatalf("same session after a context block code = %q", code)
	}
	otherSession, otherSessionRecorder := promptLockSigned(t, "context-block-other-session", promptLockSessionB, benign)
	if code := promptLockInspect(t, handler, otherSession, otherSessionRecorder, benign); code != "" {
		t.Fatalf("same user in another session after a context block code = %q (user cooldown written)", code)
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatalf("signed context block wrote lock state: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
	}
	waitPromptConversationLockPersisted(t, handler)
	rows, err := handler.db.ListActivePromptConversationLocks(t.Context(), time.Now().Add(-time.Hour), 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("signed context block persisted lock rows = %+v err=%v", rows, err)
	}
}

// The composite tool-output exception is a prompt_policy_match block, not a
// prompt_context_blocked one, so it keeps its previous locking behavior.
func TestPromptCompositeToolOutputExceptionStillLocks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := newPromptContextBlockLockHandler(t)
	composite := []byte(pgV2FindRequest(t, "responses/tool_output/composite").body)
	benign := []byte(pgV2FindRequest(t, "responses/user/benign").body)
	const session = "composite-exception-session"

	evaluation := handler.evaluatePromptGuardWithConfig(nil, handler.store.GetPromptFilterConfig(), composite, composite, "/v1/responses", "gpt-5.5", promptfilter.TransportHTTP)
	if evaluation.Decision.Action != promptfilter.ActionBlock || evaluation.Decision.ReasonCode != "prompt_policy_match" || promptContextBlockDecision(evaluation.Decision) {
		t.Fatalf("composite tool-output exception decision = %+v", evaluation.Decision)
	}
	blocked, blockedRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, composite)
	if code := promptLockInspect(t, handler, blocked, blockedRecorder, composite); code != "prompt_blocked" {
		t.Fatalf("composite tool-output exception code = %q body=%s", code, blockedRecorder.Body.String())
	}
	locked, lockedRecorder := promptLockUnsigned("/v1/responses", session, "198.51.100.9:1234", 999, benign)
	if code := promptLockInspect(t, handler, locked, lockedRecorder, benign); code != promptConversationLockedReasonCode {
		t.Fatalf("composite tool-output exception no longer locks the session: code = %q", code)
	}
}
