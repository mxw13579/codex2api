package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func enableLockTestKeyword(handler *Handler) {
	cfg := handler.store.GetPromptFilterConfig()
	cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
	handler.store.SetPromptFilterConfig(cfg)
}

func promptRequestBody(t *testing.T, prompt string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"model": "gpt-5.5", "input": prompt})
	if err != nil {
		t.Fatalf("marshal prompt body: %v", err)
	}
	return body
}

// Only an explicit upstream refusal on a forwarded request may create the lock.
func recordLockTestRefusal(t *testing.T, handler *Handler, c *gin.Context) {
	t.Helper()
	if _, accepted := handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`)); !accepted {
		t.Fatal("synthetic upstream refusal not accepted")
	}
	waitPromptConversationLockPersisted(t, handler)
}

func TestKeywordBlockDoesNotLockSignedConversationBeforeUpstreamRefusal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	enableLockTestKeyword(handler)
	hit := promptRequestBody(t, keywordFixture)
	first, w := promptLockSigned(t, "keyword-first", promptLockSessionA, hit)
	if !handler.inspectPromptFilterOpenAI(first, hit, "/v1/responses", "gpt-5.5") {
		t.Fatal("keyword hit forwarded")
	}
	meta := policyDecisionMetadataFromHeaders(w.Header())
	if w.Code != http.StatusBadRequest || meta.ReasonCode != promptKeywordBlockReasonCode || meta.StrikeEligible {
		t.Fatalf("signed keyword rejection: status=%d metadata=%+v", w.Code, meta)
	}
	identity, ok := handler.resolvePromptConversationLockIdentity(first, handler.promptFilterConfigForRequest(first), ingressRequestBody(first, nil))
	if !ok || identity.SessionFingerprint != promptLockSessionA {
		t.Fatalf("signed identity unavailable: %+v", identity)
	}
	assertNoPromptInputLocks(t, handler)

	clean := promptRequestBody(t, "ordinary follow-up")
	other, _ := promptLockSigned(t, "keyword-other", promptLockSessionB, clean)
	if handler.inspectPromptFilterOpenAI(other, clean, "/v1/responses", "gpt-5.5") {
		t.Fatal("keyword block restricted another session")
	}
	second, _ := promptLockSigned(t, "keyword-second", promptLockSessionA, clean)
	if handler.inspectPromptFilterOpenAI(second, clean, "/v1/responses", "gpt-5.5") {
		t.Fatal("keyword block restricted the same session")
	}
	recordLockTestRefusal(t, handler, second)
	lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
	if err != nil || lock == nil || lock.ReasonCode != newAPIUpstreamCyberPolicyReasonCode {
		t.Fatalf("signed upstream lock=%+v err=%v", lock, err)
	}
	repeat, w := promptLockSigned(t, "keyword-repeat", promptLockSessionA, clean)
	if code := promptLockInspect(t, handler, repeat, w, clean); code != promptConversationLockedReasonCode {
		t.Fatalf("signed repeat code=%q", code)
	}
	meta = policyDecisionMetadataFromHeaders(w.Header())
	if meta.ReasonCode != promptConversationLockedReasonCode || meta.StrikeEligible {
		t.Fatalf("signed repeat decision=%+v", meta)
	}
}

// 没有 NewAPI 签名时，Codex 会话标识加下游 API Key 仍能稳定标识会话。
func TestConversationLockIdentityFallsBackWithoutNewAPISignature(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	enableLockTestKeyword(handler)
	const session = "codex-session-7f3a91"
	request := func(id string, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
		return promptLockUnsigned("/v1/responses", id, "198.51.100.9:1234", 101, body)
	}
	hit := promptRequestBody(t, keywordFixture)
	first, w := request(session, hit)
	if code := promptLockInspect(t, handler, first, w, hit); code != "prompt_blocked" || w.Code != http.StatusBadRequest {
		t.Fatalf("unsigned keyword rejection: status=%d code=%q", w.Code, code)
	}
	identity, ok := handler.resolvePromptConversationLockIdentity(first, handler.promptFilterConfigForRequest(first), ingressRequestBody(first, nil))
	if !ok || identity.Platform != promptConversationLockFallbackPlatform || identity.SessionHash == "" {
		t.Fatalf("missing fallback identity: %+v", identity)
	}
	assertNoPromptInputLocks(t, handler)
	clean := promptRequestBody(t, "ordinary follow-up")
	second, _ := request(session, clean)
	if handler.inspectPromptFilterOpenAI(second, clean, "/v1/responses", "gpt-5.5") {
		t.Fatal("unsigned session locked by keyword hit")
	}
	recordLockTestRefusal(t, handler, second)
	lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
	if err != nil || lock == nil || lock.SessionHash != identity.SessionHash || lock.ReasonCode != newAPIUpstreamCyberPolicyReasonCode {
		t.Fatalf("fallback upstream lock=%+v err=%v", lock, err)
	}
	repeat, w := request(session, clean)
	if code := promptLockInspect(t, handler, repeat, w, clean); code != promptConversationLockedReasonCode {
		t.Fatalf("unsigned repeat code=%q", code)
	}
	fresh, _ := request("codex-session-other", clean)
	if handler.inspectPromptFilterOpenAI(fresh, clean, "/v1/responses", "gpt-5.5") {
		t.Fatal("不同会话标识的正常请求被误锁")
	}
}

func TestCodexLocalFallbackSessionHashMatchesAuditAndLockLookup(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	body := promptRequestBody(t, "synthetic audit request")

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Session-ID", "codex-local-session-hash")
	c.Set(contextAPIKeyID, int64(999)) // 未绑定 NewAPI，走 codex-local 降级身份。
	setIngressRequestBodyIfAbsent(c, body)

	if handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
		t.Fatal("audit request blocked before upstream refusal")
	}
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		t.Fatal("无法解析 codex-local 降级身份")
	}
	audit := handler.capturePromptFilterAuditContext(c)
	if audit.NewAPIPolicyStatus != "unbound" {
		t.Fatalf("audit policy status = %q, want unbound", audit.NewAPIPolicyStatus)
	}
	if identity.SessionHash == "" || audit.SessionHash == "" || identity.SessionHash != audit.SessionHash {
		t.Fatalf("codex-local session hash mismatch: lock=%q audit=%q", identity.SessionHash, audit.SessionHash)
	}
	recordLockTestRefusal(t, handler, c)
	lock, err := db.GetActivePromptConversationLockBySessionHash(t.Context(), audit.SessionHash)
	if err != nil || lock == nil {
		t.Fatalf("后台按审计 session_hash 查询不到本地锁: %v", err)
	}
	if lock.Platform != promptConversationLockFallbackPlatform || lock.SessionHash != audit.SessionHash {
		t.Fatalf("stored codex-local lock = %#v", lock)
	}

	windowOnly, _ := gin.CreateTestContext(httptest.NewRecorder())
	windowOnly.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	windowOnly.Request.Header.Set("X-Codex-Window-Id", "codex-local-window-only")
	windowOnly.Set(contextAPIKeyID, int64(999))
	windowIdentity, ok := promptConversationLockFallbackIdentity(windowOnly)
	if !ok {
		t.Fatal("仅有 X-Codex-Window-Id 时无法解析 codex-local 降级身份")
	}
	windowAudit := handler.capturePromptFilterAuditContext(windowOnly)
	if windowIdentity.SessionHash == "" || windowIdentity.SessionHash != windowAudit.SessionHash {
		t.Fatalf("window-only codex-local session hash mismatch: lock=%q audit=%q", windowIdentity.SessionHash, windowAudit.SessionHash)
	}
}

func TestCodexLocalFallbackSessionHashCoversUnverifiedBindingStates(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := newPromptFilterBindingTestHandler(t, promptGuardTestConfig(), []database.PromptFilterNewAPIBinding{
		{APIKeyID: 101, PlatformCode: "optional", Secret: "optional-secret", Enabled: true},
		{APIKeyID: 102, PlatformCode: "disabled", Secret: "disabled-secret", Enabled: false},
	})
	for _, test := range []struct {
		name      string
		apiKeyID  int64
		signature string
		wantState string
	}{
		{name: "optional unsigned binding", apiKeyID: 101, wantState: "unsigned_request"},
		{name: "optional invalid signature", apiKeyID: 101, signature: "invalid", wantState: "verification_failed"},
		{name: "disabled binding", apiKeyID: 102, wantState: "binding_disabled"},
		{name: "unbound key", apiKeyID: 999, wantState: "unbound"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Request.Header.Set("Session-ID", "fallback-state-session")
			if test.signature != "" {
				c.Request.Header.Set("X-NewAPI-Signature", test.signature)
			}
			c.Set(contextAPIKeyID, test.apiKeyID)

			identity, ok := handler.resolvePromptConversationLockIdentity(c, handler.promptFilterConfigForRequest(c), nil)
			if !ok {
				t.Fatal("无法解析 Codex-local 降级锁身份")
			}
			audit := handler.capturePromptFilterAuditContext(c)
			if audit.NewAPIPolicyStatus != test.wantState {
				t.Fatalf("audit state = %q, want %q", audit.NewAPIPolicyStatus, test.wantState)
			}
			if audit.SessionHash == "" || audit.SessionHash != identity.SessionHash {
				t.Fatalf("fallback hash mismatch: audit=%q lock=%q", audit.SessionHash, identity.SessionHash)
			}
		})
	}
}

func TestCodexLocalFallbackSessionHashUsesBodyMetadataAtRealIngress(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": "synthetic body-only request",
		"client_metadata": map[string]string{
			"x-codex-window-id": "codex-body-window-only",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Set(contextAPIKeyID, int64(999))

	// Do not seed ingressRequestBodyContextKey here: this exercises the same
	// capture path used by a real HTTP request. The /v1/responses entry hands
	// its raw body to the session signal right after the ingress capture;
	// InspectPromptFilterOpenAI alone (async image jobs and other in-process
	// entries) reads session headers only.
	capturePromptConversationSessionBody(c, body, false)
	if handler.InspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5", nil) {
		t.Fatal("body-only request blocked before upstream refusal")
	}
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		t.Fatal("body-only client_metadata 无法解析降级锁身份")
	}
	audit := handler.capturePromptFilterAuditContext(c)
	if audit.SessionHash == "" || audit.SessionHash != identity.SessionHash {
		t.Fatalf("body-only hash mismatch: audit=%q lock=%q", audit.SessionHash, identity.SessionHash)
	}
	recordLockTestRefusal(t, handler, c)
	if lock, err := db.GetActivePromptConversationLockBySessionHash(t.Context(), audit.SessionHash); err != nil || lock == nil || lock.LockKey != identity.LockKey {
		t.Fatalf("body-only session hash 无法定位活动锁: lock=%+v err=%v", lock, err)
	}
}

func TestWebSocketKeywordBlockDoesNotLockBeforeUpstreamRefusal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	enableLockTestKeyword(handler)
	newWSContext := func(sessionID string, body []byte) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
		c.Request.Header.Set("Session-ID", sessionID)
		c.Set(contextAPIKeyID, int64(101))
		setIngressRequestBodyIfAbsent(c, body)
		return c
	}

	const session = "codex-ws-session-1"
	hit := promptRequestBody(t, keywordFixture)
	first := newWSContext(session, hit)
	// nil conn omits the wire write, not the admission decision.
	if blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(first, nil, hit, "/v1/responses", "gpt-5.5", "evt-ws-1"); !blocked {
		t.Fatal("WS keyword hit forwarded")
	}
	identity, ok := handler.resolvePromptConversationLockIdentity(first, handler.promptFilterConfigForRequest(first), nil)
	if !ok {
		t.Fatal("WS 路径本地 block 后无法解析会话锁身份")
	}
	assertNoPromptInputLocks(t, handler)
	clean := promptRequestBody(t, "ordinary follow-up")
	second := newWSContext(session, clean)
	if blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(second, nil, clean, "/v1/responses", "gpt-5.5", "evt-ws-2"); blocked {
		t.Fatal("WS keyword hit restricted the same session")
	}
	recordLockTestRefusal(t, handler, second)
	if lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey); err != nil || lock == nil || lock.ReasonCode != newAPIUpstreamCyberPolicyReasonCode {
		t.Fatalf("WS upstream lock=%+v err=%v", lock, err)
	}
	repeat := newWSContext(session, clean)
	if blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(repeat, nil, clean, "/v1/responses", "gpt-5.5", "evt-ws-3"); !blocked {
		t.Fatal("WS repeat forwarded despite upstream refusal")
	}
	fresh := newWSContext("codex-ws-session-other", clean)
	if blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(fresh, nil, clean, "/v1/responses", "gpt-5.5", "evt-ws-4"); blocked {
		t.Fatal("WS 路径:无关会话的正常请求被误锁")
	}
}
