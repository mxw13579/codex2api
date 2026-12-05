package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// The first-hit fingerprint cooldown is recorded from the learning evidence of
// the evaluated envelope. For a prompt far beyond the synchronous budget (with
// a strict custom-rule match outside the head/tail sample) the replay must be
// compared with the fingerprint of that same evidence: the check runs after
// local evaluation and reads what the evaluation captured.
func TestConversationLockFingerprintCooldownMatchesRecordForOversizedPrompt(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2
		// Monitor keeps the strict custom match an audit-only shadow hit, so the
		// request is forwarded and reaches the upstream.
		cfg.Mode = promptfilter.ModeMonitor
		cfg.CustomPatterns = []promptfilter.PatternConfig{{
			Name: "synthetic_middle_marker", Pattern: `zzsynthetic\s+middle\s+marker`, Weight: 100, Category: "custom", Strict: true,
		}}
	})
	filler := strings.Repeat("这是一段很长的普通需求描述，包含模块、缓存与日志。", 6000)
	body := promptRequestBody(t, filler+" zzsynthetic middle marker "+filler)
	other := promptRequestBody(t, "a different oversized request "+strings.Repeat("其他内容。", 30000))

	// The real order: local inspection allows the request, then the upstream
	// answers cyber_policy and the first hit only cools the fingerprint.
	c, recorder := promptLockSigned(t, "oversized-first", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, c, recorder, body); code != "" {
		t.Fatalf("oversized prompt was rejected locally: %q", code)
	}
	recorded := handler.promptConversationCooldownFingerprint(c, body, "/v1/responses", "gpt-5.5")
	if !promptFingerprintCoolable(recorded) {
		t.Fatalf("oversized prompt fingerprint = %q, want a coolable fingerprint", recorded)
	}
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if metadata, delegated := newAPIUpstreamCyberPolicyDecision(c); !delegated || metadata.ConversationLocked {
		t.Fatalf("first CYB delegated=%t locked=%t, want delegated and unlocked", delegated, metadata.ConversationLocked)
	}

	replay, replayRecorder := promptLockSigned(t, "oversized-replay", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, replay, replayRecorder, body); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed oversized prompt code = %q body=%s", code, replayRecorder.Body.String())
	}
	if compared := handler.promptConversationCooldownFingerprint(replay, body, "/v1/responses", "gpt-5.5"); compared != recorded {
		t.Fatalf("pre-forwarding fingerprint = %q, recorded = %q", compared, recorded)
	}
	free, freeRecorder := promptLockSigned(t, "oversized-other", promptLockSessionA, other)
	if code := promptLockInspect(t, handler, free, freeRecorder, other); code != "" {
		t.Fatalf("different oversized prompt code = %q", code)
	}
}

// A WebSocket connection keeps one gin context for all frames. An unsigned
// connection is restricted by its session alone: after a first CYB neither the
// same prompt nor a different one is cooled by content; the second CYB on the
// session locks it and every later frame of that session is rejected.
func TestConversationLockUnsignedWebSocketCountsSessionNotContent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	risky := promptRequestBody(t, "synthetic websocket risky prompt")
	other := promptRequestBody(t, "please summarize the synthetic websocket notes")

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	c.Request.Header.Set("Session-ID", "codex-ws-cooldown-session")
	c.Set(contextAPIKeyID, int64(101))
	frame := func(body []byte, eventID string) bool {
		t.Helper()
		// The per-turn boundary of forwardResponsesWebSocketTurn; the ingress
		// body is left to production code.
		releasePromptRequestFrameBody(c)
		resetPromptRequestSecurityFrame(c)
		capturePromptConversationSessionBody(c, body, false)
		resetPromptPolicyRequestCorrelationID(c)
		blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(c, nil, body, "/v1/responses", "gpt-5.5", eventID)
		return blocked
	}

	if frame(risky, "ws-cooldown-1") {
		t.Fatal("first frame was rejected locally")
	}
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))

	if frame(other, "ws-cooldown-2") {
		t.Fatal("a different prompt on the same connection was rejected after one CYB")
	}
	if frame(risky, "ws-cooldown-3") {
		t.Fatal("replaying the rejected prompt was cooled by content after one CYB")
	}
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !frame(other, "ws-cooldown-4") {
		t.Fatal("the session was not locked by its second CYB")
	}
}

// Chat completions and Anthropic messages count unsigned CYBs per session as
// well; the prompt content plays no part.
func TestConversationLockUnsignedSessionCoversChatAndMessages(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name     string
		endpoint string
		model    string
		body     func(string) []byte
		inspect  func(*Handler, *gin.Context, []byte, string) bool
	}{
		{"chat", "/v1/chat/completions", "gpt-5.5", func(prompt string) []byte {
			return []byte(pgV2JSON(map[string]any{"model": "gpt-5.5", "messages": []any{map[string]any{"role": "user", "content": prompt}}}))
		}, func(h *Handler, c *gin.Context, body []byte, model string) bool {
			return h.inspectPromptFilterOpenAI(c, body, "/v1/chat/completions", model)
		}},
		{"messages", "/v1/messages", "claude-sonnet-4-5", func(prompt string) []byte {
			return []byte(pgV2JSON(map[string]any{"model": "claude-sonnet-4-5", "max_tokens": 16, "messages": []any{map[string]any{"role": "user", "content": prompt}}}))
		}, func(h *Handler, c *gin.Context, body []byte, model string) bool {
			return h.inspectPromptFilterAnthropic(c, body, "/v1/messages", model)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler, _ := newPromptConversationLockTestHandler(t)
			setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
			session := "cooldown-" + tc.name + "-session"
			risky := tc.body("synthetic " + tc.name + " risky prompt")
			other := tc.body("please summarize the synthetic " + tc.name + " notes")
			request := func(session string, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
				return promptLockUnsigned(tc.endpoint, session, "198.51.100.9:1234", 999, body)
			}

			c, _ := request(session, risky)
			if tc.inspect(handler, c, risky, tc.model) {
				t.Fatal("first request was rejected locally")
			}
			handler.logUpstreamCyberPolicy(c, tc.endpoint, tc.model, []byte(`{"error":{"code":"cyber_policy"}}`))

			replay, replayRecorder := request(session, risky)
			if tc.inspect(handler, replay, risky, tc.model) {
				t.Fatalf("replayed prompt was cooled by content after one CYB: %s", replayRecorder.Body.String())
			}
			handler.logUpstreamCyberPolicy(replay, tc.endpoint, tc.model, []byte(`{"error":{"code":"cyber_policy"}}`))

			locked, lockedRecorder := request(session, other)
			if !tc.inspect(handler, locked, other, tc.model) || !strings.Contains(lockedRecorder.Body.String(), promptConversationLockedReasonCode) {
				t.Fatalf("second CYB did not lock the session: %s", lockedRecorder.Body.String())
			}
			free, freeRecorder := request("cooldown-"+tc.name+"-other-session", risky)
			if tc.inspect(handler, free, risky, tc.model) {
				t.Fatalf("another session with the same prompt was restricted: %s", freeRecorder.Body.String())
			}
		})
	}
}
