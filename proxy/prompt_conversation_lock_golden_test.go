package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// 会话锁黄金样本：默认配置（conversation_lock_trigger_count 未设置，即 1）下，
// 每个场景对客户端可见的结果（是否拦截、状态码、错误码与文案、限制作用域、
// NewAPI 决策头）必须与 d482b408 完全一致。样本文件由临时导出的 d482b408 源码
// 执行本测试生成：
//
//	PROMPT_CONVERSATION_LOCK_GOLDEN_WRITE=1 go test ./proxy/ -run TestPromptConversationLockGoldenDefaultBehavior
//
// 本文件只使用 d482b408 与当前分支都存在的函数，保证同一份用例能在两边编译。
const promptConversationLockGoldenFile = "testdata/prompt_conversation_lock_golden.json"

type promptLockGoldenStep struct {
	Name    string            `json:"name"`
	Blocked bool              `json:"blocked"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"`
	Extra   map[string]any    `json:"extra,omitempty"`
}

var (
	promptLockGoldenUUID      = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	promptLockGoldenHex64     = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	promptLockGoldenRemaining = regexp.MustCompile(`剩余约 [^；，,]*`)
	// promptLockGoldenResumes normalizes the remaining time of the unsigned
	// conversation-lock message ("约 <remaining> 后恢复").
	promptLockGoldenResumes = regexp.MustCompile(`约 [^；，,]* 后恢复`)
	promptLockGoldenRFC3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
)

func promptLockGoldenString(value string) string {
	if promptLockGoldenRFC3339.MatchString(value) {
		return "<time>"
	}
	value = promptLockGoldenUUID.ReplaceAllString(value, "<uuid>")
	value = promptLockGoldenHex64.ReplaceAllString(value, "<hex64>")
	value = promptLockGoldenRemaining.ReplaceAllString(value, "剩余约 <remaining>")
	value = promptLockGoldenResumes.ReplaceAllString(value, "约 <remaining> 后恢复")
	return value
}

func promptLockGoldenValue(key string, value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for childKey, child := range typed {
			out[childKey] = promptLockGoldenValue(childKey, child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = promptLockGoldenValue(key, child)
		}
		return out
	case float64:
		if strings.Contains(key, "seconds") {
			if typed > 0 {
				return "<positive>"
			}
		}
		return typed
	case string:
		switch key {
		case "response_signature", "event_signature", "evidence_sha256":
			if typed != "" {
				return "<signature>"
			}
		case "incident_id", "audit_reference":
			if typed != "" {
				return "<id>"
			}
		}
		return promptLockGoldenString(typed)
	default:
		return value
	}
}

func promptLockGoldenHeaders(header http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range []string{
		"X-Codex2API-Policy-Violation", "X-Codex2API-Policy-Reason", "X-Codex2API-Policy-Action",
		"X-Codex2API-Policy-Profile", "X-Codex2API-Policy-Severity", "X-Codex2API-Policy-Strike-Eligible",
		"X-Codex2API-Policy-Restriction-Scope", "X-Prompt-Filter-Warning",
	} {
		if value := header.Get(name); value != "" {
			out[name] = promptLockGoldenString(value)
		}
	}
	for _, name := range []string{"Retry-After", "X-Codex2API-Policy-Restriction-Expires-At", "X-Codex2API-Policy-Response-Signature", "X-Codex2API-Policy-Decision-ID", "X-Codex2API-Policy-Request-ID"} {
		if value := header.Get(name); value != "" {
			out[name] = "<present>"
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func promptLockGoldenObserve(name string, blocked bool, c *gin.Context, recorder *httptest.ResponseRecorder) promptLockGoldenStep {
	step := promptLockGoldenStep{Name: name, Blocked: blocked}
	if c != nil {
		step.Headers = promptLockGoldenHeaders(c.Writer.Header())
	}
	if recorder != nil && recorder.Body.Len() > 0 {
		step.Status = recorder.Code
		var body any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err == nil {
			step.Body = promptLockGoldenValue("", body)
		} else {
			step.Body = promptLockGoldenString(recorder.Body.String())
		}
	}
	return step
}

func promptLockGoldenCYB(name string, handler *Handler, c *gin.Context, endpoint, model string) promptLockGoldenStep {
	_, accepted := handler.logUpstreamCyberPolicy(c, endpoint, model, []byte(`{"error":{"code":"cyber_policy"}}`))
	step := promptLockGoldenStep{Name: name, Headers: promptLockGoldenHeaders(c.Writer.Header()), Extra: map[string]any{"accepted": accepted}}
	if metadata, delegated := newAPIUpstreamCyberPolicyDecision(c); delegated {
		step.Extra["delegated"] = true
		step.Extra["conversation_locked"] = metadata.ConversationLocked
		step.Extra["reason_code"] = metadata.ReasonCode
		step.Extra["strike_eligible"] = metadata.StrikeEligible
		step.Extra["message"] = promptLockGoldenString(newAPIPolicyDecisionAPIError(metadata).Message)
	} else {
		step.Extra["delegated"] = false
	}
	return step
}

func promptLockGoldenUnsignedContext(path, sessionID, remoteAddr string, apiKeyID int64, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, path, nil)
	if remoteAddr != "" {
		c.Request.RemoteAddr = remoteAddr
	}
	if sessionID != "" {
		c.Request.Header.Set("Session-ID", sessionID)
	}
	c.Set(contextAPIKeyID, apiKeyID)
	setRawRequestBody(c, body)
	setIngressRequestBodyIfAbsent(c, body)
	return c, recorder
}

func promptLockGoldenScenarios(t *testing.T) map[string][]promptLockGoldenStep {
	t.Helper()
	gin.SetMode(gin.TestMode)
	results := map[string][]promptLockGoldenStep{}
	ordinary := []byte(`{"model":"gpt-5.5","input":"ordinary request"}`)
	identity := newAPIIdentity{UserID: "42", ClientIP: "203.0.113.8"}
	sessionA := "0123456789abcdef0123456789abcdef"
	sessionB := "fedcba9876543210fedcba9876543210"

	// S1：签名会话收到上游 CYB 后锁定该会话，并对同一用户施加跨会话冷却。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		first, _ := signedBoundPromptConversationContextWithRecorder(t, "golden-s1-first", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(first, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb", handler, first, "/v1/responses", "gpt-5.5"))
		repeat, repeatRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s1-repeat", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(repeat, ordinary)
		steps = append(steps, promptLockGoldenObserve("repeat_same_session", handler.inspectPromptFilterOpenAI(repeat, ordinary, "/v1/responses", "gpt-5.5"), repeat, repeatRecorder))
		other, otherRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s1-other-user", newAPIIdentity{UserID: "43", ClientIP: "203.0.113.9"}, ordinary, sessionB)
		setIngressRequestBodyIfAbsent(other, ordinary)
		steps = append(steps, promptLockGoldenObserve("other_user", handler.inspectPromptFilterOpenAI(other, ordinary, "/v1/responses", "gpt-5.5"), other, otherRecorder))
		churned, churnedRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s1-churned", identity, ordinary, sessionB)
		setIngressRequestBodyIfAbsent(churned, ordinary)
		steps = append(steps, promptLockGoldenObserve("same_user_other_session", handler.inspectPromptFilterOpenAI(churned, ordinary, "/v1/responses", "gpt-5.5"), churned, churnedRecorder))
		anthropicBody := []byte(`{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"ordinary request"}]}`)
		anthropic, anthropicRecorder := signedNewAPIPolicyContextWithSecret(t, "golden-s1-anthropic", identity, "/v1/messages", anthropicBody, "gateway-a-secret")
		anthropic.Set(contextAPIKeyID, int64(101))
		addSignedNewAPIPolicyMetaWithSecret(t, anthropic, newAPIPolicyMeta{
			PlatformID: "gateway-a", Profile: "balanced", Mode: "enforce",
			Provider: "anthropic", Protocol: "messages", SessionFingerprint: sessionA,
		}, true, "gateway-a-secret")
		setIngressRequestBodyIfAbsent(anthropic, anthropicBody)
		steps = append(steps, promptLockGoldenObserve("anthropic_same_session", handler.inspectPromptFilterAnthropic(anthropic, anthropicBody, "/v1/messages", "claude-sonnet-4-5"), anthropic, anthropicRecorder))
		ws, _ := signedBoundPromptConversationContextWithRecorder(t, "golden-s1-ws", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(ws, ordinary)
		wsBlocked, wsDelegated := handler.inspectPromptFilterOpenAIForWebSocket(ws, nil, ordinary, "/v1/responses", "gpt-5.5", "golden-ws-event")
		wsStep := promptLockGoldenObserve("websocket_same_session", wsBlocked, ws, nil)
		wsStep.Extra = map[string]any{"delegated": wsDelegated}
		steps = append(steps, wsStep)
		waitPromptFilterAuditIdle(t, db)
		results["s1_signed_conversation_cyb"] = steps
	}

	// S2：签名但没有会话指纹的用户只施加用户级冷却。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		first, _ := signedBoundPromptConversationContextWithRecorder(t, "golden-s2-first", identity, ordinary, "")
		setIngressRequestBodyIfAbsent(first, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb_sessionless", handler, first, "/v1/responses", "gpt-5.5"))
		repeat, repeatRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s2-repeat", identity, ordinary, "")
		setIngressRequestBodyIfAbsent(repeat, ordinary)
		steps = append(steps, promptLockGoldenObserve("repeat_sessionless", handler.inspectPromptFilterOpenAI(repeat, ordinary, "/v1/responses", "gpt-5.5"), repeat, repeatRecorder))
		withSession, withSessionRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s2-with-session", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(withSession, ordinary)
		steps = append(steps, promptLockGoldenObserve("later_with_session", handler.inspectPromptFilterOpenAI(withSession, ordinary, "/v1/responses", "gpt-5.5"), withSession, withSessionRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s2_signed_sessionless_cooldown"] = steps
	}

	// S3：未签名但带 Codex 会话标识的请求锁定 API Key + 会话。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		first, _ := promptLockGoldenUnsignedContext("/v1/responses", "golden-codex-session", "198.51.100.9:1234", 999, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb_codex_session", handler, first, "/v1/responses", "gpt-5.5"))
		repeat, repeatRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-codex-session", "198.51.100.9:1234", 999, ordinary)
		steps = append(steps, promptLockGoldenObserve("repeat_same_session", handler.inspectPromptFilterOpenAI(repeat, ordinary, "/v1/responses", "gpt-5.5"), repeat, repeatRecorder))
		other, otherRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-codex-other", "198.51.100.9:1234", 999, ordinary)
		steps = append(steps, promptLockGoldenObserve("other_session", handler.inspectPromptFilterOpenAI(other, ordinary, "/v1/responses", "gpt-5.5"), other, otherRecorder))
		otherKey, otherKeyRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-codex-session", "198.51.100.9:1234", 998, ordinary)
		steps = append(steps, promptLockGoldenObserve("same_session_other_key", handler.inspectPromptFilterOpenAI(otherKey, ordinary, "/v1/responses", "gpt-5.5"), otherKey, otherKeyRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s3_codex_session_cyb"] = steps
	}

	// S4：既无签名也无会话标识时，只按 API Key + IP + 精确指纹冷却。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		body := promptRequestBody(t, "repeat this exact request")
		first, _ := promptLockGoldenUnsignedContext("/v1/responses", "", "198.51.100.9:1234", 999, body)
		steps = append(steps, promptLockGoldenCYB("cyb_fingerprint", handler, first, "/v1/responses", "gpt-5.5"))
		repeat, repeatRecorder := promptLockGoldenUnsignedContext("/v1/responses", "", "198.51.100.9:1234", 999, body)
		steps = append(steps, promptLockGoldenObserve("repeat_same_fingerprint", handler.inspectPromptFilterOpenAI(repeat, body, "/v1/responses", "gpt-5.5"), repeat, repeatRecorder))
		otherIP, otherIPRecorder := promptLockGoldenUnsignedContext("/v1/responses", "", "198.51.100.10:1234", 999, body)
		steps = append(steps, promptLockGoldenObserve("other_ip", handler.inspectPromptFilterOpenAI(otherIP, body, "/v1/responses", "gpt-5.5"), otherIP, otherIPRecorder))
		otherBody := promptRequestBody(t, "a different request")
		otherPrompt, otherPromptRecorder := promptLockGoldenUnsignedContext("/v1/responses", "", "198.51.100.9:1234", 999, otherBody)
		steps = append(steps, promptLockGoldenObserve("other_prompt", handler.inspectPromptFilterOpenAI(otherPrompt, otherBody, "/v1/responses", "gpt-5.5"), otherPrompt, otherPromptRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s4_fingerprint_replay"] = steps
	}

	// S5：签名会话的本地 block 在转发前锁定会话。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		blatant := promptRequestBody(t, blatantIntentBlockedByLocalRegex)
		first, firstRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s5-blatant", identity, blatant, sessionA)
		setIngressRequestBodyIfAbsent(first, blatant)
		steps = append(steps, promptLockGoldenObserve("local_block", handler.inspectPromptFilterOpenAI(first, blatant, "/v1/responses", "gpt-5.5"), first, firstRecorder))
		evasive := promptRequestBody(t, evasiveVariantThatDefeatsLocalRegex)
		second, secondRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s5-evasive", identity, evasive, sessionA)
		setIngressRequestBodyIfAbsent(second, evasive)
		steps = append(steps, promptLockGoldenObserve("evasive_same_session", handler.inspectPromptFilterOpenAI(second, evasive, "/v1/responses", "gpt-5.5"), second, secondRecorder))
		clean := promptRequestBody(t, "帮我整理一下今天的会议纪要。")
		other, otherRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s5-clean", identity, clean, sessionB)
		setIngressRequestBodyIfAbsent(other, clean)
		steps = append(steps, promptLockGoldenObserve("clean_other_session", handler.inspectPromptFilterOpenAI(other, clean, "/v1/responses", "gpt-5.5"), other, otherRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s5_signed_local_block"] = steps
	}

	// S6：未签名 Codex 会话的本地 block 同样锁定会话。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		steps := []promptLockGoldenStep{}
		blatant := promptRequestBody(t, blatantIntentBlockedByLocalRegex)
		first, firstRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-local-session", "198.51.100.9:1234", 999, blatant)
		steps = append(steps, promptLockGoldenObserve("local_block", handler.inspectPromptFilterOpenAI(first, blatant, "/v1/responses", "gpt-5.5"), first, firstRecorder))
		evasive := promptRequestBody(t, evasiveVariantThatDefeatsLocalRegex)
		second, secondRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-local-session", "198.51.100.9:1234", 999, evasive)
		steps = append(steps, promptLockGoldenObserve("evasive_same_session", handler.inspectPromptFilterOpenAI(second, evasive, "/v1/responses", "gpt-5.5"), second, secondRecorder))
		clean := promptRequestBody(t, "帮我整理一下今天的会议纪要。")
		other, otherRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-local-other", "198.51.100.9:1234", 999, clean)
		steps = append(steps, promptLockGoldenObserve("clean_other_session", handler.inspectPromptFilterOpenAI(other, clean, "/v1/responses", "gpt-5.5"), other, otherRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s6_codex_session_local_block"] = steps
	}

	// S7：关闭会话锁后 CYB 不锁定，后续请求照常放行。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		cfg := handler.store.GetPromptFilterConfig()
		cfg.Advanced.Enforcement.ConversationLockEnabled = false
		handler.store.SetPromptFilterConfig(cfg)
		steps := []promptLockGoldenStep{}
		first, _ := signedBoundPromptConversationContextWithRecorder(t, "golden-s7-first", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(first, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb_lock_disabled", handler, first, "/v1/responses", "gpt-5.5"))
		repeat, repeatRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s7-repeat", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(repeat, ordinary)
		steps = append(steps, promptLockGoldenObserve("repeat_same_session", handler.inspectPromptFilterOpenAI(repeat, ordinary, "/v1/responses", "gpt-5.5"), repeat, repeatRecorder))
		unsigned, _ := promptLockGoldenUnsignedContext("/v1/responses", "golden-disabled-session", "198.51.100.9:1234", 999, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb_unsigned_lock_disabled", handler, unsigned, "/v1/responses", "gpt-5.5"))
		unsignedRepeat, unsignedRepeatRecorder := promptLockGoldenUnsignedContext("/v1/responses", "golden-disabled-session", "198.51.100.9:1234", 999, ordinary)
		steps = append(steps, promptLockGoldenObserve("unsigned_repeat", handler.inspectPromptFilterOpenAI(unsignedRepeat, ordinary, "/v1/responses", "gpt-5.5"), unsignedRepeat, unsignedRepeatRecorder))
		waitPromptFilterAuditIdle(t, db)
		results["s7_lock_disabled"] = steps
	}

	// S8：过期的历史锁不再拦截（TTL 按小时配置）。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		cfg := handler.store.GetPromptFilterConfig()
		cfg.Advanced.Enforcement.ConversationLockTTLHours = 1
		handler.store.SetPromptFilterConfig(cfg)
		steps := []promptLockGoldenStep{}
		c, recorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s8-expired", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(c, ordinary)
		policyContext, verified := handler.verifyNewAPIPolicyContext(c, handler.promptFilterConfigForRequest(c).Advanced.NewAPI, ordinary)
		lockIdentity, ok := verifiedPromptConversationLockIdentity(c, policyContext)
		if !verified || !ok {
			t.Fatal("signed lock identity unavailable")
		}
		if _, _, err := db.LockPromptConversation(t.Context(), database.PromptConversationLockInput{
			LockKey: lockIdentity.LockKey, Platform: lockIdentity.Platform, NewAPIUserID: lockIdentity.NewAPIUserID,
			SessionFingerprint: lockIdentity.SessionFingerprint, SessionHash: lockIdentity.SessionHash,
			IncidentID: "incident-expired", DecisionID: "decision-expired", ReasonCode: newAPIUpstreamCyberPolicyReasonCode,
			LockedAt: time.Now().UTC().Add(-2 * time.Hour),
		}); err != nil {
			t.Fatalf("LockPromptConversation: %v", err)
		}
		steps = append(steps, promptLockGoldenObserve("expired_lock", handler.inspectPromptFilterOpenAI(c, ordinary, "/v1/responses", "gpt-5.5"), c, recorder))
		results["s8_expired_lock"] = steps
	}

	// S9：可配置的用户冷却分钟数（7 分钟）在换会话后仍生效。
	{
		handler, db := newPromptConversationLockTestHandler(t)
		cfg := handler.store.GetPromptFilterConfig()
		cfg.Advanced.Enforcement.UserCyberCooldownMinutes = 7
		handler.store.SetPromptFilterConfig(cfg)
		steps := []promptLockGoldenStep{}
		first, _ := signedBoundPromptConversationContextWithRecorder(t, "golden-s9-first", identity, ordinary, sessionA)
		setIngressRequestBodyIfAbsent(first, ordinary)
		steps = append(steps, promptLockGoldenCYB("cyb", handler, first, "/v1/responses", "gpt-5.5"))
		churned, churnedRecorder := signedBoundPromptConversationContextWithRecorder(t, "golden-s9-churned", identity, ordinary, sessionB)
		setIngressRequestBodyIfAbsent(churned, ordinary)
		blocked := handler.inspectPromptFilterOpenAI(churned, ordinary, "/v1/responses", "gpt-5.5")
		step := promptLockGoldenObserve("same_user_other_session", blocked, churned, churnedRecorder)
		retryAfter := churned.Writer.Header().Get("Retry-After")
		step.Extra = map[string]any{"retry_after_within_cooldown": retryAfter != "" && len(retryAfter) <= 3}
		steps = append(steps, step)
		waitPromptFilterAuditIdle(t, db)
		results["s9_configured_user_cooldown"] = steps
	}
	return results
}

func TestPromptConversationLockGoldenDefaultBehavior(t *testing.T) {
	results := promptLockGoldenScenarios(t)
	names := make([]string, 0, len(results))
	for name := range results {
		names = append(names, name)
	}
	sort.Strings(names)
	encoded, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if os.Getenv("PROMPT_CONVERSATION_LOCK_GOLDEN_WRITE") == "1" {
		if err := os.MkdirAll(filepath.Dir(promptConversationLockGoldenFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(promptConversationLockGoldenFile, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s with scenarios %v", promptConversationLockGoldenFile, names)
		return
	}
	want, err := os.ReadFile(promptConversationLockGoldenFile)
	if err != nil {
		t.Fatalf("read golden sample: %v", err)
	}
	if string(want) != string(encoded) {
		var wantResults map[string][]promptLockGoldenStep
		if err := json.Unmarshal(want, &wantResults); err != nil {
			t.Fatalf("decode golden sample: %v", err)
		}
		for _, name := range names {
			gotJSON, _ := json.MarshalIndent(results[name], "", "  ")
			wantJSON, _ := json.MarshalIndent(wantResults[name], "", "  ")
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("scenario %s diverged from d482b408 golden sample\n--- want\n%s\n--- got\n%s", name, wantJSON, gotJSON)
			}
		}
		if len(wantResults) != len(results) {
			t.Errorf("scenario count = %d, golden = %d", len(results), len(wantResults))
		}
	}
}
