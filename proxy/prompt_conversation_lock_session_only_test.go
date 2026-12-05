package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// 未签名会话锁只按"下游 Key + 客户端自己发来的会话标识"计数和锁定（12-06）。
// 本文件的用例按线上发版设置运行：本地检查关闭、触发次数 2、窗口 30 分钟、
// 锁定 30 分钟。WebSocket 用例一律不手动设置入口体，与线上一致。

const (
	promptSessionLockA = "client-session-aaaa-0001"
	promptSessionLockB = "client-session-bbbb-0002"
)

// promptSessionLockProductionConfig is the release configuration of 12-06.
func promptSessionLockProductionConfig(cfg *promptfilter.Config) {
	cfg.Enabled = false
	cfg.Advanced.Enforcement.ConversationLockEnabled = true
	cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2
	cfg.Advanced.Enforcement.ConversationLockWindowMinutes = 30
	cfg.Advanced.Enforcement.ConversationLockTTLMinutes = 30
}

// promptLockRecordingCache is a shared (Redis-like) cache that remembers every
// conversation-lock entry written to it.
type promptLockRecordingCache struct {
	*promptLockSharedCache
	mu     sync.Mutex
	writes map[string]json.RawMessage
}

func newPromptLockRecordingCache() *promptLockRecordingCache {
	return &promptLockRecordingCache{promptLockSharedCache: newPromptLockSharedCache(cache.NewMemory(1)), writes: map[string]json.RawMessage{}}
}

func (c *promptLockRecordingCache) SetRuntime(ctx context.Context, namespace, key string, value json.RawMessage, ttl time.Duration) error {
	if namespace == database.PromptConversationLockCacheNamespace {
		c.mu.Lock()
		c.writes[key] = append(json.RawMessage(nil), value...)
		c.mu.Unlock()
	}
	return c.promptLockSharedCache.SetRuntime(ctx, namespace, key, value, ttl)
}

// contentKeyedWrites lists shared-cache writes of the retired content-keyed
// records: fingerprint_replay rows and the fingerprint gate.
func (c *promptLockRecordingCache) contentKeyedWrites() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found []string
	for key, value := range c.writes {
		if key == promptConversationLockFingerprintGate || gjson.GetBytes(value, "identity_kind").String() == database.PromptConversationLockIdentityFingerprintReplay {
			found = append(found, key)
		}
	}
	return found
}

func (c *promptLockRecordingCache) lockWrites() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found []string
	for key, value := range c.writes {
		if gjson.GetBytes(value, "lock_key").Exists() {
			found = append(found, key)
		}
	}
	return found
}

func newPromptSessionLockHandler(t *testing.T, mutate func(*promptfilter.Config)) (*Handler, *database.DB, *promptLockRecordingCache) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "session-lock.db"))
	shared := newPromptLockRecordingCache()
	handler := newPromptLockHandlerForDB(t, db, shared, func(cfg *promptfilter.Config) {
		promptSessionLockProductionConfig(cfg)
		if mutate != nil {
			mutate(cfg)
		}
	})
	return handler, db, shared
}

// promptSessionLockRequest builds an unsigned HTTP request context the way a
// covered entry (/v1/responses, /v1/responses/compact, /v1/chat/completions,
// /v1/messages) prepares it: the body snapshot is installed and the client body
// is captured for the session signal before anything rewrites it. Ingress body
// retention follows the production rule; it is never forced here.
func promptSessionLockRequest(handler *Handler, path string, headers map[string]string, apiKeyID int64, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, path, nil)
	c.Request.RemoteAddr = "198.51.100.9:1234"
	for name, value := range headers {
		c.Request.Header.Set(name, value)
	}
	c.Set(contextAPIKeyID, apiKeyID)
	setRawRequestBody(c, body)
	installRequestBodyFields(c)
	handler.capturePromptRequestIngress(c, body)
	capturePromptConversationSessionBody(c, body, strings.HasSuffix(path, "/messages"))
	return c, recorder
}

func promptSessionHeader(session string) map[string]string {
	if session == "" {
		return nil
	}
	return map[string]string{"Session-ID": session}
}

// promptSessionLockInspect runs the HTTP inspection of a covered entry and
// returns the client-visible error code ("" when the request is forwarded).
func promptSessionLockInspect(handler *Handler, c *gin.Context, recorder *httptest.ResponseRecorder, endpoint string, body []byte) string {
	model := gjson.GetBytes(body, "model").String()
	blocked := false
	if endpoint == "/v1/messages" {
		blocked = handler.inspectPromptFilterAnthropic(c, body, endpoint, model)
	} else {
		blocked = handler.inspectPromptFilterOpenAI(c, body, endpoint, model)
	}
	if !blocked {
		return ""
	}
	payload := recorder.Body.Bytes()
	if code := gjson.GetBytes(payload, "error.code").String(); code != "" {
		return code
	}
	// The Anthropic envelope has no error.code; restrictions carry their
	// reason code in the details.
	if code := gjson.GetBytes(payload, "error.details.reason_code").String(); code != "" {
		return code
	}
	return gjson.GetBytes(payload, "error.type").String()
}

// promptSessionLockCYB answers the request with an upstream cyber_policy.
func promptSessionLockCYB(handler *Handler, c *gin.Context, endpoint string, body []byte) string {
	incidentID, _ := handler.logUpstreamCyberPolicy(c, endpoint, gjson.GetBytes(body, "model").String(), []byte(`{"error":{"code":"cyber_policy"}}`))
	return incidentID
}

// promptSessionLockIdentityFor is the unsigned lock identity of a session sent
// in the Session-ID header with the given API key.
func promptSessionLockIdentityFor(t *testing.T, apiKeyID int64, session string) promptConversationLockIdentity {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Session-ID", session)
	c.Set(contextAPIKeyID, apiKeyID)
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		t.Fatalf("no identity for session %q", session)
	}
	return identity
}

func promptSessionLockHits(handler *Handler, lockKey string) int {
	runtime := handler.promptLockRuntime.Load()
	if runtime == nil {
		return 0
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return len(runtime.hits[lockKey].Hits)
}

func promptSessionLockHitKeys(handler *Handler) int {
	runtime := handler.promptLockRuntime.Load()
	if runtime == nil {
		return 0
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return len(runtime.hits)
}

func promptSessionLockRows(t *testing.T, handler *Handler, db *database.DB) []*database.PromptConversationLock {
	t.Helper()
	waitPromptConversationLockPersisted(t, handler)
	rows, err := db.ListActivePromptConversationLocks(t.Context(), time.Now().Add(-24*time.Hour), 0)
	if err != nil {
		t.Fatalf("ListActivePromptConversationLocks: %v", err)
	}
	return rows
}

func promptSessionLockMemoryLocks(handler *Handler) (locks, fingerprintLocks int) {
	runtime := handler.promptLockRuntime.Load()
	if runtime == nil {
		return 0, 0
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return len(runtime.locks), runtime.fingerprintLocks
}

// ---- [PromptLock] 日志 ----

func capturePromptLockLogs(t *testing.T) *lockedLogBuffer {
	t.Helper()
	return captureResponseContextLogs(t)
}

func promptLockLogLines(buffer *lockedLogBuffer, event string) []string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	var lines []string
	for _, line := range strings.Split(buffer.buf.String(), "\n") {
		if strings.Contains(line, "[PromptLock]") && (event == "" || strings.Contains(line, "event="+event+" ")) {
			lines = append(lines, line)
		}
	}
	return lines
}

// ---- 完整请求链路（真实入口 + 号池改写 + 假上游） ----

// promptLockPipeline serves the real entries (HTTP and WebSocket) against a
// fake Codex upstream that answers every turn with cyber_policy unless told
// otherwise. All downstream requests use API key 1 and carry no NewAPI
// signature. The relay rewrites each request as in production, including the
// prompt_cache_key it derives itself when the client sent none.
type promptLockPipeline struct {
	handler *Handler
	db      *database.DB
	shared  *promptLockRecordingCache
	server  *httptest.Server

	mu     sync.Mutex
	bodies [][]byte
	paths  []string
	allow  atomic.Bool
}

func newPromptLockPipeline(t *testing.T, mutate func(*promptfilter.Config)) *promptLockPipeline {
	t.Helper()
	return newPromptLockPipelineWith(t, mutate, false)
}

const (
	promptLockClaudeCYBBody     = `{"type":"error","error":{"type":"invalid_request_error","code":"cyber_policy","message":"synthetic policy refusal"}}`
	promptLockClaudeSuccessBody = `{"id":"msg_lock_fixture","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`
)

// newPromptLockPipelineWith is newPromptLockPipeline; with nativeClaude the
// pool holds one Claude OAuth account instead of the Codex account, so
// /v1/messages takes the native Claude transport (which rewrites the session
// in metadata.user_id) against the same scripted refusals.
func newPromptLockPipelineWith(t *testing.T, mutate func(*promptfilter.Config), nativeClaude bool) *promptLockPipeline {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	if nativeClaude {
		// The scripted Claude transport is keyed by the standard client.
		t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	}
	oldRuntime, oldResin, oldWS := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc
	runtime := oldRuntime
	runtime.CodexForceWebsocket = false
	runtime.CodexWSSilentRetry = false
	runtime.CodexWSSilentRetries = 0
	runtime.CodexPreflightSSEPassthrough = true
	ApplyRuntimeSettings(runtime)
	t.Cleanup(func() {
		ApplyRuntimeSettings(oldRuntime)
		resinCfg.Store(oldResin)
		WebsocketExecuteFunc = oldWS
	})
	WebsocketExecuteFunc = nil

	p := &promptLockPipeline{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "zstd" {
			decoder, err := zstd.NewReader(nil)
			if err == nil {
				raw, _ = decoder.DecodeAll(raw, nil)
				decoder.Close()
			}
		}
		p.mu.Lock()
		p.bodies = append(p.bodies, raw)
		p.paths = append(p.paths, r.URL.Path)
		p.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/responses/compact") {
			// The compact upstream answers with a plain JSON body.
			w.Header().Set("Content-Type", "application/json")
			if p.allow.Load() {
				_, _ = io.WriteString(w, `{"id":"compact_lock_fixture","object":"response.compaction","output":[],"usage":{"input_tokens":1,"output_tokens":1}}`)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"code":"cyber_policy","message":"synthetic policy refusal"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_lock_fixture\"}}\n\n")
		if p.allow.Load() {
			_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_lock_fixture\",\"status\":\"completed\",\"output\":[]}}\n\n")
			return
		}
		_, _ = io.WriteString(w, "data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_lock_fixture\",\"status\":\"failed\",\"status_code\":400,\"error\":{\"code\":\"cyber_policy\",\"message\":\"synthetic policy refusal\"}}}\n\n")
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "prompt-lock-fixture"})

	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "session-lock-pipeline.db"))
	cfg := promptGuardTestConfig()
	promptSessionLockProductionConfig(&cfg)
	if mutate != nil {
		mutate(&cfg)
	}
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 8, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0, MaxRateLimitRetries: 0})
	store.SetRetryIntervalMS(0)
	store.SetPromptFilterConfig(cfg)
	if nativeClaude {
		account := &auth.Account{
			DBID: 8, UpstreamType: auth.UpstreamClaude, ClaudeAuthKind: auth.ClaudeAuthKindOAuth,
			AccessToken: "fixture-claude-token", RefreshToken: "fixture-claude-refresh", Status: auth.StatusReady,
			ExpiresAt: time.Now().Add(time.Hour), Models: []string{"claude-sonnet-4-6"},
		}
		store.AddAccount(account)
		installClaudeBoundaryTransport(t, account, func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			p.mu.Lock()
			p.bodies = append(p.bodies, raw)
			p.paths = append(p.paths, req.URL.Path)
			p.mu.Unlock()
			header := http.Header{"Content-Type": {"application/json"}}
			if p.allow.Load() {
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(promptLockClaudeSuccessBody))}, nil
			}
			return &http.Response{StatusCode: http.StatusBadRequest, Header: header, Body: io.NopCloser(strings.NewReader(promptLockClaudeCYBBody))}, nil
		})
	} else {
		store.AddAccount(&auth.Account{DBID: 7, AccountID: "acct-lock-fixture-7", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})
	}
	t.Cleanup(store.Stop)
	p.db = db
	p.shared = newPromptLockRecordingCache()
	p.handler = NewHandler(store, db, &config.Config{AllowAnonymousV1: true}, nil)
	p.handler.SetRuntimeCache(p.shared)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(contextAPIKeyID, int64(1))
		c.Next()
	})
	router.POST("/v1/responses", p.handler.Responses)
	router.GET("/v1/responses", p.handler.ResponsesWebSocket)
	router.POST("/v1/responses/compact", p.handler.ResponsesCompact)
	router.POST("/v1/chat/completions", p.handler.ChatCompletions)
	router.POST("/v1/messages", p.handler.Messages)
	p.server = httptest.NewServer(router)
	t.Cleanup(p.server.Close)
	return p
}

func (p *promptLockPipeline) upstreamBodies() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.bodies...)
}

// post sends one HTTP request to /v1/responses and returns the status and the
// body.
func (p *promptLockPipeline) post(t *testing.T, headers map[string]string, body string) (int, string) {
	t.Helper()
	return p.postTo(t, "/v1/responses", headers, body)
}

// postTo sends one HTTP request to path and returns the status and the body.
func (p *promptLockPipeline) postTo(t *testing.T, path string, headers map[string]string, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, p.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-shared-downstream-key")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := p.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(raw)
}

func (p *promptLockPipeline) dial(t *testing.T, headers map[string]string) *websocket.Conn {
	t.Helper()
	header := http.Header{}
	header.Set("Authorization", "Bearer sk-shared-downstream-key")
	for name, value := range headers {
		header.Set(name, value)
	}
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(p.server.URL, "http")+"/v1/responses", header)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// turn sends one response.create frame and reads until its terminal event,
// returning that event.
func (p *promptLockPipeline) turn(t *testing.T, conn *websocket.Conn, frame string) []byte {
	t.Helper()
	if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, event, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read frame events: %v", err)
		}
		switch gjson.GetBytes(event, "type").String() {
		case "response.completed", "response.failed", "error":
			return event
		}
	}
}

func promptSessionLockFrame(t *testing.T, input, promptCacheKey string) string {
	t.Helper()
	frame := `{"type":"response.create","model":"gpt-5.5","stream":true}`
	frame, _ = sjson.Set(frame, "input", input)
	if promptCacheKey != "" {
		frame, _ = sjson.Set(frame, "prompt_cache_key", promptCacheKey)
	}
	return frame
}

// ---- 用例 5：号池派生值不被采用 ----

// A request without any client identifier gets a prompt_cache_key the relay
// writes itself: a per-request UUID by default, or, in per-api-key isolation,
// one derived from the downstream key and therefore shared by every client of
// that key. Neither is the client's: an upstream CYB on such requests counts
// nothing and locks nothing, and two of them are never merged into one
// conversation, whatever the relay sent upstream.
func TestUnsignedSessionLockIgnoresRelayDerivedPromptCacheKey(t *testing.T) {
	for _, mode := range []string{RequestIsolationModeIsolated, RequestIsolationModePerAPIKey} {
		t.Run(mode, func(t *testing.T) {
			p := newPromptLockPipeline(t, nil)
			settings := CurrentRuntimeSettings()
			settings.RequestIsolationMode = mode
			ApplyRuntimeSettings(settings)
			logs := capturePromptLockLogs(t)
			body := `{"model":"gpt-5.5","input":"synthetic identical tool result follow-up","stream":true}`

			for attempt := 1; attempt <= 3; attempt++ {
				status, response := p.post(t, nil, body)
				if status != http.StatusBadRequest || !strings.Contains(response, upstreamCyberPolicyUserMessage) {
					t.Fatalf("HTTP attempt %d: status=%d body=%s", attempt, status, response)
				}
			}
			for attempt := 1; attempt <= 3; attempt++ {
				// The relay closes the WebSocket after a failed turn, so each
				// attempt uses its own connection.
				event := p.turn(t, p.dial(t, nil), promptSessionLockFrame(t, "synthetic identical tool result follow-up", ""))
				if code := gjson.GetBytes(event, "error.code").String(); code == promptConversationLockedReasonCode {
					t.Fatalf("WS attempt %d was rejected by a conversation lock: %s", attempt, event)
				}
			}

			bodies := p.upstreamBodies()
			if len(bodies) != 6 {
				t.Fatalf("upstream requests = %d, want 6", len(bodies))
			}
			keys := make([]string, len(bodies))
			for index, upstreamBody := range bodies {
				keys[index] = gjson.GetBytes(upstreamBody, "prompt_cache_key").String()
				if keys[index] == "" {
					t.Fatalf("upstream request %d carried no relay-written prompt_cache_key; the fixture no longer covers the rewrite: %s", index, upstreamBody)
				}
			}
			if mode == RequestIsolationModePerAPIKey && (keys[0] != keys[1] || keys[1] != keys[2]) {
				t.Fatalf("per-api-key mode no longer derives one shared key per downstream key: %v", keys[:3])
			}
			if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 0 {
				t.Fatalf("relay-derived identity created lock rows: %+v", rows)
			}
			if hits := promptSessionLockHitKeys(p.handler); hits != 0 {
				t.Fatalf("relay-derived identity was counted: %d conversations", hits)
			}
			if writes := p.shared.lockWrites(); len(writes) != 0 {
				t.Fatalf("relay-derived identity wrote shared locks: %v", writes)
			}
			if lines := promptLockLogLines(logs, "no_session"); len(lines) != 6 {
				t.Fatalf("no_session lines = %d, want 6:\n%s", len(lines), strings.Join(promptLockLogLines(logs, ""), "\n"))
			}
			p.allow.Store(true)
			if status, response := p.post(t, nil, body); status != http.StatusOK {
				t.Fatalf("a request without identifier after the rejections: status=%d body=%s", status, response)
			}
		})
	}
}

// ---- 用例 1：触发次数 2，只计数、只锁那个会话 ----

// promptSessionLockForbiddenWords must not appear in anything an unsigned
// client reads.
var promptSessionLockForbiddenWords = []string{"管理员", "风险画像", "停用账号", "CYB", "指纹", "审计编号", "/admin"}

func assertPromptSessionLockCustomerText(t *testing.T, label, text string) {
	t.Helper()
	for _, word := range promptSessionLockForbiddenWords {
		if strings.Contains(text, word) {
			t.Fatalf("%s contains %q: %s", label, word, text)
		}
	}
	if strings.Contains(text, "manual_unlock_path") {
		t.Fatalf("%s carries manual_unlock_path: %s", label, text)
	}
}

// assertPromptSessionLockedPayload checks an unsigned conversation-lock error
// (HTTP body or WebSocket error frame).
func assertPromptSessionLockedPayload(t *testing.T, label string, payload []byte) {
	t.Helper()
	errorBody := gjson.GetBytes(payload, "error")
	if code := errorBody.Get("code").String(); code != promptConversationLockedReasonCode {
		t.Fatalf("%s code = %q, want %s: %s", label, code, promptConversationLockedReasonCode, payload)
	}
	message := errorBody.Get("message").String()
	if !strings.HasPrefix(message, "当前对话因多次触发上游安全策略已暂停，约 ") || !strings.HasSuffix(message, " 后恢复；请稍后重试或新建对话。错误码：conversation_cyber_locked。") {
		t.Fatalf("%s message = %q", label, message)
	}
	details := errorBody.Get("details")
	if details.Get("manual_unlock_path").Exists() {
		t.Fatalf("%s details carry manual_unlock_path: %s", label, details.Raw)
	}
	if details.Get("retry_after_seconds").Int() <= 0 || details.Get("expires_at").String() == "" || details.Get("reason_code").String() != promptConversationLockedReasonCode {
		t.Fatalf("%s details lost the error code, remaining seconds or expiry: %s", label, details.Raw)
	}
	assertPromptSessionLockCustomerText(t, label, string(payload))
}

func assertNoContentKeyedPromptLocks(t *testing.T, label string, handler *Handler, db *database.DB, shared *promptLockRecordingCache) {
	t.Helper()
	for _, row := range promptSessionLockRows(t, handler, db) {
		if row.IdentityKind != database.PromptConversationLockIdentityCodexSession {
			t.Fatalf("%s: lock row of kind %q: %+v", label, row.IdentityKind, row)
		}
	}
	if writes := shared.contentKeyedWrites(); len(writes) != 0 {
		t.Fatalf("%s: content-keyed shared-cache writes: %v", label, writes)
	}
	if _, fingerprintLocks := promptSessionLockMemoryLocks(handler); fingerprintLocks != 0 {
		t.Fatalf("%s: %d fingerprint locks in memory", label, fingerprintLocks)
	}
}

func TestUnsignedSessionLockTriggerTwoCountsThenLocksOnlyThatSession(t *testing.T) {
	const content = "synthetic short follow-up"
	t.Run("http", func(t *testing.T) {
		p := newPromptLockPipeline(t, nil)
		identityA := promptSessionLockIdentityFor(t, 1, promptSessionLockA)
		body := `{"model":"gpt-5.5","input":"` + content + `","stream":true}`
		send := func(session string) (int, string) {
			t.Helper()
			return p.post(t, promptSessionHeader(session), body)
		}
		expectForwarded := func(label, session string) {
			t.Helper()
			if status, response := send(session); status != http.StatusOK {
				t.Fatalf("%s: status=%d body=%s", label, status, response)
			}
		}

		if status, response := send(promptSessionLockA); status != http.StatusBadRequest || !strings.Contains(response, upstreamCyberPolicyUserMessage) {
			t.Fatalf("first rejection of A: status=%d body=%s", status, response)
		}
		if hits := promptSessionLockHits(p.handler, identityA.LockKey); hits != 1 {
			t.Fatalf("session A hits after the first rejection = %d, want 1", hits)
		}
		if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 0 {
			t.Fatalf("the first rejection created locks: %+v", rows)
		}
		assertNoContentKeyedPromptLocks(t, "after the first rejection", p.handler, p.db, p.shared)

		p.allow.Store(true)
		expectForwarded("same content from session B", promptSessionLockB)
		expectForwarded("same content without a session", "")
		expectForwarded("same content from session A", promptSessionLockA)

		p.allow.Store(false)
		if status, response := send(promptSessionLockA); status != http.StatusBadRequest || !strings.Contains(response, upstreamCyberPolicyUserMessage) {
			t.Fatalf("second rejection of A: status=%d body=%s", status, response)
		}
		rows := promptSessionLockRows(t, p.handler, p.db)
		if len(rows) != 1 || rows[0].LockKey != identityA.LockKey || rows[0].IdentityKind != database.PromptConversationLockIdentityCodexSession {
			t.Fatalf("locks after the second rejection = %+v, want only session A", rows)
		}

		p.allow.Store(true)
		upstreamBefore := len(p.upstreamBodies())
		status, response := p.post(t, promptSessionHeader(promptSessionLockA), `{"model":"gpt-5.5","input":"something else entirely","stream":true}`)
		if status != http.StatusBadRequest {
			t.Fatalf("locked session A: status=%d body=%s", status, response)
		}
		assertPromptSessionLockedPayload(t, "HTTP lock response", []byte(response))
		if len(p.upstreamBodies()) != upstreamBefore {
			t.Fatal("the locked request reached the upstream")
		}
		expectForwarded("session B after A was locked", promptSessionLockB)
		expectForwarded("no session after A was locked", "")
		assertNoContentKeyedPromptLocks(t, "after the lock", p.handler, p.db, p.shared)
	})

	t.Run("ws", func(t *testing.T) {
		p := newPromptLockPipeline(t, nil)
		identityA := promptSessionLockIdentityFor(t, 1, promptSessionLockA)
		// Each frame names its session in its own prompt_cache_key; the relay
		// never seeds an ingress body on WebSocket and neither does this test.
		turn := func(session, input string) []byte {
			t.Helper()
			return p.turn(t, p.dial(t, nil), promptSessionLockFrame(t, input, session))
		}
		expectCompleted := func(label, session string) {
			t.Helper()
			if event := turn(session, content); gjson.GetBytes(event, "type").String() != "response.completed" {
				t.Fatalf("%s: terminal event %s", label, event)
			}
		}

		if event := turn(promptSessionLockA, content); gjson.GetBytes(event, "error.code").String() == promptConversationLockedReasonCode {
			t.Fatalf("first rejection of A was answered by a lock: %s", event)
		}
		if hits := promptSessionLockHits(p.handler, identityA.LockKey); hits != 1 {
			t.Fatalf("session A hits after the first rejection = %d, want 1", hits)
		}
		if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 0 {
			t.Fatalf("the first rejection created locks: %+v", rows)
		}
		assertNoContentKeyedPromptLocks(t, "after the first rejection", p.handler, p.db, p.shared)

		p.allow.Store(true)
		expectCompleted("same content from session B", promptSessionLockB)
		expectCompleted("same content without a session", "")
		expectCompleted("same content from session A", promptSessionLockA)

		p.allow.Store(false)
		turn(promptSessionLockA, content)
		rows := promptSessionLockRows(t, p.handler, p.db)
		if len(rows) != 1 || rows[0].LockKey != identityA.LockKey {
			t.Fatalf("locks after the second rejection = %+v, want only session A", rows)
		}

		p.allow.Store(true)
		upstreamBefore := len(p.upstreamBodies())
		event := turn(promptSessionLockA, "something else entirely")
		if gjson.GetBytes(event, "type").String() != "error" {
			t.Fatalf("locked session A terminal event = %s", event)
		}
		assertPromptSessionLockedPayload(t, "WS lock frame", event)
		if len(p.upstreamBodies()) != upstreamBefore {
			t.Fatal("the locked frame reached the upstream")
		}
		expectCompleted("session B after A was locked", promptSessionLockB)
		expectCompleted("no session after A was locked", "")
		assertNoContentKeyedPromptLocks(t, "after the lock", p.handler, p.db, p.shared)
	})
}

// ---- 用例 2：12-06 回归 ----

// 12-06: a tool-result turn was rejected once with a session header, then the
// same content arrived repeatedly without any session identifier. Those
// requests are neither counted nor locked nor cooled: each reaches the
// upstream and leaves one no_session line.
func TestUnsignedSessionLockToolTurnRegression1206(t *testing.T) {
	p := newPromptLockPipeline(t, nil)
	logs := capturePromptLockLogs(t)
	identityA := promptSessionLockIdentityFor(t, 1, promptSessionLockA)
	body, _ := sjson.SetBytes(promptToolResultTurnBody(t, "synthetic tool output of the 12-06 regression"), "stream", true)

	if status, response := p.post(t, promptSessionHeader(promptSessionLockA), string(body)); status != http.StatusBadRequest || !strings.Contains(response, upstreamCyberPolicyUserMessage) {
		t.Fatalf("session turn: status=%d body=%s", status, response)
	}
	const repeats = 4
	for attempt := 1; attempt <= repeats; attempt++ {
		status, response := p.post(t, nil, string(body))
		if status != http.StatusBadRequest || !strings.Contains(response, upstreamCyberPolicyUserMessage) {
			t.Fatalf("sessionless repeat %d was not answered by the upstream: status=%d body=%s", attempt, status, response)
		}
	}
	if got := len(p.upstreamBodies()); got != 1+repeats {
		t.Fatalf("upstream requests = %d, want %d (nothing blocked before forwarding)", got, 1+repeats)
	}
	if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 0 {
		t.Fatalf("locks after the regression sequence: %+v", rows)
	}
	assertNoContentKeyedPromptLocks(t, "regression sequence", p.handler, p.db, p.shared)
	if hits := promptSessionLockHits(p.handler, identityA.LockKey); hits != 1 || promptSessionLockHitKeys(p.handler) != 1 {
		t.Fatalf("hits: session A=%d conversations=%d, want only session A's one", hits, promptSessionLockHitKeys(p.handler))
	}
	if lines := promptLockLogLines(logs, "no_session"); len(lines) != repeats {
		t.Fatalf("no_session lines = %d, want %d:\n%s", len(lines), repeats, strings.Join(promptLockLogLines(logs, ""), "\n"))
	}
}

// ---- 用例 3：触发次数 1 ----

func TestUnsignedSessionLockTriggerOneLocksOnFirstRejection(t *testing.T) {
	handler, db, shared := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 1
	})
	logs := capturePromptLockLogs(t)
	body := promptRequestBody(t, "synthetic trigger one prompt")
	identityA := promptSessionLockIdentityFor(t, 999, promptSessionLockA)

	sessionless, _ := promptSessionLockRequest(handler, "/v1/responses", nil, 999, body)
	promptSessionLockCYB(handler, sessionless, "/v1/responses", body)
	if rows := promptSessionLockRows(t, handler, db); len(rows) != 0 {
		t.Fatalf("a sessionless rejection created locks: %+v", rows)
	}
	next, nextRecorder := promptSessionLockRequest(handler, "/v1/responses", nil, 999, body)
	if code := promptSessionLockInspect(handler, next, nextRecorder, "/v1/responses", body); code != "" {
		t.Fatalf("sessionless replay code = %q", code)
	}

	first, _ := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(promptSessionLockA), 999, body)
	promptSessionLockCYB(handler, first, "/v1/responses", body)
	rows := promptSessionLockRows(t, handler, db)
	if len(rows) != 1 || rows[0].LockKey != identityA.LockKey {
		t.Fatalf("locks after the first rejection with a session = %+v", rows)
	}
	replay, replayRecorder := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(promptSessionLockA), 999, body)
	if code := promptSessionLockInspect(handler, replay, replayRecorder, "/v1/responses", body); code != promptConversationLockedReasonCode {
		t.Fatalf("session A after its first rejection code = %q", code)
	}
	other, otherRecorder := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(promptSessionLockB), 999, body)
	if code := promptSessionLockInspect(handler, other, otherRecorder, "/v1/responses", body); code != "" {
		t.Fatalf("session B code = %q", code)
	}
	assertNoContentKeyedPromptLocks(t, "trigger one", handler, db, shared)
	if len(promptLockLogLines(logs, "hit")) != 0 || len(promptLockLogLines(logs, "locked")) != 1 || len(promptLockLogLines(logs, "no_session")) != 1 {
		t.Fatalf("trigger one log lines:\n%s", strings.Join(promptLockLogLines(logs, ""), "\n"))
	}
}

// ---- 用例 4：会话标识来源 ----

func TestUnsignedSessionSignalSources(t *testing.T) {
	const value = "client-session-source-0001"
	type source struct {
		name    string
		path    string
		headers map[string]string
		body    string
		want    string
	}
	responses := func(extra string) string { return `{"model":"gpt-5.5","input":"hi"` + extra + `}` }
	messages := func(extra string) string {
		return `{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]` + extra + `}`
	}
	userID := func(session string) string {
		raw, _ := json.Marshal(map[string]string{"device_id": "synthetic-device-0001", "account_uuid": "synthetic-account", "session_id": session})
		quoted, _ := json.Marshal(string(raw))
		return `,"metadata":{"user_id":` + string(quoted) + `}`
	}
	sources := []source{
		{"body prompt_cache_key", "/v1/responses", nil, responses(`,"prompt_cache_key":"` + value + `"`), value},
		{"compact prompt_cache_key", "/v1/responses/compact", nil, responses(`,"prompt_cache_key":"` + value + `"`), value},
		{"chat prompt_cache_key", "/v1/chat/completions", nil, `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"prompt_cache_key":"` + value + `"}`, value},
		{"client_metadata window id", "/v1/responses", nil, responses(`,"client_metadata":{"x-codex-window-id":"` + value + `"}`), value},
		{"messages metadata session", "/v1/messages", nil, messages(userID(value)), value},
		{"Conversation-Id header", "/v1/responses", map[string]string{"Conversation-Id": value}, responses(""), value},
		{"X-Claude-Code-Session-Id header", "/v1/messages", map[string]string{"X-Claude-Code-Session-Id": value}, messages(""), value},
		{"X-Codex-Window-Id header", "/v1/responses", map[string]string{"X-Codex-Window-Id": value}, responses(""), value},
		{"header wins over body", "/v1/responses", map[string]string{"Session-ID": value}, responses(`,"prompt_cache_key":"body-cache-key-0000-0001"`), value},
		{"first-tier header wins", "/v1/responses", map[string]string{"Conversation-Id": "conversation-id-value-0001", "X-Session-ID": value}, responses(""), value},
		{"body wins over window header", "/v1/responses", map[string]string{"X-Codex-Window-Id": "window-header-value-0001"}, responses(`,"prompt_cache_key":"` + value + `"`), value},
		{"short header falls through to body", "/v1/responses", map[string]string{"Session-ID": "short-id"}, responses(`,"prompt_cache_key":"` + value + `"`), value},
		{"short first-tier header falls through", "/v1/responses", map[string]string{"X-Session-ID": "abcdefghijklmno", "Conversation-Id": value}, responses(""), value},
		{"short body key falls through to window id", "/v1/responses", nil, responses(`,"prompt_cache_key":"abcdefghijklmno","client_metadata":{"x-codex-window-id":"` + value + `"}`), value},
		{"sixteen characters qualify", "/v1/responses", map[string]string{"Session-ID": "abcdefghijklmnop"}, responses(""), "abcdefghijklmnop"},
		{"Idempotency-Key alone", "/v1/responses", map[string]string{"Idempotency-Key": value}, responses(""), ""},
		{"installation id alone", "/v1/responses", map[string]string{"X-Codex-Installation-Id": value}, responses(`,"client_metadata":{"x-codex-installation-id":"` + value + `","installation_id":"` + value + `"}`), ""},
		{"previous_response_id alone", "/v1/responses", nil, responses(`,"previous_response_id":"resp_` + value + `"`), ""},
		{"non-string prompt_cache_key", "/v1/responses", nil, responses(`,"prompt_cache_key":{"id":"` + value + `"}`), ""},
		{"messages metadata on another entry", "/v1/responses", nil, responses(userID(value)), ""},
		{"no identifier", "/v1/responses", nil, responses(""), ""},
	}
	for _, filterEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("filter_enabled=%t", filterEnabled), func(t *testing.T) {
			for _, tc := range sources {
				t.Run(tc.name, func(t *testing.T) {
					handler, db, _ := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) { cfg.Enabled = filterEnabled })
					body := []byte(tc.body)
					c, _ := promptSessionLockRequest(handler, tc.path, tc.headers, 999, body)
					identity, ok := promptConversationLockFallbackIdentity(c)
					if tc.want == "" {
						if ok {
							t.Fatalf("identity %+v from a source that must not identify a conversation", identity)
						}
						promptSessionLockCYB(handler, c, tc.path, body)
						if rows := promptSessionLockRows(t, handler, db); len(rows) != 0 {
							t.Fatalf("unidentified rejection created locks: %+v", rows)
						}
						return
					}
					if !ok {
						t.Fatal("no identity")
					}
					if want := promptSessionLockIdentityFor(t, 999, tc.want); identity.LockKey != want.LockKey || identity.SessionHash != want.SessionHash {
						t.Fatalf("identity = %+v, want the one of %q (%+v)", identity, tc.want, want)
					}
					// Two rejections lock the conversation; the same source on
					// a later request is refused before forwarding.
					promptSessionLockCYB(handler, c, tc.path, body)
					second, _ := promptSessionLockRequest(handler, tc.path, tc.headers, 999, body)
					promptSessionLockCYB(handler, second, tc.path, body)
					replay, replayRecorder := promptSessionLockRequest(handler, tc.path, tc.headers, 999, body)
					if code := promptSessionLockInspect(handler, replay, replayRecorder, tc.path, body); code != promptConversationLockedReasonCode {
						t.Fatalf("after two rejections code = %q body=%s", code, replayRecorder.Body.String())
					}
				})
			}
		})
	}
}

// The same client value in the Session-Id header or in the body
// prompt_cache_key names the same conversation.
func TestUnsignedSessionSignalHeaderAndBodyShareLockKey(t *testing.T) {
	handler, _, _ := newPromptSessionLockHandler(t, nil)
	const value = "shared-session-value-0001"
	fromHeader, _ := promptSessionLockRequest(handler, "/v1/responses", map[string]string{"Session-Id": value}, 999, []byte(`{"model":"gpt-5.5","input":"hi"}`))
	fromBody, _ := promptSessionLockRequest(handler, "/v1/responses", nil, 999, []byte(`{"model":"gpt-5.5","input":"hi","prompt_cache_key":"`+value+`"}`))
	headerIdentity, headerOK := promptConversationLockFallbackIdentity(fromHeader)
	bodyIdentity, bodyOK := promptConversationLockFallbackIdentity(fromBody)
	if !headerOK || !bodyOK || headerIdentity.LockKey != bodyIdentity.LockKey || headerIdentity.SessionHash != bodyIdentity.SessionHash {
		t.Fatalf("header identity %+v (%t) and body identity %+v (%t) differ", headerIdentity, headerOK, bodyIdentity, bodyOK)
	}
	otherKey, _ := promptSessionLockRequest(handler, "/v1/responses", map[string]string{"Session-Id": value}, 998, []byte(`{"model":"gpt-5.5","input":"hi"}`))
	if identity, _ := promptConversationLockFallbackIdentity(otherKey); identity.LockKey == headerIdentity.LockKey {
		t.Fatal("the same session under another API key shares the lock key")
	}
}

// Each WebSocket frame resolves its own session from its own body. On the
// real entry a frame of another conversation is forwarded and a later frame of
// the locked one on the same connection is refused (the relay then closes the
// connection, so the reverse order is driven through the per-turn boundary of
// forwardResponsesWebSocketTurn on one reused context).
func TestUnsignedSessionSignalIsFrameLocalOnWebSocket(t *testing.T) {
	const locked, free = "ws-frame-locked-session-0001", "ws-frame-free-session-0002"
	t.Run("entry", func(t *testing.T) {
		p := newPromptLockPipeline(t, nil)
		for attempt := 1; attempt <= 2; attempt++ {
			status, response := p.post(t, nil, `{"model":"gpt-5.5","input":"synthetic frame lock seed","stream":true,"prompt_cache_key":"`+locked+`"}`)
			if status != http.StatusBadRequest {
				t.Fatalf("seed rejection %d: status=%d body=%s", attempt, status, response)
			}
		}
		if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 1 {
			t.Fatalf("seed locks = %+v", rows)
		}
		p.allow.Store(true)
		conn := p.dial(t, nil)
		for index, session := range []string{free, "", free, locked} {
			event := p.turn(t, conn, promptSessionLockFrame(t, "synthetic frame turn", session))
			blocked := gjson.GetBytes(event, "error.code").String() == promptConversationLockedReasonCode
			if blocked != (session == locked) {
				t.Fatalf("frame %d (%q): terminal event %s", index, session, event)
			}
		}
	})
	t.Run("turn boundary", func(t *testing.T) {
		handler, _, _ := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) {
			cfg.Advanced.Enforcement.ConversationLockTriggerCount = 1
		})
		seed, _ := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(locked), 999, promptRequestBody(t, "seed"))
		promptSessionLockCYB(handler, seed, "/v1/responses", promptRequestBody(t, "seed"))

		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
		c.Set(contextAPIKeyID, int64(999))
		frame := func(session string) bool {
			t.Helper()
			body := []byte(promptSessionLockFrame(t, "synthetic frame turn", session))
			// The per-turn boundary of forwardResponsesWebSocketTurn.
			releasePromptRequestFrameBody(c)
			resetPromptRequestSecurityFrame(c)
			capturePromptConversationSessionBody(c, body, false)
			resetPromptPolicyRequestCorrelationID(c)
			installRequestBodyFields(c)
			blocked, _ := handler.inspectPromptFilterOpenAIForWebSocket(c, nil, body, "/v1/responses", "gpt-5.5", "frame-"+session)
			return blocked
		}
		for index, session := range []string{locked, free, "", locked, free} {
			if blocked := frame(session); blocked != (session == locked) {
				t.Fatalf("frame %d (%q) blocked=%t", index, session, blocked)
			}
		}
	})
}

// ---- 用例 6：拒绝记录、锁行与判锁键一致 ----

func TestUnsignedSessionLockHashesMatchAcrossIncidentLockAndCheck(t *testing.T) {
	t.Run("http", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			headers map[string]string
			body    string
		}{
			{"header", promptSessionHeader(promptSessionLockA), `{"model":"gpt-5.5","input":"synthetic hash prompt"}`},
			{"body", nil, `{"model":"gpt-5.5","input":"synthetic hash prompt","prompt_cache_key":"` + promptSessionLockA + `"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				handler, db, _ := newPromptSessionLockHandler(t, nil)
				identity := promptSessionLockIdentityFor(t, 999, promptSessionLockA)
				body := []byte(tc.body)
				var incidents []string
				for attempt := 0; attempt < 2; attempt++ {
					c, _ := promptSessionLockRequest(handler, "/v1/responses", tc.headers, 999, body)
					if id := promptSessionLockCYB(handler, c, "/v1/responses", body); id != "" {
						incidents = append(incidents, id)
					}
				}
				waitPromptFilterAuditIdle(t, db)
				if len(incidents) != 2 {
					t.Fatalf("incidents = %v, want two", incidents)
				}
				for _, id := range incidents {
					incident, err := db.GetPromptPolicyIncident(t.Context(), id)
					if err != nil {
						t.Fatalf("GetPromptPolicyIncident: %v", err)
					}
					if incident.SessionHash != identity.SessionHash {
						t.Fatalf("incident session_hash = %q, lock identity %q", incident.SessionHash, identity.SessionHash)
					}
				}
				rows := promptSessionLockRows(t, handler, db)
				if len(rows) != 1 || rows[0].SessionHash != identity.SessionHash || rows[0].LockKey != identity.LockKey {
					t.Fatalf("lock rows = %+v, want session_hash %q key %q", rows, identity.SessionHash, identity.LockKey)
				}
				check, checkRecorder := promptSessionLockRequest(handler, "/v1/responses", tc.headers, 999, body)
				if checked, _ := promptConversationLockFallbackIdentity(check); checked.LockKey != rows[0].LockKey {
					t.Fatalf("check key %q, lock row key %q", checked.LockKey, rows[0].LockKey)
				}
				if code := promptSessionLockInspect(handler, check, checkRecorder, "/v1/responses", body); code != promptConversationLockedReasonCode {
					t.Fatalf("check code = %q", code)
				}
			})
		}
	})
	t.Run("ws", func(t *testing.T) {
		p := newPromptLockPipeline(t, nil)
		identity := promptSessionLockIdentityFor(t, 1, promptSessionLockA)
		for attempt := 0; attempt < 2; attempt++ {
			p.turn(t, p.dial(t, nil), promptSessionLockFrame(t, "synthetic ws hash prompt", promptSessionLockA))
		}
		waitPromptFilterAuditIdle(t, p.db)
		incidents, total, err := p.db.ListPromptPolicyIncidentsPage(t.Context(), database.PromptPolicyIncidentQuery{Page: 1, PageSize: 10})
		if err != nil || total != 2 {
			t.Fatalf("incidents total=%d err=%v", total, err)
		}
		for _, incident := range incidents {
			if incident.SessionHash != identity.SessionHash {
				t.Fatalf("WS incident session_hash = %q, lock identity %q", incident.SessionHash, identity.SessionHash)
			}
		}
		rows := promptSessionLockRows(t, p.handler, p.db)
		if len(rows) != 1 || rows[0].SessionHash != identity.SessionHash || rows[0].LockKey != identity.LockKey {
			t.Fatalf("WS lock rows = %+v, want session_hash %q key %q", rows, identity.SessionHash, identity.LockKey)
		}
		p.allow.Store(true)
		event := p.turn(t, p.dial(t, nil), promptSessionLockFrame(t, "synthetic ws hash prompt", promptSessionLockA))
		if gjson.GetBytes(event, "error.code").String() != promptConversationLockedReasonCode {
			t.Fatalf("WS check did not find the lock: %s", event)
		}
	})
}

// ---- 用例 7：判锁路径不组装检查输入 ----

// promptLegacyContentLocks plants the content-keyed rows the previous release
// wrote for this request: the sessionless replay lock (API key + client IP +
// content) and the first-hit cooldown of the 12-06 incident (API key +
// content), both under their original keys.
func promptLegacyContentLocks(t *testing.T, handler *Handler, apiKeyID int64, prompt string) {
	t.Helper()
	runtime := handler.promptConversationLocks()
	policy := handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy()
	fingerprint := promptfilter.PromptEvidenceFingerprint(prompt)
	probe, _ := promptSessionLockRequest(handler, "/v1/responses", nil, apiKeyID, promptRequestBody(t, prompt))
	clientIPHash := handler.capturePromptFilterAuditContext(probe).ClientIPHash
	if clientIPHash == "" {
		t.Fatal("precondition: no client IP hash")
	}
	subject := fmt.Sprintf("apikey:%d:ip:%s", apiKeyID, clientIPHash)
	replay := database.PromptConversationLockInput{
		LockKey:      promptfilter.StableEvidenceFingerprint("prompt-fingerprint-replay-lock", subject+"\x00"+fingerprint),
		IdentityKind: database.PromptConversationLockIdentityFingerprintReplay, Platform: promptFingerprintReplayPlatform,
		NewAPIUserID: subject, SessionFingerprint: fingerprint[:32], SessionHash: fingerprint,
		DecisionID: "legacy-replay", ReasonCode: promptFingerprintReplayReasonCode, LockedAt: time.Now().UTC(),
	}
	conversation := promptSessionLockIdentityFor(t, apiKeyID, promptSessionLockA)
	cooldownIdentity, ok := promptConversationFingerprintCooldownIdentity(conversation, fingerprint)
	if !ok {
		t.Fatal("precondition: no legacy cooldown identity")
	}
	cooldown := database.PromptConversationLockInput{
		LockKey: cooldownIdentity.LockKey, IdentityKind: cooldownIdentity.Kind, Platform: cooldownIdentity.Platform,
		NewAPIUserID: cooldownIdentity.NewAPIUserID, SessionFingerprint: cooldownIdentity.SessionFingerprint, SessionHash: cooldownIdentity.SessionHash,
		DecisionID: "legacy-cooldown", ReasonCode: promptFingerprintReplayReasonCode, LockedAt: time.Now().UTC(),
	}
	for _, input := range []database.PromptConversationLockInput{replay, cooldown} {
		if item := runtime.activate(t.Context(), handler.cache, input, policy); item == nil {
			t.Fatalf("precondition: legacy row %s was not activated", input.DecisionID)
		}
	}
	waitPromptConversationLockPersisted(t, handler)
	if !runtime.fingerprintGateOpen(t.Context(), handler.cache) {
		t.Fatal("precondition: the legacy rows did not open the fingerprint gate")
	}
}

func TestUnsignedLockPathNeverAssemblesInspectionInput(t *testing.T) {
	const prompt = "synthetic envelope counter prompt"
	for _, filterEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("filter_enabled=%t", filterEnabled), func(t *testing.T) {
			handler, _, _ := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) { cfg.Enabled = filterEnabled })
			body := promptRequestBody(t, prompt)
			// Another session is locked.
			for attempt := 0; attempt < 2; attempt++ {
				c, _ := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(promptSessionLockB), 999, body)
				promptSessionLockCYB(handler, c, "/v1/responses", body)
			}
			waitPromptConversationLockPersisted(t, handler)
			for _, legacy := range []bool{false, true} {
				if legacy {
					promptLegacyContentLocks(t, handler, 999, prompt)
				}
				for _, tc := range []struct {
					name    string
					headers map[string]string
					locked  bool
				}{
					{"session A", promptSessionHeader(promptSessionLockA), false},
					{"no session", nil, false},
					{"locked session B", promptSessionHeader(promptSessionLockB), true},
				} {
					label := fmt.Sprintf("legacy=%t %s", legacy, tc.name)
					c, _ := promptSessionLockRequest(handler, "/v1/responses", tc.headers, 999, body)
					cfg := handler.promptFilterConfigForRequest(c)
					_, locked := handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5")
					_, cooled := handler.activePromptFingerprintCooldown(c, cfg, body, "/v1/responses", "gpt-5.5")
					if locked != tc.locked || cooled {
						t.Fatalf("%s: locked=%t cooled=%t", label, locked, cooled)
					}
					if n := promptRequestEnvelopeBuildCount(c); n != 0 {
						t.Fatalf("%s: the lock path assembled %d inspection envelopes", label, n)
					}
					if filterEnabled {
						continue
					}
					// With local inspection off the whole pre-forwarding check
					// is the lock path.
					full, fullRecorder := promptSessionLockRequest(handler, "/v1/responses", tc.headers, 999, body)
					code := promptSessionLockInspect(handler, full, fullRecorder, "/v1/responses", body)
					if (code == promptConversationLockedReasonCode) != tc.locked {
						t.Fatalf("%s: inspection code = %q", label, code)
					}
					if n := promptRequestEnvelopeBuildCount(full); n != 0 {
						t.Fatalf("%s: inspection assembled %d envelopes", label, n)
					}
				}
			}
		})
	}
}

// ---- 用例 8：客户看到的文案 ----

func TestUnsignedSessionLockCustomerText(t *testing.T) {
	for label, text := range map[string]string{
		"upstreamCyberPolicyUserMessage":       upstreamCyberPolicyUserMessage,
		"upstreamCyberPolicyLockedUserMessage": upstreamCyberPolicyLockedUserMessage,
	} {
		assertPromptSessionLockCustomerText(t, label, text)
	}
	if upstreamCyberPolicyUserMessage != "此内容因可能存在网络安全风险被上游拒绝。请调整内容后重试。" ||
		upstreamCyberPolicyLockedUserMessage != "此内容因可能存在网络安全风险被上游拒绝，当前对话已暂停一段时间，请稍后重试或新建对话。" {
		t.Fatalf("upstream rejection texts = %q / %q", upstreamCyberPolicyUserMessage, upstreamCyberPolicyLockedUserMessage)
	}

	handler, _, _ := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 1
	})
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		body := promptRequestBody(t, "synthetic customer text prompt")
		if endpoint == "/v1/messages" {
			body = []byte(`{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"synthetic customer text prompt"}]}`)
		}
		session := promptSessionHeader("customer-text-session" + strings.ReplaceAll(endpoint, "/", "-"))
		c, _ := promptSessionLockRequest(handler, endpoint, session, 999, body)
		promptSessionLockCYB(handler, c, endpoint, body)
		locked, recorder := promptSessionLockRequest(handler, endpoint, session, 999, body)
		if code := promptSessionLockInspect(handler, locked, recorder, endpoint, body); code == "" {
			t.Fatalf("%s: the locked session was forwarded", endpoint)
		}
		if endpoint == "/v1/messages" {
			// The Anthropic envelope carries the same message and details.
			payload := recorder.Body.Bytes()
			if gjson.GetBytes(payload, "error.details.reason_code").String() != promptConversationLockedReasonCode || gjson.GetBytes(payload, "error.details.manual_unlock_path").Exists() {
				t.Fatalf("%s lock response = %s", endpoint, payload)
			}
			if message := gjson.GetBytes(payload, "error.message").String(); !strings.HasPrefix(message, "当前对话因多次触发上游安全策略已暂停") {
				t.Fatalf("%s lock message = %q", endpoint, message)
			}
			assertPromptSessionLockCustomerText(t, endpoint, string(payload))
			continue
		}
		assertPromptSessionLockedPayload(t, endpoint, recorder.Body.Bytes())
	}
}

// ---- 用例 9：[PromptLock] 日志 ----

var promptLockLogLinePattern = regexp.MustCompile(`^\[PromptLock\] event=(hit|locked|rejected|no_session)( session_hash=[0-9a-f]{24})? api_key_id=[0-9]+ endpoint="[^"]*" model="[^"]*"( count=[0-9]+ trigger_count=[0-9]+| ttl_seconds=[0-9]+| retry_after_seconds=[0-9]+ suppressed=[0-9]+)?$`)

func TestUnsignedSessionLockLogEvents(t *testing.T) {
	handler, _, _ := newPromptSessionLockHandler(t, nil)
	logs := capturePromptLockLogs(t)
	const prompt = "synthetic log content that must stay private"
	body := promptRequestBody(t, prompt)
	identity := promptSessionLockIdentityFor(t, 999, promptSessionLockA)
	runtime := handler.promptConversationLocks()
	request := func(headers map[string]string) (*gin.Context, *httptest.ResponseRecorder) {
		return promptSessionLockRequest(handler, "/v1/responses", headers, 999, body)
	}

	sessionless, _ := request(nil)
	promptSessionLockCYB(handler, sessionless, "/v1/responses", body)
	first, _ := request(promptSessionHeader(promptSessionLockA))
	promptSessionLockCYB(handler, first, "/v1/responses", body)
	second, _ := request(promptSessionHeader(promptSessionLockA))
	promptSessionLockCYB(handler, second, "/v1/responses", body)
	inspect := func() {
		t.Helper()
		c, recorder := request(promptSessionHeader(promptSessionLockA))
		if code := promptSessionLockInspect(handler, c, recorder, "/v1/responses", body); code != promptConversationLockedReasonCode {
			t.Fatalf("locked session code = %q", code)
		}
	}
	for index := 0; index < 4; index++ {
		inspect()
	}

	want := func(event string, count int, contains ...string) []string {
		t.Helper()
		lines := promptLockLogLines(logs, event)
		if len(lines) != count {
			t.Fatalf("%s lines = %d, want %d:\n%s", event, len(lines), count, strings.Join(promptLockLogLines(logs, ""), "\n"))
		}
		for _, line := range lines {
			for _, fragment := range contains {
				if !strings.Contains(line, fragment) {
					t.Fatalf("%s line lacks %q: %s", event, fragment, line)
				}
			}
		}
		return lines
	}
	sessionHash := "session_hash=" + identity.SessionHash
	common := []string{"api_key_id=999", `endpoint="/v1/responses"`, `model="gpt-5.5"`}
	noSession := want("no_session", 1, common...)
	if strings.Contains(noSession[0], "session_hash=") {
		t.Fatalf("no_session line carries a session hash: %s", noSession[0])
	}
	want("hit", 1, append([]string{sessionHash, "count=1 trigger_count=2"}, common...)...)
	want("locked", 1, append([]string{sessionHash, "ttl_seconds=1800"}, common...)...)
	// Four rejections inside one interval print one line.
	rejected := want("rejected", 1, append([]string{sessionHash, "suppressed=0"}, common...)...)
	if retry := regexp.MustCompile(`retry_after_seconds=([0-9]+)`).FindStringSubmatch(rejected[0]); retry == nil || retry[1] == "0" {
		t.Fatalf("rejected line has no remaining seconds: %s", rejected[0])
	}

	runtime.clockOffset.Add(int64(promptLockRejectedLogInterval + time.Second))
	inspect()
	lines := want("rejected", 2)
	if !strings.Contains(lines[1], "suppressed=3") {
		t.Fatalf("the next rejected line does not report the suppressed ones: %s", lines[1])
	}

	for _, line := range promptLockLogLines(logs, "") {
		if !promptLockLogLinePattern.MatchString(line) {
			t.Fatalf("unexpected [PromptLock] line shape: %q", line)
		}
		for _, private := range []string{prompt, "synthetic", promptSessionLockA, "198.51.100.9", "Bearer", "sk-"} {
			if strings.Contains(line, private) {
				t.Fatalf("[PromptLock] line leaks %q: %s", private, line)
			}
		}
	}
}

// Rejected lines are limited per conversation: another locked session still
// gets its own line inside the interval.
func TestUnsignedSessionLockRejectedLogIsPerSession(t *testing.T) {
	handler, _, _ := newPromptSessionLockHandler(t, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 1
	})
	logs := capturePromptLockLogs(t)
	body := promptRequestBody(t, "synthetic per-session log prompt")
	for _, session := range []string{promptSessionLockA, promptSessionLockB} {
		c, _ := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(session), 999, body)
		promptSessionLockCYB(handler, c, "/v1/responses", body)
	}
	for round := 0; round < 3; round++ {
		for _, session := range []string{promptSessionLockA, promptSessionLockB} {
			c, recorder := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(session), 999, body)
			if code := promptSessionLockInspect(handler, c, recorder, "/v1/responses", body); code != promptConversationLockedReasonCode {
				t.Fatalf("session %s code = %q", session, code)
			}
		}
	}
	lines := promptLockLogLines(logs, "rejected")
	if len(lines) != 2 {
		t.Fatalf("rejected lines = %d, want one per session:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, session := range []string{promptSessionLockA, promptSessionLockB} {
		hash := "session_hash=" + promptSessionLockIdentityFor(t, 999, session).SessionHash
		if !strings.Contains(strings.Join(lines, "\n"), hash) {
			t.Fatalf("no rejected line for %s", hash)
		}
	}
}

// ---- 用例 5 补充：其他入口经真实入口不采用号池派生值 ----

// promptLockUpstreamSession is the conversation value the relay sent upstream:
// the session inside the rewritten metadata.user_id on the native Claude
// transport, otherwise the prompt_cache_key.
func promptLockUpstreamSession(body []byte, nativeClaude bool) string {
	if nativeClaude {
		metadata := claudeMetadataIdentity(body)
		var session string
		if metadata != nil {
			_ = json.Unmarshal(metadata["session_id"], &session)
		}
		return session
	}
	return gjson.GetBytes(body, "prompt_cache_key").String()
}

// Each covered entry other than /v1/responses, driven through its real route:
// the client sends no identifier, the relay writes its own session value
// upstream (a prompt_cache_key, or the session in metadata.user_id on the
// native Claude transport), and two upstream rejections count nothing, lock
// nothing and each leave one no_session line; the next request is forwarded.
func TestUnsignedSessionLockOtherEntriesIgnoreRelayDerivedValues(t *testing.T) {
	cases := []struct {
		name         string
		path         string
		nativeClaude bool
		upstream     string // suffix of the upstream path the entry must reach
		body         string
	}{
		{"chat", "/v1/chat/completions", false, "/codex/responses", `{"model":"gpt-5.5","stream":true,"messages":[{"role":"user","content":"synthetic identical follow-up"}]}`},
		{"compact", "/v1/responses/compact", false, "/codex/responses/compact", `{"model":"gpt-5.5","input":[{"role":"user","content":"synthetic identical follow-up"}]}`},
		{"messages_native_claude", "/v1/messages", true, "/v1/messages", `{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[{"role":"user","content":"synthetic identical follow-up"}]}`},
		{"messages_via_codex", "/v1/messages", false, "/codex/responses", `{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[{"role":"user","content":"synthetic identical follow-up"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPromptLockPipelineWith(t, nil, tc.nativeClaude)
			logs := capturePromptLockLogs(t)
			for attempt := 1; attempt <= 2; attempt++ {
				status, response := p.postTo(t, tc.path, nil, tc.body)
				if status != http.StatusBadRequest || strings.Contains(response, promptConversationLockedReasonCode) {
					t.Fatalf("attempt %d was not answered by the upstream refusal: status=%d body=%s", attempt, status, response)
				}
			}
			bodies := p.upstreamBodies()
			if len(bodies) != 2 {
				t.Fatalf("upstream requests = %d, want 2", len(bodies))
			}
			p.mu.Lock()
			paths := append([]string(nil), p.paths...)
			p.mu.Unlock()
			for index, upstreamBody := range bodies {
				if !strings.HasSuffix(paths[index], tc.upstream) {
					t.Fatalf("upstream request %d went to %q, want the %s transport", index, paths[index], tc.upstream)
				}
				if promptLockUpstreamSession(upstreamBody, tc.nativeClaude) == "" {
					t.Fatalf("upstream request %d carried no relay-written session value; the fixture no longer covers the rewrite: %s", index, upstreamBody)
				}
			}
			if rows := promptSessionLockRows(t, p.handler, p.db); len(rows) != 0 {
				t.Fatalf("relay-derived identity created lock rows: %+v", rows)
			}
			if hits := promptSessionLockHitKeys(p.handler); hits != 0 {
				t.Fatalf("relay-derived identity was counted: %d conversations", hits)
			}
			if writes := p.shared.lockWrites(); len(writes) != 0 {
				t.Fatalf("relay-derived identity wrote shared locks: %v", writes)
			}
			if lines := promptLockLogLines(logs, "no_session"); len(lines) != 2 {
				t.Fatalf("no_session lines = %d, want 2:\n%s", len(lines), strings.Join(promptLockLogLines(logs, ""), "\n"))
			}
			p.allow.Store(true)
			if status, response := p.postTo(t, tc.path, nil, tc.body); status != http.StatusOK {
				t.Fatalf("the third request was not forwarded: status=%d body=%s", status, response)
			}
			if got := len(p.upstreamBodies()); got != 3 {
				t.Fatalf("upstream requests after the third = %d, want 3", got)
			}
		})
	}
}

// The client's own session in /v1/messages metadata.user_id (native Claude
// transport, which rewrites that session upstream) and in the
// /v1/chat/completions body prompt_cache_key (rewritten per upstream account)
// is the conversation: two rejections lock it under the client's value, not
// the value the relay sent upstream.
func TestUnsignedSessionLockOtherEntriesLockClientSession(t *testing.T) {
	const clientSession = "client-own-session-value-0001"
	cases := []struct {
		name         string
		path         string
		nativeClaude bool
		body         func(session string) string
	}{
		{"messages_native_claude", "/v1/messages", true, func(session string) string {
			raw, _ := json.Marshal(map[string]string{"device_id": "synthetic-client-device", "account_uuid": "synthetic-client-account", "session_id": session})
			quoted, _ := json.Marshal(string(raw))
			return `{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[{"role":"user","content":"synthetic follow-up"}],"metadata":{"user_id":` + string(quoted) + `}}`
		}},
		{"chat", "/v1/chat/completions", false, func(session string) string {
			return `{"model":"gpt-5.5","stream":true,"prompt_cache_key":"` + session + `","messages":[{"role":"user","content":"synthetic follow-up"}]}`
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPromptLockPipelineWith(t, nil, tc.nativeClaude)
			want := promptSessionLockIdentityFor(t, 1, clientSession)
			for attempt := 1; attempt <= 2; attempt++ {
				status, response := p.postTo(t, tc.path, nil, tc.body(clientSession))
				if status != http.StatusBadRequest || strings.Contains(response, promptConversationLockedReasonCode) {
					t.Fatalf("attempt %d was not answered by the upstream refusal: status=%d body=%s", attempt, status, response)
				}
			}
			bodies := p.upstreamBodies()
			if len(bodies) != 2 {
				t.Fatalf("upstream requests = %d, want 2", len(bodies))
			}
			upstreamSession := promptLockUpstreamSession(bodies[0], tc.nativeClaude)
			if upstreamSession == "" || upstreamSession == clientSession {
				t.Fatalf("upstream session value = %q; the relay no longer rewrites the client's %q, so this case cannot tell the two apart", upstreamSession, clientSession)
			}
			rows := promptSessionLockRows(t, p.handler, p.db)
			if len(rows) != 1 || rows[0].LockKey != want.LockKey || rows[0].SessionHash != want.SessionHash {
				t.Fatalf("locks = %+v, want the client's session (key %q)", rows, want.LockKey)
			}
			if relay := promptSessionLockIdentityFor(t, 1, upstreamSession); relay.LockKey == rows[0].LockKey {
				t.Fatal("the lock is keyed by the relay's upstream value")
			}

			p.allow.Store(true)
			status, response := p.postTo(t, tc.path, nil, tc.body(clientSession))
			if status != http.StatusBadRequest {
				t.Fatalf("locked session: status=%d body=%s", status, response)
			}
			code := gjson.Get(response, "error.code").String()
			if code == "" {
				code = gjson.Get(response, "error.details.reason_code").String()
			}
			if code != promptConversationLockedReasonCode {
				t.Fatalf("locked session code = %q body=%s", code, response)
			}
			assertPromptSessionLockCustomerText(t, tc.name+" lock response", response)
			if got := len(p.upstreamBodies()); got != 2 {
				t.Fatalf("the locked request reached the upstream (%d requests)", got)
			}
			if status, response := p.postTo(t, tc.path, nil, tc.body("client-other-session-0002")); status != http.StatusOK {
				t.Fatalf("another session after the lock: status=%d body=%s", status, response)
			}
		})
	}
}

// ---- 判锁热路径：会话标识只在请求体里 ----

// promptLockLargeBody builds a /v1/responses body of at least size bytes whose
// only conversation identifier is a top-level prompt_cache_key placed after a
// large input array, so a top-level scan has to skip all of it.
func promptLockLargeBody(size int, session string) []byte {
	item := `{"role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("synthetic module notes with ordinary words. ", 24) + `"}]}`
	var b bytes.Buffer
	b.Grow(size + len(item) + 128)
	b.WriteString(`{"model":"gpt-5.5","input":[`)
	for first := true; b.Len() < size; first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(`],"stream":true,"prompt_cache_key":"` + session + `"}`)
	return b.Bytes()
}

// The body branch of the session signal, per request: no session header, the
// identifier only in the body prompt_cache_key, and every iteration starts a
// fresh request-level state (as each request or WebSocket frame does), so the
// signal is resolved again each time. With the entry's field snapshot already
// built the lookup is a snapshot hit; without one it is a single top-level
// scan. Neither copies the request body.
func TestConversationLockHotPathLatencyBodySessionSignal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "body-latency.db"))
	handler := newPromptLockHandlerForDB(t, db, cache.NewMemory(1), promptSessionLockProductionConfig)
	const session = "latency-body-session-0001"
	identity := promptSessionLockIdentityFor(t, 999, session)
	locks := handler.promptConversationLocks()
	// The session is locked, so every iteration must resolve it from the body
	// to answer "locked".
	locks.activate(t.Context(), handler.cache, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind, Platform: identity.Platform,
		NewAPIUserID: identity.NewAPIUserID, SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		DecisionID: "body-latency", ReasonCode: newAPIUpstreamCyberPolicyReasonCode, LockedAt: time.Now().UTC(),
	}, handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy())
	waitPromptConversationLockPersisted(t, handler)
	// The first lock check schedules the background restore; let it finish
	// before measuring.
	probe, _ := promptSessionLockRequest(handler, "/v1/responses", promptSessionHeader(session), 999, []byte(`{"model":"gpt-5.5"}`))
	if _, locked := handler.activePromptConversationLock(probe, handler.promptFilterConfigForRequest(probe), nil, "/v1/responses", "gpt-5.5"); !locked {
		t.Fatal("precondition: the session is not locked")
	}
	waitPromptConversationLockRestored(t, locks)
	locks.nextRefresh.Store(math.MaxInt64) // keep the periodic background refresh out of the window

	// Bounds leave an order of magnitude over the measured cost (snapshot
	// hit well under 1 µs of signal work; one top-level scan about 0.1 ms at
	// 700 KB and 1.2 ms at 8 MB) so slow machines do not flake, while a full
	// parse or a body copy per request still fails them.
	cases := []struct {
		name       string
		size       int
		snapshot   bool
		iterations int
		maxP50     time.Duration
	}{
		{"700KB/snapshot", 700 << 10, true, 5000, 25 * time.Microsecond},
		{"700KB/scan", 700 << 10, false, 1000, 2 * time.Millisecond},
		{"8MB/snapshot", 8 << 20, true, 2000, 25 * time.Microsecond},
		{"8MB/scan", 8 << 20, false, 100, 20 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := promptLockLargeBody(tc.size, session)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Set(contextAPIKeyID, int64(999))
			setRawRequestBody(c, body)
			if tc.snapshot {
				// The entry installs the snapshot and has already looked up
				// its own top-level fields.
				installRequestBodyFields(c).Get(body, "model")
			} else if requestBodyFieldsFromGin(c) != nil {
				t.Fatal("precondition: a field snapshot is installed")
			}
			check := func() bool {
				// A new request (or frame): fresh request-level state, the
				// entry hands over the client body, then the lock checks.
				resetPromptRequestSecurityFrame(c)
				capturePromptConversationSessionBody(c, body, false)
				cfg := handler.promptFilterConfigForRequest(c)
				if _, locked := handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5"); locked {
					return true
				}
				_, cooled := handler.activePromptFingerprintCooldown(c, cfg, body, "/v1/responses", "gpt-5.5")
				return cooled
			}
			if !check() {
				t.Fatal("the body-only session was not resolved to its lock")
			}
			if n := promptRequestEnvelopeBuildCount(c); n != 0 {
				t.Fatalf("the lock path assembled %d inspection envelopes", n)
			}
			iterations := tc.iterations
			if promptLockRaceEnabled {
				iterations = max(iterations/20, 10)
			}
			samples := make([]time.Duration, iterations)
			var before, after goruntime.MemStats
			goruntime.GC()
			goruntime.ReadMemStats(&before)
			for index := 0; index < iterations; index++ {
				started := time.Now()
				locked := check()
				samples[index] = time.Since(started)
				if !locked {
					t.Fatalf("iteration %d did not find the body-only session's lock", index)
				}
			}
			goruntime.ReadMemStats(&after)
			bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / uint64(iterations)
			p50, p99 := promptLockPercentiles(samples)
			t.Logf("body=%dKB snapshot=%t iterations=%d p50=%s p99=%s alloc=%dB/op race=%t", len(body)>>10, tc.snapshot, iterations, p50, p99, bytesPerOp, promptLockRaceEnabled)
			// A copy of the body would allocate at least its size per request.
			if limit := uint64(64 << 10); bytesPerOp >= limit {
				t.Errorf("allocated %d B per request (body %d B), want under %d B: the body is being copied", bytesPerOp, len(body), limit)
			}
			if !promptLockRaceEnabled && p50 > tc.maxP50 {
				t.Errorf("p50=%s exceeds %s", p50, tc.maxP50)
			}
		})
	}
}
