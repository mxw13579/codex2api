package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// developer_prompt 的链路测试：真实 gin handler -> ExecuteRequest -> httptest 模拟上游
// （HTTP 走 Resin 指向本地；WS 出站在这里用捕获请求体的假执行器，真实 wsrelay 执行器
// 的 WS 出站见 proxy/wsrelay 的 developer_prompt 测试）。数据全部是自己构造的。

const devPromptChainRules = `{"developer_prompt":[{"models":["gpt-5.5"],"params":{"text":"You are Codex, a test prompt for developer_prompt.\nKeep <b>markup</b> & \"quotes\" as is."}}]}`

const devPromptChainUA = "third-party-chat/2.1"

type devPromptChain struct {
	server    *httptest.Server
	handler   *Handler
	store     *auth.Store
	mu        sync.Mutex
	http      [][]byte
	ws        [][]byte
	httpPaths []string
	seq       atomic.Int32
	// failHTTP 让前 n 次 HTTP 上游请求返回 500（验证重试）。
	failHTTP atomic.Int32
}

func devPromptChainCompleted(id string) string {
	return `{"type":"response.completed","response":{"id":"` + id + `","object":"response","status":"completed","model":"gpt-5.5","output":[{"type":"message","id":"msg_` + id + `","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok","annotations":[]}]},{"type":"function_call","id":"fc_` + id + `","call_id":"call_` + id + `","name":"lookup","arguments":"{}","status":"completed"}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}`
}

func devPromptChainSSE(id string) string {
	return "data: " + `{"type":"response.created","response":{"id":"` + id + `","object":"response","status":"in_progress","model":"gpt-5.5","output":[]}}` + "\n\n" +
		"data: " + devPromptChainCompleted(id) + "\n\n"
}

func newDevPromptChain(t *testing.T, rules string, dbid int64, retries int, withWS bool) *devPromptChain {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	oldRuntime, oldResin, oldWS, oldRules := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc, CurrentPayloadRules()
	t.Cleanup(func() {
		ApplyRuntimeSettings(oldRuntime)
		resinCfg.Store(oldResin)
		WebsocketExecuteFunc = oldWS
		currentPayloadRuleSet.Store(oldRules)
	})
	runtime := oldRuntime
	runtime.CodexForceWebsocket = false
	runtime.CodexWSSilentRetry = false
	runtime.CodexWSSilentRetries = 0
	runtime.CompactViaResponses = true
	runtime.CodexContinueThinking = false
	runtime.OverflowAutoCompact = false
	ApplyRuntimeSettings(runtime)
	if err := SetPayloadRulesJSON(rules); err != nil {
		t.Fatal(err)
	}

	chain := &devPromptChain{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		chain.mu.Lock()
		chain.http = append(chain.http, body)
		chain.httpPaths = append(chain.httpPaths, r.URL.Path)
		chain.mu.Unlock()
		if chain.failHTTP.Load() > 0 {
			chain.failHTTP.Add(-1)
			http.Error(w, `{"error":{"type":"server_error","message":"synthetic upstream failure"}}`, http.StatusInternalServerError)
			return
		}
		id := fmt.Sprintf("resp_dp_http_%d", chain.seq.Add(1))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, devPromptChainSSE(id))
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "developer-prompt-chain"})

	WebsocketExecuteFunc = nil
	if withWS {
		WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, body []byte, _, _, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
			chain.mu.Lock()
			chain.ws = append(chain.ws, append([]byte(nil), body...))
			chain.mu.Unlock()
			id := fmt.Sprintf("resp_dp_ws_%d", chain.seq.Add(1))
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(devPromptChainSSE(id))),
			}, nil
		}
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: retries, MaxRateLimitRetries: 0})
	store.SetRetryIntervalMS(0)
	store.SetMaxRetries(retries)
	store.AddAccount(&auth.Account{DBID: dbid, AccountID: fmt.Sprintf("acct-dp-%d", dbid), AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})
	t.Cleanup(store.Stop)
	h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	router.POST("/v1/responses", h.Responses)
	router.GET("/v1/responses", h.ResponsesWebSocket)
	router.POST("/v1/responses/compact", h.ResponsesCompact)
	router.POST("/v1/chat/completions", h.ChatCompletions)
	router.POST("/v1/messages", h.Messages)
	chain.server = httptest.NewServer(router)
	t.Cleanup(chain.server.Close)
	chain.handler, chain.store = h, store
	return chain
}

func (c *devPromptChain) post(t *testing.T, path, body string, headers http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		req.Header[name] = values
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", devPromptChainUA)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (c *devPromptChain) takeHTTP(t *testing.T, want int) [][]byte {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.http) != want {
		t.Fatalf("HTTP upstream requests = %d, want %d (paths %v)", len(c.http), want, c.httpPaths)
	}
	out := c.http
	c.http, c.httpPaths = nil, nil
	return out
}

func (c *devPromptChain) takeWS(t *testing.T, want int) [][]byte {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.ws) != want {
		t.Fatalf("WS upstream requests = %d, want %d", len(c.ws), want)
	}
	out := c.ws
	c.ws = nil
	return out
}

// devPromptPositions 返回出站 input 里注入项（逐字节相同）出现的下标。
func devPromptPositions(body []byte) []int {
	var positions []int
	for i, item := range gjson.GetBytes(body, "input").Array() {
		if item.Raw == devPromptItem {
			positions = append(positions, i)
		}
	}
	return positions
}

func requireDevPromptAtFront(t *testing.T, label string, body []byte) {
	t.Helper()
	if got := devPromptPositions(body); len(got) != 1 || got[0] != 0 {
		t.Fatalf("%s: injected item positions = %v, want exactly [0]; body %.600s", label, got, body)
	}
}

func requireNoDevPrompt(t *testing.T, label string, body []byte) {
	t.Helper()
	if strings.Contains(string(body), devPromptMarker) {
		t.Fatalf("%s: prompt must not be present: %.600s", label, body)
	}
}

func TestDeveloperPromptChainHTTPResponses(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9201, 0, false)
	body := `{"model":"gpt-5.5","stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}]}`
	if status, resp := chain.post(t, "/v1/responses", body, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	out := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "http", out)
	if gjson.GetBytes(out, "input.1.content.0.text").String() != "hello" {
		t.Fatalf("user message must follow the injected item: %.600s", out)
	}

	// 官方 Codex UA：不加。
	if status, resp := chain.post(t, "/v1/responses", body, http.Header{"User-Agent": {"codex_cli_rs/0.174.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"}, "Originator": {"codex_cli_rs"}}); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	requireNoDevPrompt(t, "codex ua", chain.takeHTTP(t, 1)[0])

	// 模型不匹配：不加。
	other := strings.Replace(body, "gpt-5.5", "gpt-5.6-sol", 1)
	if status, resp := chain.post(t, "/v1/responses", other, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	requireNoDevPrompt(t, "model mismatch", chain.takeHTTP(t, 1)[0])

	// 响应缓存里不含这条提示词（第一轮的响应缓存了用户消息，但没有注入项）。
	cached := getResponseCache(responseCacheOwner(0), "resp_dp_http_1")
	if len(cached) == 0 {
		t.Fatal("fixture did not write the first response to the response cache")
	}
	if !strings.Contains(string(cached[0]), "hello") {
		t.Fatalf("first cached item should be the client's user message: %s", cached[0])
	}
	respCache.mu.RLock()
	defer respCache.mu.RUnlock()
	for key, entry := range respCache.store {
		for _, item := range entry.items {
			if strings.Contains(string(item), devPromptMarker) {
				t.Fatalf("response cache entry %s contains the injected prompt: %s", key, item)
			}
		}
	}
}

func TestDeveloperPromptChainWSOutbound(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9202, 0, true)
	runtime := CurrentRuntimeSettings()
	runtime.CodexForceWebsocket = true
	ApplyRuntimeSettings(runtime)
	body := `{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":"hello"}]}`
	if status, resp := chain.post(t, "/v1/responses", body, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	requireDevPromptAtFront(t, "ws", chain.takeWS(t, 1)[0])
	chain.takeHTTP(t, 0)
}

func TestDeveloperPromptChainChatAndMessagesSystemFollows(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9203, 0, false)
	chat := `{"model":"gpt-5.5","stream":true,"messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hello"}]}`
	if status, resp := chain.post(t, "/v1/chat/completions", chat, nil); status != http.StatusOK {
		t.Fatalf("chat status %d: %.300s", status, resp)
	}
	out := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "chat", out)
	if role := gjson.GetBytes(out, "input.1.role").String(); role != "developer" && role != "system" {
		t.Fatalf("chat system prompt must be at index 1: %.800s", out)
	}
	if !strings.Contains(gjson.GetBytes(out, "input.1").Raw, "Be brief.") {
		t.Fatalf("chat system prompt must be at index 1: %.800s", out)
	}

	messages := `{"model":"claude-sonnet-4-6","max_tokens":64,"stream":true,"system":"Be brief.","messages":[{"role":"user","content":"hello"}]}`
	if status, resp := chain.post(t, "/v1/messages", messages, nil); status != http.StatusOK {
		t.Fatalf("messages status %d: %.300s", status, resp)
	}
	out = chain.takeHTTP(t, 1)[0]
	if gjson.GetBytes(out, "model").String() != "gpt-5.5" {
		t.Fatalf("messages fixture must route to gpt-5.5 to exercise the rule: %s", gjson.GetBytes(out, "model").String())
	}
	requireDevPromptAtFront(t, "messages", out)
	if role := gjson.GetBytes(out, "input.1.role").String(); (role != "developer" && role != "system") || !strings.Contains(gjson.GetBytes(out, "input.1").Raw, "Be brief.") {
		t.Fatalf("messages system prompt must be at index 1: %.800s", out)
	}
}

func TestDeveloperPromptChainCompactionViaResponses(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9204, 0, false)
	// 客户端自带 body-signal 触发项的 /v1/responses 压缩请求。
	body := `{"model":"gpt-5.5","stream":true,"store":false,"input":[{"role":"user","content":"hello"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]},{"type":"compaction_trigger"}]}`
	if status, resp := chain.post(t, "/v1/responses", body, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	out := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "body-signal compaction", out)
	items := gjson.GetBytes(out, "input").Array()
	if last := items[len(items)-1]; last.Get("type").String() != "compaction_trigger" {
		t.Fatalf("compaction_trigger must stay last: %.800s", out)
	}

	// 旧 /v1/responses/compact 端点改写成 /responses 压缩：同样加，触发项在最后。
	compact := `{"model":"gpt-5.5","input":[{"role":"user","content":"hello"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}]}`
	chain.post(t, "/v1/responses/compact", compact, nil)
	chain.mu.Lock()
	paths := append([]string(nil), chain.httpPaths...)
	chain.mu.Unlock()
	bodies := chain.takeHTTP(t, len(paths))
	found := false
	for i, path := range paths {
		if !strings.HasSuffix(path, "/responses") {
			// 旧专用端点不套规则，保持现状。
			requireNoDevPrompt(t, "legacy compact endpoint", bodies[i])
			continue
		}
		found = true
		requireDevPromptAtFront(t, "compact via responses", bodies[i])
		items := gjson.GetBytes(bodies[i], "input").Array()
		if last := items[len(items)-1]; last.Get("type").String() != "compaction_trigger" {
			t.Fatalf("compaction_trigger must stay last: %.800s", bodies[i])
		}
	}
	if !found {
		t.Fatalf("compact request did not reach /responses: paths %v", paths)
	}
}

func TestDeveloperPromptChainHTTPContinuation(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9205, 0, false)
	tools := `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}]`
	first := `{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":"first turn"}],` + tools + `}`
	if status, resp := chain.post(t, "/v1/responses", first, nil); status != http.StatusOK {
		t.Fatalf("turn 1 status %d: %.300s", status, resp)
	}
	turn1 := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "turn 1", turn1)
	second := `{"model":"gpt-5.5","stream":true,"previous_response_id":"resp_dp_http_1","input":[{"type":"function_call_output","call_id":"call_resp_dp_http_1","output":"42"}],` + tools + `}`
	if status, resp := chain.post(t, "/v1/responses", second, nil); status != http.StatusOK {
		t.Fatalf("turn 2 status %d: %.300s", status, resp)
	}
	turn2 := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "turn 2", turn2)
	if gjson.GetBytes(turn2, "previous_response_id").Exists() {
		t.Fatalf("HTTP continuation must be expanded locally: %.600s", turn2)
	}
	// 前缀与第一轮一致：第一轮的整段 input 是第二轮 input 的开头。
	in1, in2 := gjson.GetBytes(turn1, "input").Array(), gjson.GetBytes(turn2, "input").Array()
	if len(in2) <= len(in1) {
		t.Fatalf("turn 2 input must extend turn 1: %d vs %d", len(in2), len(in1))
	}
	for i := range in1 {
		if in1[i].Raw != in2[i].Raw {
			t.Fatalf("turn 2 prefix differs at %d:\n%s\n%s", i, in1[i].Raw, in2[i].Raw)
		}
	}
}

func TestDeveloperPromptChainRetryInjectsOnce(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9206, 1, false)
	// 失败的号会被排除，重试换到第二个号。
	chain.store.AddAccount(&auth.Account{DBID: 9216, AccountID: "acct-dp-9216", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})
	chain.failHTTP.Store(1)
	body := `{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":"hello"}]}`
	if status, resp := chain.post(t, "/v1/responses", body, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	bodies := chain.takeHTTP(t, 2)
	for i, out := range bodies {
		requireDevPromptAtFront(t, fmt.Sprintf("attempt %d", i+1), out)
	}
	if gjson.GetBytes(bodies[0], "input").Raw != gjson.GetBytes(bodies[1], "input").Raw {
		t.Fatalf("retry input changed:\n%.400s\n%.400s", bodies[0], bodies[1])
	}
}

func TestDeveloperPromptChainSessionIdentityUnchanged(t *testing.T) {
	body := `{"model":"gpt-5.5","stream":true,"prompt_cache_key":"client-cache-dp","input":[{"role":"user","content":"hello"}]}`
	headers := http.Header{"Session_id": {"0192f0a0-0000-7000-8000-00000000d00d"}}
	if a, b := ResolveSessionID(headers, []byte(body)), ResolveSessionID(headers, []byte(body)); a == "" || a != b {
		t.Fatalf("ResolveSessionID unstable: %q %q", a, b)
	}
	identity := func(rules string, dbid int64) (string, string, string) {
		chain := newDevPromptChain(t, rules, dbid, 0, false)
		if status, resp := chain.post(t, "/v1/responses", body, headers); status != http.StatusOK {
			t.Fatalf("status %d: %.300s", status, resp)
		}
		out := chain.takeHTTP(t, 1)[0]
		return ResolveSessionID(headers, []byte(body)), gjson.GetBytes(out, "prompt_cache_key").String(), fmt.Sprint(len(devPromptPositions(out)))
	}
	sidWithout, keyWithout, injectedWithout := identity("", 9207)
	sidWith, keyWith, injectedWith := identity(devPromptChainRules, 9207)
	if injectedWithout != "0" || injectedWith != "1" {
		t.Fatalf("fixture did not exercise the rule: without=%s with=%s", injectedWithout, injectedWith)
	}
	if sidWithout != sidWith || keyWithout != keyWith || keyWith == "" {
		t.Fatalf("session identity changed with the rule: %q/%q vs %q/%q", sidWithout, keyWithout, sidWith, keyWith)
	}
}

func TestDeveloperPromptChainInternalAndProbeSkips(t *testing.T) {
	rules := `{"default":[{"models":["*"],"params":{"instructions":"default prompt"}}],` + devPromptChainRules[1:]
	chain := newDevPromptChain(t, rules, 9208, 0, false)
	// JSON 模式不会自动挂生图工具和桥接 instructions，default 能否写 instructions 才看得出来。
	body := []byte(`{"model":"gpt-5.5","stream":true,"text":{"format":{"type":"json_object"}},"input":[{"role":"user","content":"hello"}]}`)

	// 号池内部请求（经 executeInternalResponseWithAttribution）：不加，default 照常写。
	status, _ := chain.handler.ExecuteInternalResponse(context.Background(), body)
	if status != http.StatusOK {
		t.Fatalf("internal status %d", status)
	}
	out := chain.takeHTTP(t, 1)[0]
	requireNoDevPrompt(t, "internal", out)
	if gjson.GetBytes(out, "instructions").String() != "default prompt" {
		t.Fatalf("internal request must keep default instructions: %.400s", out)
	}

	account := &auth.Account{DBID: 9209, AccountID: "acct-dp-9209", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady}
	execute := func(ctx context.Context, payload []byte, headers http.Header) []byte {
		t.Helper()
		resp, err := ExecuteRequest(ctx, account, payload, "", "", "", nil, headers, false)
		if err != nil {
			t.Fatalf("ExecuteRequest: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return chain.takeHTTP(t, 1)[0]
	}
	// 对照：带下游头的普通请求会加，且 default 不写 instructions（实际出站补的是空串）。
	out = execute(context.Background(), body, http.Header{"User-Agent": {devPromptChainUA}})
	requireDevPromptAtFront(t, "direct", out)
	if gjson.GetBytes(out, "instructions").String() != "" {
		t.Fatalf("owned request must not get default instructions: %.400s", out)
	}
	// 管理端探测/测试连接：headers 传 nil，不加，default 照常写。
	out = execute(context.Background(), body, nil)
	requireNoDevPrompt(t, "nil headers", out)
	if gjson.GetBytes(out, "instructions").String() != "default prompt" {
		t.Fatalf("nil-header caller must keep default instructions: %.400s", out)
	}
	// 模型探测请求跳过整个规则引擎。
	out = execute(WithCodexDetectorRequest(context.Background()), body, http.Header{"User-Agent": {devPromptChainUA}})
	requireNoDevPrompt(t, "detector", out)
	// 显式生图请求跳过整个规则引擎。
	image, _ := sjson.SetRawBytes(body, "tools", []byte(`[{"type":"image_generation"}]`))
	image, _ = sjson.SetRawBytes(image, "tool_choice", []byte(`{"type":"image_generation"}`))
	if !responsesBodyRequestsImageGeneration(image) {
		t.Fatal("fixture is not an explicit image generation request")
	}
	out = execute(context.Background(), image, http.Header{"User-Agent": {devPromptChainUA}})
	requireNoDevPrompt(t, "image generation", out)

	// 同一份调用方 body 连调两次：出站相同、只有一条，调用方字节不变。
	snapshot := string(body)
	a := execute(context.Background(), body, http.Header{"User-Agent": {devPromptChainUA}})
	b := execute(context.Background(), body, http.Header{"User-Agent": {devPromptChainUA}})
	if string(body) != snapshot {
		t.Fatal("ExecuteRequest modified the caller's body")
	}
	requireDevPromptAtFront(t, "repeat a", a)
	requireDevPromptAtFront(t, "repeat b", b)
	if gjson.GetBytes(a, "input").Raw != gjson.GetBytes(b, "input").Raw {
		t.Fatal("repeated calls produced different input bytes")
	}
}

func TestDeveloperPromptChainAccountTimezoneKeepsItem(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9210, 0, false)
	account := &auth.Account{DBID: 9211, AccountID: "acct-dp-9211", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady, Timezone: "Asia/Shanghai"}
	body := []byte(`{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":[{"type":"input_text","text":"<environment_context>\n  <current_date>2026-12-07</current_date>\n  <timezone>America/New_York</timezone>\n</environment_context>"}]}]}`)
	resp, err := ExecuteRequest(context.Background(), account, body, "", "", "", nil, http.Header{"User-Agent": {devPromptChainUA}}, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	out := chain.takeHTTP(t, 1)[0]
	requireDevPromptAtFront(t, "timezone account", out)
	if !strings.Contains(gjson.GetBytes(out, "input.1.content.0.text").String(), "<timezone>Asia/Shanghai</timezone>") {
		t.Fatalf("fixture did not exercise the timezone rewrite: %.600s", out)
	}
}

func TestDeveloperPromptChainWSIngress(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9212, 0, true)
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(chain.server.URL, "http")+"/v1/responses", http.Header{"User-Agent": {devPromptChainUA}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	send := func(frame string) string {
		t.Helper()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			_, event, err := conn.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			switch gjson.GetBytes(event, "type").String() {
			case "response.completed":
				return gjson.GetBytes(event, "response.id").String()
			case "error":
				t.Fatalf("ws error: %s", event)
			}
		}
	}
	// 首轮：WS 出站加。
	id1 := send(`{"type":"response.create","model":"gpt-5.5","input":[{"role":"user","content":"first"}]}`)
	turn1 := chain.takeWS(t, 1)[0]
	requireDevPromptAtFront(t, "ws turn 1", turn1)
	// 带 previous_response_id 的轮：不加。
	id2 := send(`{"type":"response.create","model":"gpt-5.5","previous_response_id":"` + id1 + `","input":[{"role":"user","content":"second"}]}`)
	turn2 := chain.takeWS(t, 1)[0]
	if gjson.GetBytes(turn2, "previous_response_id").String() != id1 {
		t.Fatalf("turn 2 must keep previous_response_id: %.400s", turn2)
	}
	requireNoDevPrompt(t, "ws turn 2", turn2)
	// 加速档强制走 HTTP 上游，续接降级为本地展开历史：加一次，前缀与首轮一致。
	send(`{"type":"response.create","model":"gpt-5.5","service_tier":"priority","previous_response_id":"` + id2 + `","input":[{"role":"user","content":"third"}]}`)
	turn3 := chain.takeHTTP(t, 1)[0]
	chain.takeWS(t, 0)
	requireDevPromptAtFront(t, "ws degraded turn 3", turn3)
	if gjson.GetBytes(turn3, "previous_response_id").Exists() {
		t.Fatalf("degraded turn must be expanded: %.400s", turn3)
	}
	in1, in3 := gjson.GetBytes(turn1, "input").Array(), gjson.GetBytes(turn3, "input").Array()
	for i := range in1 {
		if i >= len(in3) || in1[i].Raw != in3[i].Raw {
			t.Fatalf("degraded turn prefix differs from turn 1 at %d", i)
		}
	}
}

func TestDeveloperPromptChainHandlesUnusualBodies(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9213, 0, false)
	// 调用方把出站 body 回灌进来（input 开头已有我们加的那条）：不加第二条。
	echoed := `{"model":"gpt-5.5","stream":true,"input":[` + devPromptItem + `,{"role":"user","content":"hello"}]}`
	if status, resp := chain.post(t, "/v1/responses", echoed, nil); status != http.StatusOK {
		t.Fatalf("status %d: %.300s", status, resp)
	}
	out := chain.takeHTTP(t, 1)[0]
	if got := devPromptCount(t, out); got != 1 || !strings.HasPrefix(gjson.GetBytes(out, "input.0.content.0.text").String(), devPromptMarker) {
		t.Fatalf("echoed body must keep exactly one item at index 0: %d %.400s", got, out)
	}
}

func TestDeveloperPromptSafePreflightStillWorks(t *testing.T) {
	// safe preflight 的白名单认得注入项的形态（message / developer / input_text）：
	// 命中规则的请求仍走 safe preflight，重试的两次出站逐字节相同、各只有一条。
	h := spAcceptanceNewHarness(t, 1, nil, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			spAcceptanceFlush(w, spAcceptanceCreated("resp_synthetic_A")+spAcceptanceFrame(spAcceptanceFailed))
			return
		}
		spAcceptanceFlush(w, spAcceptanceCreated("resp_synthetic_B")+spAcceptanceCompleted("resp_synthetic_B"))
	})
	if err := SetPayloadRulesJSON(devPromptChainRules); err != nil {
		t.Fatal(err)
	}
	resp, reader, _ := h.request(t)
	wire := spAcceptanceReadRest(t, reader)
	h.wait(t)
	h.provePath(t, 2)
	h.assertStableIdentity(t)
	spAcceptanceTerminal(t, wire, "response.completed", "resp_synthetic_B")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, request := range h.wire {
		if !safePreflightRequestBody(request.body) {
			t.Fatalf("attempt %d: outbound body is not safe-preflight eligible", i+1)
		}
		requireDevPromptAtFront(t, fmt.Sprintf("safe preflight attempt %d", i+1), request.body)
	}
}
