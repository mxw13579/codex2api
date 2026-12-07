package proxy

import (
	"context"
	"errors"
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
)

// reasoning.effort=none 本地拦截的链路测试：真实 gin 路由 -> ExecuteRequest -> 假上游
// （HTTP 走 Resin 指向本地；WS 出站用假执行器）。假上游只对 gpt-6.2-astra 带 none
// 的请求按线上报文拒绝，其他请求正常返回。数据全部是自己构造的。

const effortNoneUpstreamErrorJSON = `{"error":{"message":"` + effortNoneAstraMessage + `","type":"invalid_request_error","param":"reasoning.effort","code":"unsupported_value"}}`

type effortNoneChain struct {
	server    *httptest.Server
	handler   *Handler
	httpCalls atomic.Int32
	wsCalls   atomic.Int32
	seq       atomic.Int32
	// streamReject 为 true 时上游先回 200 和额度帧，再在流内发拒绝的 error 帧；
	// 否则直接回 HTTP 400。
	streamReject bool
	mu           sync.Mutex
	// efforts 按到达顺序记下上游实际收到的 reasoning.effort。
	efforts []string
}

func (chain *effortNoneChain) lastUpstreamEffort(t *testing.T) string {
	t.Helper()
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.efforts) == 0 {
		t.Fatal("upstream received no request")
	}
	return chain.efforts[len(chain.efforts)-1]
}

func effortNoneUpstreamRejects(body []byte) bool {
	return strings.EqualFold(gjson.GetBytes(body, "model").String(), "gpt-6.2-astra") &&
		gjson.GetBytes(body, "reasoning.effort").String() == "none"
}

func effortNoneSuccessSSE(id, model string) string {
	return "data: " + `{"type":"response.created","response":{"id":"` + id + `","object":"response","status":"in_progress","model":"` + model + `","output":[]}}` + "\n\n" +
		"data: " + `{"type":"response.output_text.delta","delta":"ok"}` + "\n\n" +
		"data: " + `{"type":"response.completed","response":{"id":"` + id + `","object":"response","status":"completed","model":"` + model + `","output":[{"type":"message","id":"msg_` + id + `","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok","annotations":[]}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}` + "\n\n"
}

func effortNoneStreamRejectSSE() string {
	return "data: " + `{"type":"codex.rate_limits","plan_type":"pro","rate_limits":{"primary":{"used_percent":10,"window_minutes":300}}}` + "\n\n" +
		"data: " + `{"type":"error","status":400,"error":{"type":"invalid_request_error","code":"unsupported_value","message":"` + effortNoneAstraMessage + `","param":"reasoning.effort"}}` + "\n\n"
}

// reply 是假上游对一次请求的应答。
func (chain *effortNoneChain) reply(body []byte) (int, string, string) {
	chain.mu.Lock()
	chain.efforts = append(chain.efforts, gjson.GetBytes(body, "reasoning.effort").String())
	chain.mu.Unlock()
	if effortNoneUpstreamRejects(body) {
		if chain.streamReject {
			return http.StatusOK, "text/event-stream", effortNoneStreamRejectSSE()
		}
		return http.StatusBadRequest, "application/json", effortNoneUpstreamErrorJSON
	}
	id := fmt.Sprintf("resp_effnone_%p_%d", chain, chain.seq.Add(1))
	return http.StatusOK, "text/event-stream", effortNoneSuccessSSE(id, gjson.GetBytes(body, "model").String())
}

func newEffortNoneChain(t *testing.T, streamReject bool) *effortNoneChain {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	oldRuntime, oldResin, oldWS := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc
	t.Cleanup(func() {
		ApplyRuntimeSettings(oldRuntime)
		resinCfg.Store(oldResin)
		WebsocketExecuteFunc = oldWS
	})
	runtime := oldRuntime
	runtime.CodexForceWebsocket = false
	runtime.CodexWSSilentRetry = false
	runtime.CodexWSSilentRetries = 0
	runtime.CodexWSHideErrors = false
	runtime.CodexContinueThinking = false
	runtime.OverflowAutoCompact = false
	// 流内拒绝按线上配置开启前置元数据透传：额度帧先下发、200 先提交，拒绝随后才到。
	runtime.CodexPreflightSSEPassthrough = streamReject
	ApplyRuntimeSettings(runtime)
	useEffortNonePayloadRules(t, ``)

	chain := &effortNoneChain{streamReject: streamReject}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain.httpCalls.Add(1)
		status, contentType, payload := chain.reply(readUpstreamRequestBody(r))
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "effort-none-chain"})
	WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, body []byte, _, _, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		chain.wsCalls.Add(1)
		status, contentType, payload := chain.reply(body)
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {contentType}},
			Body:       io.NopCloser(strings.NewReader(payload)),
		}, nil
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0, MaxRateLimitRetries: 0})
	store.SetRetryIntervalMS(0)
	store.SetMaxRetries(0)
	store.AddAccount(&auth.Account{DBID: 9301, AccountID: "acct-effort-none", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})
	t.Cleanup(store.Stop)
	h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	router.POST("/v1/responses", h.Responses)
	router.GET("/v1/responses", h.ResponsesWebSocket)
	router.POST("/v1/chat/completions", h.ChatCompletions)
	router.POST("/v1/messages", h.Messages)
	chain.server = httptest.NewServer(router)
	t.Cleanup(chain.server.Close)
	chain.handler = h
	return chain
}

type effortNoneReply struct {
	status      int
	contentType string
	body        string
}

func (chain *effortNoneChain) post(t *testing.T, path, body string) effortNoneReply {
	t.Helper()
	return chain.postWithHeaders(t, path, body, nil)
}

func (chain *effortNoneChain) postWithHeaders(t *testing.T, path, body string, headers http.Header) effortNoneReply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, chain.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		req.Header[name] = values
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "effort-none-test/1.0")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return effortNoneReply{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), body: string(raw)}
}

func (chain *effortNoneChain) requireHTTPCalls(t *testing.T, step string, want int32) {
	t.Helper()
	if got := chain.httpCalls.Load(); got != want {
		t.Fatalf("%s: upstream calls = %d, want %d", step, got, want)
	}
}

func (chain *effortNoneChain) requireRemembered(t *testing.T) {
	t.Helper()
	if message, ok := chain.handler.unsupportedNoneEfforts.lookup("gpt-6.2-astra"); !ok || message != effortNoneAstraMessage {
		t.Fatalf("upstream rejection not remembered: (%q, %v)", message, ok)
	}
}

// requireLocalRejection 断言本地拒绝是真正的 HTTP 400 JSON（流式也一样），不是 200 的流。
func requireLocalRejection(t *testing.T, reply effortNoneReply, messagePath, wantMessage string) {
	t.Helper()
	if reply.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", reply.status, reply.body)
	}
	if !strings.HasPrefix(reply.contentType, "application/json") {
		t.Fatalf("content-type = %q, want JSON; body=%s", reply.contentType, reply.body)
	}
	if got := gjson.Get(reply.body, messagePath).String(); got != wantMessage {
		t.Fatalf("%s = %q, want %q", messagePath, got, wantMessage)
	}
}

func TestResponsesRejectsRememberedNoneEffortLocally(t *testing.T) {
	for _, streamReject := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("streamReject=%t/stream=%t", streamReject, stream), func(t *testing.T) {
				chain := newEffortNoneChain(t, streamReject)
				request := func(model, effort string) string {
					return fmt.Sprintf(`{"model":%q,"input":"hi","stream":%t,"reasoning":{"effort":%q}}`, model, stream, effort)
				}

				first := chain.post(t, "/v1/responses", request("gpt-6.2-astra", "none"))
				chain.requireHTTPCalls(t, "first none request", 1)
				if !streamReject && first.status != http.StatusBadRequest {
					t.Fatalf("first status = %d, want upstream 400; body=%s", first.status, first.body)
				}
				if streamReject && stream && first.status != http.StatusOK {
					// 线上现象：200 已提交，客户端看到的是断流而不是 400。
					t.Fatalf("first status = %d, want committed 200 stream; body=%s", first.status, first.body)
				}
				chain.requireRemembered(t)

				second := chain.post(t, "/v1/responses", request("gpt-6.2-astra", "none"))
				chain.requireHTTPCalls(t, "second none request", 1)
				requireLocalRejection(t, second, "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
				if !streamReject && second.body != first.body {
					t.Fatalf("local rejection differs from the upstream 400:\nupstream=%s\nlocal=%s", first.body, second.body)
				}

				// 大小写与首尾空白不敏感。
				third := chain.post(t, "/v1/responses", request("gpt-6.2-astra", " None "))
				chain.requireHTTPCalls(t, "mixed-case none request", 1)
				requireLocalRejection(t, third, "error.message", effortNoneUsageSummary(effortNoneAstraMessage))

				if reply := chain.post(t, "/v1/responses", request("gpt-6.2-astra", "high")); reply.status != http.StatusOK {
					t.Fatalf("same model with effort high: status = %d, body=%s", reply.status, reply.body)
				}
				chain.requireHTTPCalls(t, "same model other effort", 2)
				if reply := chain.post(t, "/v1/responses", request("gpt-6-luna", "none")); reply.status != http.StatusOK {
					t.Fatalf("other model with effort none: status = %d, body=%s", reply.status, reply.body)
				}
				chain.requireHTTPCalls(t, "other model none", 3)
			})
		}
	}
}

// HTTP 入口走 WS 上游时，拒绝以流内 error 帧到达，同样要记住并在下一次本地拦截。
func TestResponsesWebsocketUpstreamRejectionIsRemembered(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			chain := newEffortNoneChain(t, true)
			runtime := CurrentRuntimeSettings()
			runtime.CodexForceWebsocket = true
			ApplyRuntimeSettings(runtime)
			body := fmt.Sprintf(`{"model":"gpt-6.2-astra","input":"hi","stream":%t,"reasoning":{"effort":"none"}}`, stream)

			chain.post(t, "/v1/responses", body)
			if got := chain.wsCalls.Load(); got != 1 {
				t.Fatalf("first request WS upstream calls = %d, want 1", got)
			}
			chain.requireRemembered(t)
			requireLocalRejection(t, chain.post(t, "/v1/responses", body), "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
			if got := chain.wsCalls.Load(); got != 1 {
				t.Fatalf("second request WS upstream calls = %d, want 1 (local rejection)", got)
			}
			chain.requireHTTPCalls(t, "WS upstream only", 0)
		})
	}
}

// 改写规则在选号后才生效：有规则可能改写 reasoning 时拦截让路，请求照常发上游；
// 规则只写 instructions（线上现状）时照常拦截；规则热更新后跟着变。
func TestNoneEffortInterceptionYieldsToReasoningRewriteRules(t *testing.T) {
	chain := newEffortNoneChain(t, false)
	body := `{"model":"gpt-6.2-astra","input":"hi","reasoning":{"effort":"none"}}`
	rewriteHeader := http.Header{"X-Effort-Rewrite": {"on"}}
	const instructionsOnly = `{"default":[{"models":["gpt-*"],"params":{"instructions":"house style"}}]}`

	chain.post(t, "/v1/responses", body)
	chain.requireHTTPCalls(t, "learn", 1)
	chain.requireRemembered(t)

	useEffortNonePayloadRules(t, instructionsOnly)
	requireLocalRejection(t, chain.post(t, "/v1/responses", body), "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
	chain.requireHTTPCalls(t, "instructions-only rules", 1)

	// 带请求头门槛的 override：命中时把 none 改成 low，请求本来就能成功。
	useEffortNonePayloadRules(t, `{"override":[{"models":["gpt-6.2-astra"],"headers":{"X-Effort-Rewrite":"on"},"params":{"reasoning.effort":"low"}}]}`)
	if reply := chain.postWithHeaders(t, "/v1/responses", body, rewriteHeader); reply.status != http.StatusOK {
		t.Fatalf("gated override: status = %d, body=%s", reply.status, reply.body)
	}
	chain.requireHTTPCalls(t, "gated override hit", 2)
	if got := chain.lastUpstreamEffort(t); got != "low" {
		t.Fatalf("upstream effort = %q, want the rule's low", got)
	}
	// 门槛没命中的请求同样放行，回到没有本功能时的行为（上游照旧拒绝）。
	if reply := chain.post(t, "/v1/responses", body); reply.status != http.StatusBadRequest {
		t.Fatalf("gated override miss: status = %d, want upstream 400; body=%s", reply.status, reply.body)
	}
	chain.requireHTTPCalls(t, "gated override miss", 3)
	if got := chain.lastUpstreamEffort(t); got != "none" {
		t.Fatalf("upstream effort = %q, want none", got)
	}

	// 记住之后管理员才加的全局 override。
	useEffortNonePayloadRules(t, `{"override":[{"params":{"reasoning.effort":"low"}}]}`)
	if reply := chain.post(t, "/v1/responses", body); reply.status != http.StatusOK {
		t.Fatalf("global override: status = %d, body=%s", reply.status, reply.body)
	}
	chain.requireHTTPCalls(t, "global override", 4)
	if got := chain.lastUpstreamEffort(t); got != "low" {
		t.Fatalf("upstream effort = %q, want the rule's low", got)
	}

	// 热更新回只写 instructions：拦截恢复。
	useEffortNonePayloadRules(t, instructionsOnly)
	requireLocalRejection(t, chain.post(t, "/v1/responses", body), "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
	chain.requireHTTPCalls(t, "instructions-only again", 4)
}

func TestResponsesNoneEffortRechecksUpstreamAfterExpiry(t *testing.T) {
	chain := newEffortNoneChain(t, false)
	clock := newEffortNoneTestClock()
	chain.handler.unsupportedNoneEfforts.now = clock.Now
	body := `{"model":"gpt-6.2-astra","input":"hi","reasoning":{"effort":"none"}}`

	chain.post(t, "/v1/responses", body)
	chain.requireHTTPCalls(t, "first", 1)
	requireLocalRejection(t, chain.post(t, "/v1/responses", body), "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
	chain.requireHTTPCalls(t, "inside TTL", 1)

	clock.Advance(unsupportedNoneEffortTTL)
	if reply := chain.post(t, "/v1/responses", body); reply.status != http.StatusBadRequest {
		t.Fatalf("recheck status = %d, want upstream 400; body=%s", reply.status, reply.body)
	}
	chain.requireHTTPCalls(t, "after expiry", 2)
	requireLocalRejection(t, chain.post(t, "/v1/responses", body), "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
	chain.requireHTTPCalls(t, "re-remembered", 2)
}

func TestChatCompletionsRejectsRememberedNoneEffortLocally(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			chain := newEffortNoneChain(t, false)
			request := func(model, effort string) string {
				return fmt.Sprintf(`{"model":%q,"stream":%t,"reasoning_effort":%q,"messages":[{"role":"user","content":"hi"}]}`, model, stream, effort)
			}
			first := chain.post(t, "/v1/chat/completions", request("gpt-6.2-astra", "none"))
			chain.requireHTTPCalls(t, "first none request", 1)
			if first.status != http.StatusBadRequest {
				t.Fatalf("first status = %d, want upstream 400; body=%s", first.status, first.body)
			}
			chain.requireRemembered(t)

			second := chain.post(t, "/v1/chat/completions", request("gpt-6.2-astra", "none"))
			chain.requireHTTPCalls(t, "second none request", 1)
			requireLocalRejection(t, second, "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
			if second.body != first.body {
				t.Fatalf("local rejection differs from the upstream 400:\nupstream=%s\nlocal=%s", first.body, second.body)
			}

			if reply := chain.post(t, "/v1/chat/completions", request("gpt-6.2-astra", "low")); reply.status != http.StatusOK {
				t.Fatalf("same model with effort low: status = %d, body=%s", reply.status, reply.body)
			}
			chain.requireHTTPCalls(t, "same model other effort", 2)
			if reply := chain.post(t, "/v1/chat/completions", request("gpt-6-luna", "none")); reply.status != http.StatusOK {
				t.Fatalf("other model with effort none: status = %d, body=%s", reply.status, reply.body)
			}
			chain.requireHTTPCalls(t, "other model none", 3)
		})
	}
}

func TestMessagesRejectsRememberedNoneEffortLocally(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			chain := newEffortNoneChain(t, false)
			request := func(model, effort string) string {
				return fmt.Sprintf(`{"model":%q,"max_tokens":64,"stream":%t,"output_config":{"effort":%q},"messages":[{"role":"user","content":"hi"}]}`, model, stream, effort)
			}
			first := chain.post(t, "/v1/messages", request("gpt-6.2-astra", "none"))
			chain.requireHTTPCalls(t, "first none request", 1)
			if first.status != http.StatusBadRequest {
				t.Fatalf("first status = %d, want upstream 400; body=%s", first.status, first.body)
			}
			chain.requireRemembered(t)

			second := chain.post(t, "/v1/messages", request("gpt-6.2-astra", "none"))
			chain.requireHTTPCalls(t, "second none request", 1)
			requireLocalRejection(t, second, "error.message", effortNoneUsageSummary(effortNoneAstraMessage))
			if gjson.Get(second.body, "type").String() != "error" || gjson.Get(second.body, "error.type").String() != "invalid_request_error" {
				t.Fatalf("local rejection must keep the Anthropic error shape: %s", second.body)
			}
			if second.body != first.body {
				t.Fatalf("local rejection differs from the upstream 400:\nupstream=%s\nlocal=%s", first.body, second.body)
			}

			if reply := chain.post(t, "/v1/messages", request("gpt-6.2-astra", "medium")); reply.status != http.StatusOK {
				t.Fatalf("same model with effort medium: status = %d, body=%s", reply.status, reply.body)
			}
			chain.requireHTTPCalls(t, "same model other effort", 2)
			if reply := chain.post(t, "/v1/messages", request("gpt-6-luna", "none")); reply.status != http.StatusOK {
				t.Fatalf("other model with effort none: status = %d, body=%s", reply.status, reply.body)
			}
			chain.requireHTTPCalls(t, "other model none", 3)
		})
	}
}

func TestResponsesWebSocketRejectsRememberedNoneEffortLocally(t *testing.T) {
	chain := newEffortNoneChain(t, false)
	// turn 每轮新建连接，返回终态帧；失败轮次再读出服务端随后发的关闭码。
	turn := func(frame string) ([]byte, int) {
		t.Helper()
		dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
		conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(chain.server.URL, "http")+"/v1/responses", http.Header{"User-Agent": {"effort-none-test/1.0"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			_, event, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			switch gjson.GetBytes(event, "type").String() {
			case "response.completed":
				return event, 0
			case "error":
				for {
					if _, _, err := conn.ReadMessage(); err != nil {
						var closeErr *websocket.CloseError
						if !errors.As(err, &closeErr) {
							t.Fatalf("expected a close frame after the error event, got %v", err)
						}
						return event, closeErr.Code
					}
				}
			}
		}
	}
	frame := func(model, effort string) string {
		return fmt.Sprintf(`{"type":"response.create","model":%q,"reasoning":{"effort":%q},"input":[{"role":"user","content":"hi"}]}`, model, effort)
	}

	first, firstClose := turn(frame("gpt-6.2-astra", "none"))
	if firstClose != websocket.CloseTryAgainLater {
		t.Fatalf("upstream 400 close code = %d, want %d", firstClose, websocket.CloseTryAgainLater)
	}
	if got := chain.wsCalls.Load(); got != 1 {
		t.Fatalf("first turn upstream calls = %d, want 1", got)
	}
	if gjson.GetBytes(first, "type").String() != "error" {
		t.Fatalf("first turn must fail upstream: %s", first)
	}
	chain.requireRemembered(t)

	second, secondClose := turn(frame("gpt-6.2-astra", "none"))
	if secondClose != websocket.CloseTryAgainLater {
		t.Fatalf("local rejection close code = %d, want %d", secondClose, websocket.CloseTryAgainLater)
	}
	if got := chain.wsCalls.Load(); got != 1 {
		t.Fatalf("second turn upstream calls = %d, want 1 (local rejection)", got)
	}
	if gjson.GetBytes(second, "status").Int() != http.StatusBadRequest {
		t.Fatalf("local rejection frame status must be 400: %s", second)
	}
	if got := gjson.GetBytes(second, "error.message").String(); got != effortNoneUsageSummary(effortNoneAstraMessage) {
		t.Fatalf("local rejection message = %q", got)
	}
	if string(second) != string(first) {
		t.Fatalf("local rejection frame differs from the upstream 400 frame:\nupstream=%s\nlocal=%s", first, second)
	}

	if event, _ := turn(frame("gpt-6.2-astra", "high")); gjson.GetBytes(event, "type").String() != "response.completed" {
		t.Fatalf("same model with effort high must reach upstream: %s", event)
	}
	if event, _ := turn(frame("gpt-6-luna", "none")); gjson.GetBytes(event, "type").String() != "response.completed" {
		t.Fatalf("other model with effort none must reach upstream: %s", event)
	}
	if got := chain.wsCalls.Load(); got != 3 {
		t.Fatalf("upstream calls = %d, want 3", got)
	}
	if got := chain.httpCalls.Load(); got != 0 {
		t.Fatalf("HTTP upstream calls = %d, want 0", got)
	}
}
