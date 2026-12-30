package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// 前置元数据透传测试夹具：同一段上游脚本可跑在四条链路上。
const (
	prHTTPClientWSUpstream   = "http-client/ws-upstream" // 线上形态
	prHTTPClientHTTPUpstream = "http-client/http-upstream"
	prHTTPClientRelay        = "http-client/relay"
	prWSClient               = "ws-client/ws-upstream"
)

var prRoutes = []string{prHTTPClientWSUpstream, prHTTPClientHTTPUpstream, prHTTPClientRelay, prWSClient}

func prFrame(payload string) string { return "data: " + payload + "\n\n" }

func prRateLimits(account int64) string {
	return prFrame(`{"type":"codex.rate_limits","plan_type":"pro","marker":"limits-` + strconv.FormatInt(account, 10) + `"}`)
}

func prMetadata(account int64) string {
	id := strconv.FormatInt(account, 10)
	return prFrame(`{"type":"codex.response.metadata","headers":{"x-codex-turn-state":"frame-state-` + id + `"},"marker":"metadata-` + id + `"}`)
}

func prCreated(id string) string {
	return prFrame(`{"type":"response.created","response":{"id":"` + id + `","status":"in_progress"}}`)
}

func prInProgress(id string) string {
	return prFrame(`{"type":"response.in_progress","response":{"id":"` + id + `","status":"in_progress"}}`)
}

// prLateMetadata 是 created 之后才到的元数据，与 prMetadata 区分以便计数。
var prLateMetadata = prFrame(`{"type":"response.metadata","marker":"late-metadata"}`)

func prItemAdded(id string) string {
	return prFrame(`{"type":"response.output_item.added","output_index":0,"item":{"id":"` + id + `","type":"message","role":"assistant","status":"in_progress","content":[]}}`)
}

func prDelta(text string) string {
	return prFrame(`{"type":"response.output_text.delta","delta":"` + text + `"}`)
}

func prCompleted(id string) string {
	return prFrame(`{"type":"response.completed","response":{"id":"` + id + `","object":"response","status":"completed","model":"gpt-5.5","output":[{"type":"message","id":"msg_` + id + `","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok","annotations":[]}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}`)
}

const (
	prOverloadError  = `{"type":"error","error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded."}}`
	prOverloadFailed = `{"type":"response.failed","response":{"id":"resp_overloaded","status":"failed","error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded."}}}`
	prTooLongFailed  = `{"type":"response.failed","response":{"id":"resp_toolong","status":"failed","error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"Your input exceeds the context window."}}}`
)

func prOverload() string { return prFrame(prOverloadError) + prFrame(prOverloadFailed) }

type prCall struct {
	account   int64
	turnState string
}

// prScript 决定第 n 次（从 1 起）上游调用写什么；返回即关闭上游流。
type prScript func(n int, account int64, emit func(string))

type prOptions struct {
	passthrough bool
	coalesce    bool
	accounts    int
	concurrency int
	maxRetries  int
	noWSRetry   bool
}

type prHarness struct {
	t       *testing.T
	route   string
	store   *auth.Store
	byID    map[int64]*auth.Account
	server  *httptest.Server
	mu      sync.Mutex
	calls   []prCall
	script  prScript
	baseID  int64
	session string
}

func newPRHarness(t *testing.T, route string, opts prOptions, script prScript) *prHarness {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_PREFLIGHT_PASSTHROUGH_DEFER_MS", "")
	if opts.accounts == 0 {
		opts.accounts = 2
	}
	if opts.concurrency == 0 {
		opts.concurrency = 4
	}
	h := &prHarness{t: t, route: route, script: script, baseID: 916100, byID: map[int64]*auth.Account{}, session: "pr-" + t.Name()}

	emitter := func(w io.Writer, flush func()) func(string) {
		return func(frame string) {
			_, _ = io.WriteString(w, frame)
			flush()
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		account, _ := strconv.ParseInt(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer tok-"), 10, 64)
		n := h.record(account, r.Header.Get(codexTurnStateHeader))
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(codexTurnStateHeader, "header-state-"+strconv.FormatInt(account, 10))
		w.WriteHeader(http.StatusOK)
		h.script(n, account, emitter(w, w.(http.Flusher).Flush))
	}))
	t.Cleanup(upstream.Close)

	previousRuntime, previousResin, previousExec := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc
	t.Cleanup(func() {
		ApplyRuntimeSettings(previousRuntime)
		resinCfg.Store(previousResin)
		WebsocketExecuteFunc = previousExec
	})
	runtime := previousRuntime
	runtime.CodexForceWebsocket = route == prHTTPClientWSUpstream || route == prWSClient
	runtime.CodexPreflightSSEPassthrough = opts.passthrough
	runtime.CodexWSSilentRetry = !opts.noWSRetry
	runtime.CodexWSSilentRetries = 6
	runtime.CodexWSHideErrors = false
	runtime.StreamFlushPolicy = StreamFlushPolicyImmediate
	if opts.coalesce {
		runtime.StreamFlushPolicy = StreamFlushPolicyCoalesce
		runtime.StreamFlushIntervalMS = 200
	}
	runtime.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	ApplyRuntimeSettings(runtime)
	if route == prHTTPClientHTTPUpstream {
		SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	}
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, _ []byte, _ string, _ string, _ string, _ *DeviceProfileConfig, headers http.Header, _ string) (*http.Response, error) {
		n := h.record(account.ID(), headers.Get(codexTurnStateHeader))
		reader, writer := io.Pipe()
		go func() {
			h.script(n, account.ID(), emitter(writer, func() {}))
			_ = writer.Close()
		}()
		context.AfterFunc(ctx, func() { _ = writer.CloseWithError(ctx.Err()) })
		return &http.Response{StatusCode: http.StatusOK, Body: reader,
			Header: http.Header{codexTurnStateHeader: {"header-state-" + strconv.FormatInt(account.ID(), 10)}}}, nil
	}

	h.store = auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: opts.concurrency, MaxRetries: opts.maxRetries, MaxRateLimitRetries: opts.maxRetries, AffinityMode: "strict"})
	t.Cleanup(h.store.Stop)
	for i := 1; i <= opts.accounts; i++ {
		id := h.baseID + int64(i)
		account := &auth.Account{DBID: id, AccessToken: "tok-" + strconv.FormatInt(id, 10), PlanType: "pro", Status: auth.StatusReady}
		if route == prHTTPClientRelay {
			account = &auth.Account{DBID: id, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: upstream.URL,
				APIKey: "tok-" + strconv.FormatInt(id, 10), Models: []string{"gpt-5.5"}, PlanType: "api"}
		}
		h.byID[id] = account
		h.store.AddAccount(account)
	}
	router := gin.New()
	NewHandler(h.store, nil, &config.Config{AllowAnonymousV1: true}, nil).RegisterRoutes(router)
	h.server = httptest.NewServer(router)
	t.Cleanup(h.server.Close)
	return h
}

func (h *prHarness) record(account int64, turnState string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, prCall{account: account, turnState: turnState})
	return len(h.calls)
}

func (h *prHarness) snapshot() []prCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]prCall(nil), h.calls...)
}

func (h *prHarness) accounts() []int64 {
	var ids []int64
	for _, call := range h.snapshot() {
		ids = append(ids, call.account-h.baseID)
	}
	return ids
}

type prResult struct {
	Status     int      `json:"status"`
	TurnState  string   `json:"turn_state,omitempty"`
	Frames     []string `json:"frames"`
	CloseError string   `json:"close,omitempty"`
}

func (r prResult) text() string { return strings.Join(r.Frames, "\n") }

func (r prResult) count(marker string) int { return strings.Count(r.text(), marker) }

// request 发一次流式请求并读到结束；observe 在每帧到达时回调，用来验证时机。
func (h *prHarness) request(ctx context.Context, turnState string, observe func(string)) prResult {
	h.t.Helper()
	header := http.Header{"Session-Id": {h.session}}
	if turnState != "" {
		header.Set(codexTurnStateHeader, turnState)
	}
	if observe == nil {
		observe = func(string) {}
	}
	if h.route == prWSClient {
		conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(h.server.URL, "http")+"/v1/responses", header)
		if err != nil {
			h.t.Fatalf("dial: %v (%v)", err, resp)
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5.5","input":"hi"}`)); err != nil {
			h.t.Fatalf("write: %v", err)
		}
		result := prResult{Status: http.StatusSwitchingProtocols}
		for {
			_, message, err := conn.ReadMessage()
			if err != nil {
				// 终态后读超时表示连接仍保持打开，不算关闭。
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					result.CloseError = err.Error()
				}
				return result
			}
			result.Frames = append(result.Frames, string(message))
			observe(string(message))
			var event struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal(message, &event)
			switch event.Type {
			case "response.completed", "response.failed", "error":
				// 终态后短暂再读：重复终态或关闭帧都要能看见。
				_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			}
		}
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.server.URL+"/v1/responses", bytes.NewBufferString(`{"model":"gpt-5.5","input":"hi","stream":true}`))
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return prResult{CloseError: err.Error()}
	}
	defer resp.Body.Close()
	result := prResult{Status: resp.StatusCode, TurnState: resp.Header.Get(codexTurnStateHeader)}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(nil, 4<<20)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" {
			result.Frames = append(result.Frames, line)
			observe(line)
		}
	}
	if err := scanner.Err(); err != nil {
		result.CloseError = err.Error()
	}
	return result
}

func prAccount(id int64) *auth.Account { return &auth.Account{DBID: id} }

func cloneTestAccount(src *auth.Account, id int64) *auth.Account {
	token := "tok-" + strconv.FormatInt(id, 10)
	clone := &auth.Account{DBID: id, UpstreamType: src.UpstreamType, BaseURL: src.BaseURL, Models: src.Models, PlanType: src.PlanType, Status: auth.StatusReady}
	if src.APIKey != "" {
		clone.APIKey = token
	} else {
		clone.AccessToken = token
	}
	return clone
}

func forEachPRRoute(t *testing.T, run func(t *testing.T, route string)) {
	for _, route := range prRoutes {
		t.Run(route, func(t *testing.T) { run(t, route) })
	}
}
