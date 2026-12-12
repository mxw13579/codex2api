package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// standalone 搜索透传：请求体、上游状态码与响应体原样带回，OAuth 凭据注入。
func TestCodexAlphaSearchHandler_PassesThroughRequestAndResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const searchBody = `{"id":"srch_1","model":"gpt-5.6-sol","commands":{"search_query":[{"q":"golang generics"}]}}`
	const upstreamResult = `{"output":[{"type":"message","content":[{"type":"output_text","text":"results"}]}],"encrypted_output":"gAAAA"}`

	var seenBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenBody = readUpstreamRequestBody(r)
		if got := r.Header.Get("Authorization"); got != "Bearer at-search" {
			t.Errorf("Authorization = %q, want Bearer at-search", got)
		}
		if got := r.Header.Get("chatgpt-account-id"); got != "acc-s" {
			t.Errorf("chatgpt-account-id = %q, want acc-s", got)
		}
		if got := r.Header.Get("Originator"); got != Originator {
			t.Errorf("Originator = %q, want %q", got, Originator)
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "codex_cli_rs/") && !strings.HasPrefix(r.Header.Get("User-Agent"), "codex-") {
			t.Errorf("User-Agent = %q, want codex client UA", r.Header.Get("User-Agent"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(upstreamResult))
	}))
	defer upstream.Close()

	codexAlphaSearchURLForTest = upstream.URL
	defer func() { codexAlphaSearchURLForTest = "" }()

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at-search", AccountID: "acc-s", PlanType: "plus"})
	handler := NewHandler(store, nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/alpha/search", bytes.NewReader([]byte(searchBody)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = req

	handler.CodexAlphaSearchHandler(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if string(seenBody) != searchBody {
		t.Errorf("upstream body = %s, want verbatim passthrough", seenBody)
	}
	if rec.Body.String() != upstreamResult {
		t.Errorf("response body = %s, want verbatim upstream result", rec.Body.String())
	}
}

func TestCodexAlphaSearchObservation(t *testing.T) {
	withResin(t, nil)
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previous := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = "http://127.0.0.1:1/alpha/search"
	t.Cleanup(func() { codexAlphaSearchURLForTest = previous })
	for _, tc := range []struct {
		name, source     string
		status           int
		truncated        bool
		sent, accepted   int64
		success, limited int64
		transport        int64
	}{
		{name: "created", source: codexSearchSourceDirect, status: http.StatusCreated, sent: 1, accepted: 1, success: 1},
		{name: "broken success", source: codexSearchSourceDirect, status: http.StatusOK, truncated: true, sent: 1, accepted: 1, transport: 1},
		{name: "broken error", source: codexSearchSourceDirect, status: http.StatusTooManyRequests, truncated: true, sent: 1, limited: 1},
		{name: "bridge", source: codexSearchSourceBridge, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.truncated {
					w.Header().Set("Content-Length", "8")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "{}")
			}))
			defer server.Close()
			store := auth.NewStore(nil, nil, nil)
			defer store.Stop()
			account := &auth.Account{DBID: 940003, AccessToken: "synthetic", ProxyURL: server.URL}
			store.AddAccount(account)
			defer RetireAccountHTTPClients(account.ID())
			var attempt multiProxyAttempt
			attempt.single, _ = account.AcquireFixedProxy(server.URL, nil)
			defer attempt.release()
			_, err := forwardCodexAlphaSearch(attempt.withLease(t.Context()), tc.source, account, server.URL, []byte(`{}`), nil, nil, "")
			if tc.truncated {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatal("expected truncated response")
				}
			} else if err != nil {
				t.Fatal("unexpected search failure")
			}
			snapshot := store.ProxyObservationSnapshots([]int64{account.ID()}, time.Now(), 0)[account.ID()]
			if len(snapshot.Exits) != 1 {
				t.Fatal("missing fixed exit")
			}
			exit := snapshot.Exits[0]
			if exit.HTTPSent60s != tc.sent || exit.Accepted60s != tc.accepted || exit.HTTPSuccess60s != tc.success || exit.Total429 != tc.limited || exit.TotalTransportErrors != tc.transport {
				t.Errorf("sent/accepted/success/429/transport=%d/%d/%d/%d/%d", exit.HTTPSent60s, exit.Accepted60s, exit.HTTPSuccess60s, exit.Total429, exit.TotalTransportErrors)
			}
		})
	}
}

// 客户端塞进来的 prompt_cache_key 在转发前被剥离，避免上游 400（issue #433）；其余字段保持原样。
func TestCodexAlphaSearchHandler_StripsPromptCacheKey(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const searchBody = `{"id":"srch_9","model":"gpt-5.6-sol","prompt_cache_key":"abc-123","commands":{"search_query":[{"q":"golang generics"}]}}`

	var seenBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenBody = readUpstreamRequestBody(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output":[]}`))
	}))
	defer upstream.Close()

	codexAlphaSearchURLForTest = upstream.URL
	defer func() { codexAlphaSearchURLForTest = "" }()

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at-search", AccountID: "acc-s", PlanType: "plus"})
	handler := NewHandler(store, nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(searchBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = req

	handler.CodexAlphaSearchHandler(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(string(seenBody), "prompt_cache_key") {
		t.Errorf("upstream body = %s, want prompt_cache_key stripped", seenBody)
	}
	if !strings.Contains(string(seenBody), `"model":"gpt-5.6-sol"`) ||
		!strings.Contains(string(seenBody), `"search_query"`) {
		t.Errorf("upstream body = %s, want other fields preserved", seenBody)
	}
}

// 上游 4xx 原样透传（保留 CLI 能理解的真实错误语义），不包装成 502。
func TestCodexAlphaSearchHandler_PassesThroughUpstreamError(t *testing.T) {
	gin.SetMode(gin.TestMode)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"type":"rate_limit_exceeded"}}`))
	}))
	defer upstream.Close()

	codexAlphaSearchURLForTest = upstream.URL
	defer func() { codexAlphaSearchURLForTest = "" }()

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at-search", PlanType: "plus"})
	handler := NewHandler(store, nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(`{"id":"srch_2","model":"gpt-5.6-sol"}`))
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = req

	handler.CodexAlphaSearchHandler(ctx)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 passthrough; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "rate_limit_exceeded") {
		t.Errorf("body = %s, want upstream error payload", rec.Body.String())
	}
}

// 池中只有中转（OpenAI Responses API）账号时 fast-fail 503：搜索端点只存在于 ChatGPT 后端。
func TestCodexAlphaSearchHandler_RelayOnlyPoolFastFails(t *testing.T) {
	gin.SetMode(gin.TestMode)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	store.AddAccount(&auth.Account{
		DBID:         1,
		UpstreamType: auth.UpstreamOpenAIResponses,
		BaseURL:      "http://example.invalid",
		APIKey:       "sk-relay",
		Models:       []string{"gpt-5.5"},
		PlanType:     "api",
	})
	handler := NewHandler(store, nil, nil, nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(`{"id":"srch_3","model":"gpt-5.5"}`))
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = req

	handler.CodexAlphaSearchHandler(ctx)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
}

// TestCodexAlphaSearchHandler_KeepsJSONResponseAliveWhileReadingBody 验证读取静默的
// 非流式 JSON 响应体时会发送 HTTP 102，同时保留最终 JSON 响应。
func TestCodexAlphaSearchHandler_KeepsJSONResponseAliveWhileReadingBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previousInterval := continuousRetryKeepaliveInterval
	continuousRetryKeepaliveInterval = 5 * time.Millisecond
	t.Cleanup(func() { continuousRetryKeepaliveInterval = previousInterval })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte(`{"output":[]}`))
	}))
	defer upstream.Close()
	codexAlphaSearchURLForTest = upstream.URL
	defer func() { codexAlphaSearchURLForTest = "" }()

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at-search", PlanType: "plus"})
	handler := NewHandler(store, nil, nil, nil)
	engine := gin.New()
	engine.POST("/v1/alpha/search", handler.CodexAlphaSearchHandler)
	server := httptest.NewServer(engine)
	defer server.Close()

	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/alpha/search", strings.NewReader(`{"model":"gpt-5.6-sol"}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	informational := make(chan int, 1)
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		select {
		case informational <- code:
		default:
		}
		return nil
	}}
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), trace))
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer response.Body.Close()
	select {
	case code := <-informational:
		if code != http.StatusProcessing {
			t.Fatalf("informational status = %d, want %d", code, http.StatusProcessing)
		}
	case <-time.After(time.Second):
		t.Fatal("alpha search did not emit HTTP 102 while reading response body")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != `{"output":[]}` {
		t.Fatalf("response = %d %q, want 200 JSON", response.StatusCode, body)
	}
}
