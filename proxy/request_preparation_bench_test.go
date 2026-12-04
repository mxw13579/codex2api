package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// requestPreparationBenchBody is a ~1 MiB Codex request whose input array comes
// first, as real clients send it; every later top-level lookup has to skip it.
func requestPreparationBenchBody() []byte {
	var b strings.Builder
	b.WriteString(`{"input":[`)
	for i := 0; b.Len() < 1<<20; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d %s"}]}`, i, strings.Repeat("lorem ipsum ", 40))
		if i%5 == 4 {
			fmt.Fprintf(&b, `,{"type":"function_call","call_id":"call_%d","name":"shell","arguments":"{\"cmd\":\"ls\"}"},{"type":"function_call_output","call_id":"call_%d","output":"ok"}`, i, i)
		}
	}
	b.WriteString(`],"model":"gpt-5.5","instructions":"You are Codex.","stream":true,"store":false,"service_tier":"default",` +
		`"tools":[{"type":"function","name":"shell","parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}}],"tool_choice":"auto","parallel_tool_calls":true,` +
		`"reasoning":{"effort":"medium","summary":"auto"},"include":["reasoning.encrypted_content"],"prompt_cache_key":"0192f0a0-0000-7000-8000-00000000beef",` +
		`"client_metadata":{"x-codex-installation-id":"caller-device","turn_id":"0192f0a0-0000-7000-8000-000000000001"}}`)
	return []byte(b.String())
}

func setupRequestPreparationBench(b *testing.B, websocket bool, upstreamURL string) {
	b.Helper()
	gin.SetMode(gin.TestMode)
	// Per-request timing logs would interleave with benchmark output.
	oldLog := log.Writer()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(oldLog) })
	oldRuntime, oldResin, oldWS := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc
	runtime := oldRuntime
	runtime.CodexForceWebsocket = websocket
	runtime.CodexWSSilentRetry = false
	runtime.CodexWSSilentRetries = 0
	ApplyRuntimeSettings(runtime)
	b.Cleanup(func() {
		ApplyRuntimeSettings(oldRuntime)
		resinCfg.Store(oldResin)
		WebsocketExecuteFunc = oldWS
	})
	if upstreamURL != "" {
		SetResinConfig(&ResinConfig{BaseURL: upstreamURL, PlatformName: "request-preparation-bench"})
	}
	// The WebSocket executor is replaced by a stub that answers at once, so the
	// benchmark measures request preparation rather than socket I/O.
	WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_bench\"}}\n\n" +
				"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_bench\",\"status\":\"completed\",\"output\":[]}}\n\n")),
		}, nil
	}
}

// BenchmarkRequestPreparation1MB drives one ~1 MiB request (input first)
// through request preparation:
//   - responses-handler-ws: the /v1/responses handler with the upstream
//     WebSocket executor stubbed out (no network).
//   - execute-request-http: ExecuteRequest's HTTP branch to a loopback
//     upstream that drains the body.
func BenchmarkRequestPreparation1MB(b *testing.B) {
	body := requestPreparationBenchBody()
	headers := http.Header{
		"User-Agent":   {"codex_cli_rs/0.160.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"},
		"Originator":   {"codex_cli_rs"},
		"Session_id":   {"0192f0a0-0000-7000-8000-00000000abcd"},
		"Content-Type": {"application/json"},
	}

	b.Run("responses-handler-ws", func(b *testing.B) {
		setupRequestPreparationBench(b, true, "")
		store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0, MaxRateLimitRetries: 0})
		b.Cleanup(store.Stop)
		store.SetRetryIntervalMS(0)
		store.AddAccount(&auth.Account{DBID: 7, AccountID: "acct-bench-7", AccessToken: "bench-token", PlanType: "pro", Status: auth.StatusReady})
		h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
		router := gin.New()
		router.POST("/v1/responses", h.Responses)
		b.SetBytes(int64(len(body)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(body)))
			for name, values := range headers {
				req.Header[name] = values
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status %d: %.300s", rec.Code, rec.Body.String())
			}
		}
	})

	b.Run("execute-request-http", func(b *testing.B) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_bench\",\"status\":\"completed\",\"output\":[]}}\n\n")
		}))
		b.Cleanup(upstream.Close)
		setupRequestPreparationBench(b, false, upstream.URL)
		account := &auth.Account{DBID: 7, AccountID: "acct-bench-7", AccessToken: "bench-token", PlanType: "pro", Status: auth.StatusReady}
		b.SetBytes(int64(len(body)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			resp, err := ExecuteRequest(context.Background(), account, body, "0192f0a0-0000-7000-8000-00000000abcd", "", "bench-key", nil, headers, false)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}
