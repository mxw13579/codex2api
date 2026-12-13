package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestMultiProxyFailoverProtocols(t *testing.T) {
	const messages = `{"model":"gpt-5.5","max_tokens":64,"messages":[{"role":"user","content":"synthetic"}]}`
	// Chat buffers text deltas, while Messages can also read the terminal output.
	successSSE := spAcceptanceCreated("resp_protocol") +
		spAcceptanceFrame(`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"synthetic-success"}`) +
		spAcceptanceCompleted("resp_protocol")
	for _, protocol := range []struct {
		name, path, body, result string
		invoke                   func(*Handler, *gin.Context)
	}{
		{"Chat", "/v1/chat/completions", messages, "choices.0.message.content", (*Handler).ChatCompletions},
		{"Messages", "/v1/messages", messages, "content.0.text", (*Handler).Messages},
		{"Compact", "/v1/responses/compact", `{"model":"gpt-5.5","input":"synthetic"}`, "output.0.encrypted_content", (*Handler).ResponsesCompact},
	} {
		for _, tc := range []struct {
			name        string
			firstStatus int
			wantRoutes  string
			wantStatus  int
		}{
			{"connection reset", 0, "A->B", http.StatusOK},
			{"retryable rejection", http.StatusServiceUnavailable, "A->low", http.StatusOK},
			{"invalid input", http.StatusUnprocessableEntity, "A", http.StatusUnprocessableEntity},
		} {
			t.Run(protocol.name+"/"+tc.name, func(t *testing.T) {
				f := newMultiProxyFailoverFixture(t, 1)
				settings := CurrentRuntimeSettings()
				settings.CodexForceWebsocket = false
				ApplyRuntimeSettings(settings)
				f.store.BindSessionAffinity(f.key, f.high, f.a)

				var calls []string
				// Replace only the fixture's seeded pool entries, not their shared clients:
				// the low-priority account uses the same proxy address as A.
				install := func(account *auth.Account, url, route string) {
					transport := rootTurnRerollRoundTripper(func(r *http.Request) (*http.Response, error) {
						defer r.Body.Close()
						calls = append(calls, route)
						status, contentType, body := http.StatusOK, "text/event-stream", successSSE
						if len(calls) == 1 {
							if tc.firstStatus == 0 {
								return nil, syscall.ECONNRESET
							}
							status, contentType, body = tc.firstStatus, "application/json", `{"error":{"message":"synthetic rejection"}}`
						} else if r.URL.Path == "/backend-api/codex/responses/compact" {
							contentType = "application/json"
							body = `{"id":"resp_protocol","object":"response.compaction","output":[{"type":"compaction","encrypted_content":"synthetic-success"}]}`
						}
						return &http.Response{
							StatusCode: status,
							Header:     http.Header{"Content-Type": {contentType}},
							Body:       io.NopCloser(strings.NewReader(body)),
						}, nil
					})
					entry := &poolEntry{client: &http.Client{Transport: transport}}
					entry.touch()
					for _, prefix := range []string{"", "account-bound|"} {
						clientPool.Store(prefix+clientPoolKey(account, url, codexTransportModeStandard), entry)
					}
				}
				install(f.high, f.a, "A")
				install(f.high, f.b, "B")
				install(f.low, f.a, "low")

				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, protocol.path, strings.NewReader(protocol.body))
				c.Request.Header.Set("Content-Type", "application/json")
				c.Request.Header.Set(downstreamAffinityHeader, f.session)
				protocol.invoke(f.handler, c)

				if got := strings.Join(calls, "->"); got != tc.wantRoutes || recorder.Code != tc.wantStatus {
					t.Fatalf("attempts = %s (HTTP %d), want %s (HTTP %d)", got, recorder.Code, tc.wantRoutes, tc.wantStatus)
				}
				if tc.wantStatus == http.StatusOK {
					if gjson.GetBytes(recorder.Body.Bytes(), protocol.result).String() != "synthetic-success" {
						t.Fatalf("missing successful protocol output at %s", protocol.result)
					}
				} else if gjson.GetBytes(recorder.Body.Bytes(), "error.message").String() != "synthetic rejection" {
					t.Fatal("missing upstream rejection")
				}
				if tc.firstStatus == 0 && f.store.SessionProxyForAccount(f.key, f.high.ID()) != f.b {
					t.Fatal("successful alternative did not replace A in session affinity")
				}
				if f.high.GetOccupiedRequests() != 0 || f.low.GetOccupiedRequests() != 0 {
					t.Fatal("account still occupied after handler returned")
				}
			})
		}
	}
}
