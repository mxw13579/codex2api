package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
	"github.com/tidwall/gjson"
)

// 走完整入口：上限按原值到达上游，到限的终态与真实用量回到客户端。
func TestOutputLimitReachesCodexUpstream(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const terminal = `{"type":"response.incomplete","response":{"id":"resp_limit","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"1 2"}]}],"usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":4},"output_tokens":32,"total_tokens":42}}}`

	for _, tc := range []struct {
		name, path, extra string
		want              int64 // 0 表示上游不应收到该字段
	}{
		{"responses", "/v1/responses", `"max_output_tokens":32`, 32},
		{"responses at minimum", "/v1/responses", `"max_output_tokens":16`, 16},
		{"responses below minimum", "/v1/responses", `"max_output_tokens":1`, 16},
		{"responses omitted", "/v1/responses", `"store":false`, 0},
		{"responses chat aliases", "/v1/responses", `"max_tokens":32,"max_completion_tokens":32`, 0},
		{"chat max_tokens", "/v1/chat/completions", `"max_tokens":32`, 32},
		{"chat max_completion_tokens wins", "/v1/chat/completions", `"max_tokens":100,"max_completion_tokens":32`, 32},
		{"chat below minimum", "/v1/chat/completions", `"max_tokens":1`, 16},
		{"chat null", "/v1/chat/completions", `"max_completion_tokens":null`, 0},
		{"messages", "/v1/messages", `"max_tokens":32`, 0},
	} {
		for _, stream := range []string{"true", "false"} {
			t.Run(tc.name+"/stream="+stream, func(t *testing.T) {
				sent := make(chan []byte, 4)
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					if r.Header.Get("Content-Encoding") == "zstd" {
						decoder, _ := zstd.NewReader(nil)
						raw, _ = decoder.DecodeAll(raw, nil)
						decoder.Close()
					}
					if gjson.GetBytes(raw, "input").Exists() { // 忽略其他测试遗留的遥测请求
						sent <- raw
					}
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, `data: {"type":"response.output_text.delta","delta":"1 2"}`+"\n\ndata: "+terminal+"\n\n")
				}))
				defer upstream.Close()
				previousResin := resinCfg.Load()
				defer resinCfg.Store(previousResin)
				SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "output-limit"})
				store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, TestConcurrency: 1})
				defer store.Stop()
				store.AddAccount(&auth.Account{DBID: 1, AccessToken: "at", PlanType: "pro", AccountID: "acct"})
				handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)

				content := `"messages":[{"role":"user","content":"count"}]`
				dispatch := handler.ChatCompletions
				switch tc.path {
				case "/v1/responses":
					content, dispatch = `"input":"count"`, handler.Responses
				case "/v1/messages":
					dispatch = handler.Messages
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"model":"gpt-5.5","stream":`+stream+`,`+content+`,`+tc.extra+`}`))
				c.Request.Header.Set("Content-Type", "application/json")
				dispatch(c)
				body := recorder.Body.String()
				if recorder.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", recorder.Code, body)
				}

				if len(sent) != 1 {
					t.Fatalf("upstream calls=%d, want 1", len(sent))
				}
				out := <-sent
				if got := gjson.GetBytes(out, "max_output_tokens"); got.Int() != tc.want || got.Exists() != (tc.want != 0) {
					t.Fatalf("upstream max_output_tokens=%q, want %d", got.Raw, tc.want)
				}
				for _, alias := range []string{"max_tokens", "max_completion_tokens"} {
					if gjson.GetBytes(out, alias).Exists() {
						t.Fatalf("upstream received %s, which it rejects", alias)
					}
				}

				wants := []string{`"finish_reason":"length"`, `"completion_tokens":32`, `"cached_tokens":4`}
				switch tc.path {
				case "/v1/responses":
					wants = []string{`"reason":"max_output_tokens"`, `"output_tokens":32`, `"cached_tokens":4`}
				case "/v1/messages":
					wants = []string{`"stop_reason":"max_tokens"`, `"output_tokens":32`}
				}
				for _, want := range wants {
					if !strings.Contains(body, want) {
						t.Fatalf("downstream body lacks %s: %s", want, body)
					}
				}
			})
		}
	}
}

func TestOutputLimitPreparation(t *testing.T) {
	for raw, want := range map[string]string{
		`1`: `16`, `15`: `16`, `16`: `16`, `17`: `17`, `128000`: `128000`,
		`null`: ``, `0`: ``, `-1`: ``, `20.5`: ``, `"32"`: ``, `{}`: ``,
	} {
		body := []byte(`{"model":"gpt-5.5","input":"hi","max_output_tokens":` + raw + `}`)
		responses, _ := PrepareResponsesBody(body)
		ws, _ := prepareResponsesWebSocketTurnBody(body)
		for name, got := range map[string][]byte{"http": responses, "websocket": ws} {
			if value := gjson.GetBytes(got, "max_output_tokens").Raw; value != want {
				t.Errorf("%s: %s became %q, want %q", name, raw, value, want)
			}
		}
		if compact, _ := PrepareCompactResponsesBody(body); gjson.GetBytes(compact, "max_output_tokens").Exists() {
			t.Errorf("compact kept the output limit %s", raw)
		}
	}
}

// Antigravity 复用 Codex 请求体，但上限对它的影响没有验证过，保持不传。
func TestOutputLimitStaysOutOfAntigravity(t *testing.T) {
	const reply = `{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":2,"candidatesTokenCount":3,"totalTokenCount":5}}`
	for path, tc := range map[string]struct {
		body     string
		dispatch func(*Handler, *gin.Context)
	}{
		"/v1/chat/completions": {`"max_tokens":32,"messages":[{"role":"user","content":"hi"}]`, (*Handler).ChatCompletions},
		"/v1/responses":        {`"stream":true,"max_output_tokens":32,"input":"hi"`, (*Handler).Responses},
	} {
		t.Run(path, func(t *testing.T) {
			_, upstream := newAntigravityTransportTestHandler(t, reply)
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, TestConcurrency: 1})
			t.Cleanup(store.Stop)
			store.AddAccount(&auth.Account{
				DBID: 1, UpstreamType: auth.UpstreamAntigravity, AccessToken: "test-token", AntigravityProjectID: "test-project",
				Models: []string{"claude-sonnet-4-6"}, HealthTier: auth.HealthTierHealthy, Status: auth.StatusReady,
			})
			handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
			recorder := invokeAntigravityTransport(t, handler, path, `{"model":"claude-sonnet-4-6",`+tc.body+`}`, func(h *Handler, c *gin.Context) {
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 1, Limits: database.APIKeyLimits{UpstreamChannel: database.UpstreamChannelAntigravity}})
				tc.dispatch(h, c)
			})
			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			request := upstream.request()
			if request == nil {
				t.Fatal("upstream received no request")
			}
			config, _ := request["generationConfig"].(map[string]any)
			if limit, ok := config["maxOutputTokens"]; ok {
				t.Fatalf("maxOutputTokens = %v, want none", limit)
			}
		})
	}
}
