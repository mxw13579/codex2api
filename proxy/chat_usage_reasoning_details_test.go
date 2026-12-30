package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// 走完整的入口处理和假上游，返回下游收到的用量对象。流式取带 usage 的那个数据块。
func downstreamUsage(t *testing.T, path, body, upstreamUsage string) gjson.Result {
	t.Helper()
	handler, _ := newChatStreamTerminalTestHandler(t, []string{
		`{"type":"response.created","response":{"id":"resp_usage"}}`,
		`{"type":"response.output_text.delta","delta":"ok"}`,
		`{"type":"response.completed","response":{"id":"resp_usage","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":` + upstreamUsage + `}}`,
	})
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	switch path {
	case "/v1/chat/completions":
		handler.ChatCompletions(ctx)
	case "/v1/responses":
		handler.Responses(ctx)
	case "/v1/messages":
		handler.Messages(ctx)
	default:
		t.Fatalf("unexpected path %s", path)
	}
	raw := recorder.Body.String()
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", recorder.Code, raw)
	}
	if !strings.Contains(raw, "data: ") {
		return gjson.Get(raw, "usage")
	}
	var usage gjson.Result
	for _, line := range strings.Split(raw, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		for _, field := range []string{"usage", "response.usage"} {
			if got := gjson.Get(data, field); got.IsObject() {
				usage = got
			}
		}
	}
	return usage
}

func TestChatUsageReportsStandardReasoningDetails(t *testing.T) {
	const usagePrefix = `{"input_tokens":10,"output_tokens":7,"total_tokens":99`
	for _, tc := range []struct {
		name, upstream string
		wantDetails    string // 空表示字段必须缺失
		wantLegacy     int64
	}{
		{"present", usagePrefix + `,"output_tokens_details":{"reasoning_tokens":5}}`, `{"reasoning_tokens":5}`, 5},
		{"zero", usagePrefix + `,"output_tokens_details":{"reasoning_tokens":0}}`, `{"reasoning_tokens":0}`, 0},
		{"missing", usagePrefix + `}`, "", 0},
		{"empty_details", usagePrefix + `,"output_tokens_details":{}}`, "", 0},
		{"null", usagePrefix + `,"output_tokens_details":{"reasoning_tokens":null}}`, "", 0},
	} {
		for _, stream := range []string{"true", "false"} {
			t.Run(tc.name+"/stream="+stream, func(t *testing.T) {
				usage := downstreamUsage(t, "/v1/chat/completions",
					`{"model":"gpt-5.5","stream":`+stream+`,"messages":[{"role":"user","content":"hello"}]}`, tc.upstream)
				if !usage.IsObject() {
					t.Fatal("downstream usage missing")
				}
				if got := usage.Get("completion_tokens_details").Raw; got != tc.wantDetails {
					t.Fatalf("completion_tokens_details = %q, want %q; usage=%s", got, tc.wantDetails, usage.Raw)
				}
				// 旧的自定义字段照旧：有值时写出，为 0 或缺失时省略。
				if legacy := usage.Get("reasoning_tokens"); legacy.Int() != tc.wantLegacy || legacy.Exists() != (tc.wantLegacy > 0) {
					t.Fatalf("legacy reasoning_tokens = %s, want %d; usage=%s", legacy.Raw, tc.wantLegacy, usage.Raw)
				}
				// 总量口径不变：仍是输入加输出，不采用上游 total_tokens。
				if usage.Get("prompt_tokens").Int() != 10 || usage.Get("completion_tokens").Int() != 7 || usage.Get("total_tokens").Int() != 17 {
					t.Fatalf("token totals changed: %s", usage.Raw)
				}
			})
		}
	}
}

// 新字段只属于 Chat 响应，Responses 和 Messages 各有自己的用量格式。
func TestChatReasoningDetailsStayOutOfOtherProtocols(t *testing.T) {
	const upstream = `{"input_tokens":10,"output_tokens":7,"total_tokens":17,"output_tokens_details":{"reasoning_tokens":5}}`
	for _, stream := range []string{"true", "false"} {
		for path, body := range map[string]string{
			"/v1/responses": `{"model":"gpt-5.5","stream":` + stream + `,"input":"hello"}`,
			"/v1/messages":  `{"model":"gpt-5.5","stream":` + stream + `,"max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`,
		} {
			t.Run(path+"/stream="+stream, func(t *testing.T) {
				usage := downstreamUsage(t, path, body, upstream)
				if usage.Get("output_tokens").Int() != 7 {
					t.Fatalf("downstream usage missing: %s", usage.Raw)
				}
				if usage.Get("completion_tokens_details").Exists() {
					t.Fatalf("chat-only field leaked: %s", usage.Raw)
				}
			})
		}
	}
}
