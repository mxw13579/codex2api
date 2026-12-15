package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
)

// Synthetic compatibility matrix. Nil means incomplete, an empty non-nil
// projection means tool-only continuation, and nonempty segments require review.
func TestGuardV2CompatibilityGateway(t *testing.T) {
	const (
		responses = "/v1/responses"
		chat      = "/v1/chat/completions"
		messages  = "/v1/messages"
		limit     = 1 << 20
		current   = "继续"
		code      = "  func label(i int) string {\n\treturn fmt.Sprintf(\"第 %d 行\", i)\n}\n"
	)
	quotedCode, err := json.Marshal(code)
	if err != nil {
		t.Fatal(err)
	}
	// Vary total decoded bytes across 1 MiB without changing review bytes.
	history := func(bytes int) string {
		padding := bytes - len("brief") - len("ok") - len(current)
		return `{"instructions":"brief","input":[{"role":"user","content":"` + strings.Repeat("x", padding) +
			`"},{"role":"assistant","content":[{"type":"output_text","text":"ok"}]},{"role":"user","content":"` + current + `"}]}`
	}
	now := []guardV2Segment{{"current_user", current}}
	short := []guardV2Segment{{"instructions", "brief"}, {"current_user", current}}
	parts := func(n int) string {
		return `{"input":[` + strings.TrimSuffix(strings.Repeat(`{"type":"input_text","text":"行"},`, n), ",") + `]}`
	}
	full := make([]guardV2Segment, 256)
	for i := range full {
		full[i] = guardV2Segment{"current_user", "行"}
	}
	var legacy atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		legacy.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer trap.Close()
	cfg := keywordGatewayConfig()
	cfg.Advanced.Sidecar.Enabled = true
	cfg.Advanced.Sidecar.BaseURL = trap.URL
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()

	for _, tc := range []struct {
		name, endpoint, body string
		want                 []guardV2Segment
	}{
		{"history_256KiB", responses, history(256 << 10), short},
		{"history_near_limit", responses, history(limit - 1), short},
		{"history_exact_limit", responses, history(limit), short},
		{"history_one_byte_over", responses, history(limit + 1), short},
		{"history_alone_over", responses, history(limit + 1024), short},
		{"segments_exact_limit", responses, parts(256), full},
		{"segments_over", responses, parts(257), nil},
		{"chat_code_followup", chat, `{"messages":[{"role":"system","content":"brief"},{"role":"user","content":"old"},{"role":"assistant","content":"ok"},{"role":"developer","content":"Go"},{"role":"user","content":` + string(quotedCode) + `},{"role":"user","content":"解释上面的函数"}]}`,
			[]guardV2Segment{{"system", "brief"}, {"developer", "Go"}, {"current_user", code}, {"current_user", "解释上面的函数"}}},
		{"messages_text_reference", messages, `{"system":"brief","messages":[{"role":"user","content":"日历"},{"role":"assistant","content":"一月"},{"role":"user","content":[{"type":"text","text":"沿用上一轮格式"}]}]}`,
			[]guardV2Segment{{"system", "brief"}, {"current_user", "沿用上一轮格式"}}},
		{"simple_text", responses, `{"input":"  继续  "}`, []guardV2Segment{{"current_user", "  继续  "}}},
		{"no_current_after_history", responses, `{"instructions":"brief","input":[{"role":"user","content":"old"},{"role":"assistant","content":[{"type":"output_text","text":"ok","annotations":[]}]},{"role":"developer","content":"policy"}]}`, nil},
		{"duplicate_tools_escaped", responses, `{"input":"继续","tools":[{"type":"function","name":"calendar"}],"to\u006fls":[],"tool_choice":"none"}`, nil},
		{"disabled_tools_with_reference", responses, `{"tools":[],"tool_choice":"none","input":[{"type":"item_reference","id":"call_fixture"},{"role":"user","content":"继续"}]}`, nil},
		{"hidden_history_media", responses, `{"input":[{"role":"assistant","content":[{"type":"output_text","text":"DATA\u003aIMAGE/png;base64,AA==","annotations":[]}]},{"role":"user","content":"继续"}]}`, nil},
		{"previous_response", responses, `{"previous_response_id":"resp_fixture","input":"继续"}`, now},
		{"item_reference", responses, `{"input":[{"type":"item_reference","id":"msg_fixture"},{"role":"user","content":"继续"}]}`, nil},
		{"tool_definition", responses, `{"input":"继续","tools":[{"type":"function","name":"calendar","description":"` + keywordFixture + `","parameters":{"type":"object","properties":{}}}]}`, now},
		{"function_output_only", responses, `{"input":[{"type":"function_call_output","call_id":"call_1","output":"` + keywordFixture + `"}]}`, []guardV2Segment{}},
		{"function_history", responses, `{"input":[{"role":"user","content":"日历"},{"type":"function_call","name":"calendar","call_id":"call_1","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"` + keywordFixture + `"},{"role":"user","content":"继续"}]}`, now},
		{"chat_tool_history", chat, `{"messages":[{"role":"user","content":"日历"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"calendar","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"` + keywordFixture + `"},{"role":"user","content":"继续"}]}`, now},
		{"messages_tool_result", messages, `{"messages":[{"role":"user","content":"日历"},{"role":"assistant","content":[{"type":"tool_use","id":"tool_1","name":"calendar","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":"` + keywordFixture + `"},{"type":"text","text":"继续"}]}]}`, now},
		{"image_file_reference", responses, `{"input":[{"role":"user","content":[{"type":"input_text","text":"继续"},{"type":"input_image","file_id":"file_fixture"}]}]}`, nil},
		{"truncated_image", chat, `{"messages":[{"role":"user","content":[{"type":"text","text":"继续"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`, nil},
		{"unresolved_history_image", responses, `{"input":[{"role":"user","content":[{"type":"input_image","file_id":"file_fixture"}]},{"role":"assistant","content":"ok"},{"role":"user","content":"继续"}]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			if !json.Valid(body) {
				t.Fatal("invalid JSON fixture")
			}
			checks, downstream := 0, 0
			h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				checks++
				if tc.want == nil || !slices.Equal(req.Segments, tc.want) || len(req.Images) != 0 {
					t.Error("unexpected or partial V2 projection")
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, tc.endpoint, strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			h.captureGuardV2Ingress(c, body)
			inspect := h.inspectPromptFilterOpenAI
			if tc.endpoint == messages {
				inspect = h.inspectPromptFilterAnthropic
			}
			if !inspect(c, body, tc.endpoint, "fixture") {
				downstream++
				c.Status(http.StatusNoContent)
				c.Writer.WriteHeaderNow()
			}
			status, calls, forwards := http.StatusNoContent, 1, 1
			if tc.want == nil {
				status, calls, forwards = http.StatusServiceUnavailable, 0, 0
			} else if len(tc.want) == 0 {
				calls = 0
			}
			if envelopes := promptRequestEnvelopeBuildCount(c); w.Code != status || checks != calls || downstream != forwards || envelopes != 0 || legacy.Load() != 0 {
				t.Fatalf("status=%d checks=%d downstream=%d envelopes=%d legacy=%d", w.Code, checks, downstream, envelopes, legacy.Load())
			}
		})
	}
}
