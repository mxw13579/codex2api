package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// 每个用例是一条 input 条目。wantID 为空表示发往上游时不能带 id。
var responsesInputItemIDCases = []struct {
	name, item, wantID string
}{
	// id 缺失时上游直接报 Missing required parameter: 'input[N].id'。
	{"item_reference", `{"type":"item_reference","id":"msg_ref"}`, "msg_ref"},
	{"item_reference_without_type", `{"id":"msg_ref"}`, "msg_ref"},
	{"item_reference_null_type", `{"type":null,"id":"msg_ref"}`, "msg_ref"},
	{"file_search_call", `{"type":"file_search_call","id":"fs_1","status":"completed","queries":["q"],"results":null}`, "fs_1"},
	// 客户端自己没带 id 时不替它编造。
	{"item_reference_missing_id", `{"type":"item_reference"}`, ""},
	{"file_search_call_missing_id", `{"type":"file_search_call","status":"completed","queries":["q"]}`, ""},
	// 其余类型照旧删除：store=false 下带着服务端 id 回放会被上游报“找不到该条目”。
	{"message", `{"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"a"}]}`, ""},
	{"message_without_type", `{"id":"msg_2","role":"user","content":"hi"}`, ""},
	{"reasoning", `{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"gAAAAopaque"}`, ""},
	{"function_call", `{"type":"function_call","id":"fc_1","call_id":"call_1","name":"f","arguments":"{}"}`, ""},
	{"function_call_output", `{"type":"function_call_output","id":"fco_1","call_id":"call_1","output":"ok"}`, ""},
	{"custom_tool_call", `{"type":"custom_tool_call","id":"ctc_1","call_id":"call_2","name":"g","input":"x"}`, ""},
	{"custom_tool_call_output", `{"type":"custom_tool_call_output","id":"cto_1","call_id":"call_2","output":"ok"}`, ""},
	{"web_search_call", `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"q"}}`, ""},
	{"code_interpreter_call", `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"c","code":"1","outputs":[]}`, ""},
	{"image_generation_call", `{"type":"image_generation_call","id":"ig_1","status":"completed","result":"aGk="}`, ""},
	{"mcp_call", `{"type":"mcp_call","id":"mcp_1","server_label":"s","name":"n","arguments":"{}"}`, ""},
	{"additional_tools", `{"type":"additional_tools","id":"at_1","role":"developer","tools":[{"type":"function","name":"h","parameters":{"type":"object","properties":{}}}]}`, ""},
}

func responsesInputItemIDBody() string {
	items := make([]string, 0, len(responsesInputItemIDCases))
	for _, tc := range responsesInputItemIDCases {
		items = append(items, tc.item)
	}
	return `{"model":"gpt-5.5","stream":true,"input":[` + strings.Join(items, ",") + `]}`
}

func assertResponsesInputItemIDs(t *testing.T, body []byte) {
	t.Helper()
	input := gjson.GetBytes(body, "input").Array()
	if len(input) != len(responsesInputItemIDCases) {
		t.Fatalf("input items = %d, want %d; body=%s", len(input), len(responsesInputItemIDCases), body)
	}
	for i, tc := range responsesInputItemIDCases {
		id := input[i].Get("id")
		if id.String() != tc.wantID || id.Exists() != (tc.wantID != "") {
			t.Errorf("%s: upstream id = %q, want %q; item=%s", tc.name, id.Raw, tc.wantID, input[i].Raw)
		}
		if got, want := input[i].Get("type").String(), gjson.Get(tc.item, "type").String(); got != want {
			t.Errorf("%s: type = %q, want %q", tc.name, got, want)
		}
	}
}

// 从 POST /v1/responses 入口走到交给上游 WebSocket 的请求体，与线上路径一致。
func TestResponsesKeepsRequiredInputItemIDsOnUpstreamWebsocket(t *testing.T) {
	handler, _ := newChatStreamTerminalTestHandler(t, nil)
	previousForce := handler.store.CodexForceWebsocket()
	handler.store.SetCodexForceWebsocket(true)
	t.Cleanup(func() { handler.store.SetCodexForceWebsocket(previousForce) })

	var upstreamBody []byte
	previousExec := WebsocketExecuteFunc
	t.Cleanup(func() { WebsocketExecuteFunc = previousExec })
	WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, requestBody []byte, _, _, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		upstreamBody = append([]byte(nil), requestBody...)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(
			`data: {"type":"response.output_text.delta","delta":"ok"}` + "\n\n" +
				`data: {"type":"response.completed","response":{"id":"resp_ids","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1}}}` + "\n\n"))}, nil
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(responsesInputItemIDBody()))
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Request.Header.Set("User-Agent", "Go-http-client/2.0")
	handler.Responses(ctx)

	if len(upstreamBody) == 0 {
		t.Fatalf("upstream websocket not called: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if store := gjson.GetBytes(upstreamBody, "store"); store.Raw != "false" {
		t.Fatalf("store = %q, want false", store.Raw)
	}
	assertResponsesInputItemIDs(t, upstreamBody)
}

// 下游走 WebSocket 时的请求整理路径。
func TestResponsesWebSocketTurnKeepsRequiredInputItemIDs(t *testing.T) {
	body, _ := prepareResponsesWebSocketTurnBody([]byte(responsesInputItemIDBody()))
	assertResponsesInputItemIDs(t, body)
}

// 官方客户端开启原样保留后，所有类型的 id 都不动。
func TestOfficialClientInputItemIDsStayUntouched(t *testing.T) {
	t.Setenv("CODEX_PRESERVE_OFFICIAL_REQUEST_FIELDS", "true")
	var body map[string]any
	if err := json.Unmarshal(officialFieldsFixture("turn"), &body); err != nil {
		t.Fatal(err)
	}
	var items []any
	for _, tc := range responsesInputItemIDCases {
		var item any
		if err := json.Unmarshal([]byte(tc.item), &item); err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	body["input"] = items
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	prepared, _ := PrepareResponsesBody(raw)
	for i, tc := range responsesInputItemIDCases {
		if got, want := gjson.GetBytes(prepared, "input").Array()[i].Get("id").Raw, gjson.Get(tc.item, "id").Raw; got != want {
			t.Errorf("%s: official id = %q, want %q", tc.name, got, want)
		}
	}
}
