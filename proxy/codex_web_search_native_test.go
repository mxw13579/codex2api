package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestCodexResponsesWebSearchModeConfiguration(t *testing.T) {
	configureResponsesWebSearchModeForTest(t, "")
	if CodexResponsesWebSearchMode() != CodexResponsesWebSearchModeNative {
		t.Fatalf("unset default = %q, want native", CodexResponsesWebSearchMode())
	}
	for value, want := range map[string]string{
		"native":   CodexResponsesWebSearchModeNative,
		" BRIDGE ": CodexResponsesWebSearchModeBridge,
		"Native":   CodexResponsesWebSearchModeNative,
	} {
		t.Setenv(codexResponsesWebSearchModeEnv, value)
		if err := ConfigureCodexResponsesWebSearchModeFromEnv(); err != nil || CodexResponsesWebSearchMode() != want {
			t.Fatalf("%q -> %q (%v), want %q", value, CodexResponsesWebSearchMode(), err, want)
		}
	}
	configureResponsesWebSearchModeForTest(t, CodexResponsesWebSearchModeNative)
	for _, invalid := range []string{"passthrough", "on", "0", "native,bridge"} {
		t.Setenv(codexResponsesWebSearchModeEnv, invalid)
		if err := ConfigureCodexResponsesWebSearchModeFromEnv(); err == nil {
			t.Fatalf("invalid mode %q accepted", invalid)
		}
		if CodexResponsesWebSearchMode() != CodexResponsesWebSearchModeNative {
			t.Fatal("invalid configuration mutated effective mode")
		}
	}
}

func TestCodexResponsesNativeWebSearchPassthroughAndReplay(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	setupSearchContextLoopback(t)
	configureResponsesWebSearchModeForTest(t, CodexResponsesWebSearchModeNative)

	var alphaSearchCalls atomic.Int32
	alphaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		alphaSearchCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(alphaServer.Close)
	codexAlphaSearchURLForTest = alphaServer.URL

	var upstreamBodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamBodies = append(upstreamBodies, readUpstreamRequestBody(r))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, searchContextSSE("resp_native_1", searchContextMessage("Native web search result")))
	}))
	t.Cleanup(server.Close)
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "native-web-search-fixture"})
	store := newContinuationCodexStore()
	t.Cleanup(store.Stop)
	handler := NewHandler(store, nil, nil, nil)

	reqBody := []byte(`{
		"model":"gpt-5.5",
		"stream":true,
		"tools":[
			{
				"type":"web_search_preview",
				"external_web_access":true,
				"indexed_web_access":true,
				"search_content_types":["text"],
				"user_location":{"type":"approximate","country":"US"},
				"filters":{"allowed_domains":["openai.com"]}
			}
		],
		"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search_preview"}]},
		"input":[
			{"role":"user","content":"look it up"},
			{"type":"function_call","call_id":"call_hist_1","name":"codex2api_web_search","arguments":"{\"query\":\"prior\"}"},
			{"type":"function_call_output","call_id":"call_hist_1","output":"{\"output\":\"cached prior\"}"}
		]
	}`)
	recorder := invokeResponsesHandler(t, handler.Responses, reqBody)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if alphaSearchCalls.Load() != 0 {
		t.Fatalf("native mode unexpectedly hit /alpha/search %d times", alphaSearchCalls.Load())
	}
	if len(upstreamBodies) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(upstreamBodies))
	}
	sent := upstreamBodies[0]
	if got := gjson.GetBytes(sent, "tools.0.type").String(); got != "web_search" {
		t.Fatalf("tools.0.type = %q, want web_search: %s", got, sent)
	}
	if !gjson.GetBytes(sent, "tools.0.external_web_access").Bool() ||
		!gjson.GetBytes(sent, "tools.0.indexed_web_access").Bool() ||
		gjson.GetBytes(sent, "tools.0.search_content_types.0").String() != "text" ||
		gjson.GetBytes(sent, "tools.0.user_location.country").String() != "US" ||
		gjson.GetBytes(sent, "tools.0.filters.allowed_domains.0").String() != "openai.com" {
		t.Fatalf("hosted web_search fields were stripped: %s", gjson.GetBytes(sent, "tools.0").Raw)
	}
	if got := gjson.GetBytes(sent, "tool_choice.tools.0.type").String(); got != "web_search" {
		t.Fatalf("tool_choice.allowed_tools type = %q, want web_search", got)
	}
	if strings.Contains(gjson.GetBytes(sent, "tools").Raw, `"search_web"`) {
		t.Fatalf("native mode rewrote tools to bridge search_web: %s", sent)
	}
	if got := gjson.GetBytes(sent, "input.1.name").String(); got != "search_web" {
		t.Fatalf("legacy codex2api_web_search history item name = %q, want search_web", got)
	}

	// 验证单对象 tool_choice {"type":"web_search_preview"} 也会规范化为 {"type":"web_search"}。
	choiceBody := map[string]any{"tool_choice": map[string]any{"type": "web_search_preview"}}
	if !normalizeResponsesToolChoice(choiceBody) {
		t.Fatal("expected single tool_choice web_search_preview to normalize")
	}
	if got := choiceBody["tool_choice"].(map[string]any)["type"]; got != "web_search" {
		t.Fatalf("single tool_choice normalize = %q, want web_search", got)
	}
}

func TestAnthropicMessagesStillUsesBridgeWhenResponsesNativeEnabled(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	configureResponsesWebSearchModeForTest(t, CodexResponsesWebSearchModeNative)

	previous := CurrentRuntimeSettings()
	runtime := previous
	runtime.CodexForceWebsocket = false
	ApplyRuntimeSettings(runtime)
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })

	searchCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searchCalls++
		_, _ = io.WriteString(w, `{"output":"Go official website https://go.dev/","results":[{"url":"https://go.dev/","title":"Go"}]}`)
	}))
	t.Cleanup(upstream.Close)
	previousURL := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = upstream.URL
	t.Cleanup(func() { codexAlphaSearchURLForTest = previousURL })

	handler, calls := newAnthropicStreamFailureTestHandler(t, func(call int32, w http.ResponseWriter) {
		if call == 1 {
			writeCodexSSE(w, codexSearchTestCompleted(codexSearchTestCall(CodexWebSearchFunctionName(), "Go language")))
		} else {
			writeCodexSSE(w, codexSearchTestCompleted(map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "Go: https://go.dev/"}}}))
		}
	})
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	raw, _ := json.Marshal(map[string]any{
		"model":      "claude-sonnet-5-5",
		"stream":     true,
		"max_tokens": 100,
		"tools":      []any{map[string]any{"type": "web_search_20250305", "name": "web_search", "max_uses": 1}},
		"messages":   []any{map[string]any{"role": "user", "content": "Search Go official website"}},
	})
	ctx.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(raw))
	handler.Messages(ctx)
	if recorder.Code != http.StatusOK || calls.Load() != 2 || searchCalls != 1 || !strings.Contains(recorder.Body.String(), "web_search_tool_result") {
		t.Fatalf("Messages bridge regressed under native Responses mode: status=%d rounds=%d searches=%d body=%s", recorder.Code, calls.Load(), searchCalls, recorder.Body.String())
	}
}

func TestRelocateCodexResponsesLiteWebSearchTools(t *testing.T) {
	raw := []byte(`{
		"model":"gpt-5.4",
		"input":[
			{"role":"user","content":"hi"},
			{"type":"compaction_trigger"}
		],
		"tools":[
			{"type":"web_search","external_web_access":true},
			{"type":"function","name":"get_weather","parameters":{"type":"object"}}
		]
	}`)
	httpOut := normalizeCodexResponsesLiteBody(raw, true)
	if gjson.GetBytes(httpOut, "tools.#").Int() != 1 || gjson.GetBytes(httpOut, "tools.0.name").String() != "get_weather" {
		t.Fatalf("expected only function tool in top-level tools: %s", gjson.GetBytes(httpOut, "tools").Raw)
	}
	if got := gjson.GetBytes(httpOut, "input.1.type").String(); got != "additional_tools" {
		t.Fatalf("expected additional_tools before compaction_trigger, got input.1=%q: %s", got, gjson.GetBytes(httpOut, "input").Raw)
	}
	if got := gjson.GetBytes(httpOut, "input.1.tools.0.type").String(); got != "web_search" {
		t.Fatalf("expected web_search inside additional_tools, got %s", gjson.GetBytes(httpOut, "input.1").Raw)
	}
	if got := gjson.GetBytes(httpOut, "input.2.type").String(); got != "compaction_trigger" {
		t.Fatalf("compaction_trigger must remain last, got %q", got)
	}

	// Only web_search in top-level tools: tools key should be removed cleanly on HTTP Lite.
	onlySearch := []byte(`{"model":"gpt-5.4","input":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]}`)
	httpOnlyOut := normalizeCodexResponsesLiteBody(onlySearch, true)
	if gjson.GetBytes(httpOnlyOut, "tools").Exists() {
		t.Fatalf("expected top-level tools removed when only web_search present: %s", httpOnlyOut)
	}
	if gjson.GetBytes(httpOnlyOut, "input.1.tools.0.type").String() != "web_search" {
		t.Fatalf("expected web_search relocated to additional_tools: %s", httpOnlyOut)
	}

	// WS Lite (stripHostedTools=false) leaves top-level hosted web_search untouched.
	wsOut := normalizeCodexResponsesLiteBody(raw, false)
	if gjson.GetBytes(wsOut, "tools.0.type").String() != "web_search" {
		t.Fatalf("WS Lite unexpectedly relocated hosted web_search: %s", wsOut)
	}
}

func TestEnsureCodexWebSearchToolForHistory(t *testing.T) {
	// 1. Standard Responses: history has web_search_call without web_search -> inject cached-only + tool_choice=none.
	noTools := []byte(`{"model":"gpt-5.4","input":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"q"}},{"role":"user","content":"next"}]}`)
	out1 := ensureCodexWebSearchToolForHistory(noTools, false)
	if gjson.GetBytes(out1, "tools.0.type").String() != "web_search" ||
		gjson.GetBytes(out1, "tools.0.external_web_access").Bool() != false ||
		gjson.GetBytes(out1, "tool_choice").String() != "none" {
		t.Fatalf("history injection mismatch: %s", out1)
	}

	// 2. HTTP Responses Lite (useAdditionalTools=true): injects into additional_tools before compaction_trigger.
	liteNoTools := []byte(`{"model":"gpt-5.4","input":[{"type":"web_search_call","id":"ws_1","status":"completed"},{"type":"compaction_trigger"}]}`)
	out2 := ensureCodexWebSearchToolForHistory(liteNoTools, true)
	if gjson.GetBytes(out2, "input.1.type").String() != "additional_tools" ||
		gjson.GetBytes(out2, "input.1.tools.0.type").String() != "web_search" ||
		gjson.GetBytes(out2, "input.1.tools.0.external_web_access").Bool() != false ||
		gjson.GetBytes(out2, "input.2.type").String() != "compaction_trigger" ||
		gjson.GetBytes(out2, "tool_choice").String() != "none" {
		t.Fatalf("lite history injection mismatch: %s", out2)
	}

	// 3. Caller already declared a function tool -> appends cached-only web_search without forcing tool_choice=none.
	withFn := []byte(`{"model":"gpt-5.4","tools":[{"type":"function","name":"read_file"}],"input":[{"type":"web_search_call","id":"ws_1"}]}`)
	out3 := ensureCodexWebSearchToolForHistory(withFn, false)
	if gjson.GetBytes(out3, "tools.#").Int() != 2 || gjson.GetBytes(out3, "tools.1.type").String() != "web_search" {
		t.Fatalf("expected cached web_search appended to tools: %s", out3)
	}
	if gjson.GetBytes(out3, "tool_choice").Exists() {
		t.Fatalf("tool_choice must not be pinned when caller declared tools: %s", out3)
	}

	// 4. Caller already declared web_search -> unchanged.
	alreadyTop := []byte(`{"model":"gpt-5.4","tools":[{"type":"web_search"}],"input":[{"type":"web_search_call","id":"ws_1"}]}`)
	if got := ensureCodexWebSearchToolForHistory(alreadyTop, false); !bytes.Equal(got, alreadyTop) {
		t.Fatalf("unexpected mutation when top-level web_search declared: %s", got)
	}
	alreadyAdditional := []byte(`{"model":"gpt-5.4","input":[{"type":"additional_tools","tools":[{"type":"web_search"}]},{"type":"web_search_call","id":"ws_1"}]}`)
	if got := ensureCodexWebSearchToolForHistory(alreadyAdditional, true); !bytes.Equal(got, alreadyAdditional) {
		t.Fatalf("unexpected mutation when additional_tools declares web_search: %s", got)
	}
}
