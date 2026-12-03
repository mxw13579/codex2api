package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

func configureWebSearchFunctionNameForTest(t *testing.T, value string) {
	t.Helper()
	previous := codexWebSearchFunctionNameValue.Load()
	t.Cleanup(func() {
		if previous == nil {
			codexWebSearchFunctionNameValue.Store("")
			return
		}
		codexWebSearchFunctionNameValue.Store(previous)
	})
	t.Setenv(codexWebSearchFunctionNameEnv, value)
	if err := ConfigureCodexWebSearchFunctionNameFromEnv(); err != nil {
		t.Fatal(err)
	}
}

func TestCodexWebSearchFunctionNameConfiguration(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	if CodexWebSearchFunctionName() != "search_web" {
		t.Fatalf("default = %q, want search_web", CodexWebSearchFunctionName())
	}
	for _, value := range []string{"codex2api_web_search", "lookup-web", " find_2 ", strings.Repeat("a", 64)} {
		t.Setenv(codexWebSearchFunctionNameEnv, value)
		if err := ConfigureCodexWebSearchFunctionNameFromEnv(); err != nil || CodexWebSearchFunctionName() != strings.TrimSpace(value) {
			t.Fatalf("valid %q -> %q (%v)", value, CodexWebSearchFunctionName(), err)
		}
	}
	t.Setenv(codexWebSearchFunctionNameEnv, "search_web")
	if err := ConfigureCodexWebSearchFunctionNameFromEnv(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{strings.Repeat("a", 65), "web search", "search.web", "搜索", "a/b"} {
		t.Setenv(codexWebSearchFunctionNameEnv, value)
		if err := ConfigureCodexWebSearchFunctionNameFromEnv(); err == nil {
			t.Fatalf("invalid name %q accepted", value)
		}
		if CodexWebSearchFunctionName() != "search_web" {
			t.Fatal("invalid configuration changed the effective name")
		}
	}
}

func TestPrepareCodexWebSearchFunctionNameAndDescription(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	prepare := func(t *testing.T, clientTools string) (string, []byte) {
		t.Helper()
		body := []byte(`{"model":"fixture-model","input":[],"tools":[{"type":"web_search"}` + clientTools + `],"tool_choice":{"type":"web_search"}}`)
		out, bridge, err := prepareAnthropicCodexWebSearch(body, nil)
		if err != nil || bridge == nil {
			t.Fatalf("prepare failed: %v", err)
		}
		if gjson.GetBytes(out, "tools.0.name").String() != bridge.name || gjson.GetBytes(out, "tool_choice.name").String() != bridge.name {
			t.Fatalf("tool table / tool_choice disagree with %q: %s", bridge.name, out)
		}
		return bridge.name, out
	}
	name, out := prepare(t, "")
	if name != "search_web" {
		t.Fatalf("name = %q, want search_web", name)
	}
	description := gjson.GetBytes(out, "tools.0.description").String()
	for _, banned := range []string{"codex", "official", "codex2api"} {
		if strings.Contains(strings.ToLower(description), banned) || strings.Contains(strings.ToLower(string(out)), "codex2api") {
			t.Fatalf("description/tool table carries %q: %s", banned, out)
		}
	}
	collide := `,{"type":"function","name":"search_web","parameters":{"type":"object"}}`
	for i := 0; i < 3; i++ {
		if got, _ := prepare(t, collide); got != "search_web_2" {
			t.Fatalf("collision suffix not deterministic: %q", got)
		}
	}
	if got, _ := prepare(t, collide+`,{"type":"function","name":"search_web_2","parameters":{"type":"object"}}`); got != "search_web_3" {
		t.Fatalf("second collision = %q, want search_web_3", got)
	}
	long := strings.Repeat("s", 64)
	if got := codexWebSearchFunctionNameAvoiding(long, map[string]bool{long: true}); len(got) != 64 || got != strings.Repeat("s", 62)+"_2" {
		t.Fatalf("suffixed name exceeds 64 characters: %q", got)
	}
	// 验收 3：设回旧名字时与 1.0.29 相同。
	configureWebSearchFunctionNameForTest(t, "codex2api_web_search")
	if got, _ := prepare(t, ""); got != "codex2api_web_search" {
		t.Fatalf("legacy name = %q", got)
	}
}

// codexWebSearchConversation 跑两轮 Responses 对话：第一轮模型调用一次搜索、号池代搜后
// 续一轮拿到答案；第二轮带 previous_response_id，号池把私有回放（含搜索调用）放进 input。
// 返回每一次上游 /responses 请求体与两轮的下游响应。
func codexWebSearchConversation(t *testing.T, callName string, clientTools []any) (upstream [][]byte, downstream [][]byte) {
	t.Helper()
	setupSearchContextLoopback(t)
	script := [][]string{
		{searchContextReasoning, fmt.Sprintf(`{"type":"function_call","id":"fc_one","call_id":"search_one","name":%q,"arguments":"{\"query\":\"synthetic query\"}"}`, callName)},
		{searchContextMessage("initial answer")},
		{searchContextMessage("continued")},
	}
	var mu sync.Mutex
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		n := int(calls.Add(1)) - 1
		if n >= len(script) {
			t.Error("unexpected upstream round")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		upstream = append(upstream, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, searchContextSSE(fmt.Sprintf("resp_real_%d", n), script[n]...))
	}))
	t.Cleanup(server.Close)
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "search-name-fixture"})
	store := newContinuationCodexStore()
	t.Cleanup(store.Stop)
	handler := NewHandler(store, nil, nil, nil)
	previous := ""
	for turn, input := range []string{"root", "next"} {
		request := map[string]any{"model": "gpt-5.5", "stream": true, "store": true,
			"input": []any{map[string]any{"role": "user", "content": input}},
			"tools": append([]any{map[string]any{"type": "web_search"}}, clientTools...)}
		if previous != "" {
			request["previous_response_id"] = previous
		}
		raw, _ := json.Marshal(request)
		response := invokeResponsesHandler(t, handler.Responses, raw)
		if response.Code != http.StatusOK {
			t.Fatalf("turn %d status=%d body=%s", turn, response.Code, response.Body.String())
		}
		downstream = append(downstream, response.Body.Bytes())
		previous = searchContextTerminal(t, response.Body.Bytes(), true).Get("id").String()
	}
	if int(calls.Load()) != len(script) {
		t.Fatalf("upstream rounds = %d, want %d", calls.Load(), len(script))
	}
	return upstream, downstream
}

// 验收 5：工具表、tool_choice、后续轮 input 里重建的调用记录用的是同一个最终名字，两轮一致；
// 客户端自带同名函数时后缀确定且两轮一致；下游看到的事件不含该名字。
func TestCodexWebSearchFunctionNameConsistentAcrossTurns(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	clientTools := []any{map[string]any{"type": "function", "name": "search_web", "parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}
	upstream, downstream := codexWebSearchConversation(t, "search_web_2", clientTools)
	for round, body := range upstream {
		names := map[string]bool{}
		for _, tool := range gjson.GetBytes(body, "tools").Array() {
			if tool.Get("type").String() == "function" {
				names[tool.Get("name").String()] = true
			}
		}
		if !names["search_web_2"] || !names["search_web"] || len(names) != 2 {
			t.Fatalf("round %d tool table = %v, want the client function plus search_web_2", round, names)
		}
		// 只看工具表、tool_choice 与 input：测试默认设置里的生图桥接提示词不在本项范围。
		for _, path := range []string{"tools", "tool_choice", "input"} {
			if strings.Contains(strings.ToLower(gjson.GetBytes(body, path).Raw), "codex2api") {
				t.Fatalf("round %d %s carries the gateway name: %s", round, path, body)
			}
		}
		if round == 0 {
			continue
		}
		// 第一轮的续轮与第二轮：input 里重建的搜索调用记录用同一个名字。
		found := false
		for _, item := range gjson.GetBytes(body, "input").Array() {
			if item.Get("type").String() == "function_call" && item.Get("call_id").String() == "search_one" {
				found = true
				if item.Get("name").String() != "search_web_2" {
					t.Fatalf("round %d replayed call name = %q", round, item.Get("name").String())
				}
			}
		}
		if !found {
			t.Fatalf("round %d lost the replayed search call: %s", round, body)
		}
	}
	for turn, body := range downstream {
		if strings.Contains(string(body), "search_web_2") || (turn == 0) != strings.Contains(string(body), "web_search_call") {
			t.Fatalf("turn %d downstream exposed the private function or lost the search item: %s", turn, body)
		}
	}
}

var downstreamVolatile = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32}|"created_at":\d+`)

// 改名前后下游看到的事件相同（只差每次随机生成的标识）。
func TestCodexWebSearchFunctionNameDownstreamUnchanged(t *testing.T) {
	run := func(name string) [][]byte {
		var out [][]byte
		t.Run(name, func(t *testing.T) {
			configureWebSearchFunctionNameForTest(t, name)
			_, downstream := codexWebSearchConversation(t, name, nil)
			for _, body := range downstream {
				out = append(out, downstreamVolatile.ReplaceAll(body, []byte("X")))
			}
		})
		return out
	}
	legacy, current := run("codex2api_web_search"), run("search_web")
	if len(legacy) != 2 || len(current) != 2 {
		t.Fatal("conversation did not complete")
	}
	for turn := range legacy {
		if !bytes.Equal(legacy[turn], current[turn]) {
			t.Fatalf("turn %d downstream differs:\nlegacy:  %s\ncurrent: %s", turn, legacy[turn], current[turn])
		}
	}
}

// D.1：每完成一次上游搜索打一行日志，只含来源、账号、状态码、耗时、结果条数。
func TestCodexAlphaSearchSuccessLog(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	previousOutput, previousFlags := log.Writer(), log.Flags()
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	const query = "private-query-fixture"
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"output":"ok","results":[{"url":"https://example.test/a"},{"url":"https://example.test/b"}]}`)
	}))
	t.Cleanup(search.Close)
	previousURL := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = search.URL
	t.Cleanup(func() { codexAlphaSearchURLForTest = previousURL })

	account := &auth.Account{DBID: 37, AccessToken: "secret-token-fixture", AccountID: "acct-fixture"}
	raw := []byte(`{"id":"srch_1","model":"gpt-5.5","commands":{"search_query":[{"q":"` + query + `"}]}}`)
	if _, err := ForwardCodexAlphaSearch(context.Background(), account, "", raw, http.Header{}, nil, "downstream-key-fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := forwardCodexAlphaSearch(context.Background(), codexSearchSourceBridge, account, "", raw, http.Header{}, nil, "downstream-key-fixture"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	output := buf.String()
	mu.Unlock()
	lines := []string{}
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "[CodexSearch]") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("want 2 search log lines, got %q", output)
	}
	line := regexp.MustCompile(`\[CodexSearch\] source=(direct|bridge) account=37 status=200 elapsed_ms=\d+ results=2$`)
	for i, want := range []string{"direct", "bridge"} {
		if !line.MatchString(lines[i]) || !strings.Contains(lines[i], "source="+want) {
			t.Fatalf("log line %d = %q", i, lines[i])
		}
		for _, banned := range []string{query, "secret-token-fixture", "downstream-key-fixture", "acct-fixture", search.URL, "srch_1"} {
			if strings.Contains(lines[i], banned) {
				t.Fatalf("log line leaks %q: %q", banned, lines[i])
			}
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestIsCodexWebSearchBridgeCallName(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "lookup_web")
	for name, want := range map[string]bool{
		"codex2api_web_search": true, "codex2api_web_search_1a2b3c4d": true, "codex2api_web_search_1A2B3C4D": false,
		"codex2api_web_search_2": false, "codex2api_web_search_1a2b3c4": false,
		"lookup_web": true, "lookup_web_2": true, "lookup_web_17": true, "lookup_web_1": false, "lookup_web_02": false, "lookup_web_x": false,
		"search_web": true, "search_web_3": true, "web_search": false, "Read": false, "search_web_": false,
	} {
		if got := isCodexWebSearchBridgeCallName(name); got != want {
			t.Fatalf("%q = %v, want %v", name, got, want)
		}
	}
}

// 历史里的桥接调用改成当轮名字；客户端自己的同名函数调用、没有配对结果的、结果不是 JSON
// 对象的、名字是客户端当轮声明的工具名的，一律不改。
func TestPrepareCodexWebSearchRewritesReplayedBridgeCalls(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	call := func(name, id string) string {
		return fmt.Sprintf(`{"type":"function_call","call_id":%q,"name":%q,"arguments":"{}"}`, id, name)
	}
	output := func(id, out string) string {
		return fmt.Sprintf(`{"type":"function_call_output","call_id":%q,"output":%q}`, id, out)
	}
	input := strings.Join([]string{
		call("search_web", "client_own"), output("client_own", `{"ok":true}`),
		call("codex2api_web_search_1a2b3c4d", "bridge_legacy"), output("bridge_legacy", `{"output":"x","results":[]}`),
		call("codex2api_web_search", "bridge_failed"), output("bridge_failed", `{"error":"unavailable"}`),
		call("codex2api_web_search", "unpaired"),
		call("codex2api_web_search", "text_output"), output("text_output", "plain text"),
		call("codex2api_web_search_9f8e7d6c", "declared_legacy"), output("declared_legacy", `{"ok":true}`),
	}, ",")
	body := []byte(`{"model":"fixture-model","input":[` + input + `],"tools":[{"type":"web_search"},{"type":"function","name":"search_web","parameters":{"type":"object"}},{"type":"function","name":"codex2api_web_search_9f8e7d6c","parameters":{"type":"object"}}]}`)
	out, bridge, err := prepareAnthropicCodexWebSearch(body, nil)
	if err != nil || bridge == nil || bridge.name != "search_web_2" {
		t.Fatalf("prepare failed: %v %+v", err, bridge)
	}
	want := map[string]string{
		"client_own": "search_web", "bridge_legacy": "search_web_2", "bridge_failed": "search_web_2",
		"unpaired": "codex2api_web_search", "text_output": "codex2api_web_search", "declared_legacy": "codex2api_web_search_9f8e7d6c",
	}
	for _, item := range gjson.GetBytes(out, "input").Array() {
		if item.Get("type").String() != "function_call" {
			continue
		}
		if got := item.Get("name").String(); got != want[item.Get("call_id").String()] {
			t.Fatalf("%s name = %q, want %q", item.Get("call_id").String(), got, want[item.Get("call_id").String()])
		}
	}
	if !bridge.isName("codex2api_web_search_1a2b3c4d") || !bridge.isName("codex2api_web_search") || bridge.isName("search_web") || bridge.isName("codex2api_web_search_9f8e7d6c") {
		t.Fatalf("aliases = %v", bridge.aliases)
	}
	// 当轮不声明托管搜索时（不走桥接）也改名，目标是避开客户端工具名后的当前配置名。
	noBridge := []byte(`{"model":"fixture-model","input":[` + call("codex2api_web_search", "s1") + `,` + output("s1", `{"results":[]}`) + `]}`)
	rewritten, _ := rewriteCodexSearchReplayCallNames(noBridge, codexWebSearchFunctionNameAvoiding(CodexWebSearchFunctionName(), codexDeclaredToolNames(noBridge)), codexDeclaredToolNames(noBridge))
	if gjson.GetBytes(rewritten, "input.0.name").String() != "search_web" || strings.Contains(string(rewritten), "codex2api") {
		t.Fatalf("no-bridge replay not rewritten: %s", rewritten)
	}
}

// 升级前（旧名）存下的搜索回放，升级后带 previous_response_id 续上：发给上游的 input 只有
// 当前名字、没有 codex2api；模型照历史调旧名时照样按桥接代搜、下游看不到函数调用；
// 之后不再声明搜索工具的一轮也不带旧名。
func TestCodexWebSearchLegacyReplayContinuesWithCurrentName(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "codex2api_web_search")
	setupSearchContextLoopback(t)
	legacyCall := func(id string) string {
		return fmt.Sprintf(`{"type":"function_call","id":"fc_%s","call_id":%q,"name":"codex2api_web_search","arguments":"{\"query\":\"synthetic query\"}"}`, id, id)
	}
	script := [][]string{
		{searchContextReasoning, legacyCall("search_one")}, // 第一轮（旧版本）：模型调旧名
		{searchContextMessage("initial answer")},
		{legacyCall("search_two")}, // 第二轮（升级后）：模型照历史仍调旧名
		{searchContextMessage("continued")},
		{searchContextMessage("finished")}, // 第三轮：不再声明搜索
	}
	var mu sync.Mutex
	var upstream [][]byte
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		n := int(calls.Add(1)) - 1
		if n >= len(script) {
			t.Error("unexpected upstream round")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		upstream = append(upstream, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, searchContextSSE(fmt.Sprintf("resp_real_%d", n), script[n]...))
	}))
	t.Cleanup(server.Close)
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "search-legacy-fixture"})
	store := newContinuationCodexStore()
	t.Cleanup(store.Stop)
	handler := NewHandler(store, nil, nil, nil)
	previous := ""
	var downstream [][]byte
	for turn, input := range []string{"root", "next", "last"} {
		if turn == 1 {
			configureWebSearchFunctionNameForTest(t, "") // 升级：回到默认名 search_web
		}
		request := map[string]any{"model": "gpt-5.5", "stream": true, "store": true,
			"input": []any{map[string]any{"role": "user", "content": input}}}
		if turn < 2 {
			request["tools"] = []any{map[string]any{"type": "web_search"}}
		}
		if previous != "" {
			request["previous_response_id"] = previous
		}
		raw, _ := json.Marshal(request)
		response := invokeResponsesHandler(t, handler.Responses, raw)
		if response.Code != http.StatusOK {
			t.Fatalf("turn %d status=%d body=%s", turn, response.Code, response.Body.String())
		}
		downstream = append(downstream, response.Body.Bytes())
		previous = searchContextTerminal(t, response.Body.Bytes(), true).Get("id").String()
	}
	if int(calls.Load()) != len(script) {
		t.Fatalf("upstream rounds = %d, want %d", calls.Load(), len(script))
	}
	for round := 2; round < len(upstream); round++ {
		body := upstream[round]
		for _, path := range []string{"tools", "tool_choice", "input"} {
			if strings.Contains(strings.ToLower(gjson.GetBytes(body, path).Raw), "codex2api") {
				t.Fatalf("round %d %s still carries the legacy name: %s", round, path, gjson.GetBytes(body, path).Raw)
			}
		}
		names := 0
		for _, item := range gjson.GetBytes(body, "input").Array() {
			if item.Get("type").String() == "function_call" {
				names++
				if item.Get("name").String() != "search_web" {
					t.Fatalf("round %d replayed call %s name = %q", round, item.Get("call_id").String(), item.Get("name").String())
				}
			}
		}
		if want := map[int]int{2: 1, 3: 2, 4: 2}[round]; names != want {
			t.Fatalf("round %d has %d replayed search calls, want %d: %s", round, names, want, body)
		}
	}
	for turn := 1; turn < len(downstream); turn++ {
		body := string(downstream[turn])
		if strings.Contains(body, `"function_call"`) || strings.Contains(body, "codex2api_web_search") || strings.Contains(body, "search_web") {
			t.Fatalf("turn %d downstream exposed the private function call: %s", turn, body)
		}
	}
	if !strings.Contains(string(downstream[1]), "web_search_call") {
		t.Fatal("turn 1 lost the search item for the legacy-named call")
	}
}

// largeUnrelatedReplayBody 构造约 2 MB、pairs 对 function_call / function_call_output
// （每条输出约 6.5 KB 的 JSON 对象字符串）的请求体；extra 追加在 input 末尾。
func largeUnrelatedReplayBody(t *testing.T, pairs int, extra ...string) []byte {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"content": strings.Repeat("line of tool output without candidate names\n", 150)})
	items := make([]string, 0, 2*pairs+len(extra))
	for i := 0; i < pairs; i++ {
		id := fmt.Sprintf("call_%04d", i)
		items = append(items,
			fmt.Sprintf(`{"type":"function_call","call_id":%q,"name":"Read","arguments":"{}"}`, id),
			fmt.Sprintf(`{"type":"function_call_output","call_id":%q,"output":%q}`, id, payload))
	}
	items = append(items, extra...)
	return []byte(`{"model":"fixture-model","tools":[{"type":"web_search"},{"type":"function","name":"Read","parameters":{"type":"object"}}],"input":[` + strings.Join(items, ",") + `]}`)
}

func sameSlice(a, b []byte) bool { return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0] }

// 性能护栏：几乎每个 Codex 请求都会经过这段逻辑。不含任何候选名字时两条入口都必须
// 常数级分配并原样返回同一个切片；只有 1 条旧名桥接调用时也不得逐条处理无关输出。
func TestCodexSearchReplayRewriteAllocationGuard(t *testing.T) {
	configureWebSearchFunctionNameForTest(t, "")
	body := largeUnrelatedReplayBody(t, 300)
	if len(body) < 1_900_000 {
		t.Fatalf("fixture too small: %d bytes", len(body))
	}
	taken := codexDeclaredToolNames(body)
	var out []byte
	plain := testing.AllocsPerRun(20, func() { out = rewriteCodexSearchReplayForPlainRequest(body) })
	if !sameSlice(out, body) {
		t.Fatal("plain entry did not return the original slice")
	}
	bridged := testing.AllocsPerRun(20, func() { out, _ = rewriteCodexSearchReplayCallNames(body, "search_web", taken) })
	if !sameSlice(out, body) {
		t.Fatal("bridge entry did not return the original slice")
	}
	t.Logf("no candidate names: plain entry %.0f allocs, bridge entry %.0f allocs (%d bytes, 600 items)", plain, bridged, len(body))
	if plain > 2 || bridged > 2 {
		t.Fatalf("prefilter must skip without allocating: plain=%.0f bridge=%.0f", plain, bridged)
	}

	legacy := []string{
		`{"type":"function_call","call_id":"bridge_one","name":"codex2api_web_search","arguments":"{\"query\":\"q\"}"}`,
		`{"type":"function_call_output","call_id":"bridge_one","output":"{\"results\":[]}"}`,
	}
	mixed := largeUnrelatedReplayBody(t, 300, legacy...)
	var aliases map[string]bool
	allocs := testing.AllocsPerRun(10, func() { out, aliases = rewriteCodexSearchReplayCallNames(mixed, "search_web", taken) })
	t.Logf("one legacy call among 300 unrelated outputs: %.0f allocs", allocs)
	if allocs > 40 {
		t.Fatalf("rewrite allocated per unrelated output: %.0f allocs for 300 outputs", allocs)
	}
	if !aliases["codex2api_web_search"] || len(aliases) != 1 {
		t.Fatalf("aliases = %v", aliases)
	}
	renamed := 0
	for _, item := range gjson.GetBytes(out, "input").Array() {
		switch item.Get("name").String() {
		case "search_web":
			renamed++
			if item.Get("call_id").String() != "bridge_one" {
				t.Fatalf("renamed the wrong call: %s", item.Raw)
			}
		case "codex2api_web_search":
			t.Fatal("legacy call not renamed")
		}
	}
	if renamed != 1 || len(out) != len(mixed)-len("codex2api_web_search")+len("search_web") {
		t.Fatalf("renamed %d calls; size %d -> %d", renamed, len(mixed), len(out))
	}
	plainMixed := rewriteCodexSearchReplayForPlainRequest(mixed)
	if strings.Contains(string(plainMixed), "codex2api") {
		t.Fatal("plain entry left the legacy name")
	}
}
