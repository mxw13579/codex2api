package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// 测试里的提示词全部是自己写的占位文本，不含任何官方提示词或线上数据。
const (
	devPromptText    = "You are Codex, a test prompt for developer_prompt.\nKeep <b>markup</b> & \"quotes\" as is."
	devPromptMarker  = "You are Codex, a test prompt"
	devPromptAltText = "You are Codex, another test prompt version.\nSecond line."
	devPromptModel   = "gpt-6.2-sol"
)

// devPromptItem 是 devPromptText 预期的注入项字节：键顺序固定、不带 id、不做 HTML 转义。
const devPromptItem = `{"type":"message","role":"developer","content":[{"type":"input_text","text":"You are Codex, a test prompt for developer_prompt.\nKeep <b>markup</b> & \"quotes\" as is."}]}`

func devPromptParams(extra string) string {
	textJSON, _ := json.Marshal(devPromptText)
	params := `"text":` + string(textJSON)
	if extra != "" {
		params += "," + extra
	}
	return "{" + params + "}"
}

func devPromptRulesJSON(extraParams string) string {
	return `{"developer_prompt":[{"models":["gpt-6.2-*"],"params":` + devPromptParams(extraParams) + `}]}`
}

// devPromptApply 按 ExecuteRequest 的方式（带选项）跑规则引擎。
func devPromptApply(body string, headers http.Header) []byte {
	return applyPayloadRulesToBodyWithOptions(nil, []byte(body), gjson.Get(body, "model").String(), headers, nil,
		payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
}

func devPromptThirdPartyHeaders() http.Header {
	return http.Header{"User-Agent": {"third-party-client/1.0"}}
}

func devPromptCount(t *testing.T, body []byte) int {
	t.Helper()
	count := 0
	for _, item := range gjson.GetBytes(body, "input").Array() {
		if item.Get("role").String() == "developer" && strings.HasPrefix(item.Get("content.0.text").String(), devPromptMarker) {
			count++
		}
	}
	return count
}

const devPromptUserBody = `{"model":"gpt-6.2-sol","stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`

// ==================== 解析 ====================

func TestDeveloperPromptParseRoundTrip(t *testing.T) {
	raw := `{"default":[{"models":["*"],"params":{"text.verbosity":"low"}}],"developer_prompt":[{"models":["gpt-6.2-sol","gpt-6.2-astra"],"headers":{"X-Client":"x*"},"params":` +
		devPromptParams(`"detect_prefixes":["You are Codex, a test prompt","You are Codex, another test"],"skip_when_client_instructions":false,"codex_user_agent_is_codex":false`) + `}]}`
	rs := mustParseRules(t, raw)
	if rs.IsEmpty() || len(rs.DeveloperPrompt) != 1 {
		t.Fatalf("developer_prompt rules = %d", len(rs.DeveloperPrompt))
	}
	compiled := rs.DeveloperPrompt[0].developerPrompt
	if compiled == nil {
		t.Fatal("developer_prompt rule was not compiled")
	}
	if string(compiled.item) != devPromptItem {
		t.Fatalf("item = %s\nwant %s", compiled.item, devPromptItem)
	}
	if compiled.skipWhenClientInstructions || compiled.codexUserAgentIsCodex {
		t.Fatalf("explicit false switches not honored: %+v", compiled)
	}
	if got := strings.Join(rs.developerPromptMarkers, "|"); got != "You are Codex, a test prompt|You are Codex, another test" {
		t.Fatalf("markers = %q", got)
	}

	normalized, err := NormalizePayloadRulesJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(normalized, `"developer_prompt":[`) {
		t.Fatalf("normalized output lost developer_prompt: %s", normalized)
	}
	// 编译结果不进入保存的 JSON：注入项的固定前缀、内部字段名都不应出现。
	for _, leaked := range []string{`"role":"developer"`, `"input_text"`, "developerPrompt", "markers", `"item"`} {
		if strings.Contains(normalized, leaked) {
			t.Fatalf("normalized output contains compiled field %q: %s", leaked, normalized)
		}
	}
	again := mustParseRules(t, normalized)
	if string(again.DeveloperPrompt[0].developerPrompt.item) != devPromptItem {
		t.Fatalf("round-trip item changed: %s", again.DeveloperPrompt[0].developerPrompt.item)
	}
	renormalized, err := NormalizePayloadRulesJSON(normalized)
	if err != nil || renormalized != normalized {
		t.Fatalf("normalize not stable: %v\n%s\n%s", err, normalized, renormalized)
	}
}

func TestDeveloperPromptParseDefaults(t *testing.T) {
	rs := mustParseRules(t, devPromptRulesJSON(""))
	compiled := rs.DeveloperPrompt[0].developerPrompt
	if !compiled.skipWhenClientInstructions || !compiled.codexUserAgentIsCodex {
		t.Fatalf("missing switches must default to true: %+v", compiled)
	}
	// 没配 detect_prefixes：取 text 第一行非空内容（去掉首尾空白）。
	if len(compiled.markers) != 1 || compiled.markers[0] != "You are Codex, a test prompt for developer_prompt." {
		t.Fatalf("derived markers = %q", compiled.markers)
	}
	rs = mustParseRules(t, devPromptRulesJSON(`"skip_when_client_instructions":null,"codex_user_agent_is_codex":true`))
	if c := rs.DeveloperPrompt[0].developerPrompt; !c.skipWhenClientInstructions || !c.codexUserAgentIsCodex {
		t.Fatalf("null/true switches must be true: %+v", c)
	}
	rs = mustParseRules(t, devPromptRulesJSON(`"skip_when_client_instructions":false`))
	if c := rs.DeveloperPrompt[0].developerPrompt; c.skipWhenClientInstructions || !c.codexUserAgentIsCodex {
		t.Fatalf("explicit false must be false, other default true: %+v", c)
	}
	// 第一行前面有空行、首尾空白。
	rs = mustParseRules(t, `{"developer_prompt":[{"params":{"text":"\n\n   You are Codex, leading blank lines   \nrest"}}]}`)
	if got := rs.DeveloperPrompt[0].developerPrompt.markers; len(got) != 1 || got[0] != "You are Codex, leading blank lines" {
		t.Fatalf("derived marker = %q", got)
	}
}

func TestDeveloperPromptParseIsEmptyAndNormalize(t *testing.T) {
	rs := mustParseRules(t, devPromptRulesJSON(""))
	if rs.IsEmpty() {
		t.Fatal("rule set with only developer_prompt must not be empty")
	}
	normalized, err := NormalizePayloadRulesJSON(devPromptRulesJSON(""))
	if err != nil || normalized == "{}" || !strings.HasPrefix(normalized, `{"developer_prompt":[`) {
		t.Fatalf("normalized = %q, %v", normalized, err)
	}
	// 没有这个分组的配置，Normalize 输出与原来一致（不多出键）。
	plain := `{"default":[{"models":["*"],"params":{"text.verbosity":"low"}}]}`
	got, err := NormalizePayloadRulesJSON(plain)
	if err != nil || got != plain {
		t.Fatalf("normalize changed a config without developer_prompt: %q %v", got, err)
	}
}

func TestDeveloperPromptParseRejects(t *testing.T) {
	long := strings.Repeat("x", developerPromptMaxTextBytes)
	cases := map[string]string{
		"unknown group":            `{"unknown_group":[]}`,
		"unknown param key":        devPromptRulesJSON(`"foo":1`),
		"case-variant key":         `{"developer_prompt":[{"params":{"Text":"You are Codex, a test prompt for case"}}]}`,
		"missing text":             `{"developer_prompt":[{"params":{"detect_prefixes":["You are Codex, a test prompt"]}}]}`,
		"null text":                `{"developer_prompt":[{"params":{"text":null}}]}`,
		"empty text":               `{"developer_prompt":[{"params":{"text":""}}]}`,
		"blank text":               `{"developer_prompt":[{"params":{"text":"  \n\t "}}]}`,
		"non-string text":          `{"developer_prompt":[{"params":{"text":42}}]}`,
		"too long text":            `{"developer_prompt":[{"params":{"text":"You are Codex, long prompt\n` + long + `"}}]}`,
		"short explicit marker":    devPromptRulesJSON(`"detect_prefixes":["You are Codex"]`),
		"blank explicit marker":    devPromptRulesJSON(`"detect_prefixes":["   "]`),
		"short derived marker":     `{"developer_prompt":[{"params":{"text":"Short line\nYou are Codex, a test prompt"}}]}`,
		"prefixes not array":       devPromptRulesJSON(`"detect_prefixes":"You are Codex, a test prompt"`),
		"switch not bool":          devPromptRulesJSON(`"skip_when_client_instructions":"yes"`),
		"switch not bool 2":        devPromptRulesJSON(`"codex_user_agent_is_codex":1`),
		"params not object":        `{"developer_prompt":[{"params":["text"]}]}`,
		"params null":              `{"developer_prompt":[{"params":null}]}`,
		"timezone rewritten":       `{"developer_prompt":[{"params":{"text":"You are Codex, a test prompt with env\n<environment_context><timezone>UTC</timezone></environment_context>"}}]}`,
		"timezone rewritten other": `{"developer_prompt":[{"params":{"text":"You are Codex, a test prompt with env\n<environment_context>\n  <current_date>2026-01-02</current_date>\n  <timezone>Asia/Tokyo</timezone>\n</environment_context>"}}]}`,
		"own item unrecognizable":  devPromptRulesJSON(`"detect_prefixes":["You are Codex, something else entirely"]`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePayloadRulesJSON(raw); err == nil {
				t.Fatalf("expected rejection for %s", name)
			}
			if _, err := NormalizePayloadRulesJSON(raw); err == nil {
				t.Fatalf("normalize must reject %s", name)
			}
		})
	}
	// 没配标记、首行又太短时，报错要说明需要显式配置 detect_prefixes。
	_, err := ParsePayloadRulesJSON(cases["short derived marker"])
	if err == nil || !strings.Contains(err.Error(), "detect_prefixes") {
		t.Fatalf("short derived marker error must mention detect_prefixes: %v", err)
	}
	// 时区：报错说明原因。
	_, err = ParsePayloadRulesJSON(cases["timezone rewritten"])
	if err == nil || !strings.Contains(err.Error(), "时区") {
		t.Fatalf("timezone rejection must explain the reason: %v", err)
	}
}

func TestDeveloperPromptParseAcceptsLimits(t *testing.T) {
	// 恰好 256 KiB 可以保存。
	text := "You are Codex, exactly at limit\n"
	text += strings.Repeat("y", developerPromptMaxTextBytes-len(text))
	textJSON, _ := json.Marshal(text)
	if _, err := ParsePayloadRulesJSON(`{"developer_prompt":[{"params":{"text":` + string(textJSON) + `}}]}`); err != nil {
		t.Fatalf("256 KiB text rejected: %v", err)
	}
	// 只有 <current_date>、没有 <timezone> 的 environment_context 不会被改写，可以保存。
	if _, err := ParsePayloadRulesJSON(`{"developer_prompt":[{"params":{"text":"You are Codex, a test prompt with date\n<environment_context><current_date>2026-01-02</current_date></environment_context>"}}]}`); err != nil {
		t.Fatalf("date-only environment_context rejected: %v", err)
	}
	// 恰好 16 个字符的标记可以保存。
	if _, err := ParsePayloadRulesJSON(devPromptRulesJSON(`"detect_prefixes":["You are Codex, a"]`)); err != nil {
		t.Fatalf("16-char marker rejected: %v", err)
	}
	// 多条规则：标记合并后能认出每条自己的注入项即可。
	altJSON, _ := json.Marshal(devPromptAltText)
	raw := `{"developer_prompt":[{"models":["a"],"params":` + devPromptParams(`"detect_prefixes":["You are Codex, a test prompt"]`) +
		`},{"models":["b"],"params":{"text":` + string(altJSON) + `,"detect_prefixes":["You are Codex, another test"]}}]}`
	rs := mustParseRules(t, raw)
	if len(rs.developerPromptMarkers) != 2 {
		t.Fatalf("markers = %q", rs.developerPromptMarkers)
	}
}

// ==================== 注入形态 ====================

func TestDeveloperPromptInjectsAtFrontExactBytes(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	body := devPromptUserBody
	out := devPromptApply(body, devPromptThirdPartyHeaders())
	want := `{"model":"gpt-6.2-sol","stream":true,"input":[` + devPromptItem + `,{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`
	if string(out) != want {
		t.Fatalf("out = %s\nwant %s", out, want)
	}
	// 空白排版的 input 也按字节拼接。
	spaced := `{"model":"gpt-6.2-sol", "input": [ {"role":"user","content":"hi"} ] }`
	out = devPromptApply(spaced, devPromptThirdPartyHeaders())
	want = `{"model":"gpt-6.2-sol", "input": [` + devPromptItem + `, {"role":"user","content":"hi"} ] }`
	if string(out) != want {
		t.Fatalf("spaced out = %s\nwant %s", out, want)
	}
}

func TestDeveloperPromptInsertsAfterLeadingAdditionalTools(t *testing.T) {
	rs := mustParseRules(t, devPromptRulesJSON(""))
	rule := rs.DeveloperPrompt[0].developerPrompt
	body := []byte(`{"model":"gpt-6.2-sol","input":[{"type":"additional_tools","role":"developer","tools":[]} , {"type":"additional_tools","tools":[{"type":"web_search"}]},{"role":"user","content":"hi"}]}`)
	out, ok := rs.injectDeveloperPrompt(nil, body, body, rule, false)
	if !ok {
		t.Fatal("injection must succeed")
	}
	want := `{"model":"gpt-6.2-sol","input":[{"type":"additional_tools","role":"developer","tools":[]} , {"type":"additional_tools","tools":[{"type":"web_search"}]},` + devPromptItem + `,{"role":"user","content":"hi"}]}`
	if string(out) != want {
		t.Fatalf("out = %s\nwant %s", out, want)
	}
	// 走完整判定时 additional_tools 是 Codex 信号，不加。
	withPayloadRules(t, devPromptRulesJSON(""))
	if got := devPromptApply(string(body), devPromptThirdPartyHeaders()); !bytes.Equal(got, body) {
		t.Fatalf("additional_tools request must not be injected: %s", got)
	}
}

func TestDeveloperPromptSkipsNonArrayInput(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	for name, body := range map[string]string{
		"string":  `{"model":"gpt-6.2-sol","input":"hello"}`,
		"empty":   `{"model":"gpt-6.2-sol","input":[]}`,
		"missing": `{"model":"gpt-6.2-sol","stream":true}`,
		"object":  `{"model":"gpt-6.2-sol","input":{"role":"user","content":"hi"}}`,
		"null":    `{"model":"gpt-6.2-sol","input":null}`,
	} {
		if out := devPromptApply(body, devPromptThirdPartyHeaders()); string(out) != body {
			t.Fatalf("%s: input must not be injected: %s", name, out)
		}
	}
}

// ==================== 逐项跳过 ====================

func TestDeveloperPromptSkipSignals(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	user := `[{"type":"message","role":"user","content":"hi"}]`
	cases := []struct {
		name    string
		body    string
		headers http.Header
	}{
		{"previous_response_id", `{"model":"gpt-6.2-sol","previous_response_id":"resp_1","input":` + user + `}`, devPromptThirdPartyHeaders()},
		{"metadata installation", `{"model":"gpt-6.2-sol","client_metadata":{"x-codex-installation-id":"i"},"input":` + user + `}`, devPromptThirdPartyHeaders()},
		{"metadata turn", `{"model":"gpt-6.2-sol","client_metadata":{"x-codex-turn-metadata":"{}"},"input":` + user + `}`, devPromptThirdPartyHeaders()},
		{"metadata window", `{"model":"gpt-6.2-sol","client_metadata":{"x-codex-window-id":"w"},"input":` + user + `}`, devPromptThirdPartyHeaders()},
		{"header turn metadata", devPromptUserBody, http.Header{"User-Agent": {"x"}, "X-Codex-Turn-Metadata": {`{"turn_id":"t"}`}}},
		{"header subagent", devPromptUserBody, http.Header{"User-Agent": {"x"}, "X-Openai-Subagent": {"review"}}},
		{"header subagent empty value", devPromptUserBody, http.Header{"X-Openai-Subagent": {""}}},
		{"additional_tools later", `{"model":"gpt-6.2-sol","input":[{"role":"user","content":"hi"},{"type":"additional_tools","tools":[]}]}`, devPromptThirdPartyHeaders()},
		{"lite header", devPromptUserBody, func() http.Header {
			h := http.Header{"User-Agent": {"x"}}
			h.Set(codexResponsesLiteHeader, "true")
			return h
		}()},
		{"lite ws metadata", `{"model":"gpt-6.2-sol","client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"},"input":` + user + `}`, devPromptThirdPartyHeaders()},
		{"strict ua", devPromptUserBody, http.Header{"User-Agent": {"codex_cli_rs/0.174.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"}}},
		{"strict originator", devPromptUserBody, http.Header{"User-Agent": {"x"}, "Originator": {"codex_cli_rs"}}},
		{"developer string prompt", `{"model":"gpt-6.2-sol","input":[{"role":"developer","content":"  You are Codex, a test prompt for developer_prompt. v0"},{"role":"user","content":"hi"}]}`, devPromptThirdPartyHeaders()},
		{"developer array prompt", `{"model":"gpt-6.2-sol","input":[{"type":"message","role":"developer","content":[{"type":"input_image","image_url":"x"},{"type":"input_text","text":"\nYou are Codex, a test prompt for developer_prompt. v0"}]},{"role":"user","content":"hi"}]}`, devPromptThirdPartyHeaders()},
		{"system prompt after other system", `{"model":"gpt-6.2-sol","input":[{"role":"system","content":"house rules"},{"role":"system","content":"You are Codex, a test prompt for developer_prompt."},{"role":"user","content":"hi"}]}`, devPromptThirdPartyHeaders()},
		{"model mismatch", `{"model":"gpt-5.5","input":` + user + `}`, devPromptThirdPartyHeaders()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if out := devPromptApply(tc.body, tc.headers); string(out) != tc.body {
				t.Fatalf("must not inject: %s", out)
			}
		})
	}
	// 对照：同样的请求没有这些信号时会加。
	if out := devPromptApply(devPromptUserBody, devPromptThirdPartyHeaders()); devPromptCount(t, out) != 1 {
		t.Fatalf("control request not injected: %s", out)
	}
}

func TestDeveloperPromptStrictUserAgentSwitch(t *testing.T) {
	codexUA := http.Header{"User-Agent": {"codex_cli_rs/0.174.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"}, "Originator": {"codex_cli_rs"}}
	withPayloadRules(t, devPromptRulesJSON(`"codex_user_agent_is_codex":false`))
	if out := devPromptApply(devPromptUserBody, codexUA); devPromptCount(t, out) != 1 {
		t.Fatalf("switch off: strict UA must not count as Codex: %s", out)
	}
	// 其它信号不受开关影响。
	headers := codexUA.Clone()
	headers.Set("X-Codex-Turn-Metadata", "{}")
	if out := devPromptApply(devPromptUserBody, headers); string(out) != devPromptUserBody {
		t.Fatalf("turn metadata header must still count as Codex: %s", out)
	}
	withPayloadRules(t, devPromptRulesJSON(`"codex_user_agent_is_codex":true`))
	if out := devPromptApply(devPromptUserBody, codexUA); string(out) != devPromptUserBody {
		t.Fatalf("switch on: strict UA must count as Codex: %s", out)
	}
	// 非严格官方的 UA（只是前缀像）不算。
	if out := devPromptApply(devPromptUserBody, http.Header{"User-Agent": {"opencode/1.0"}}); devPromptCount(t, out) != 1 {
		t.Fatalf("non-strict UA must not count as Codex: %s", out)
	}
}

func TestDeveloperPromptLeadingScanLimits(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	// 提示词不在开头连续的 developer/system 消息里：照样加。
	later := `{"model":"gpt-6.2-sol","input":[{"role":"user","content":"hi"},{"role":"developer","content":"You are Codex, a test prompt for developer_prompt. v0"}]}`
	if out := devPromptApply(later, devPromptThirdPartyHeaders()); devPromptCount(t, out) != 1 || len(gjson.GetBytes(out, "input").Array()) != 3 || !strings.HasPrefix(gjson.GetBytes(out, "input.0.content.0.text").String(), devPromptMarker) {
		t.Fatalf("prompt after a user message must not suppress injection: %s", out)
	}
	// 最多看 32 条：第 33 条才出现的提示词不算。
	var items []string
	for i := 0; i < developerPromptMaxLeadingMessages; i++ {
		items = append(items, `{"role":"system","content":"rule"}`)
	}
	items = append(items, `{"role":"developer","content":"You are Codex, a test prompt for developer_prompt. v0"}`)
	body := `{"model":"gpt-6.2-sol","input":[` + strings.Join(items, ",") + `]}`
	if out := devPromptApply(body, devPromptThirdPartyHeaders()); string(out) == body {
		t.Fatal("prompt beyond the first 32 system messages must not suppress injection")
	}
	items = items[1:]
	body = `{"model":"gpt-6.2-sol","input":[` + strings.Join(items, ",") + `]}`
	if out := devPromptApply(body, devPromptThirdPartyHeaders()); string(out) != body {
		t.Fatalf("prompt within the first 32 system messages must suppress injection: %.200s", out)
	}
	// 第一个 input_text 不以标记开头：不算（只看第一个）。
	second := `{"model":"gpt-6.2-sol","input":[{"role":"developer","content":[{"type":"input_text","text":"preface"},{"type":"input_text","text":"You are Codex, a test prompt for developer_prompt. v0"}]}]}`
	if out := devPromptApply(second, devPromptThirdPartyHeaders()); string(out) == second {
		t.Fatal("only the first input_text counts")
	}
	// 别的规则版本的标记也算"已有"。
	altJSON, _ := json.Marshal(devPromptAltText)
	withPayloadRules(t, `{"developer_prompt":[{"models":["gpt-6.2-sol"],"params":`+devPromptParams(`"detect_prefixes":["You are Codex, a test prompt"]`)+
		`},{"models":["gpt-6.2-astra"],"params":{"text":`+string(altJSON)+`,"detect_prefixes":["You are Codex, another test"]}}]}`)
	other := `{"model":"gpt-6.2-sol","input":[{"role":"developer","content":"You are Codex, another test prompt version."},{"role":"user","content":"hi"}]}`
	if out := devPromptApply(other, devPromptThirdPartyHeaders()); string(out) != other {
		t.Fatalf("another rule's marker must count as an existing prompt: %s", out)
	}
}

func TestDeveloperPromptInstructionsHandling(t *testing.T) {
	bridge := codexImageGenerationBridgeText
	withInstructions := func(instructions string) string {
		raw, _ := json.Marshal(instructions)
		return `{"model":"gpt-6.2-sol","instructions":` + string(raw) + `,"input":[{"role":"user","content":"hi"}]}`
	}

	// skip_when_client_instructions 缺省 true：客户端自带 instructions 不加。
	withPayloadRules(t, devPromptRulesJSON(""))
	if body := withInstructions("You are a helpful bot."); string(devPromptApply(body, devPromptThirdPartyHeaders())) != body {
		t.Fatal("client instructions must suppress injection by default")
	}
	// 空字符串、只有桥接文案、缺失都算没带。
	for name, body := range map[string]string{
		"empty":       withInstructions(""),
		"blank":       withInstructions("  \n "),
		"bridge only": withInstructions(bridge),
		"null":        `{"model":"gpt-6.2-sol","instructions":null,"input":[{"role":"user","content":"hi"}]}`,
	} {
		if out := devPromptApply(body, devPromptThirdPartyHeaders()); devPromptCount(t, out) != 1 {
			t.Fatalf("%s instructions must count as absent: %s", name, out)
		}
	}

	// 显式 false：客户端自带 instructions 也加，但 instructions 里已有提示词（带桥接文案）时不加。
	withPayloadRules(t, devPromptRulesJSON(`"skip_when_client_instructions":false`))
	if out := devPromptApply(withInstructions("You are a helpful bot."), devPromptThirdPartyHeaders()); devPromptCount(t, out) != 1 {
		t.Fatalf("switch off: client instructions must not suppress injection: %s", out)
	}
	for name, instructions := range map[string]string{
		"plain":         "You are Codex, a test prompt for developer_prompt. v0",
		"leading space": "\n  You are Codex, a test prompt for developer_prompt. v0",
		"bridge first":  bridge + "\n\nYou are Codex, a test prompt for developer_prompt. v0",
		"bridge last":   "You are Codex, a test prompt for developer_prompt. v0\n\n" + bridge,
	} {
		body := withInstructions(instructions)
		if out := devPromptApply(body, devPromptThirdPartyHeaders()); string(out) != body {
			t.Fatalf("%s: Codex prompt in instructions must suppress injection: %s", name, out)
		}
	}
}

func TestDeveloperPromptMatchGates(t *testing.T) {
	cases := []struct {
		name, rules, body string
		headers           http.Header
		want              bool
	}{
		{"header gate hit", `{"developer_prompt":[{"headers":{"X-Client":"cherry*"},"params":` + devPromptParams("") + `}]}`, devPromptUserBody, http.Header{"X-Client": {"cherry-studio"}}, true},
		{"header gate miss", `{"developer_prompt":[{"headers":{"X-Client":"cherry*"},"params":` + devPromptParams("") + `}]}`, devPromptUserBody, http.Header{"X-Client": {"other"}}, false},
		{"match gate hit", `{"developer_prompt":[{"match":{"stream":true},"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), true},
		{"not_match gate", `{"developer_prompt":[{"not_match":{"stream":true},"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), false},
		{"exist gate miss", `{"developer_prompt":[{"exist":["metadata.tenant"],"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), false},
		{"not_exist gate hit", `{"developer_prompt":[{"not_exist":["metadata.tenant"],"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), true},
		{"api key gate without identity", `{"developer_prompt":[{"api_key_names":["*"],"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), false},
		{"account gate without identity", `{"developer_prompt":[{"account_plans":["pro"],"params":` + devPromptParams("") + `}]}`, devPromptUserBody, devPromptThirdPartyHeaders(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, tc.rules)
			out := devPromptApply(tc.body, tc.headers)
			if got := devPromptCount(t, out) == 1; got != tc.want {
				t.Fatalf("injected = %v, want %v: %s", got, tc.want, out)
			}
		})
	}
	// 身份门：带身份时按身份匹配。
	withPayloadRules(t, `{"developer_prompt":[{"api_key_names":["team-*"],"account_plans":["pro"],"params":`+devPromptParams("")+`}]}`)
	identity := (&PayloadRuleIdentity{APIKeyID: 3, APIKeyName: "team-a"}).WithSelectedAccount(&auth.Account{PlanType: "pro"}, nil)
	out := applyPayloadRulesToBodyWithOptions(nil, []byte(devPromptUserBody), devPromptModel, devPromptThirdPartyHeaders(), identity,
		payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	if devPromptCount(t, out) != 1 {
		t.Fatalf("identity gates matched but not injected: %s", out)
	}
}

func TestDeveloperPromptFirstMatchingRuleWins(t *testing.T) {
	altJSON, _ := json.Marshal(devPromptAltText)
	withPayloadRules(t, `{"developer_prompt":[`+
		`{"models":["gpt-5.5"],"params":{"text":"You are Codex, never used for this model\nx"}},`+
		`{"models":["gpt-6.2-*"],"params":{"text":`+string(altJSON)+`}},`+
		`{"models":["*"],"params":`+devPromptParams("")+`}]}`)
	out := devPromptApply(devPromptUserBody, devPromptThirdPartyHeaders())
	if got := gjson.GetBytes(out, "input.0.content.0.text").String(); got != devPromptAltText {
		t.Fatalf("first matching rule must win, got %q", got)
	}
	if n := len(gjson.GetBytes(out, "input").Array()); n != 2 {
		t.Fatalf("exactly one item must be added, input has %d items", n)
	}
}

func TestDeveloperPromptFirstHitDecidesCodexSwitch(t *testing.T) {
	// 第一条命中的规则说严格 UA 算 Codex：不加，也不再看后面的规则。
	withPayloadRules(t, `{"developer_prompt":[{"params":`+devPromptParams("")+`},{"params":`+devPromptParams(`"codex_user_agent_is_codex":false`)+`}]}`)
	codexUA := http.Header{"User-Agent": {"codex_cli_rs/0.174.0 (Mac OS 15.5.0; arm64)"}}
	if out := devPromptApply(devPromptUserBody, codexUA); string(out) != devPromptUserBody {
		t.Fatalf("first hit decides: %s", out)
	}
}

func TestDeveloperPromptRequiresExecuteRequestOptions(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	// 公开的 ApplyPayloadRulesToBody / EffectiveRequestedServiceTier 不做注入。
	if out := ApplyPayloadRulesToBody([]byte(devPromptUserBody), devPromptModel, devPromptThirdPartyHeaders(), nil); string(out) != devPromptUserBody {
		t.Fatalf("ApplyPayloadRulesToBody must not inject: %s", out)
	}
	// 内部请求标记、headers 为 nil 都不加。
	out := applyPayloadRulesToBodyWithOptions(nil, []byte(devPromptUserBody), devPromptModel, devPromptThirdPartyHeaders(), nil,
		payloadRuleApplyOptions{developerPrompt: true, ctx: withPayloadDeveloperPromptSkipped(context.Background())})
	if string(out) != devPromptUserBody {
		t.Fatalf("internal request must not be injected: %s", out)
	}
	out = applyPayloadRulesToBodyWithOptions(nil, []byte(devPromptUserBody), devPromptModel, http.Header{}, nil,
		payloadRuleApplyOptions{developerPrompt: true, headersAbsent: true, ctx: context.Background()})
	if string(out) != devPromptUserBody {
		t.Fatalf("nil-header caller must not be injected: %s", out)
	}
}

// ==================== 幂等 ====================

func TestDeveloperPromptIdempotent(t *testing.T) {
	withPayloadRules(t, `{"default":[{"models":["*"],"params":{"instructions":"default prompt"}},{"models":["*"],"params":{"text.verbosity":"low"}}],`+
		`"append":[{"models":["*"],"params":{"metadata.note":"x"}}],`+devPromptRulesJSON("")[1:])
	original := []byte(devPromptUserBody)
	snapshot := bytes.Clone(original)
	first := applyPayloadRulesToBodyWithOptions(nil, original, devPromptModel, devPromptThirdPartyHeaders(), nil, payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	second := applyPayloadRulesToBodyWithOptions(nil, original, devPromptModel, devPromptThirdPartyHeaders(), nil, payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	if !bytes.Equal(first, second) {
		t.Fatalf("same body twice produced different bytes:\n%s\n%s", first, second)
	}
	if !bytes.Equal(original, snapshot) {
		t.Fatal("caller body was modified in place")
	}
	if devPromptCount(t, first) != 1 {
		t.Fatalf("expected exactly one injected item: %s", first)
	}
	again := applyPayloadRulesToBodyWithOptions(nil, first, devPromptModel, devPromptThirdPartyHeaders(), nil, payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	if !bytes.Equal(again, first) {
		t.Fatalf("re-running on an injected body changed bytes:\n%s\n%s", first, again)
	}
}

func TestDeveloperPromptUsesFieldsSnapshot(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	fields := &jsonbody.Fields{}
	defer fields.Release()
	body := []byte(devPromptUserBody)
	withFields := applyPayloadRulesToBodyWithOptions(fields, body, devPromptModel, devPromptThirdPartyHeaders(), nil, payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	without := applyPayloadRulesToBodyWithOptions(nil, body, devPromptModel, devPromptThirdPartyHeaders(), nil, payloadRuleApplyOptions{developerPrompt: true, ctx: context.Background()})
	if !bytes.Equal(withFields, without) || devPromptCount(t, withFields) != 1 {
		t.Fatalf("fields snapshot changed the result:\n%s\n%s", withFields, without)
	}
}

// ==================== 所有权 ====================

func TestDeveloperPromptOwnership(t *testing.T) {
	const rules = `{"default":[{"models":["*"],"params":{"instructions":"default prompt"}},{"models":["*"],"params":{"text.verbosity":"low"}}],` +
		`"default_raw":[{"models":["*"],"params":{"instructions":"\"raw default prompt\""}}],` +
		`"developer_prompt":[{"models":["gpt-6.2-*"],"params":{"text":"You are Codex, a test prompt for developer_prompt.\nKeep <b>markup</b> & \"quotes\" as is."}}]}`
	withPayloadRules(t, rules)
	thirdParty := devPromptThirdPartyHeaders()
	codexUA := http.Header{"User-Agent": {"codex_cli_rs/0.174.0 (Mac OS 15.5.0; arm64)"}}
	apply := func(body string, headers http.Header, opts payloadRuleApplyOptions) []byte {
		if opts.ctx == nil {
			opts.ctx = context.Background()
		}
		opts.developerPrompt = true
		return applyPayloadRulesToBodyWithOptions(nil, []byte(body), gjson.Get(body, "model").String(), headers, nil, opts)
	}
	type expect struct {
		instructions bool // default/default_raw 写了 instructions
		injected     bool
	}
	cases := []struct {
		name    string
		body    string
		headers http.Header
		opts    payloadRuleApplyOptions
		want    expect
	}{
		{"hit and injected", devPromptUserBody, thirdParty, payloadRuleApplyOptions{}, expect{false, true}},
		{"hit but previous_response_id", `{"model":"gpt-6.2-sol","previous_response_id":"resp_1","input":[{"role":"user","content":"hi"}]}`, thirdParty, payloadRuleApplyOptions{}, expect{false, false}},
		{"hit but string input", `{"model":"gpt-6.2-sol","input":"hi"}`, thirdParty, payloadRuleApplyOptions{}, expect{false, false}},
		{"hit but prompt present", `{"model":"gpt-6.2-sol","input":[{"role":"developer","content":"You are Codex, a test prompt for developer_prompt. v0"}]}`, thirdParty, payloadRuleApplyOptions{}, expect{false, false}},
		{"codex request", devPromptUserBody, codexUA, payloadRuleApplyOptions{}, expect{true, false}},
		{"codex metadata", `{"model":"gpt-6.2-sol","client_metadata":{"x-codex-window-id":"w"},"input":[{"role":"user","content":"hi"}]}`, thirdParty, payloadRuleApplyOptions{}, expect{true, false}},
		{"model mismatch", `{"model":"gpt-5.5","input":[{"role":"user","content":"hi"}]}`, thirdParty, payloadRuleApplyOptions{}, expect{true, false}},
		{"internal request", devPromptUserBody, thirdParty, payloadRuleApplyOptions{ctx: withPayloadDeveloperPromptSkipped(context.Background())}, expect{true, false}},
		{"nil headers caller", devPromptUserBody, http.Header{}, payloadRuleApplyOptions{headersAbsent: true}, expect{true, false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := apply(tc.body, tc.headers, tc.opts)
			if got := gjson.GetBytes(out, "instructions").Exists(); got != tc.want.instructions {
				t.Fatalf("instructions written = %v, want %v: %s", got, tc.want.instructions, out)
			}
			if tc.want.instructions && gjson.GetBytes(out, "instructions").String() != "default prompt" {
				t.Fatalf("default must keep first-write-wins: %s", out)
			}
			if got := devPromptCount(t, out) == 1; got != tc.want.injected {
				t.Fatalf("injected = %v, want %v: %s", got, tc.want.injected, out)
			}
			// default 的其它路径照常。
			if gjson.GetBytes(out, "text.verbosity").String() != "low" {
				t.Fatalf("default non-instructions path must still apply: %s", out)
			}
		})
	}
	// 不带选项（零值）时与原来逐字节一致。
	legacy := applyPayloadRulesToBodyWith(nil, []byte(devPromptUserBody), devPromptModel, thirdParty, nil)
	if gjson.GetBytes(legacy, "instructions").String() != "default prompt" || devPromptCount(t, legacy) != 0 {
		t.Fatalf("zero options must keep the legacy behavior: %s", legacy)
	}
}

// withDeveloperPromptSplice 临时替换拼接这一步，走"判断不了"的分支。
func withDeveloperPromptSplice(t *testing.T, splice func([]byte, gjson.Result, developerPromptLeadingScan, []byte) ([]byte, bool)) {
	t.Helper()
	previous := developerPromptSplice
	developerPromptSplice = splice
	t.Cleanup(func() { developerPromptSplice = previous })
}

// 判断不了（定位失败、异常）时所有权作废：出站与没配这个分组时逐字节相同，
// default 照常写 instructions；按规定不加的情况所有权照旧。
func TestDeveloperPromptUndecidableFallsBackToUnconfigured(t *testing.T) {
	// 每条规则只写一个路径（params 是 map，多路径时写入顺序不定）。
	const groups = `"default":[{"models":["*"],"params":{"instructions":"default prompt"}},{"models":["*"],"params":{"text.verbosity":"low"}}],` +
		`"default_raw":[{"models":["*"],"params":{"metadata":"{\"tenant\":\"t1\"}"}}],` +
		`"override":[{"models":["*"],"params":{"reasoning.effort":"high"}}],` +
		`"append":[{"models":["*"],"params":{"instructions":"appended"}}],` +
		`"filter":[{"models":["*"],"params":["safety_identifier"]}]`
	unconfigured := `{` + groups + `}`
	configured := `{` + groups + `,` + devPromptRulesJSON("")[1:]
	bodies := []string{
		devPromptUserBody,
		`{"model":"gpt-6.2-sol","safety_identifier":"u","input":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}]}`,
	}
	want := make([][]byte, len(bodies))
	withPayloadRules(t, unconfigured)
	for i, body := range bodies {
		want[i] = devPromptApply(body, devPromptThirdPartyHeaders())
		if gjson.GetBytes(want[i], "instructions").String() != "default prompt\n\nappended" {
			t.Fatalf("fixture: unconfigured output must carry default+append instructions: %s", want[i])
		}
	}
	withPayloadRules(t, configured)
	for _, body := range bodies {
		if got := devPromptApply(body, devPromptThirdPartyHeaders()); devPromptCount(t, got) != 1 || gjson.GetBytes(got, "instructions").String() != "appended" {
			t.Fatalf("fixture: configured rule must own and inject normally: %s", got)
		}
	}
	failures := map[string]func([]byte, gjson.Result, developerPromptLeadingScan, []byte) ([]byte, bool){
		"locate failed": func([]byte, gjson.Result, developerPromptLeadingScan, []byte) ([]byte, bool) { return nil, false },
		"panic": func([]byte, gjson.Result, developerPromptLeadingScan, []byte) ([]byte, bool) {
			panic("synthetic splice failure")
		},
	}
	for name, splice := range failures {
		t.Run(name, func(t *testing.T) {
			withDeveloperPromptSplice(t, splice)
			for i, body := range bodies {
				got := devPromptApply(body, devPromptThirdPartyHeaders())
				if !bytes.Equal(got, want[i]) {
					t.Fatalf("body %d: undecidable injection must equal the unconfigured output\ngot  %s\nwant %s", i, got, want[i])
				}
				// 调用方的字节不变。
				if body != bodies[i] {
					t.Fatal("caller body modified")
				}
			}
		})
	}
	// 按规定不加（previous_response_id）不经过拼接：所有权照旧，default 不写 instructions。
	withDeveloperPromptSplice(t, failures["locate failed"])
	out := devPromptApply(`{"model":"gpt-6.2-sol","previous_response_id":"resp_1","input":[{"role":"user","content":"hi"}]}`, devPromptThirdPartyHeaders())
	if gjson.GetBytes(out, "instructions").String() != "appended" {
		t.Fatalf("a regular skip must keep ownership: %s", out)
	}
}

func TestDeveloperPromptOwnershipLeavesOtherGroupsAlone(t *testing.T) {
	withPayloadRules(t, `{"override":[{"models":["*"],"params":{"instructions":"override prompt"}}],`+devPromptRulesJSON(`"skip_when_client_instructions":false`)[1:])
	out := devPromptApply(devPromptUserBody, devPromptThirdPartyHeaders())
	if gjson.GetBytes(out, "instructions").String() != "override prompt" || devPromptCount(t, out) != 1 {
		t.Fatalf("override must still write instructions: %s", out)
	}
	withPayloadRules(t, `{"append":[{"models":["*"],"params":{"instructions":"appended"}}],"filter":[{"models":["*"],"params":["metadata"]}],`+devPromptRulesJSON("")[1:])
	out = devPromptApply(`{"model":"gpt-6.2-sol","metadata":{"a":1},"input":[{"role":"user","content":"hi"}]}`, devPromptThirdPartyHeaders())
	if gjson.GetBytes(out, "instructions").String() != "appended" || gjson.GetBytes(out, "metadata").Exists() {
		t.Fatalf("append/filter must apply: %s", out)
	}
	// append 产生的 instructions 不算客户端自带：照样加。
	if devPromptCount(t, out) != 1 {
		t.Fatalf("append-created instructions must not count as client instructions: %s", out)
	}
	// override 写进 Codex 提示词时，出站请求里已有提示词：不加。
	withPayloadRules(t, `{"override":[{"models":["*"],"params":{"instructions":"You are Codex, a test prompt for developer_prompt. v9"}}],`+devPromptRulesJSON("")[1:])
	out = devPromptApply(devPromptUserBody, devPromptThirdPartyHeaders())
	if devPromptCount(t, out) != 0 {
		t.Fatalf("Codex prompt written by override must suppress injection: %s", out)
	}
}

// ==================== 时区 ====================

func TestDeveloperPromptNotRewrittenByAccountTimezone(t *testing.T) {
	withPayloadRules(t, devPromptRulesJSON(""))
	injected := devPromptApply(devPromptUserBody, devPromptThirdPartyHeaders())
	item := gjson.GetBytes(injected, "input.0").Raw
	for _, timezone := range []string{"Asia/Shanghai", "America/New_York", "UTC"} {
		account := &auth.Account{DBID: 9101, RefreshToken: "rt", Timezone: timezone}
		rewritten := ApplyCodexTimezoneToBody(injected, account, time.Date(2026, 12, 7, 23, 30, 0, 0, time.UTC))
		if got := gjson.GetBytes(rewritten, "input.0").Raw; got != item {
			t.Fatalf("%s: injected item rewritten:\n%s\n%s", timezone, item, got)
		}
	}
}
