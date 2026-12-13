package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

func TestAgentSmartChainHTTP(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9353, 1, false)
	settings := CurrentRuntimeSettings()
	settings.ClientCompatMode = ClientCompatModeSmart
	ApplyRuntimeSettings(settings)
	chain.store.AddAccount(&auth.Account{DBID: 9354, AccountID: "acct-dp-9354", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})

	// 不带 system/developer，确保跳过模板靠的是原始协议的客户端证据。
	const responses = `"model":"gpt-5.5","input":[{"role":"user","content":"hello"}]`
	const messages = `"messages":[{"role":"user","content":"hello"}]`
	for _, tc := range []struct {
		name, path, ua, fields, tools, toolName string
		attempts                                int
	}{
		{"Pi retry", "/v1/responses", "pi/1.9.1", responses, piTools, "edit", 2},
		{"DSH", "/v1/responses", "deepseek-harness/0.2.2-rc.5", responses, dshTools, "write", 1},
		{"OpenCode", "/v1/chat/completions", "opencode/latest/1.19.6", `"model":"gpt-5.5",` + messages, openCodeTools, "apply_patch", 1},
		{"ClaudeCode", "/v1/messages", "claude-cli/2.1.346", `"model":"claude-sonnet-4-6","max_tokens":64,` + messages, claudeTools, "Edit", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain.failHTTP.Store(int32(tc.attempts - 1))
			body := `{` + tc.fields + `,"stream":true,"tools":[` + tc.tools + `]}`
			status, resp := chain.post(t, tc.path, body, http.Header{"User-Agent": {tc.ua}})
			if status != http.StatusOK {
				t.Fatalf("HTTP status = %d", status)
			}
			if tc.attempts > 1 && !strings.Contains(resp, "response.completed") {
				t.Fatal("retry did not deliver the completed response")
			}
			bodies, headers := chain.takeHTTPWithHeaders(t, tc.attempts)
			for i, out := range bodies {
				requireNoDevPrompt(t, tc.name, out)
				if got := headers[i].Values("User-Agent"); len(got) != 1 || got[0] != tc.ua {
					t.Errorf("attempt %d: downstream User-Agent was not preserved", i+1)
				}
				if gjson.GetBytes(out, "model").String() != "gpt-5.5" || !strings.Contains(gjson.GetBytes(out, `input.#(role=="user").content`).Raw, "hello") {
					t.Errorf("attempt %d: missing gpt-5.5 Responses user input", i+1)
				}
				tool := gjson.GetBytes(out, `tools.#(name=="`+tc.toolName+`")`)
				if tool.Get("type").String() != "function" || !tool.Get("parameters").IsObject() {
					t.Errorf("attempt %d: missing converted function %s", i+1, tc.toolName)
				}
			}
		})
	}
}

func TestAgentSmartChainHTTPBoundaries(t *testing.T) {
	rules := `{"append":[{"models":["gpt-5.5"],"params":{"instructions":"fixture appendix"}}],` + devPromptChainRules[1:]
	chain := newDevPromptChain(t, rules, 9355, 0, false)
	const pi = "pi/1.9.1"
	const sdk = "OpenAI/JS 7.59.0"
	const user = `{"role":"user","content":"hello"}`
	const developer = `{"role":"developer","content":[{"type":"input_text","text":"Be brief."}]}`
	const system = `{"role":"system","content":"Be brief."}`
	const input = `"input":[` + developer + `,` + user + `]`
	const legacy = input + `,"tools":[` + piTools + `]`
	for _, tc := range []struct {
		name, mode, path, ua, fields string
		wantTemplate                 bool
	}{
		{"UA only", ClientCompatModeSmart, "/v1/responses", pi, `"input":[` + user + `]`, true},
		{"OpenCode declaration alone", ClientCompatModeSmart, "/v1/responses", "opencode/1.19.6", `"input":[` + user + `]`, true},
		{"conflicting client", ClientCompatModeSmart, "/v1/responses", "opencode/1.19.6", `"input":[` + user + `],"tools":[` + piTools + `]`, true},
		{"conflict with client instructions", ClientCompatModeSmart, "/v1/responses", "opencode/1.19.6", legacy, false},
		{"blank developer", ClientCompatModeSmart, "/v1/responses", pi, `"input":[{"role":"developer","content":"  "},` + user + `]`, true},
		{"SDK developer", ClientCompatModeSmart, "/v1/responses", sdk, input, false},
		{"SDK system", ClientCompatModeSmart, "/v1/chat/completions", sdk, `"messages":[` + system + `,` + user + `]`, false},
		{"preserve", ClientCompatModePreserve, "/v1/responses", pi, legacy, true},
		{"auto", ClientCompatModeAuto, "/v1/responses", pi, legacy, true},
		{"force", ClientCompatModeForce, "/v1/responses", pi, legacy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := CurrentRuntimeSettings()
			settings.ClientCompatMode = tc.mode
			ApplyRuntimeSettings(settings)
			body := `{"model":"gpt-5.5","stream":true,` + tc.fields + `}`
			status, _ := chain.post(t, tc.path, body, http.Header{"User-Agent": {tc.ua}})
			if status != http.StatusOK {
				t.Fatalf("HTTP status = %d", status)
			}
			bodies, headers := chain.takeHTTPWithHeaders(t, 1)
			out := bodies[0]
			if headers[0].Get("User-Agent") == tc.ua || !IsCodexStrictOfficialClientByHeaders(headers[0].Get("User-Agent"), "") {
				t.Error("expected normal Codex User-Agent, not agent passthrough")
			}
			if !strings.Contains(gjson.GetBytes(out, "instructions").String(), "fixture appendix") {
				t.Error("unrelated append rule was lost")
			}
			if tc.wantTemplate {
				requireDevPromptAtFront(t, tc.name, out)
			} else {
				requireNoDevPrompt(t, tc.name, out)
				first := gjson.GetBytes(out, "input.0")
				if role := first.Get("role").String(); (role != "developer" && role != "system") || !strings.Contains(first.Get("content").Raw, "Be brief.") {
					t.Error("original SDK instruction was not preserved")
				}
			}
		})
	}
}
