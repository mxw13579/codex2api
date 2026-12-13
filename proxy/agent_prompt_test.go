package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestSmartAgentPrefixBoundaries(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart})
	const marker = `You are Codex, a local template.`
	const template = marker + `\nFinal line.`
	const dev = `"developer_prompt":[{"models":["test"],"params":{"text":"` + template + `"}}]`
	const def = `"default":[{"params":{"instructions":"You are Codex, another template."}}]`
	const rules = `{` + dev + `,` + def + `}`
	const top = `"instructions":"client text"`
	const msg = `{"role":"developer","content":"client text"}`
	const user = `{"role":"user","content":"hello"}`
	const full = `{"role":"developer","content":"` + template + `"}`
	const short = `{"role":"developer","content":"` + marker + `"}`
	const tools = `{"type":"additional_tools","tools":[]}`
	const prev = `"previous_response_id":"resp_fixture"`
	const prefixed = marker + "\nFinal line.\n\nclient text"
	for _, tc := range []struct {
		name, config, request, instructions, action string
		insertAt                                    int // -1 if no developer message is added
	}{
		{"owner before default", rules, `{` + top + `,"input":[` + msg + `]}`, prefixed, promptClientPrefixed, -1},
		{"top-level full block", rules, `{"instructions":"` + template + `\n\nclient text","input":[` + user + `]}`, prefixed, promptNotAdded, -1},
		{"short marker", rules, `{"input":[` + short + `,` + user + `]}`, "", promptClientPrefixed, 0},
		{"full template later", rules, `{"input":[` + msg + `,` + full + `]}`, "", promptClientPrefixed, 0},
		{"first template after tools", rules, `{"input":[` + tools + `,` + full + `,` + user + `]}`, "", promptNotAdded, -1},
		{"metadata and tools", rules, `{"client_metadata":{"x-codex-window-id":"test"},"input":[` + tools + `,` + msg + `]}`, "", promptClientPrefixed, 1},
		{"late instruction", rules, `{"input":[` + user + `,` + msg + `]}`, "", promptClientPrefixed, 0},
		{"lite with client instructions", rules, `{"client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"},"input":[` + tools + `,` + msg + `]}`, "", promptClientPrefixed, 1},
		{"first business default wins", `{"default":[{"params":{"instructions":"Team guidance"}}],"default_raw":[{"params":{"instructions":"\"You are Codex, a generic template.\""}}]}`, `{"input":[` + msg + `]}`, "Team guidance", promptNotAdded, -1},
		{"first Codex default wins", `{` + def + `,"default_raw":[{"params":{"instructions":"\"You are Codex, a generic template.\""}}]}`, `{` + top + `,"input":[` + user + `]}`, "You are Codex, another template.\n\nclient text", promptClientPrefixed, -1},
		{"native continuation", rules, `{` + prev + `,"input":[` + msg + `]}`, "", promptNotAdded, -1},
		{"new instructions on continuation", rules, `{` + prev + `,` + top + `,"input":[` + user + `]}`, prefixed, promptClientPrefixed, -1},
		{"fallback default", `{` + def + `}`, `{` + top + `,"input":[` + user + `]}`, "You are Codex, another template.\n\nclient text", promptClientPrefixed, -1},
		{"explicit override", `{` + dev + `,"override":[{"params":{"instructions":"admin"}}]}`, `{` + top + `,"input":[` + user + `]}`, "admin", promptNotAdded, -1},
		{"explicit filter", `{` + dev + `,"filter":[{"params":["instructions"]}]}`, `{` + top + `,"input":[` + user + `]}`, "", promptNotAdded, -1},
		{"business rule", `{"developer_prompt":[{"params":{"text":"Keep business guidance intact."}}]}`, `{` + top + `,"input":[` + user + `]}`, "client text", promptNotAdded, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, tc.config)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			attachUserAgentAudit(c)
			fields := installRequestBodyFields(c)
			body := []byte(tc.request)
			attachAgentProfile(c, AgentResponses, body)
			opts := payloadRuleApplyOptions{developerPrompt: true, ctx: c.Request.Context()}
			apply := func(in []byte) []byte {
				return applyPayloadRulesToBodyWithOptions(fields, in, "test", c.Request.Header, nil, opts)
			}
			out := apply(body)
			if string(body) != tc.request || gjson.GetBytes(out, "instructions").Str != tc.instructions {
				t.Fatalf("unexpected instructions or modified caller body: %s", out)
			}
			before, after := gjson.Get(tc.request, "input").Array(), gjson.GetBytes(out, "input").Array()
			if at := tc.insertAt; at >= 0 {
				if len(after) != len(before)+1 || after[at].Get("role").Str != "developer" || after[at].Get("content.0.text").Str != marker+"\nFinal line." {
					t.Fatalf("expected complete template at %d: %s", at, out)
				}
				after = append(after[:at], after[at+1:]...)
			}
			if len(before) != len(after) {
				t.Fatal("unexpected message count")
			}
			for i := range before {
				if before[i].Raw != after[i].Raw {
					t.Fatal("original message changed")
				}
			}
			var log database.UsageLogInput
			populateUserAgentMetaFromRequest(c, &log)
			if got := gjson.Get(log.AgentAudit, "prompt_action").Str; got != tc.action {
				t.Fatalf("action=%q want %q", got, tc.action)
			}
			if again := apply(out); string(again) != string(out) {
				t.Fatalf("not idempotent: %s", again)
			}
		})
	}
}

func TestSmartAgentPrefixKeepsRuleMatching(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart})
	const template = "You are Codex, synthetic template."
	const rules = `{"developer_prompt":[{"params":{"text":"` + template + `"}}],
		"override":[{"match":{"instructions":"client text"},"params":{"service_tier":"priority"}},
		            {"match":{"instructions":"custom"},"params":{"instructions":"admin"}}],
		"append":[{"match":{"instructions":"client text"},"params":{"instructions":"appendix"}}],
		"filter":[{"match":{"instructions":"delete"},"params":["instructions"]}]}`
	withPayloadRules(t, rules)
	for _, tc := range []struct{ original, want, action string }{
		{"client text", template + "\n\nclient text\n\nappendix", promptClientPrefixed},
		{"custom", "admin", promptNotAdded},
		{"delete", "", promptNotAdded},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		attachUserAgentAudit(c)
		fields := installRequestBodyFields(c)
		body := []byte(`{"instructions":"` + tc.original + `","input":[{"role":"user","content":"test"}]}`)
		attachAgentProfile(c, AgentResponses, body)
		out := applyPayloadRulesToBodyWithOptions(fields, body, "test", c.Request.Header, nil, payloadRuleApplyOptions{developerPrompt: true, ctx: c.Request.Context()})
		var log database.UsageLogInput
		populateUserAgentMetaFromRequest(c, &log)
		if gjson.GetBytes(out, "instructions").Str != tc.want || gjson.Get(log.AgentAudit, "prompt_action").Str != tc.action {
			t.Errorf("conditional rule mismatch: %s %s", out, log.AgentAudit)
		}
		if tc.original == "client text" {
			tier := EffectiveRequestedServiceTierWith(fields, body, "test", c.Request.Header, nil)
			if tier != "priority" || gjson.GetBytes(out, "service_tier").Str != tier {
				t.Errorf("service tier mismatch: %q %s", tier, out)
			}
		}
	}
}

func TestSmartAgentDefaultRules(t *testing.T) {
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart})
	const codex = "You are Codex, a synthetic default."
	const user = `"input":[{"role":"user","content":"hello"}]`
	for _, tc := range []struct {
		name, group, params, ua, inbound, want, action string
		protocol                                       AgentProtocol
	}{
		{"agent", "default", `{"instructions":"` + codex + `"}`, "pi/1.9.1", user + `,"tools":[` + piTools + `]`, "", promptAgentPreserved, AgentResponses},
		{"UA alone", "default", `{"instructions":"` + codex + `"}`, "pi/1.9.1", user, codex, promptDefaultAdded, AgentResponses},
		{"raw", "default_raw", `{"instructions":"\"` + codex + `\""}`, "pi/1.9.1", user + `,"tools":[` + piTools + `]`, "", promptAgentPreserved, AgentResponses},
		{"raw SDK", "default_raw", `{"instructions":"\"` + codex + `\""}`, "OpenAI/JS 7.59.0", user, codex, promptDefaultAdded, AgentResponses},
		{"business", "default", `{"instructions":"Team guidance"}`, "pi/1.9.1", user + `,"tools":[` + piTools + `]`, "Team guidance", promptNotAdded, AgentResponses},
		{"explicit override", "override", `{"instructions":"` + codex + `"}`, "pi/1.9.1", user + `,"tools":[` + piTools + `]`, codex, promptNotAdded, AgentResponses},
		{"client instructions", "default", `{"instructions":"` + codex + `"}`, "other", `"instructions":"Use concise replies"`, codex + "\n\nUse concise replies", promptClientPrefixed, AgentResponses},
		{"raw client instructions", "default_raw", `{"instructions":"\"` + codex + `\""}`, "other", `"instructions":"Use concise replies"`, codex + "\n\nUse concise replies", promptClientPrefixed, AgentResponses},
		{"chat", "default", `{"instructions":"` + codex + `"}`, "other", `"messages":[{"role":"system","content":[{"type":"text","text":"test"}]}]`, codex, promptClientPrefixed, AgentChat},
		{"messages", "default", `{"instructions":"` + codex + `"}`, "other", `"system":[{"type":"text","text":" "},{"type":"text","text":"brief"}]`, codex, promptClientPrefixed, AgentMessages},
		{"blank messages", "default", `{"instructions":"` + codex + `"}`, "other", `"system":"   "`, codex, promptDefaultAdded, AgentMessages},
		{"not a system message", "default", `{"instructions":"` + codex + `"}`, "other", `"input":[{"role":"user","content":"system"}]`, codex, promptDefaultAdded, AgentResponses},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPayloadRules(t, `{"`+tc.group+`":[{"params":`+tc.params+`}],"append":[{"params":{"instructions":"append-only"}}]}`)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			c.Request.Header.Set("User-Agent", tc.ua)
			attachUserAgentAudit(c)
			fields := installRequestBodyFields(c)
			attachAgentProfile(c, tc.protocol, []byte(`{`+tc.inbound+`}`))
			ctx := c.Request.Context()
			// An independent outbound representation cannot change the ingress decision.
			outbound := user
			if tc.protocol == AgentResponses {
				outbound = tc.inbound
			}
			out := applyPayloadRulesToBodyWithOptions(fields, []byte(`{`+outbound+`}`), "test", c.Request.Header, nil, payloadRuleApplyOptions{developerPrompt: true, ctx: ctx})
			want := strings.TrimSpace(tc.want + "\n\nappend-only")
			if got := gjson.GetBytes(out, "instructions").Str; got != want {
				t.Fatalf("instructions = %q, want %q", got, want)
			}
			var input database.UsageLogInput
			populateUserAgentMetaFromRequest(c, &input)
			if gjson.Get(input.AgentAudit, "prompt_action").Str != tc.action {
				t.Fatalf("audit=%s want %s", input.AgentAudit, tc.action)
			}
			resetUpstreamUserAgentAudit(ctx)
			populateUserAgentMetaFromRequest(c, &input)
			if gjson.Get(input.AgentAudit, "prompt_action").Exists() {
				t.Fatal("prompt action leaked between attempts")
			}
		})
	}
}
