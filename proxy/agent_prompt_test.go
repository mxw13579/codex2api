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
		{"client instructions", "default", `{"instructions":"` + codex + `"}`, "other", `"instructions":"Use concise replies"`, "", promptClientPreserved, AgentResponses},
		{"chat", "default", `{"instructions":"` + codex + `"}`, "other", `"messages":[{"role":"system","content":[{"type":"text","text":"test"}]}]`, "", promptClientPreserved, AgentChat},
		{"messages", "default", `{"instructions":"` + codex + `"}`, "other", `"system":[{"type":"text","text":" "},{"type":"text","text":"brief"}]`, "", promptClientPreserved, AgentMessages},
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
			out := applyPayloadRulesToBodyWithOptions(fields, []byte(`{`+user+`}`), "test", c.Request.Header, nil, payloadRuleApplyOptions{developerPrompt: true, ctx: ctx})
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
