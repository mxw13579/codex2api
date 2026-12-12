package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

const (
	piReadTool    = `{"type":"function","name":"read","parameters":{"type":"object","properties":{"path":{},"limit":{},"offset":{}},"required":["path"]}}`
	piEditTool    = `{"type":"function","name":"edit","parameters":{"properties":{"path":{},"edits":{}},"required":["path","edits"],"type":"object"}}`
	piTools       = piReadTool + `,` + piEditTool
	openCodeTools = `{"type":"function","function":{"name":"read","parameters":{"type":"object","properties":{"filePath":{},"offset":{},"limit":{}},"required":["filePath"]}}},
		{"type":"function","function":{"name":"apply_patch","parameters":{"type":"object","properties":{"patchText":{}},"required":["patchText"]}}}`
	claudeTools = `{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{},"pages":{},"limit":{},"offset":{},"allow_large":{}},"required":["file_path"]}},
		{"name":"Edit","input_schema":{"type":"object","properties":{"file_path":{},"old_string":{},"new_string":{},"replace_all":{}},"required":["file_path","old_string","new_string"]}}`
	ompTools = `{"name":"_read","input_schema":{"type":"object","properties":{"rev":{},"path":{}},"required":["path"]}},
		{"name":"_edit","input_schema":{"type":"object","properties":{"input":{}},"required":["input"]}}`
	dshTools = `{"type":"function","name":"read","parameters":{"type":"object","properties":{"limit":{},"file_path":{},"offset":{}},"required":["file_path"]}},
		{"type":"function","name":"write","parameters":{"type":"object","properties":{"content":{},"file_path":{},"justification":{},"sandbox_permissions":{}},"required":["file_path","content"]}}`
)

func TestRecognizeAgent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocol  AgentProtocol
		ua, tools string
		kind      AgentKind
		status    AgentStatus
	}{
		{"Pi with unrelated extension", AgentResponses, "pi/1.9.1", `{"type":"function","name":"extra"},` + piTools, AgentPi, AgentConsistent},
		{"OpenCode chat", AgentChat, "opencode/latest/1.19.6", openCodeTools, AgentOpenCode, AgentConsistent},
		{"DSH", AgentResponses, "deepseek-harness/0.2.2-rc.5", dshTools, AgentDSH, AgentConsistent},
		{"Claude Code", AgentMessages, "claude-cli/2.1.346", claudeTools, AgentClaudeCode, AgentConsistent},
		{"OMP", AgentMessages, "omp/19.5.1", ompTools, AgentOMP, AgentConsistent},
		{"OMP on Messages", AgentMessages, "claude-cli/2.1.346", ompTools, AgentOMP, AgentConflicting},
		{"absent UA", AgentResponses, "", piTools, AgentPi, AgentUncertain},
		{"UA only", AgentResponses, "pi/1.9.1", "", AgentUnknown, AgentUncertain},
		{"unknown client", AgentResponses, "curl/8.0", "", AgentUnknown, AgentUnidentified},
		{"plain SDK", AgentResponses, "OpenAI/JS 7.59.0", `{"type":"function","name":"read"},{"type":"function","name":"edit"}`, AgentUnknown, AgentUncertain},
		{"different protocol", AgentMessages, "pi/1.9.1", piTools, AgentUnknown, AgentUncertain},
		{"one tool", AgentResponses, "pi/1.9.1", piReadTool, AgentUnknown, AgentUncertain},
		{"duplicate tool", AgentResponses, "pi/1.9.1", piReadTool + `,` + piReadTool, AgentUnknown, AgentUncertain},
		{"wrong required set", AgentResponses, "pi/1.9.1", strings.Replace(piTools, `["path","edits"]`, `["path"]`, 1), AgentUnknown, AgentUncertain},
		{"conflicting definitions", AgentMessages, "claude-cli/2.1.346", claudeTools + `,` + ompTools, AgentUnknown, AgentConflicting},
		{"two structural candidates", AgentResponses, "pi/1.9.1", piTools + `,
			{"type":"function","name":"apply_patch","parameters":{"type":"object","properties":{"patchText":{}},"required":["patchText"]}},
			{"type":"function","name":"write","parameters":{"type":"object","properties":{"filePath":{},"content":{}},"required":["content","filePath"]}}`, AgentUnknown, AgentConflicting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := RecognizeAgent(tc.protocol, http.Header{"User-Agent": {tc.ua}}, []byte(`{"tools":[`+tc.tools+`]}`))
			if profile.Kind != tc.kind || profile.Status != tc.status || profile.Protocol != tc.protocol {
				t.Fatalf("unexpected profile: %+v", profile)
			}
		})
	}
}

func TestAgentEvidenceIndependence(t *testing.T) {
	h := http.Header{"User-Agent": {"pi/1.9.1"}, "Originator": {"opencode"}}
	p := RecognizeAgent(AgentResponses, h, []byte(`{"tools":[`+piTools+`]}`))
	if p.Status != AgentConflicting || p.Declared != AgentPi || p.DeclaredVersion != "1.9.1" || p.MatchedTools != 2 {
		t.Fatalf("declaration conflict: %+v", p)
	}
	codex := RecognizeAgent(AgentResponses, http.Header{"User-Agent": {"codex_cli_rs/0.177.3"}}, officialFieldsFixture("compaction"))
	if codex.Kind != AgentCodex || codex.Status != AgentConsistent || !codex.CodexStructure {
		t.Fatalf("codex: %+v", codex)
	}
	for _, body := range []string{`{"input":[{"role":"user","tools":[` + piTools + `]}]}`, `{"tools":[` + piTools + `]`, `[]`} {
		if p := RecognizeAgent(AgentResponses, nil, []byte(body)); p.Status != AgentUnidentified {
			t.Fatalf("non-declaration counted: %+v", p)
		}
	}
}

func TestAgentProfileHTTPIngress(t *testing.T) {
	chain := newDevPromptChain(t, devPromptChainRules, 9351, 0, false)
	for _, tc := range []struct {
		path, ua, tools, fields string
		protocol                AgentProtocol
		kind                    AgentKind
		handler                 gin.HandlerFunc
	}{
		{"/v1/responses", "pi/1.9.1", piTools, `"model":"gpt-5.5","input":"hello"`, AgentResponses, AgentPi, chain.handler.Responses},
		{"/v1/responses/compact", "pi/1.9.1", piTools, `"model":"gpt-5.5","input":[{"role":"user","content":"hello"}]`, AgentResponses, AgentPi, chain.handler.ResponsesCompact},
		{"/v1/chat/completions", "opencode/1.19.6", openCodeTools, `"model":"gpt-5.5","messages":[{"role":"user","content":"hello"}]`, AgentChat, AgentOpenCode, chain.handler.ChatCompletions},
		{"/v1/messages", "claude-cli/2.1.346", claudeTools, `"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hello"}]`, AgentMessages, AgentClaudeCode, chain.handler.Messages},
	} {
		t.Run(tc.path, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			body := `{` + tc.fields + `,"tools":[` + tc.tools + `]}`
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
			c.Request.Header.Set("User-Agent", tc.ua)
			c.Request.Header.Set("Content-Type", "application/json")
			tc.handler(c)
			if RequestBodyFields(c.Request.Context()) == nil {
				t.Fatal("missing shared request snapshot")
			}
			profile, ok := RequestAgentProfile(c.Request.Context())
			if !ok || profile.Protocol != tc.protocol || profile.Kind != tc.kind || profile.Status != AgentConsistent {
				t.Fatalf("missing original profile: %+v", profile)
			}
			attachAgentProfile(c, AgentResponses, []byte(`{}`))
			retry, _ := RequestAgentProfile(c.Request.Context())
			if retry != profile {
				t.Fatalf("profile changed after reentry: %+v", retry)
			}
		})
	}
}

func TestAgentProfileWebSocketTurns(t *testing.T) {
	observed := make(chan AgentProfile, 2)
	client := newResponsesWSMultiplexClient(t, func(ctx context.Context, _ []byte) (*http.Response, error) {
		p, _ := RequestAgentProfile(ctx)
		observed <- p
		return responsesWSMultiplexResponse("resp_" + string(p.Kind)), nil
	})
	for _, tc := range []struct {
		frame string
		want  AgentKind
	}{
		{`  {"model":"gpt-5.5","input":"hello","tools":[` + piTools + `]}  `, AgentPi},
		{`{"type":"response.create","model":"gpt-5.5","input":"hello","tools":[]}`, AgentUnknown},
	} {
		if err := client.WriteMessage(websocket.TextMessage, []byte(tc.frame)); err != nil {
			t.Fatal(err)
		}
		responsesWSMultiplexReadTerminal(t, client, "", "resp_"+string(tc.want))
		if p := <-observed; p.Kind != tc.want || p.Protocol != AgentResponses {
			t.Fatalf("unexpected frame profile: %+v", p)
		}
	}
}
