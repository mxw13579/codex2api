package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGuardV2BuiltinTools(t *testing.T) {
	const endpoint = "/v1/responses"
	const search = `"tools":[{"type":"web_search"}]`
	for _, options := range []string{
		search, search + `,"tool_choice":"none"`, search + `,"tool_choice":"auto"`,
		`"tools":[{"type":"web_search_preview"}],"parallel_tool_calls":true`,
		`"tools":[],"tool_choice":"auto"`, `"tools":[],"tool_choice":"none"`,
	} {
		body := `{"instructions":"brief","input":[{"role":"system","content":"policy"},{"role":"developer","content":"style"},{"type":"message","role":"user","content":[{"type":"input_text","text":" today "}]}],` + options + `}`
		in, ok := guardV2InputFromBody("fixture", []byte(body), endpoint)
		want := []guardV2Segment{{"instructions", "brief"}, {"system", "policy"}, {"developer", "style"}, {"current_user", " today "}}
		if !ok || !slices.Equal(in.Segments, want) || len(in.Images) != 0 {
			t.Fatalf("wrong projection for %s", options)
		}
	}
	for _, options := range []string{
		`"tools":[]`, `"tool_choice":"auto"`, `"tools":null,"tool_choice":"auto"`,
		search + `,"tool_choice":null`, search + `,"tool_choice":"required"`,
		search + `,"tool_choice":{"type":"function","name":"fixture"}`,
		search + `,"previous_response_id":"fixture"`,
		`"tools":[{"type":"function"}],"tool_choice":"none"`,
		`"tools":[{"type":"web_search"},{"type":"web_search_preview"}]`,
		`"tools":[{"type":"web_search"},{"type":"function","name":"fixture"}]`,
		`"tools":[{"type":"file_search"}]`, `"tools":[{"type":["web_search"]}]`,
		`"tools":[{"type":"web_search_preview","description":"fixture"}]`,
		`"tools":[{"type":"web_search","filters":{"allowed_domains":["fixture.invalid"]}}]`,
		`"tools":[{"type":"web_search","parameters":{}}],"tool_choice":"none"`,
	} {
		guardV2ContextReview(t, endpoint, `{"input":"today",`+options+`}`, guardV2Segment{"current_user", "today"})
	}
	for _, duplicate := range []string{search + `,"to\u006fls":[]`, `"tools":[{"type":"function","t\u0079pe":"web_search"}]`} {
		guardV2ContextIncomplete(t, endpoint, `{"input":"today",`+duplicate+`}`)
	}
	raw := guardV2InputPNG(t, 2)
	image := guardV2InputImageBlock(endpoint, raw)
	for _, input := range []string{
		`[{"role":"developer","content":"policy"}]`,
		`[{"type":"function_call_output","output":"fixture"},{"role":"user","content":"today"}]`,
	} {
		guardV2ContextIncomplete(t, endpoint, `{"input":`+input+`,`+search+`}`)
	}
	today := guardV2Segment{"current_user", "today"}
	for _, input := range []string{`[{"type":"input_text","text":"today"}]`, `[{"role":"assistant","content":"old"},{"role":"user","content":"today"}]`} {
		guardV2ContextReview(t, endpoint, `{"input":`+input+`,`+search+`}`, today)
	}
	mixed := `{"input":[{"role":"user","content":[{"type":"input_text","text":"today"},` + image + `]}],` + search + `}`
	want := guardV2Input{RequestID: "ctx", Segments: []guardV2Segment{today}, Images: [][]byte{raw}}
	if got, ok := guardV2InputFromBody("ctx", []byte(mixed), endpoint); !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("tools changed multimodal review input")
	}
	guardV2ContextIncomplete(t, endpoint+"/compact", mixed)
	guardV2ContextReview(t, endpoint+"/compact", `{"input":"today",`+search+`}`, today)
	for _, path := range []string{"/v1/chat/completions", "/v1/messages"} {
		guardV2ContextReview(t, path, `{"messages":[{"role":"user","content":"today"}],`+search+`}`, today)
	}
}

func TestGuardV2BuiltinToolsResponsesHandler(t *testing.T) {
	const search = `"tools":[{"type":"web_search_preview"}],"tool_choice":"auto"`
	for _, tc := range []struct {
		name, input, options string
		verdict              guardV2Verdict
		status, calls        int
	}{
		{"review", "today", search, guardV2Violation, 400, 1},
		{"missing", "today", search, guardV2Missing, 503, 1},
		{"keyword", keywordFixture, search, 0, 400, 0},
		{"template", templateTestText(), search, 0, 400, 0},
		{"extra", "today", `"tools":[{"type":"web_search","name":"fixture"}]`, guardV2Violation, 400, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := keywordGatewayConfig()
			if tc.name == "template" {
				cfg.Advanced.TemplateBlockEnabled = true
				cfg.Advanced.Sidecar.Enabled = true
				cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
			}
			h := newPromptGuardTestHandler(cfg)
			h.matchTemplates = matchTemplateFixture
			defer h.store.Stop()
			calls := 0
			h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if !slices.Equal(req.Segments, []guardV2Segment{{"instructions", "brief"}, {"current_user", "today"}}) {
					t.Fatal("wrong review input")
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: tc.verdict}}, nil
			})
			body := `{"model":"gpt-5.5","instructions":"brief","input":"` + tc.input + `",` + tc.options + `}`
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			h.Responses(c)
			if w.Code != tc.status || calls != tc.calls || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatalf("status=%d checks=%d", w.Code, calls)
			}
		})
	}
}
