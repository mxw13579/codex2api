package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestGuardV2ProtocolHandlers(t *testing.T) {
	const text = "calendar fixture"
	legacy := templateNoOutbound(t)
	for _, p := range []struct {
		endpoint, body string
		handle         func(*Handler, *gin.Context)
	}{
		{"/v1/chat/completions", `{"model":"gpt-5.5","messages":[{"role":"user","content":"calendar fixture"}]}`, (*Handler).ChatCompletions},
		{"/v1/messages", `{"model":"claude-sonnet-4-5","max_tokens":32,"messages":[{"role":"user","content":[{"type":"text","text":"calendar fixture"}]}]}`, (*Handler).Messages},
		{"/v1/responses", `{"model":"gpt-5.5","input":"calendar fixture"}`, (*Handler).Responses},
		{"/v1/responses/compact", `{"model":"gpt-5.5","input":"calendar fixture"}`, (*Handler).ResponsesCompact},
	} {
		tools := strings.TrimSuffix(p.body, "}") + `,"tools":[]}`
		history := `[{"role":"user","content":"data:image/png;base64,YQ=="},{"role":"assistant","content":"reply"},{"role":"user","content":"calendar fixture"}]`
		key := "messages"
		if strings.HasPrefix(p.endpoint, "/v1/responses") {
			key = "input"
		}
		prefix, _, _ := strings.Cut(p.body, `"`+key+`":`)
		withHistory := prefix + `"` + key + `":` + history + `}`
		for _, tc := range []struct {
			name, body, original string
			verdict              guardV2Verdict
			status, calls        int
		}{
			{"template", strings.Replace(p.body, text, templateTestText(), 1), "", 0, 400, 0},
			{"keyword", strings.Replace(p.body, text, keywordFixture, 1), "", 0, 400, 0},
			{"tools", tools, "", guardV2Violation, 400, 1},
			{"lost-tools", p.body, tools, guardV2Violation, 400, 1},
			{"lost-content", p.body, strings.Replace(tools, text, "", 1), 0, 503, 0},
			{"inline-history", withHistory, "", guardV2Violation, 503, 0},
			{"lost-inline-history", p.body, withHistory, guardV2Violation, 503, 0},
			{"changed-text", p.body, strings.Replace(p.body, text, "different", 1), 0, 503, 0},
			{"missing", p.body, "", guardV2Missing, 503, 1},
			{"violation", p.body, "", guardV2Violation, 400, 1},
			{"template-allow", strings.Replace(p.body, text, templateMissText(), 1), "", guardV2Violation, 400, 1},
		} {
			t.Run(p.endpoint+"/"+tc.name, func(t *testing.T) {
				cfg := keywordGatewayConfig()
				cfg.Advanced.Enforcement.ConversationLockEnabled = false
				cfg.Advanced.TemplateBlockEnabled = true
				cfg.Advanced.Sidecar.BaseURL = legacy
				wantText := text
				if tc.name == "template-allow" {
					wantText = templateMissText()
				}
				h := newPromptGuardTestHandler(cfg)
				h.matchTemplates = matchTemplateFixture
				defer h.store.Stop()
				calls := 0
				h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
					calls++
					if len(req.Images) != 0 || !slices.Equal(req.Segments, []guardV2Segment{{"current_user", wantText}}) {
						t.Fatal("wrong segments")
					}
					return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: tc.verdict}}, nil
				})
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, p.endpoint, strings.NewReader(tc.body))
				c.Request.Header.Set("Content-Type", "application/json")
				original := tc.original
				if original != "" {
					setIngressRequestBodyIfAbsent(c, []byte(original))
				} else {
					original = tc.body
				}
				before := promptfilter.KeywordPreblockStatsSnapshot()
				templates := promptfilter.LocalTemplateStats()
				p.handle(h, c)
				switch tc.name {
				case "template":
					assertTemplateDelta(t, templates, 1, 1)
				case "template-allow":
					assertTemplateDelta(t, templates, 1, 0)
				default:
					assertTemplateDelta(t, templates, 0, 0)
				}
				if _, routed := c.Get(continuousRetryPolicyRequestContextKey); routed || promptRequestSecurityState(c).guardV2Degraded {
					t.Fatal("unexpected routing or degradation")
				}
				after := promptfilter.KeywordPreblockStatsSnapshot()
				if checks := after.Checks - before.Checks; checks > 1 || (checks == 0) != (tc.name == "template") {
					t.Fatalf("keyword checks=%d", checks)
				}
				if w.Code != tc.status || calls != tc.calls || promptRequestEnvelopeBuildCount(c) != 0 || string(ingressRequestBody(c, nil)) != original {
					t.Fatalf("status=%d calls=%d envelopes=%d", w.Code, calls, promptRequestEnvelopeBuildCount(c))
				}
				if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks+users+fingerprints != 0 {
					t.Fatal("created restrictions")
				}
				response := w.Body.String()
				if strings.Contains(response, text) || strings.Contains(response, templateTestMarker) || strings.Contains(response, keywordFixture) || (tc.status == 503 && w.Header().Get("Retry-After") != "1") {
					t.Fatal("unexpected error response")
				}
				anthropic := p.endpoint == "/v1/messages"
				kind := "invalid_request_error"
				if tc.status == 503 {
					kind = "server_error"
					if anthropic {
						kind = "api_error"
					}
				}
				if (gjson.Get(response, "type").String() == "error") != anthropic || gjson.Get(response, "error.type").String() != kind {
					t.Fatalf("wrong protocol error type: %s", gjson.Get(response, "error.type").String())
				}
			})
		}
	}
}
