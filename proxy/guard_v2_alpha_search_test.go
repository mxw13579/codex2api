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
)

func TestGuardV2AlphaSearchHandler(t *testing.T) {
	const search = `{"id":"synthetic","model":"demo","prompt_cache_key":"private","metadata":{"note":"` + keywordFixture + `"},"commands":{"response_length":"short","search_query":[{"q":"orchid","domains":["example.invalid"]},{"q":" poster "}]}}`
	for _, tc := range []struct {
		name, body    string
		status, calls int
	}{
		{"template", `{"commands":{"search_query":[{"q":"` + keywordFixture + `"},{"q":"` + templateTestText() + `"}]}}`, 400, 0},
		{"keyword", `{"commands":{"search_query":[{"q":"calendar"},{"q":"orchid and poster"}]}}`, 400, 0},
		{"missing", `{"commands":{"search_query":[{"q":"calendar"},{}]}}`, 503, 0},
		{"unknown", `{"commands":{"search_query":[{"q":"calendar"}],"other":[]}}`, 503, 0},
		{"block", search, 400, 1},
		{"outage", search, 503, 1}, // empty account pool, not review failure
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := keywordGatewayConfig()
			cfg.Advanced.KeywordPreblock.Groups = []promptfilter.KeywordPreblockGroup{{ID: "pair", All: []string{"orchid", "poster"}}}
			if tc.name == "template" {
				cfg.Advanced.TemplateBlockEnabled = true
				cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
			}
			h := newPromptGuardTestHandler(cfg)
			h.matchTemplates = matchTemplateFixture
			defer h.store.Stop()
			calls := 0
			h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if !slices.Equal(req.Segments, []guardV2Segment{{"current_user", "orchid"}, {"current_user", " poster "}}) || len(req.Images) != 0 {
					t.Fatal("expected only ordered, separate search terms")
				}
				if tc.name == "outage" {
					return guardV2Reply{Header: req.Header, Unavailable: "provider"}, nil
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Violation}}, nil
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			before := promptfilter.LocalTemplateStats()
			ac := promptfilter.KeywordPreblockStatsSnapshot()
			h.CodexAlphaSearchHandler(c)
			if tc.name == "template" {
				assertTemplateDelta(t, before, 1, 1)
				if promptfilter.KeywordPreblockStatsSnapshot() != ac {
					t.Fatal("keyword checked before all search templates")
				}
			}
			if w.Code != tc.status || calls != tc.calls || promptRequestSecurityState(c).guardV2Degraded != (tc.name == "outage") {
				t.Fatalf("status=%d calls=%d degraded=%v", w.Code, calls, promptRequestSecurityState(c).guardV2Degraded)
			}
			if (w.Header().Get("Retry-After") == "1") != (tc.name == "missing" || tc.name == "unknown") {
				t.Fatal("review failure and account availability must remain distinct")
			}
		})
	}
}

func TestGuardV2AlphaSearchScope(t *testing.T) {
	for _, query := range []string{
		`{"q":"one","q":"two"}`, `{"q":[{"type":"text","text":"one"}]}`, `{"q":" "}`,
		`{"q":"one","image":"unknown"}`, `{"q":"data:image/png;base64,AAAA"}`,
		`{"q":"` + strings.Repeat("a", 1<<20) + `"},{"q":"b"}`,
		strings.Repeat(`{"q":"a"},`, 256) + `{"q":"b"}`,
	} {
		body := []byte(`{"commands":{"search_query":[` + query + `]}}`)
		if _, scope := guardV2Project("fixture", body, "/v1/alpha/search"); scope != guardV2IncompleteScope {
			t.Fatal("invalid or over-budget search accepted")
		}
	}
	body := []byte(`{"input":"calendar","tools":[{"commands":{"search_query":[{"q":"` + keywordFixture + `"}]}}]}`)
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		if !slices.Equal(req.Segments, []guardV2Segment{{"current_user", "calendar"}}) {
			t.Fatal("tool metadata entered review")
		}
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
	})
	got := h.evaluatePromptInput(&gin.Context{}, keywordGatewayConfig(), body, "", "/v1/responses", nil, promptfilter.TransportHTTP)
	if got == nil || got.Decision.Action != promptfilter.ActionAllow {
		t.Fatal("tool metadata changed responses decision")
	}
}
