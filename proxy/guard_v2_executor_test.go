package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func fixtureV2Executor(check guardV2Check) *guardV2Executor {
	return &guardV2Executor{policy: guardV2Policy{Version: "local-v2-1", Timeout: time.Second, Rules: guardV2Observe, Business: guardV2Observe}, check: check}
}

func TestGuardV2ExecutorResponses(t *testing.T) {
	const body = `{"model":"gpt-5.5","input":"calendar fixture"}`
	var legacy atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		legacy.Add(1)
		w.WriteHeader(500)
	}))
	defer server.Close()
	for _, tc := range []struct {
		name, body    string
		verdict       guardV2Verdict
		err           error
		status, calls int
	}{
		{"template", string(templateTestBody()), 0, nil, 400, 0},
		{"keyword", `{"model":"gpt-5.5","input":"` + keywordFixture + `"}`, 0, nil, 400, 0},
		{"tools", `{"model":"gpt-5.5","input":"calendar fixture","tools":[]}`, guardV2Violation, nil, 400, 1},
		{"unsupported", `{"model":"gpt-5.5","input":[{"type":"input_file","file_id":"fixture"}]}`, 0, nil, 503, 0},
		{"block", body, guardV2Violation, nil, 400, 1},
		{"missing", body, guardV2Missing, nil, 503, 1},
		{"failure", body, guardV2Pass, errors.New("fixture private error"), 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := keywordGatewayConfig()
			cfg.Advanced.Sidecar.Enabled = true
			cfg.Advanced.Sidecar.BaseURL = server.URL
			cfg.Advanced.TemplateBlockEnabled = true
			h := newPromptGuardTestHandler(cfg)
			h.matchTemplates = matchTemplateFixture
			defer h.store.Stop()
			calls := 0
			h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if req.Header.RequestID == "" || !slices.Equal(req.Segments, []guardV2Segment{{"current_user", "calendar fixture"}}) {
					t.Fatal("wrong V2 request")
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: tc.verdict}}, tc.err
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			h.Responses(c)
			if w.Code != tc.status || calls != tc.calls || legacy.Load() != 0 || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatalf("status=%d calls=%d legacy=%d envelopes=%d", w.Code, calls, legacy.Load(), promptRequestEnvelopeBuildCount(c))
			}
			if strings.Contains(w.Body.String(), "fixture") || (tc.status == 503 && w.Header().Get("Retry-After") != "1") {
				t.Fatal("unexpected error response")
			}
			if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks+users+fingerprints != 0 {
				t.Fatal("unexpected restrictions")
			}
		})
	}
}

func TestGuardV2ExecutorSignedBlock(t *testing.T) {
	h, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(h, func(cfg *promptfilter.Config) {
		cfg.LogMatches = true
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
	})
	h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Violation}}, nil
	})
	body := []byte(`{"model":"gpt-5.5","input":"calendar fixture"}`)
	c, w := promptLockSigned(t, "v2-event", promptLockSessionA, body)
	if !h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
		t.Fatal("forwarded signed request")
	}
	m := policyDecisionMetadataFromHeaders(w.Header())
	if w.Code != 400 || m.ReasonCode != guardV2BlockReasonCode || m.StrikeEligible || m.DecisionID == "" {
		t.Fatal("wrong signed rejection")
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks+users+fingerprints != 0 {
		t.Fatal("signed block created restrictions")
	}
	waitPromptFilterAuditIdle(t, db)
	_, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 10})
	if err != nil || total != 0 {
		t.Fatal("unexpected legacy audit")
	}
	_, risks, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{Page: 1, PageSize: 10})
	if err != nil || risks != 0 {
		t.Fatal("unexpected risk profile")
	}
}

func TestGuardV2ExecutorOptIn(t *testing.T) {
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	calls := 0
	executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
	})
	const input = `{"input":"calendar"}`
	const messages = `{"messages":[{"role":"user","content":"calendar"}]}`
	for _, p := range []struct {
		endpoint, body string
		inspect        func(*gin.Context, []byte, string, string) bool
	}{
		{"/v1/responses", input, h.inspectPromptFilterOpenAI},
		{"/v1/responses/compact", input, h.inspectPromptFilterOpenAI},
		{"/v1/chat/completions", messages, h.inspectPromptFilterOpenAI},
		{"/v1/messages", messages, h.inspectPromptFilterAnthropic},
	} {
		for _, tc := range []struct {
			executor         *guardV2Executor
			envelopes, calls int
		}{{nil, 0, 0}, {executor, 0, 1}} {
			calls = 0
			h.guardV2 = tc.executor
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, p.endpoint, nil)
			setIngressRequestBodyIfAbsent(c, []byte(`{"model":"original",`+p.body[1:]))
			if p.inspect(c, []byte(p.body), p.endpoint, "fixture") || promptRequestEnvelopeBuildCount(c) != tc.envelopes || calls != tc.calls {
				t.Fatalf("%s: wrong executor selected for allowed request", p.endpoint)
			}
		}
	}
}

func TestGuardV2ExecutorText(t *testing.T) {
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	calls := 0
	h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		if !slices.Equal(req.Segments, []guardV2Segment{{"prompt", "calendar"}, {"style", "blue"}}) {
			t.Fatal("lost original segment boundaries")
		}
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
	})
	for _, endpoint := range []string{"/v1/responses", "/v1/images/edits", "/v1/images/generations"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
		blocked := h.inspectPromptFilterTextOpenAI(c, AppendImageStyleToPrompt("calendar", "blue"), endpoint, "fixture",
			promptfilter.KeywordPreblockSegment{Source: "prompt", Text: "calendar"}, promptfilter.KeywordPreblockSegment{Source: "style", Text: "blue"})
		if calls != 1 || blocked != (endpoint != "/v1/responses") || blocked && w.Code != 503 {
			t.Fatalf("blocked=%v calls=%d status=%d", blocked, calls, w.Code)
		}
	}
}
