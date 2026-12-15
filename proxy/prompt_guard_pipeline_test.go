package proxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func newPromptGuardTestHandler(cfg promptfilter.Config) *Handler {
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(cfg)
	if cfg.Advanced.NewAPI.Enabled {
		store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
			APIKeyID: 101, PlatformCode: "test-platform", Secret: "integration-secret", Enabled: true,
			PolicyMode: database.PromptFilterPolicyModeInherit, PolicyProfile: database.PromptFilterPolicyProfileInherit,
		}})
	}
	handler := NewHandler(store, nil, nil, nil)
	handler.SetRuntimeCache(cache.NewMemory(1))
	return handler
}

func promptGuardTestConfig() promptfilter.Config {
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeBlock
	cfg.StrictTerminalEnabled = true
	cfg.Advanced.Guard = promptfilter.DefaultGuardConfig()
	return promptfilter.NormalizeConfig(cfg)
}

// A precheck miss without an executor is not a successful review.
func evaluatePromptGuardTestBody(handler *Handler, body []byte) promptGuardEvaluation {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	cfg := handler.promptFilterConfigForRequest(c)
	if e := handler.evaluatePromptInput(c, cfg, body, "", "/v1/responses", nil, promptfilter.TransportHTTP); e != nil {
		return *e
	}
	return promptGuardEvaluation{Config: cfg}
}

func TestPromptGuardNoLegacyFallbackAcrossActivation(t *testing.T) {
	var legacy atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		legacy.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	cfg := keywordGatewayConfig()
	cfg.CustomPatterns = []promptfilter.PatternConfig{{Name: "retired_rule", Pattern: "legacy-marker", Weight: 100, Strict: true}}
	cfg.Review = promptfilter.ReviewConfig{Enabled: true, FailClosed: true, BaseURL: server.URL, APIKey: "fake-review", Model: "fixture"}
	cfg.Advanced.Sidecar.Enabled = true
	cfg.Advanced.Sidecar.BaseURL = server.URL
	cfg.Advanced.Sidecar.ScanCleanEnabled = true
	cfg.Advanced.Sidecar.SamplePercent = 100
	for _, mode := range []string{promptfilter.GuardModeOff, promptfilter.GuardModeShadow, promptfilter.GuardModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			cfg.Advanced.Guard.Mode = mode
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			calls := 0
			executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if len(req.Segments) != 1 || req.Segments[0] != (guardV2Segment{"current_user", "legacy-marker"}) {
					t.Fatalf("unexpected review input: %+v", req.Segments)
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
			})
			for i, active := range []*guardV2Executor{nil, executor, nil} {
				h.guardV2 = active
				block := evaluatePromptGuardTestBody(h, []byte(`{"input":"`+keywordFixture+`"}`))
				if block.Decision.ReasonCode != promptKeywordBlockReasonCode || block.Verdict.Action != promptfilter.ActionBlock || block.Decision.StrikeEligible {
					t.Fatalf("step %d: precheck did not take precedence: %+v", i, block.Decision)
				}
				e := evaluatePromptGuardTestBody(h, []byte(`{"input":"legacy-marker"}`))
				if active == nil && (e.Decision.Enabled || e.Verdict.Enabled || e.Verdict.Action != "") || active != nil && e.Verdict.Action != promptfilter.ActionAllow {
					t.Fatalf("step %d: unexpected review: %+v", i, e.Decision)
				}
				if calls != []int{0, 1, 1}[i] || legacy.Load() != 0 || e.Verdict.Reviewed || len(e.Verdict.Matched) != 0 || len(e.Envelope.Segments) != 0 {
					t.Fatalf("step %d: calls=%d legacy=%d verdict=%+v", i, calls, legacy.Load(), e.Verdict)
				}
			}
		})
	}
}

func TestPromptGuardDisabledNoPrecheckOrDispatch(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Enabled = false
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	cfg.Advanced.KeywordPreblock.Phrases = []string{templateTestMarker}
	h := newPromptGuardTestHandler(cfg)
	h.matchTemplates = matchTemplateFixture
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("disabled request dispatched")
		return guardV2Reply{}, nil
	})
	body := templateTestBody()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	before := promptfilter.KeywordPreblockStatsSnapshot()
	templates := promptfilter.LocalTemplateStats()
	if h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") || w.Body.Len() != 0 || w.Code != 200 || promptRequestEnvelopeBuildCount(c) != 0 || promptfilter.KeywordPreblockStatsSnapshot().Checks != before.Checks {
		t.Fatalf("disabled request entered review or was rejected: status=%d body=%s", w.Code, w.Body.String())
	}
	assertTemplateDelta(t, templates, 0, 0)
}
