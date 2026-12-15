package proxy

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2ProjectionDecision(t *testing.T) {
	cfg := keywordGatewayConfig()
	e := fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("unexpected review")
		return guardV2Reply{}, nil
	})
	got := e.evaluateProjection(nil, &cfg, guardV2Input{}, guardV2ToolOnlyScope)
	if got.Decision.ReasonCode != "guard_v2_tool_not_applicable" || got.Decision.Enabled || got.Decision.StrikeEligible || got.Verdict.Enabled || got.Verdict.Reviewed || got.Decision.Action != "" || got.Verdict.Action != promptfilter.ActionAllow {
		t.Fatal("inapplicable must not issue a review verdict")
	}
	for _, tc := range []struct {
		scope guardV2Scope
		in    guardV2Input
	}{
		{guardV2ToolOnlyScope, guardV2Input{Segments: []guardV2Segment{{"current_user", "fixture"}}}},
		{guardV2ToolOnlyScope, guardV2Input{Images: [][]byte{{1}}}},
		{guardV2ReviewScope, guardV2Input{}},
		{guardV2IncompleteScope, guardV2Input{}},
		{guardV2Scope(255), guardV2Input{}},
	} {
		if got := e.evaluateProjection(nil, &cfg, tc.in, tc.scope); got.Decision.ReasonCode != promptReviewUnavailableReasonCode {
			t.Fatalf("expected unavailable for scope %d", tc.scope)
		}
	}
}

func TestGuardV2ProjectionHTTP(t *testing.T) {
	img := guardV2InputPNG(t, 4)
	text := templateMissText()
	legacy := templateNoOutbound(t)
	noise := keywordFixture + text
	for _, p := range []struct {
		endpoint, prefix, tool, result, kind string
		handle                               func(*Handler, *gin.Context)
	}{
		{"/v1/responses", `{"model":"gpt-5.5","input":`,
			`{"type":"function","name":"lookup","description":"` + noise + `"}`,
			`{"type":"function_call_output","call_id":"call_1","output":"` + noise + `"}`, "input_text", (*Handler).Responses},
		{"/v1/chat/completions", `{"model":"gpt-5.5","messages":`,
			`{"type":"function","function":{"name":"lookup","description":"` + noise + `"}}`,
			`{"role":"tool","tool_call_id":"call_1","content":"` + noise + `"}`, "text", (*Handler).ChatCompletions},
		{"/v1/messages", `{"model":"claude-sonnet-4-5","max_tokens":32,"messages":`,
			`{"name":"lookup","description":"` + noise + `","input_schema":{"type":"object"}}`,
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":"` + noise + `"}]}`, "text", (*Handler).Messages},
	} {
		body := func(items string) string { return p.prefix + `[` + items + `],"tools":[` + p.tool + `]}` }
		part := `{"type":"` + p.kind + `","text":"` + text + `"}`
		user := `{"role":"user","content":[` + part + `]}`
		mixedItems := p.result + `,{"role":"user","content":[` + part
		if p.endpoint == "/v1/messages" {
			mixedItems = strings.TrimSuffix(p.result, `]}`) + `,` + part
		}
		mixed := body(mixedItems + `,` + guardV2InputImageBlock(p.endpoint, img) + `]}`)
		result := body(p.result)
		for _, tc := range []struct {
			name, input, original    string
			templates, calls, status int
		}{
			{"definition", body(user), "", 1, 1, 0},
			{"tool-only", result, strings.Replace(result, `"model":"`, `"model":"mapped-`, 1), 0, 0, 0},
			{"mixed", mixed, "", 1, 1, 400},
			{"failure", body(user), "", 1, 1, 503},
			{"outage", body(user), "", 1, 1, 0},
			{"provider", body(user), "", 1, 1, 0},
			{"lost-user", result, body(user), 0, 0, 503},
			{"added-user", body(user), result, 1, 0, 503},
			{"lost-image", body(mixedItems + `]}`), mixed, 1, 0, 503},
			{"invalid-original", result, body(`{"type":"unknown"}`), 0, 0, 503},
		} {
			t.Run(p.endpoint+"/"+tc.name, func(t *testing.T) {
				cfg := keywordGatewayConfig()
				cfg.Advanced.Enforcement.ConversationLockEnabled = false
				cfg.Advanced.TemplateBlockEnabled = true
				cfg.Advanced.Sidecar.Enabled = true
				cfg.Advanced.Sidecar.BaseURL = legacy
				h := newPromptGuardTestHandler(cfg)
				defer h.store.Stop()
				calls := 0
				h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
					calls++
					var images [][]byte
					coverage := guardV2Coverage{Text: guardV2Pass}
					if tc.name == "mixed" {
						images = [][]byte{img}
						coverage.Images, coverage.ImagesCovered = guardV2Violation, 1
					}
					if !slices.Equal(req.Segments, []guardV2Segment{{"current_user", text}}) || !slices.EqualFunc(req.Images, images, bytes.Equal) {
						t.Fatal("unexpected review projection")
					}
					switch tc.name {
					case "failure":
						return guardV2Reply{}, errors.New("fixture unavailable")
					case "outage":
						return guardV2Reply{}, errGuardV2Unavailable
					case "provider":
						return guardV2Reply{Header: req.Header, Unavailable: "provider"}, nil
					}
					return guardV2Reply{Header: req.Header, Coverage: coverage}, nil
				})
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, strings.NewReader(tc.input))
				c.Request.Header.Set("Content-Type", "application/json")
				if tc.original != "" {
					setIngressRequestBodyIfAbsent(c, []byte(tc.original))
				}
				before := GuardV2DegradedCount()
				templates := promptfilter.LocalTemplateStats()
				p.handle(h, c)
				assertTemplateDelta(t, templates, uint64(tc.templates), 0)
				var degraded uint64
				if tc.name == "outage" || tc.name == "provider" {
					degraded = 1
				}
				if n := GuardV2DegradedCount() - before; n != degraded {
					t.Fatalf("degraded requests = %d, want %d", n, degraded)
				}
				// No accounts: observe routing, not upstream success.
				_, routed := c.Get(continuousRetryPolicyRequestContextKey)
				if routed != (tc.status == 0) || tc.status != 0 && w.Code != tc.status || calls != tc.calls || promptRequestEnvelopeBuildCount(c) != 0 {
					t.Fatalf("routed=%v status=%d calls=%d envelopes=%d", routed, w.Code, calls, promptRequestEnvelopeBuildCount(c))
				}
				if tc.status == 503 && w.Header().Get("Retry-After") != "1" || strings.Contains(w.Body.String(), keywordFixture) || strings.Contains(w.Body.String(), templateTestMarker) {
					t.Fatal("unexpected response")
				}
				if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks+users+fingerprints != 0 {
					t.Fatal("unexpected restrictions")
				}
			})
		}
	}
}
