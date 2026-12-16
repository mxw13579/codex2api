package proxy

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestPromptTemplateIgnoresLegacyConfiguration(t *testing.T) {
	url := templateNoOutbound(t)
	for _, tc := range []struct {
		name, base, token string
	}{
		{"configured", url, "fixture-only"},
		{"no-credential", url, ""},
		{"invalid", "invalid://legacy", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PROMPT_GUARD_V2_ENABLED", "false")
			t.Setenv("PROMPT_GUARD_V2_SIDECAR_URL", tc.base)
			t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", tc.token)
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.Enabled = true
			cfg.Advanced.Sidecar.BaseURL = tc.base
			cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			h.matchTemplates = matchTemplateFixture
			before := promptfilter.LocalTemplateStats()
			ac, degraded := promptfilter.KeywordPreblockStatsSnapshot(), GuardV2DegradedCount()
			for _, turn := range []struct {
				body   []byte
				status int
			}{
				{templateTestBody(), 400},
				{templateMissBody(), 403},
				{[]byte(`{"model":"gpt-5.5","input":"` + keywordFixture + `"}`), 400},
			} {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(turn.body))
				c.Request.Header.Set("Content-Type", "application/json")
				// Downstream model policy is a routing witness without a real upstream.
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 1, Enabled: true, Limits: database.APIKeyLimits{ModelAllow: []string{"other-model"}}})
				h.Responses(c)
				if w.Code != turn.status || w.Header().Get("Retry-After") != "" || promptRequestSecurityState(c).guardV2Degraded || strings.Contains(w.Body.String(), templateTestMarker) || strings.Contains(w.Body.String(), keywordFixture) {
					t.Fatalf("status=%d, want %d; wrong response or false degradation", w.Code, turn.status)
				}
				if w.Code == 403 && !strings.Contains(w.Body.String(), "not allowed for this API key") {
					t.Fatal("template miss did not reach downstream model policy")
				}
			}
			assertTemplateDelta(t, before, 2, 1)
			after := promptfilter.KeywordPreblockStatsSnapshot()
			if after.Checks-ac.Checks != 2 || after.Blocks-ac.Blocks != 1 || GuardV2DegradedCount() != degraded {
				t.Fatal("wrong local order or degradation count")
			}
		})
	}
}

func assertReviewUnavailableHTTP(t *testing.T, recorder *httptest.ResponseRecorder, anthropic bool) {
	t.Helper()
	body := recorder.Body.String()
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "1" ||
		!gjson.Valid(body) || gjson.Get(body, "error.message").String() != promptReviewUnavailableMessage || strings.Contains(body, templateTestMarker) {
		t.Fatal("expected a redacted retryable 503 error")
	}
	if anthropic {
		if gjson.Get(body, "type").String() != "error" || gjson.Get(body, "error.type").String() != "api_error" {
			t.Fatal("unexpected Anthropic error envelope")
		}
	} else if gjson.Get(body, "error.type").String() != "server_error" || gjson.Get(body, "error.code").String() != "service_unavailable" {
		t.Fatal("unexpected OpenAI error envelope")
	}
}

func TestPromptTemplateMissExternalContinuation(t *testing.T) {
	legacy := templateNoOutbound(t)
	for _, tc := range []struct {
		name                  string
		status, externalCalls int
		degraded              uint64
	}{
		{"keyword", 400, 0, 0}, {"v2-block", 400, 1, 0}, {"v2-down", 200, 1, 1},
		{"incomplete", 503, 1, 0}, {"v2-pass", 200, 1, 0}, {"internal", 200, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = legacy
			if tc.name == "keyword" {
				cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{templateTestMarker}}
			}
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			calls := 0
			h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if tc.name == "v2-down" {
					return guardV2Reply{}, errGuardV2Unavailable
				}
				verdict := map[string]guardV2Verdict{"v2-block": guardV2Violation, "v2-pass": guardV2Pass}[tc.name]
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: verdict}}, nil
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Set("prompt_intelligence_internal", tc.name == "internal")
			before, degraded := promptfilter.LocalTemplateStats(), GuardV2DegradedCount()
			stopped := h.inspectPromptFilterOpenAI(c, templateOverlapBody(templateMissText()), "/v1/responses", "fixture")
			assertTemplateDelta(t, before, 1, 0)
			if stopped != (tc.status != 200) || w.Code != tc.status || calls != tc.externalCalls || GuardV2DegradedCount()-degraded != tc.degraded || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatalf("stopped=%v status=%d calls=%d degraded=%d", stopped, w.Code, calls, GuardV2DegradedCount()-degraded)
			}
			if tc.status == 503 {
				assertReviewUnavailableHTTP(t, w, false)
			}
		})
	}
}

func TestPromptTemplateImageHandlers(t *testing.T) {
	cfg := templateTestConfig()
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{templateTestMarker}}
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	h.matchTemplates = matchTemplateFixture
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("local image rejection reached review")
		return guardV2Reply{}, nil
	})
	for _, tc := range []struct {
		path, body string
		handle     gin.HandlerFunc
	}{
		{"/v1/images/generations", `{"prompt":"` + templateTestText() + `"}`, h.ImagesGenerations},
		{"/v1/images/edits", `{"prompt":"draw","style":"` + templateTestText() + `","images":[{"image_url":"data:image/png;base64,AAAA"}]}`, h.ImagesEdits},
		{"/v1/images/edits", "", h.ImagesEdits},
	} {
		t.Run(tc.path, func(t *testing.T) {
			body := bytes.NewBufferString(tc.body)
			contentType := "application/json"
			if tc.body == "" {
				mw := multipart.NewWriter(body)
				if err := mw.WriteField("prompt", templateTestText()); err != nil {
					t.Fatal(err)
				}
				if _, err := mw.CreateFormFile("image", "fixture.png"); err != nil {
					t.Fatal(err)
				}
				if err := mw.Close(); err != nil {
					t.Fatal(err)
				}
				contentType = mw.FormDataContentType()
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, body)
			c.Request.Header.Set("Content-Type", contentType)
			before := promptfilter.LocalTemplateStats()
			ac := promptfilter.KeywordPreblockStatsSnapshot()
			tc.handle(c)
			assertTemplateDelta(t, before, 1, 1)
			if w.Code != 400 || promptfilter.KeywordPreblockStatsSnapshot() != ac || strings.Contains(w.Body.String(), templateTestMarker) || promptRequestSecurityState(c).guardV2Degraded {
				t.Fatalf("unexpected image response: status=%d", w.Code)
			}
		})
	}
}

func TestPromptTemplateMessagesRetry(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	h.matchTemplates = matchTemplateFixture
	body := func(input string) []byte {
		return []byte(`{"messages":[{"role":"user","content":"` + input + `"}]}`)
	}
	original := body(templateMissText())
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	capturePromptConversationSessionBody(c, original, true)
	before := promptfilter.LocalTemplateStats()
	ac := promptfilter.KeywordPreblockStatsSnapshot()
	if h.inspectPromptFilterAnthropic(c, original, "/v1/messages", "fixture") || h.stopChangedMessagesPrompt(c, body(" "+templateMissText()), "fixture") {
		t.Fatal("unchanged normalized batch rejected")
	}
	assertTemplateDelta(t, before, 1, 0)
	if !h.stopChangedMessagesPrompt(c, body(templateTestText()), "fixture") || c.Writer.Status() != 400 {
		t.Fatal("changed template must be checked on retry")
	}
	assertTemplateDelta(t, before, 2, 1)
	if promptfilter.KeywordPreblockStatsSnapshot().Checks-ac.Checks != 1 {
		t.Fatal("counted the same client turn twice")
	}
}

func TestPromptTemplateMissExternalDegradedWebSocketFrame(t *testing.T) {
	cfg := websocketTemplateConfig(t)
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	calls := 0
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		calls++
		return guardV2Reply{}, errGuardV2Unavailable
	})
	server, _, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	before, degraded := promptfilter.LocalTemplateStats(), GuardV2DegradedCount()
	for i := 1; i <= 2; i++ {
		resetPromptRequestSecurityFrame(c)
		handled, _ := h.inspectPromptFilterOpenAIForWebSocket(c, server, templateMissBody(), "/v1/responses", "fixture", "event")
		assertTemplateDelta(t, before, uint64(i), 0)
		if handled || calls != i || GuardV2DegradedCount() != degraded+uint64(i) || !promptRequestSecurityState(c).guardV2Degraded {
			t.Fatalf("frame=%d handled=%v calls=%d degraded=%d", i, handled, calls, GuardV2DegradedCount()-degraded)
		}
		releasePromptRequestFrameBody(c)
	}
}
