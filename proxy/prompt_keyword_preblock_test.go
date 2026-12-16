package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const keywordFixture = "orchid poster demo"

func keywordGatewayConfig() promptfilter.Config {
	cfg := templateTestConfig()
	cfg.Advanced.TemplateBlockEnabled = false
	cfg.Advanced.Guard.Mode = promptfilter.GuardModeShadow
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{keywordFixture}}
	return cfg
}

func TestKeywordPreblockSignedRequestOnly(t *testing.T) {
	h, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(h, func(cfg *promptfilter.Config) {
		cfg.LogMatches = true
		cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
	})
	original := []byte(`{"model":"fixture","input":"` + keywordFixture + `"}`)
	c, w := promptLockSigned(t, "keyword-event", promptLockSessionA, original)
	c.Set(promptGuardPolicyEventIDContextKey, "keyword-turn")
	mapped := []byte(`{"model":"gpt-5.5","input":"` + keywordFixture + `"}`)
	if !h.inspectPromptFilterOpenAI(c, mapped, "/v1/responses", "gpt-5.5") {
		t.Fatal("forwarded signed request")
	}
	m := policyDecisionMetadataFromHeaders(w.Header())
	if w.Code != 400 || m.ReasonCode != "prompt_policy_keyword_block" || m.StrikeEligible || m.DecisionID == "" || strings.Contains(w.Body.String(), keywordFixture) {
		t.Fatal("wrong signed rejection or leaked prompt")
	}
	if evidence, _ := c.Get(promptRuleLearningEvidenceContextKey); evidence != nil || promptRequestEnvelopeBuildCount(c) != 0 {
		t.Fatal("keyword block entered Guard or learning")
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatal("keyword block created restrictions")
	}
	waitPromptFilterAuditIdle(t, db)
	logs, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 1})
	if err != nil || total != 1 || len(logs) != 1 {
		t.Fatal("expected one audit log")
	}
	row := logs[0]
	if row.Source != "keyword_block" || row.NewAPIDecisionID != m.DecisionID || row.ReasonCode != m.ReasonCode || row.StrikeEligible || row.TextPreview != "" || row.MatchContext != "" || row.FullText != "" {
		t.Fatal("audit mismatch or retained evidence")
	}
	_, risks, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{Page: 1, PageSize: 10})
	if err != nil || risks != 0 {
		t.Fatalf("unexpected risk profiles: %d, err=%v", risks, err)
	}
}

func TestKeywordPreblockHTTP(t *testing.T) {
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer mock.Close()
	cfg := keywordGatewayConfig()
	cfg.Advanced.Sidecar.Enabled = true
	cfg.Advanced.Sidecar.BaseURL = mock.URL
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	const input = `{"input":"` + keywordFixture + `"}`
	const messages = `{"messages":[{"role":"user","content":"` + keywordFixture + `"}]}`
	for _, tc := range []struct{ path, body string }{
		{"/v1/responses", input}, {"/v1/responses/compact", input}, {"/v1/chat/completions", messages}, {"/v1/messages", messages},
		{"/v1/images/generations", `{"prompt":"` + keywordFixture + `"}`}, {"/v1/images/edits", keywordFixture},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, nil)
			before := promptfilter.KeywordPreblockStatsSnapshot()
			var blocked bool
			switch tc.path {
			case "/v1/messages":
				blocked = h.inspectPromptFilterAnthropic(c, []byte(tc.body), tc.path, "fixture")
				if gjson.Get(w.Body.String(), "error.type").String() != "invalid_request_error" {
					t.Fatal("wrong Messages error")
				}
			case "/v1/images/edits":
				blocked = h.inspectPromptFilterTextOpenAI(c, tc.body, tc.path, "fixture")
			default:
				blocked = h.inspectPromptFilterOpenAI(c, []byte(tc.body), tc.path, "fixture")
			}
			after := promptfilter.KeywordPreblockStatsSnapshot()
			if !blocked || w.Code != 400 || strings.Contains(w.Body.String(), keywordFixture) || promptRequestEnvelopeBuildCount(c) != 0 || calls.Load() != 0 || after.Blocks-before.Blocks != 1 || after.Checks-before.Checks != 1 {
				t.Fatal("expected one redacted early rejection without model calls")
			}
		})
	}
}

func TestKeywordPreblockHTTPHandlers(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	const input = `{"model":"gpt-5.5","input":"` + keywordFixture + `"}`
	const messages = `{"model":"gpt-5.5","max_tokens":32,"messages":[{"role":"user","content":"` + keywordFixture + `"}]}`
	for _, tc := range []struct {
		path, body string
		handle     gin.HandlerFunc
	}{
		{"/v1/responses", input, h.Responses},
		{"/v1/responses/compact", input, h.ResponsesCompact},
		{"/v1/chat/completions", messages, h.ChatCompletions},
		{"/v1/messages", messages, h.Messages},
		{"/v1/images/generations", `{"prompt":"` + keywordFixture + `"}`, h.ImagesGenerations},
		{"/v1/images/edits", `{"prompt":"draw","style":"` + keywordFixture + `","images":[{"image_url":"data:image/png;base64,AAAA"}]}`, h.ImagesEdits},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			before := promptfilter.KeywordPreblockStatsSnapshot()
			tc.handle(c)
			after := promptfilter.KeywordPreblockStatsSnapshot()
			if w.Code != http.StatusBadRequest || after.Checks-before.Checks != 1 || after.Blocks-before.Blocks != 1 || promptRequestEnvelopeBuildCount(c) != 0 || strings.Contains(w.Body.String(), keywordFixture) {
				t.Fatalf("status=%d checks=%d blocks=%d", w.Code, after.Checks-before.Checks, after.Blocks-before.Blocks)
			}
		})
	}
}

func TestKeywordPreblockShadowPreservesGuardBlock(t *testing.T) {
	cfg := keywordGatewayConfig()
	calls := 0
	check := func(mode string) promptfilter.Decision {
		cfg.Advanced.KeywordPreblock.Mode = mode
		h := newPromptGuardTestHandler(cfg)
		defer h.store.Stop()
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
			calls++
			return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Violation}}, nil
		})
		return h.evaluatePromptInput(c, cfg, nil, keywordFixture, "/v1/responses", nil, promptfilter.TransportHTTP).Decision
	}
	before := promptfilter.KeywordPreblockStatsSnapshot()
	baseline, shadow := check("off"), check("shadow")
	after := promptfilter.KeywordPreblockStatsSnapshot()
	if calls != 2 || baseline.ReasonCode != guardV2BlockReasonCode || baseline.Action != promptfilter.ActionBlock || shadow.Action != baseline.Action || shadow.ReasonCode != baseline.ReasonCode || shadow.AuditRawScore != baseline.AuditRawScore || shadow.StrikeEligible != baseline.StrikeEligible {
		t.Fatal("shadow must preserve the original Guard rejection")
	}
	if after.Checks-before.Checks != 1 || after.ShadowHits-before.ShadowHits != 1 || after.Blocks != before.Blocks {
		t.Fatal("ordinary Guard block counted as keyword enforcement")
	}
}

func TestKeywordPreblockTemplatePrecedence(t *testing.T) {
	for _, tc := range []struct {
		body   []byte
		reason string
		checks uint64
	}{
		{templateOverlapBody(templateTestText()), promptTemplateBlockReasonCode, 0},
		{templateOverlapBody(templateMissText()), promptKeywordBlockReasonCode, 1},
	} {
		cfg := templateTestConfig()
		cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{templateTestMarker}}
		h := &Handler{matchTemplates: matchTemplateFixture}
		before := promptfilter.KeywordPreblockStatsSnapshot()
		result := h.evaluateLivePromptPreblock(nil, &cfg, tc.body, "", nil)
		after := promptfilter.KeywordPreblockStatsSnapshot()
		if result == nil || result.Decision.ReasonCode != tc.reason || after.Checks-before.Checks != tc.checks {
			t.Errorf("expected %s and %d keyword checks", tc.reason, tc.checks)
		}
	}
}

func TestKeywordPreblockShadowAndInternal(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.KeywordPreblock.Mode = "shadow"
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	body := []byte(`{"input":"` + keywordFixture + `"}`)
	for _, internal := range []bool{false, true} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Set("prompt_intelligence_internal", internal)
		before := promptfilter.KeywordPreblockStatsSnapshot()
		if h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "fixture") {
			t.Fatal("unexpected rejection")
		}
		after := promptfilter.KeywordPreblockStatsSnapshot()
		if internal {
			if after != before || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatal("recursive inspection")
			}
		} else if after.ShadowHits-before.ShadowHits != 1 || after.Checks-before.Checks != 1 || after.Blocks != before.Blocks || promptRequestEnvelopeBuildCount(c) != 0 {
			t.Fatal("shadow did not continue without scoring")
		}
	}
}

func TestKeywordPreblockOnlyClientSegments(t *testing.T) {
	h := &Handler{}
	cfg := keywordGatewayConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.KeywordPreblock.Phrases = []string{"portable context", "Style guidance"}
	cfg.Advanced.KeywordPreblock.Groups = []promptfilter.KeywordPreblockGroup{{ID: "fixture", All: []string{"orchid", "poster"}}}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	body := []byte(`{"input":[{"type":"compaction","encrypted_content":"` + portableCompactionFixture + `"},{"role":"user","content":"continue"}]}`)
	normalized := normalizePromptCompactionHistory(c, body)
	if !strings.Contains(string(normalized), "portable context") || h.evaluateLivePromptPreblock(c, &cfg, normalized, "", nil) != nil {
		t.Fatal("decoded history must not become a keyword candidate")
	}
	segments := []promptfilter.KeywordPreblockSegment{{Source: "prompt", Text: "orchid"}, {Source: "style", Text: "poster"}}
	if h.evaluateLivePromptPreblock(nil, &cfg, nil, AppendImageStyleToPrompt("orchid", "poster"), segments) != nil {
		t.Fatal("matched injected label or joined separate multipart fields")
	}
	if h.evaluateLivePromptPreblock(nil, &cfg, nil, "orchid DATA:image/png;base64,AAAA poster", nil) != nil {
		t.Fatal("joined fragments across inline image data")
	}
	segments[1].Text = "orchid poster"
	if got := h.evaluateLivePromptPreblock(nil, &cfg, nil, AppendImageStyleToPrompt("orchid", segments[1].Text), segments); got == nil || got.Decision.PrimaryOrigin != "style" {
		t.Fatal("missed same-field style group")
	}
}

func TestKeywordPreblockMessagesRetryCountsOnce(t *testing.T) {
	h := &Handler{}
	cfg := keywordGatewayConfig()
	cfg.Advanced.KeywordPreblock.Mode = "shadow"
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	body := []byte(`{"messages":[{"role":"user","content":"` + keywordFixture + `"}]}`)
	capturePromptConversationSessionBody(c, body, true)
	before := promptfilter.KeywordPreblockStatsSnapshot()
	for range 2 {
		if h.evaluateLivePromptPreblock(c, &cfg, body, "", nil) != nil {
			t.Fatal("unexpected rejection")
		}
	}
	after := promptfilter.KeywordPreblockStatsSnapshot()
	if after.Checks-before.Checks != 1 || after.ShadowHits-before.ShadowHits != 1 {
		t.Fatal("duplicate live counts")
	}
}

func TestKeywordPreblockWebSocketFrames(t *testing.T) {
	cfg := keywordGatewayConfig()
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	server, client, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	frame := func(text string) (bool, bool) {
		resetPromptRequestSecurityFrame(c)
		defer releasePromptRequestFrameBody(c)
		return h.inspectPromptFilterOpenAIForWebSocket(c, server, []byte(`{"input":"`+text+`"}`), "/v1/responses", "fixture", "test-turn")
	}
	for range 2 {
		if handled, keep := frame(keywordFixture); !handled || !keep {
			t.Fatal("expected current-frame rejection")
		}
		if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		event := readResponsesWSTerminalEvent(t, client)
		if gjson.GetBytes(event, "error.code").String() != "prompt_blocked" || strings.Contains(string(event), keywordFixture) {
			t.Fatal("wrong WS error")
		}
		if handled, _ := frame("paint a tree"); handled {
			t.Fatal("next frame rejected")
		}
	}
	cfg.Advanced.KeywordPreblock.Mode = "off"
	h.store.SetPromptFilterConfig(cfg)
	if handled, _ := frame(keywordFixture); handled {
		t.Fatal("stale configuration")
	}
	cfg.Advanced.KeywordPreblock.Mode = "block"
	h.store.SetPromptFilterConfig(cfg)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if handled, keep := frame(keywordFixture); !handled || keep {
		t.Fatal("write failure must end connection")
	}
}
