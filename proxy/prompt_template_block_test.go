package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	templateTestMarker = "synthetic-private-marker"
	templateTestDigest = "3f2af2f14bd2c1f0eb3ee3e3758ed14925dcba6b4f7ccf56684ab189caaf5001"
)

func templateTestText() string {
	return templateTestMarker + strings.Repeat("x", 3348-len(templateTestMarker))
}

func templateMissText() string { return templateTestText()[:3347] + "y" }

// Give AC a word boundary. Template normalization removes the separator.
func templateOverlapBody(text string) []byte {
	text = templateTestMarker + " " + text[len(templateTestMarker):]
	return []byte(`{"model":"gpt-5.5","input":"` + text + `"}`)
}

func templateTestBody() []byte {
	return []byte(`{"model":"gpt-5.5","input":"` + templateTestText() + `"}`)
}

func templateMissBody() []byte {
	return []byte(`{"model":"gpt-5.5","input":"` + templateMissText() + `"}`)
}

// Bind this only to individual test handlers. Use an independently computed
// SHA so a regression in input selection or normalization cannot fake a hit.
// Neither other handlers nor the benchmark ever see a modified index.
func matchTemplateFixture(digests []string) bool {
	sum := sha256.Sum256([]byte(templateTestText()))
	if i := slices.Index(digests, hex.EncodeToString(sum[:])); i >= 0 {
		digests = slices.Clone(digests)
		digests[i] = templateTestDigest
	}
	return promptfilter.MatchBlockedTemplates(digests)
}

func templateTestConfig() promptfilter.Config {
	cfg := promptGuardTestConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.Enabled = false
	cfg.Advanced.Sidecar.FailClosed = true
	cfg.Review.Enabled = false
	return cfg
}

func templateNoOutbound(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unexpected outbound template request")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "fixture-only")
	t.Setenv("PROMPT_GUARD_V2_SIDECAR_URL", server.URL)
	return server.URL
}

func assertTemplateDelta(t *testing.T, before promptfilter.TemplateStats, checks, blocks uint64) {
	t.Helper()
	after := promptfilter.LocalTemplateStats()
	if !after.Ready || after.Checks-before.Checks != checks || after.Blocks-before.Blocks != blocks {
		t.Fatalf("template ready=%t checks=%d blocks=%d; want true, %d, %d", after.Ready, after.Checks-before.Checks, after.Blocks-before.Blocks, checks, blocks)
	}
}

func TestPromptTemplateBlockSignedHTTPRejectsOnlyCurrentRequest(t *testing.T) {
	handler, db := newPromptConversationLockTestHandler(t)
	handler.matchTemplates = matchTemplateFixture
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.LogMatches = true
		cfg.Advanced.TemplateBlockEnabled = true
		cfg.Advanced.Guard.Mode = promptfilter.GuardModeShadow
		cfg.Advanced.Sidecar.Enabled = false
		cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
		cfg.Advanced.Enforcement.LocalBlockMessage = "Request rejected"
	})
	body := templateTestBody()
	c, recorder := promptLockSigned(t, "template-block-signed", promptLockSessionA, body)
	before := promptfilter.LocalTemplateStats()
	if !handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
		t.Fatal("template decision allowed forwarding")
	}
	assertTemplateDelta(t, before, 1, 1)
	if promptRequestEnvelopeBuildCount(c) != 0 || promptRequestSecurityState(c).guardV2Degraded {
		t.Fatal("template rejection reached the ordinary guard pipeline or degraded")
	}
	metadata := policyDecisionMetadataFromHeaders(recorder.Header())
	if recorder.Code != http.StatusBadRequest || metadata.DecisionID == "" || metadata.ReasonCode != "prompt_policy_template_block" || metadata.StrikeEligible {
		t.Fatalf("status=%d reason=%q strike=%v", recorder.Code, metadata.ReasonCode, metadata.StrikeEligible)
	}
	if !strings.Contains(recorder.Body.String(), "Request rejected") || strings.Contains(recorder.Body.String(), templateTestMarker) {
		t.Fatal("expected only the configured local block message")
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatalf("template rejection created restrictions: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
	}
	body = templateMissBody()
	c, recorder = promptLockSigned(t, "template-next-signed", promptLockSessionA, body)
	if handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") || recorder.Body.Len() != 0 || policyDecisionMetadataFromHeaders(recorder.Header()).DecisionID != "" {
		t.Fatal("a miss on the same session was rejected or signed")
	}
	assertTemplateDelta(t, before, 2, 1)
	waitPromptFilterAuditIdle(t, db)
	logs, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 1})
	if err != nil || total != 1 || len(logs) != 1 {
		t.Fatalf("expected one template audit record, got %d, err=%v", total, err)
	}
	row := logs[0]
	if row.Source != "template_block" || row.ReasonCode != metadata.ReasonCode || row.NewAPIDecisionID != metadata.DecisionID || row.StrikeEligible {
		t.Fatal("audit record did not match the signed template rejection")
	}
	if row.FullText != "" || row.TextPreview != "" || row.MatchContext != "" {
		t.Fatal("template audit record retained prompt text")
	}
	if _, risks, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{Page: 1, PageSize: 10}); err != nil || risks != 0 {
		t.Fatalf("unexpected risk profiles: %d, err=%v", risks, err)
	}
}

func TestPromptTemplateLocalHTTP(t *testing.T) {
	url := templateNoOutbound(t)
	text := templateTestText()
	for _, tc := range []struct {
		name, input    string
		checks, blocks uint64
	}{
		{"short", `"` + text[:3347] + `"`, 0, 0},
		{"miss", `"` + templateMissText() + `"`, 1, 0},
		{"development", `"` + strings.Repeat(`func Sum(a,b int) int { return a + b }\n`, 130) + `"`, 1, 0},
		{"history", `[{"role":"user","content":"` + text + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"continue"}]`, 0, 0},
		{"unmodified-index", `"` + text + `"`, 1, 0},
		{"hit", `"` + text + `"`, 1, 1},
		{"whitespace", `"` + text[:100] + ` \n\t` + text[100:] + `"`, 1, 1},
		{"combined-instructions", `[{"role":"system","content":"` + text[:100] + `"},{"role":"developer","content":"` + text[100:] + `"},{"role":"user","content":"continue"}]`, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = url
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			if tc.name != "unmodified-index" {
				h.matchTemplates = matchTemplateFixture
			}
			body := []byte(`{"model":"gpt-5.5","input":` + tc.input + `}`)
			if !json.Valid(body) {
				t.Fatal("invalid synthetic test input")
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			before, degraded := promptfilter.LocalTemplateStats(), GuardV2DegradedCount()
			stopped := h.InspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5", nil)
			assertTemplateDelta(t, before, tc.checks, tc.blocks)
			if stopped != (tc.blocks > 0) || stopped && w.Code != 400 || !stopped && c.Writer.Written() || w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), templateTestMarker) {
				t.Fatalf("wrong local response: stopped=%v status=%d", stopped, w.Code)
			}
			if promptRequestSecurityState(c).guardV2Degraded || GuardV2DegradedCount() != degraded || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatal("local check degraded or built a legacy envelope")
			}
		})
	}
}

func TestPromptTemplateSwitches(t *testing.T) {
	url := templateNoOutbound(t)
	for _, tc := range []struct {
		name              string
		enabled, template bool
		checks            uint64
	}{
		{"filter off", false, true, 0},
		{"template off", true, false, 0},
		{"blocked", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = url
			cfg.Enabled = tc.enabled
			cfg.Advanced.TemplateBlockEnabled = tc.template
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			h.matchTemplates = matchTemplateFixture
			for _, internal := range []bool{false, true} {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
				c.Set("prompt_intelligence_internal", internal)
				before := promptfilter.LocalTemplateStats()
				if h.inspectPromptFilterOpenAI(c, templateTestBody(), "/v1/responses", "fixture") != (tc.checks > 0) || promptRequestSecurityState(c).guardV2Degraded {
					t.Fatalf("wrong disposition for internal=%v", internal)
				}
				assertTemplateDelta(t, before, tc.checks, tc.checks)
			}
		})
	}
}

func TestPromptTemplateWebSocketKeepsConnection(t *testing.T) {
	server, client, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	cfg := templateTestConfig()
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	h.matchTemplates = matchTemplateFixture
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	c.Set(promptRequestRecordID, int64(1))
	before := promptfilter.LocalTemplateStats()
	handled, keepOpen := h.inspectPromptFilterOpenAIForWebSocket(c, server, templateTestBody(), "/v1/responses", "gpt-5.5", "blocked")
	assertTemplateDelta(t, before, 1, 1)
	if !handled || !keepOpen || c.GetString(promptRequestAction) != "block" || promptRequestSecurityState(c).guardV2Degraded {
		t.Fatal("unexpected frame disposition or recording action")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, payload, err := client.ReadMessage()
	if err != nil || !gjson.ValidBytes(payload) || gjson.GetBytes(payload, "type").String() != "error" || gjson.GetBytes(payload, "status").Int() != 400 ||
		gjson.GetBytes(payload, "error.code").String() != "prompt_blocked" || strings.Contains(string(payload), templateTestMarker) {
		t.Fatal("unexpected WebSocket error or disclosure")
	}
}
