package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestKeywordPreblockDraftAndStats(t *testing.T) {
	// No runtime store, database, or model client is needed for either route.
	h := &Handler{}
	before := promptfilter.KeywordPreblockStatsSnapshot()
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"keyword_preblock":{"mode":"shadow","phrases":["blue meadow"]},"text":"Blue meadow poster"}`, 200},
		{`{"keyword_preblock":{"mode":"blue meadow"},"text":"poster"}`, 400},
		{`{"keyword_preblock":{"phrases":"blue meadow"},"text":"poster"}`, 400},
		{`{"text":"blue meadow poster"}`, 400},
		{`{"keyword_preblock":{},"text":" "}`, 400},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/prompt-filter/keyword-preblock/test", strings.NewReader(tc.body))
		h.TestKeywordPreblock(c)
		if w.Code != tc.status || strings.Contains(strings.ToLower(w.Body.String()), "blue meadow") {
			t.Fatalf("unexpected status %d or reflected input", w.Code)
		}
		if w.Code == http.StatusOK {
			var hit promptfilter.KeywordPreblockHit
			if json.Unmarshal(w.Body.Bytes(), &hit) != nil || !hit.Matched || hit.Mode != "shadow" || hit.Source == "" || hit.PhraseIndex != 1 {
				t.Fatal("expected a direct draft hit")
			}
		}
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	h.GetKeywordPreblockStats(c)
	var stats map[string]uint64
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &stats) != nil || len(stats) != 3 || stats["checks"] != before.Checks || stats["blocks"] != before.Blocks || stats["shadow_hits"] != before.ShadowHits || before != promptfilter.KeywordPreblockStatsSnapshot() {
		t.Fatal("expected unchanged direct process statistics")
	}
}

func TestKeywordPreblockSettingsPatch(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterAdvancedConfig = `{"template_block_enabled":true,"future_root":{"revision":7}}`
	if err := db.UpdateSystemSettings(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "")
	patch := func(raw string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(gin.H{"prompt_filter_advanced_config": raw})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(string(payload)))
		c.Request.Header.Set("Content-Type", "application/json")
		h.UpdateSettings(c)
		return w
	}
	if w := patch(`{"keyword_preblock":{"mode":"shadow","phrases":["skyline","Skyline"]}}`); w.Code != 200 {
		t.Fatalf("save: %d", w.Code)
	}
	cfg := store.GetPromptFilterConfigSnapshot().Advanced
	before := store.GetPromptFilterAdvancedConfig()
	if !cfg.TemplateBlockEnabled || !strings.Contains(before, "future_root") || len(cfg.KeywordPreblock.Phrases) != 1 || cfg.KeywordPreblock.Mode != "shadow" {
		t.Fatal("patch lost settings or normalization")
	}
	persisted, err := db.GetSystemSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	w := patch(`{"keyword_preblock":{"groups":[{"id":"demo","all":["meadow","Meadow"]}]}}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "keyword_preblock.groups") || strings.Contains(strings.ToLower(w.Body.String()), "meadow") {
		t.Fatal("expected a redacted group validation error")
	}
	after, err := db.GetSystemSettings(t.Context())
	if err != nil || after.PromptFilterAdvancedConfig != persisted.PromptFilterAdvancedConfig || store.GetPromptFilterAdvancedConfig() != before {
		t.Fatal("invalid patch changed published settings")
	}
}

func TestKeywordPreblockImagePrompt(t *testing.T) {
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	db := newTestAdminDB(t)
	h := &Handler{store: store, db: db}
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled, cfg.LogMatches = true, true
	cfg.Advanced.TemplateBlockEnabled = false
	cfg.Advanced.Guard.Mode = "shadow"
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{"style guidance"}, Groups: []promptfilter.KeywordPreblockGroup{{ID: "demo", All: []string{"skyline", "meadow"}}}}
	store.SetPromptFilterConfig(cfg)
	want := promptfilter.KeywordPreblockStatsSnapshot()
	for _, tc := range []struct {
		prompt, style string
		block         bool
	}{
		{"skyline", "meadow", false},
		{"poster", "skyline meadow", true},
		{"meadow skyline", "", true},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/images/jobs", nil)
		if h.inspectImageStudioPromptFilter(c, tc.prompt, tc.style, "image-model", 0, "", "") != tc.block {
			t.Fatal("incorrect image segment decision")
		}
		want.Checks++
		if tc.block {
			want.Blocks++
			if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "skyline") {
				t.Fatal("unexpected image error")
			}
		}
	}
	if promptfilter.KeywordPreblockStatsSnapshot() != want {
		t.Fatal("expected one check per image request")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if !db.WaitPromptFilterAuditIdle(ctx) {
		t.Fatal("audit not flushed")
	}
	logs, err := db.ListPromptFilterLogs(ctx, 3)
	if err != nil || len(logs) != 2 {
		t.Fatal("expected two block audits")
	}
	for _, log := range logs {
		if log.Source != "keyword_block" || log.ReasonCode != "prompt_policy_keyword_block" || log.StrikeEligible || log.Score != 0 || log.AuditScore != 0 || log.TextPreview != "" || log.FullText != "" || log.MatchContext != "" || log.MatchedPatterns != "[]" {
			t.Fatal("unsafe keyword audit")
		}
	}
}
