package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const templateStatusPath = "/api/admin/prompt-filter/sidecar/status"

func assertLocalTemplateStatus(t *testing.T, r http.Handler, enabled bool) {
	t.Helper()
	before := promptfilter.LocalTemplateStats()
	req := httptest.NewRequest(http.MethodGet, templateStatusPath, nil)
	req.Header.Set("X-Admin-Key", "fixture-admin")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var got map[string]any
	want := map[string]any{
		"source": "local", "enabled": enabled, "healthy": true,
		"sidecar": map[string]any{
			"template_checks": float64(before.Checks), "template_blocks": float64(before.Blocks),
			"template_groups": float64(38), "template_fingerprints": float64(55),
		},
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("expected only local template status and counters (enabled=%t), status=%d", enabled, w.Code)
	}
	if before != promptfilter.LocalTemplateStats() {
		t.Fatal("status probe changed template statistics")
	}
}

func TestPromptFilterSidecarStatusTemplateOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	t.Setenv("PROMPT_GUARD_V2_SIDECAR_URL", server.URL)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "synthetic-internal-token")
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	h := &Handler{store: store, adminSecretEnv: "fixture-admin", adminAuthThrottle: newAdminAuthThrottle()}
	r := gin.New()
	h.RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, templateStatusPath, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatal("template status must require admin authentication")
	}
	before := proxy.GuardV2DegradedCount()
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled, cfg.Advanced.TemplateBlockEnabled = true, true
	cfg.Advanced.Sidecar.Enabled, cfg.Advanced.Sidecar.BaseURL = true, server.URL
	store.SetPromptFilterConfig(cfg)
	assertLocalTemplateStatus(t, r, true)
	// Exercise a real check so neither counter can be a fixed zero.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/images/jobs", nil)
	if !h.inspectImageStudioPromptFilter(c, imageTemplateFixture(), "", "image-model", 0, "", "") {
		t.Fatal("synthetic template did not reach the local matcher")
	}
	assertLocalTemplateStatus(t, r, true)
	cfg.Enabled = false
	store.SetPromptFilterConfig(cfg)
	assertLocalTemplateStatus(t, r, false)
	cfg.Enabled, cfg.Advanced.TemplateBlockEnabled = true, false
	store.SetPromptFilterConfig(cfg)
	assertLocalTemplateStatus(t, r, false)
	if calls.Load() != 0 || proxy.GuardV2DegradedCount() != before {
		t.Fatal("local status or check contacted Sidecar or recorded degradation")
	}
}

func TestLocalTemplateSettingsUpgradeAndReload(t *testing.T) {
	t.Setenv("PROMPT_GUARD_V2_ENABLED", "false")
	t.Setenv("PROMPT_GUARD_V2_SIDECAR_URL", "invalid-override")
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	db := newTestAdminDB(t)
	mem := cache.NewMemory(1)
	t.Cleanup(func() { _ = mem.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterEnabled = false
	settings.PromptFilterAdvancedConfig = `{"template_block_enabled":false,"sidecar":{"enabled":true,"base_url":"invalid-old-origin","fail_closed":true},"future":{"v":1}}`
	if err := db.UpdateSystemSettings(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(db, mem, settings)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, mem, proxy.NewRateLimiter(settings.GlobalRPM), "fixture-admin")
	r := gin.New()
	h.RegisterRoutes(r)
	assertLocalTemplateStatus(t, r, false)
	before := proxy.GuardV2DegradedCount()
	for _, tc := range []struct {
		patch            gin.H
		master, template bool
	}{
		{gin.H{"prompt_filter_advanced_config": `{"keyword_preblock":{"mode":"block","phrases":["orchid poster demo"]}}`}, false, false},
		{gin.H{"prompt_filter_enabled": true}, true, false},
		{gin.H{"prompt_filter_advanced_config": `{"template_block_enabled":true}`}, true, true},
		{gin.H{"prompt_filter_enabled": false}, false, true},
		{gin.H{"prompt_filter_enabled": true}, true, true},
		{gin.H{"prompt_filter_advanced_config": `{"template_block_enabled":false}`}, true, false},
	} {
		body, _ := json.Marshal(tc.patch)
		req := httptest.NewRequest(http.MethodPut, "/api/admin/settings", bytes.NewReader(body))
		req.Header.Set("X-Admin-Key", "fixture-admin")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("saving local switches depended on legacy origin: status=%d", w.Code)
		}
		assertLocalTemplateStatus(t, r, tc.master && tc.template)
		saved, err := db.GetSystemSettings(t.Context())
		if err != nil || !strings.Contains(saved.PromptFilterAdvancedConfig, `"future":{"v":1}`) {
			t.Fatal("lost legacy settings on save")
		}
		reloaded := auth.NewStore(db, mem, saved)
		for _, s := range []*auth.Store{store, reloaded} {
			cfg := s.GetPromptFilterConfigSnapshot()
			sc, ac := cfg.Advanced.Sidecar, cfg.Advanced.KeywordPreblock
			if cfg.Enabled != tc.master || cfg.Advanced.TemplateBlockEnabled != tc.template || !sc.Enabled || !sc.FailClosed || sc.BaseURL != "invalid-old-origin" || ac.Mode != "block" || len(ac.Phrases) != 1 || ac.Phrases[0] != "orchid poster demo" {
				t.Error("runtime or reload changed explicit policy or dormant settings")
			}
		}
		reloaded.Stop()
		for _, input := range []struct {
			text string
			stop bool
		}{
			{imageTemplateFixture(), tc.master && tc.template},
			{"orchid poster demo", tc.master},
			{imageTemplateFixture() + "y", false},
		} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/images/jobs", nil)
			stop := h.inspectImageStudioPromptFilter(c, input.text, "", "image-model", 0, "", "")
			if stop != input.stop || c.Writer.Written() != stop || (stop && w.Code != http.StatusBadRequest) || w.Header().Get("Retry-After") != "" {
				t.Fatalf("unexpected local decision: stopped=%t status=%d", stop, w.Code)
			}
		}
	}
	if proxy.GuardV2DegradedCount() != before {
		t.Fatal("invalid old origin produced false degradation")
	}
}
