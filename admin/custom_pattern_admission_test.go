package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

func TestRetiredPromptFilterRoutesAreNotRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	store := auth.NewStore(db, tc, nil)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, nil, "admin-secret")
	router := gin.New()
	h.RegisterRoutes(router)

	const prefix = "/api/admin/prompt-filter/"
	live := map[string]bool{"GET logs": false, "POST keyword-preblock/test": false, "POST guard-v2/execution": false}
	for _, route := range router.Routes() {
		path, ok := strings.CutPrefix(route.Path, prefix)
		if !ok {
			continue
		}
		if path == "test" || path == "rules" || strings.HasPrefix(path, "rules/") ||
			strings.HasPrefix(path, "review/") || strings.HasPrefix(path, "sidecar/cache/") {
			t.Errorf("retired route still registered: %s %s", route.Method, route.Path)
		}
		key := route.Method + " " + path
		if _, exists := live[key]; exists {
			live[key] = true
		}
	}
	for key, found := range live {
		if !found {
			t.Errorf("missing live prompt route: %s", key)
		}
	}
}

func TestUpdateSettingsRejectsRetiredPromptFieldsAndPreservesRollbackData(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.GlobalRPM = 100
	settings.PromptFilterCustomPatterns = `[{"name":"first","pattern":"fixture-one","weight":60}]`
	settings.PromptFilterReviewAPIKey = "fixture-first"
	settings.PromptFilterAdvancedConfig = `{"guard":{"mode":"shadow"},"future_root":{"revision":9}}`
	if err := db.UpdateSystemSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	limiter := proxy.NewRateLimiter(settings.GlobalRPM)
	h := NewHandler(store, db, tc, limiter, "admin-secret")
	beforeRaw := store.GetPromptFilterAdvancedConfig()

	// A newer snapshot in storage, not the process's startup view, must survive.
	latest, err := db.GetSystemSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	latest.SiteName = "concurrent update"
	latest.GlobalRPM = 177
	latest.PromptFilterCustomPatterns = `[
		{"name":"future_rule","pattern":"fixture-two","weight":60,"category":"custom","future_mode":"v2"}
	]`
	latest.PromptFilterSensitiveWords = `["fixture-word"]`
	latest.PromptFilterDisabledPatterns = `["fixture-rule"]`
	latest.PromptFilterThreshold = 73
	latest.PromptFilterReviewEnabled = true
	latest.PromptFilterReviewAPIKey = "fixture-second\nfixture-third"
	latest.PromptFilterReviewBaseURL = "https://review.invalid/v1"
	latest.PromptFilterReviewModel = "fixture-model"
	latest.PromptFilterReviewTimeoutSeconds = 17
	latest.PromptFilterReviewFailClosed = true
	if err := db.UpdateSystemSettings(ctx, latest); err != nil {
		t.Fatal(err)
	}

	put := func(t *testing.T, patch map[string]any, status int) {
		t.Helper()
		body, err := json.Marshal(patch)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", bytes.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		h.UpdateSettings(c)
		if w.Code != status {
			t.Fatalf("status=%d, want %d", w.Code, status)
		}
		if bytes.Contains(w.Body.Bytes(), []byte("fixture-")) {
			t.Fatal("settings response exposed retired prompt data")
		}
		if status == http.StatusOK {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
				t.Fatal(err)
			}
			for name := range fields {
				if strings.HasPrefix(name, "prompt_filter_") && name != "prompt_filter_enabled" && name != "prompt_filter_log_matches" && name != "prompt_filter_advanced_config" {
					t.Errorf("retired field returned to settings client: %s", name)
				}
			}
		}
	}
	checkStored := func(t *testing.T, enabled bool) {
		t.Helper()
		got, err := db.GetSystemSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.SiteName != latest.SiteName || got.GlobalRPM != latest.GlobalRPM || got.PromptFilterEnabled != enabled ||
			got.PromptFilterLogMatches != latest.PromptFilterLogMatches || got.PromptFilterAdvancedConfig != latest.PromptFilterAdvancedConfig {
			t.Fatal("unexpected change to independent settings or advanced document")
		}
		if got.PromptFilterCustomPatterns != latest.PromptFilterCustomPatterns || got.PromptFilterThreshold != latest.PromptFilterThreshold ||
			got.PromptFilterSensitiveWords != latest.PromptFilterSensitiveWords || got.PromptFilterDisabledPatterns != latest.PromptFilterDisabledPatterns ||
			got.PromptFilterReviewEnabled != latest.PromptFilterReviewEnabled || got.PromptFilterReviewAPIKey != latest.PromptFilterReviewAPIKey ||
			got.PromptFilterReviewBaseURL != latest.PromptFilterReviewBaseURL || got.PromptFilterReviewModel != latest.PromptFilterReviewModel ||
			got.PromptFilterReviewTimeoutSeconds != latest.PromptFilterReviewTimeoutSeconds || got.PromptFilterReviewFailClosed != latest.PromptFilterReviewFailClosed {
			t.Fatal("retired prompt settings changed; rollback data must remain intact")
		}
	}
	for name, patch := range map[string]map[string]any{
		"custom rule":   {"prompt_filter_custom_patterns": `[{"name":"new","pattern":"fixture-four","weight":60}]`},
		"snapshot only": {"prompt_filter_custom_patterns_expected": latest.PromptFilterCustomPatterns},
		"delete with matching snapshot": {
			"prompt_filter_custom_patterns": "[]", "prompt_filter_custom_patterns_expected": latest.PromptFilterCustomPatterns,
		},
		"stale mixed": {
			"prompt_filter_custom_patterns": "[]", "prompt_filter_custom_patterns_expected": settings.PromptFilterCustomPatterns,
			"prompt_filter_enabled": true, "site_name": "not applied", "global_rpm": 200,
		},
		"review key":     {"prompt_filter_review_api_key": "fixture-replacement"},
		"review mixed":   {"prompt_filter_review_enabled": false, "prompt_filter_log_matches": false},
		"legacy mode":    {"prompt_filter_mode": "warn"},
		"threshold":      {"prompt_filter_threshold": 80},
		"advanced mixed": {"prompt_filter_advanced_config": `{"template_block_enabled":true,"guard":{"mode":"enforce"}}`, "prompt_filter_enabled": true, "global_rpm": 200},
		"sidecar mixed":  {"prompt_filter_advanced_config": `{"sidecar":{"base_url":"http://127.0.0.1:18081","enabled":true}}`},
	} {
		t.Run(name, func(t *testing.T) {
			put(t, patch, http.StatusBadRequest)
			checkStored(t, false)
			cfg := store.GetPromptFilterConfig()
			if cfg.Enabled || cfg.LogMatches != settings.PromptFilterLogMatches || store.GetPromptFilterAdvancedConfig() != beforeRaw || limiter.GetRPM() != settings.GlobalRPM {
				t.Fatal("rejected settings partially applied to runtime")
			}
		})
	}
	// Bring the independent runtime limiter in sync before a legitimate save.
	limiter.UpdateRPM(latest.GlobalRPM)
	put(t, map[string]any{"prompt_filter_enabled": true}, http.StatusOK)
	checkStored(t, true)
	if !store.GetPromptFilterConfig().Enabled {
		t.Fatal("explicit master switch change did not reach runtime")
	}
}
