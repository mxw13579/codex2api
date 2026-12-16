package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2RetirementRoutes(t *testing.T) {
	r := gin.New()
	h := &Handler{}
	h.RegisterRoutes(r)
	seen := map[string]bool{}
	for _, route := range r.Routes() {
		path := strings.TrimPrefix(route.Path, "/api/admin/prompt-filter/")
		if strings.HasPrefix(path, "review/") || strings.HasPrefix(path, "sidecar/cache/") || path == "test" || strings.HasPrefix(path, "rules") || strings.Contains(path, "identity-updates/") || strings.HasSuffix(path, "/publish") {
			t.Errorf("retired route: %s %s", route.Method, path)
		}
		seen[path] = true
	}
	for _, path := range []string{"guard-v2/execution", "guard-v2/profile", "guard-v2/status", "guard-v2/slots", "keyword-preblock/test", "keyword-preblock/stats", "sidecar/status", "logs", "requests", "retention", "newapi-bindings", "intelligence/history"} {
		if !seen[path] {
			t.Errorf("missing route %s", path)
		}
	}
	for _, body := range []string{`{}`, `{"provider":"review"}`, `{"provider":"account_pool","identity_update_mode":"guarded_auto"}`} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		c.Params = gin.Params{{Key: "id", Value: "1"}}
		h.AnalyzePromptIntelligenceCandidate(c)
		if w.Code != http.StatusBadRequest {
			t.Fatal("retired provider or prompt mutation accepted")
		}
	}
}

func TestGuardV2RetirementSettings(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	s := defaultBootstrapSettings()
	s.PromptFilterEnabled = false
	s.PromptFilterReviewAPIKey = "synthetic-rollback-only"
	s.PromptFilterReviewEnabled = true
	s.PromptFilterReviewBaseURL = "https://synthetic.invalid"
	s.PromptFilterReviewModel = "synthetic-model"
	s.PromptFilterReviewTimeoutSeconds = 17
	s.PromptFilterReviewFailClosed = true
	s.PromptFilterMode = "warn"
	s.PromptFilterThreshold = 37
	s.PromptFilterCustomPatterns = `[{"name":"synthetic-rule","pattern":"synthetic-match","weight":40}]`
	s.PromptFilterAdvancedConfig = `{"sidecar":{"cache_ttl_seconds":123,"mode":"shadow"},"guard":{"mode":"warn"},"review_adapter":{"system_prompt":"synthetic-identity"},"future":{"v":1}}`
	if err := db.UpdateSystemSettings(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(db, tc, s)
	t.Cleanup(store.Stop)
	h := NewHandler(store, db, tc, proxy.NewRateLimiter(s.GlobalRPM), "")
	request := func(payload gin.H, want int) {
		t.Helper()
		body, _ := json.Marshal(payload)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/api/admin/settings", bytes.NewReader(body))
		if payload == nil {
			c.Request.Method = http.MethodGet
			h.GetSettings(c)
		} else {
			h.UpdateSettings(c)
		}
		if w.Code != want {
			t.Fatalf("status=%d want=%d", w.Code, want)
		}
		for _, retired := range []string{"synthetic-", "prompt_filter_mode", "prompt_filter_review", "prompt_filter_custom_patterns", "review_adapter", "cache_ttl_seconds"} {
			if strings.Contains(w.Body.String(), retired) {
				t.Fatalf("retired setting disclosed: %s", retired)
			}
		}
		got, err := db.GetSystemSettings(t.Context())
		if err != nil || got.PromptFilterEnabled || got.PromptFilterReviewAPIKey != s.PromptFilterReviewAPIKey || !got.PromptFilterReviewEnabled || !got.PromptFilterReviewFailClosed || got.PromptFilterReviewBaseURL != s.PromptFilterReviewBaseURL || got.PromptFilterReviewModel != s.PromptFilterReviewModel || got.PromptFilterReviewTimeoutSeconds != 17 || got.PromptFilterMode != s.PromptFilterMode || got.PromptFilterThreshold != s.PromptFilterThreshold || got.PromptFilterCustomPatterns != s.PromptFilterCustomPatterns {
			t.Fatal("lost rollback data or changed master switch")
		}
		if payload == nil || want != 200 || payload["prompt_filter_advanced_config"] == nil {
			if got.PromptFilterAdvancedConfig != s.PromptFilterAdvancedConfig {
				t.Fatal("unrelated save rewrote advanced settings")
			}
		} else {
			for _, preserved := range []string{`"cache_ttl_seconds":123`, `"mode":"shadow"`, `"guard":{"mode":"warn"}`, `"review_adapter":{"system_prompt":"synthetic-identity"}`, `"future":{"v":1}`} {
				if !strings.Contains(got.PromptFilterAdvancedConfig, preserved) {
					t.Fatal("advanced patch changed dormant settings")
				}
			}
		}
	}
	request(nil, 200)
	request(gin.H{"site_name": "Test"}, 200)
	request(gin.H{"prompt_filter_review_api_key": "synthetic-edit"}, 400)
	request(gin.H{"prompt_filter_custom_patterns": "[]"}, 400)
	for _, raw := range []string{`{"review_adapter":null}`, `{"Guard":{"mode":"off"}}`, `{"sidecar":null}`, `{"sidecar":{"enabled":true}}`, `{"sidecar":{"base_url":"https://synthetic.invalid"}}`} {
		request(gin.H{"prompt_filter_advanced_config": raw}, 400)
	}
	request(gin.H{"prompt_filter_advanced_config": `{"template_block_enabled":true,"sidecar":{"base_url":"http://127.0.0.1:18081"}}`}, 200)
	if cfg := store.GetPromptFilterConfigSnapshot(); cfg.Enabled || !cfg.Advanced.TemplateBlockEnabled || cfg.Advanced.Sidecar.BaseURL != "http://127.0.0.1:18081" {
		t.Fatal("live settings not applied")
	}
}

func TestGuardV2RetirementImageScopeAndCoverage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/guard/v2/check" || r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("unexpected review request")
		}
		var body struct {
			Protocol string                          `json:"protocol"`
			Policy   string                          `json:"policy_version"`
			ID       string                          `json:"request_id"`
			Segments []struct{ Source, Text string } `json:"segments"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Segments) != 2 || body.Segments[0].Source != "prompt" || body.Segments[1].Source != "style" || body.Segments[1].Text != "style" {
			t.Error("expected separate image prompt and style")
			w.WriteHeader(400)
			return
		}
		verdict := body.Segments[0].Text
		if verdict == "poster" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gin.H{"protocol": body.Protocol, "policy_version": body.Policy, "request_id": body.ID,
			"coverage": gin.H{"rules": "missing", "business": "missing", "text": verdict, "images": "missing", "images_covered": 0}})
	}))
	defer server.Close()
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = true
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{"blue meadow"}}
	store.SetPromptFilterConfig(cfg)
	ctrl := proxy.NewGuardV2Control()
	if err := ctrl.Activate(server.URL, "synthetic", 1, "off", time.Second); err != nil {
		t.Fatal(err)
	}
	h := &Handler{store: store, guardV2Control: ctrl}
	for _, tc := range []struct {
		path, scope, prompt string
		status              int
		calls               int32
	}{
		{"/api/admin/images/jobs", database.PromptFilterScopeOff, "blue meadow", 200, 0},
		{"/api/admin/images/jobs", database.PromptFilterScopeLocalOnly, "blue meadow", 400, 0},
		{"/api/admin/images/jobs", database.PromptFilterScopeLocalOnly, "poster", 200, 0},
		{"/api/admin/images/edit-jobs", "", "poster", 503, 0},
		{"/api/image-studio/edit-jobs", "", "poster", 503, 0},
		{"/api/image-studio/jobs", "", "poster", 200, 1},
		{"/api/admin/images/jobs", "", "poster", 200, 1},
		{"/api/admin/images/jobs", "", "pass", 200, 1},
		{"/api/image-studio/jobs", "", "missing", 503, 1},
		{"/api/admin/images/jobs", "", "invalid", 503, 1},
		{"/api/image-studio/jobs", "", "violation", 400, 1},
	} {
		store.UpsertPromptFilterNewAPIBinding(database.PromptFilterNewAPIBinding{APIKeyID: 1, Enabled: true, PromptFilterScope: tc.scope})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, tc.path, nil)
		before := proxy.GuardV2DegradedCount()
		calls.Store(0)
		var stopped bool
		if strings.HasPrefix(tc.path, "/api/admin") {
			stopped = h.inspectImageStudioPromptFilter(c, tc.prompt, "style", "image", 1, "", "")
		} else {
			stopped = h.inspectImagePromptFilter(c, tc.prompt, "style", "image", 1, "", "", tc.path, nil, true)
		}
		wantDegraded := uint64(0)
		if tc.calls == 1 && tc.prompt == "poster" {
			wantDegraded = 1
		}
		if stopped != (tc.status != 200) || w.Code != tc.status || calls.Load() != tc.calls || proxy.GuardV2DegradedCount()-before != wantDegraded {
			t.Fatalf("path=%s scope=%s status=%d calls=%d", tc.path, tc.scope, w.Code, calls.Load())
		}
	}
}
