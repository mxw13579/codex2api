package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestPromptFilterSidecarStatusTemplateOnly(t *testing.T) {
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	for _, tc := range []struct {
		name          string
		modelsEnabled bool
		healthCode    int
		healthBody    string
		wantHealthy   bool
	}{
		{"template ready", false, 200, `{"templates_ready":true,"models_loaded":false}`, true},
		{"models required", true, 200, `{"templates_ready":true,"models_loaded":false}`, false},
		{"legacy health", false, 200, `{"models_loaded":true}`, true},
		{"templates unavailable", false, 200, `{"templates_ready":false,"models_loaded":true}`, false},
		{"failed probe", false, 503, `{"templates_ready":true}`, false},
		{"undecodable health", false, 503, "model health unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/health":
					w.WriteHeader(tc.healthCode)
					_, _ = w.Write([]byte(tc.healthBody))
				case "/metrics":
					_, _ = w.Write([]byte(`{"template_checks":7}`))
				default:
					t.Error("unexpected sidecar path")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()

			cfg := promptfilter.DefaultConfig()
			cfg.Enabled = true
			cfg.Advanced.TemplateBlockEnabled = true
			cfg.Advanced.Sidecar.Enabled = tc.modelsEnabled
			cfg.Advanced.Sidecar.BaseURL = server.URL
			store := auth.NewStore(nil, nil, nil)
			t.Cleanup(store.Stop)
			store.SetPromptFilterConfig(cfg)
			h := &Handler{store: store}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/prompt-filter/sidecar/status", nil)
			h.GetPromptFilterSidecarStatus(c)

			var status promptFilterSidecarStatusResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != http.StatusOK || status.Enabled != tc.modelsEnabled || status.Healthy != tc.wantHealthy {
				t.Fatalf("code=%d enabled=%t healthy=%t", recorder.Code, status.Enabled, status.Healthy)
			}
			if status.Sidecar["template_checks"] != float64(7) {
				t.Fatal("template metrics must remain available independently of model health")
			}
		})
	}
}

func TestPromptFilterSidecarStatusAndCacheClear(t *testing.T) {
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	gin.SetMode(gin.TestMode)
	clearCalled := 0
	mockSidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"status":"ok","models_loaded":true,"version":"1.1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/metrics":
			_, _ = w.Write([]byte(`{"total_requests":42,"cache_hits":10,"resources":{"rss_mb":1620.5,"l1a_model_mb":82.1,"l1b_model_mb":1500.2,"cpu_percent":125.0,"cpu_cores_used":1.25}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/guard/cache/clear":
			clearCalled++
			_, _ = w.Write([]byte(`{"ok":true,"cleared_entries":17}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSidecar.Close()

	adv := promptfilter.DefaultAdvancedConfig()
	adv.Sidecar.Enabled = true
	adv.Sidecar.Mode = promptfilter.GuardModeShadow
	adv.Sidecar.BaseURL = mockSidecar.URL
	adv.Sidecar.MaxConcurrent = 24
	store := auth.NewStore(nil, nil, &database.SystemSettings{
		PromptFilterEnabled:        true,
		PromptFilterMode:           "monitor",
		PromptFilterAdvancedConfig: promptfilter.MarshalAdvancedConfig(adv),
	})

	h := &Handler{store: store}
	router := gin.New()
	router.GET("/api/admin/prompt-filter/sidecar/status", h.GetPromptFilterSidecarStatus)
	router.POST("/api/admin/prompt-filter/sidecar/cache/clear", h.ClearPromptFilterSidecarCache)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/prompt-filter/sidecar/status", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", w.Code, w.Body.String())
	}
	var statusResp promptFilterSidecarStatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !statusResp.Healthy || !statusResp.ModelsLoaded || statusResp.Version != "1.1.0" {
		t.Fatalf("unexpected health status: %+v", statusResp)
	}
	if statusResp.Sidecar == nil || statusResp.Sidecar["total_requests"] != float64(42) {
		t.Fatalf("unexpected sidecar metrics: %+v", statusResp.Sidecar)
	}

	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/admin/prompt-filter/sidecar/cache/clear", nil)
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("cache clear status = %d, want 200, body=%s", w2.Code, w2.Body.String())
	}
	if clearCalled != 1 {
		t.Fatalf("clearCalled = %d, want 1", clearCalled)
	}
}
