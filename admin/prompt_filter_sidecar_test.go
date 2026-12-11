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

func TestPromptFilterSidecarStatusAndCacheClear(t *testing.T) {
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
