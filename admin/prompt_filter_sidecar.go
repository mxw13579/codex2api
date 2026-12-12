package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

var adminSidecarHTTPClient = &http.Client{
	Timeout: 2500 * time.Millisecond,
}

type promptFilterSidecarStatusResponse struct {
	Enabled        bool                      `json:"enabled"`
	Mode           string                    `json:"mode"`
	BaseURL        string                    `json:"base_url"`
	Healthy        bool                      `json:"healthy"`
	ModelsLoaded   bool                      `json:"models_loaded"`
	Version        string                    `json:"version,omitempty"`
	ProbeLatencyMS int64                     `json:"probe_latency_ms"`
	Error          string                    `json:"error,omitempty"`
	Gateway        proxy.SidecarGatewayStats `json:"gateway"`
	Sidecar        map[string]any            `json:"sidecar,omitempty"`
}

func (h *Handler) GetPromptFilterSidecarStatus(c *gin.Context) {
	if h == nil || h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "store unavailable"})
		return
	}
	cfg := h.store.GetPromptFilterConfig()
	sc := promptfilter.NormalizeAdvancedConfig(cfg.Advanced).Sidecar
	baseURL := strings.TrimRight(strings.TrimSpace(sc.BaseURL), "/")

	resp := promptFilterSidecarStatusResponse{
		Enabled: sc.Enabled,
		Mode:    sc.Mode,
		BaseURL: baseURL,
		Gateway: proxy.GetSidecarGatewayStats(baseURL, sc.MaxConcurrent),
	}

	if baseURL == "" {
		resp.Error = "sidecar base_url is not configured"
		c.JSON(http.StatusOK, resp)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2500*time.Millisecond)
	defer cancel()

	fetchMetrics := func() {
		metrics, status, err := fetchSidecarJSON(ctx, http.MethodGet, baseURL+"/metrics")
		if err != nil {
			resp.Error = err.Error()
		} else if status >= 200 && status < 300 {
			resp.Sidecar = metrics
		}
	}
	// 仅启用模板时，模型健康探测失败或超时也应能读取模板指标。
	templateOnly := cfg.Enabled && cfg.Advanced.TemplateBlockEnabled && !sc.Enabled
	if templateOnly {
		fetchMetrics()
	}

	start := time.Now()
	healthObj, healthStatus, healthErr := fetchSidecarJSON(ctx, http.MethodGet, baseURL+"/health")
	resp.ProbeLatencyMS = time.Since(start).Milliseconds()
	if healthErr != nil {
		resp.Error = healthErr.Error()
		c.JSON(http.StatusOK, resp)
		return
	}
	if loaded, ok := healthObj["models_loaded"].(bool); ok {
		resp.ModelsLoaded = loaded
	}
	if ver, ok := healthObj["version"].(string); ok {
		resp.Version = ver
	}
	ready := resp.ModelsLoaded
	if templatesReady, ok := healthObj["templates_ready"].(bool); templateOnly && ok {
		ready = templatesReady
	}
	resp.Healthy = healthStatus >= 200 && healthStatus < 300 && ready

	if !templateOnly {
		fetchMetrics()
	}

	c.JSON(http.StatusOK, resp)
}

func (h *Handler) ClearPromptFilterSidecarCache(c *gin.Context) {
	if h == nil || h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "store unavailable"})
		return
	}
	gen := proxy.ResetSidecarGatewayCache()
	cfg := h.store.GetPromptFilterConfig()
	sc := promptfilter.NormalizeAdvancedConfig(cfg.Advanced).Sidecar
	baseURL := strings.TrimRight(strings.TrimSpace(sc.BaseURL), "/")

	clearedSidecar := 0
	var sidecarErr string
	if baseURL != "" {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2500*time.Millisecond)
		defer cancel()
		obj, status, err := fetchSidecarJSON(ctx, http.MethodPost, baseURL+"/v1/guard/cache/clear")
		if err != nil {
			sidecarErr = err.Error()
		} else if status < 200 || status >= 300 {
			sidecarErr = fmt.Sprintf("sidecar cache clear status %d", status)
		} else if n, ok := obj["cleared_entries"].(float64); ok {
			clearedSidecar = int(n)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":                      true,
		"gateway_cache_gen":       gen,
		"cleared_sidecar_entries": clearedSidecar,
		"sidecar_error":           sidecarErr,
	})
}

func fetchSidecarJSON(ctx context.Context, method, endpoint string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	if key := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY")); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := adminSidecarHTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var out map[string]any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, resp.StatusCode, fmt.Errorf("decode sidecar JSON (%d): %w", resp.StatusCode, err)
		}
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, resp.StatusCode, nil
}
