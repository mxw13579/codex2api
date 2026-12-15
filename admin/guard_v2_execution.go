package admin

import (
	"context"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

// SetGuardV2Control binds the gateway's process-local control before serving.
// A nil control leaves both activation and remote probes disabled.
func (h *Handler) SetGuardV2Control(ctrl *proxy.GuardV2Control) {
	h.guardV2Control = ctrl
}

type guardV2Command struct {
	action   string
	revision int
	rules    string
}

func readGuardV2Command(r io.Reader) (guardV2Command, bool) {
	var cmd guardV2Command
	body, err := io.ReadAll(io.LimitReader(r, guardV2ProfileLimit+1))
	if err != nil || len(body) > guardV2ProfileLimit {
		return cmd, false
	}
	if guardV2Object(body, map[string]any{"action": &cmd.action}) {
		return cmd, cmd.action == "deactivate"
	}
	var l1a bool
	var l1b string
	ok := guardV2Object(body, map[string]any{
		"action": &cmd.action, "revision": &cmd.revision, "rules": &cmd.rules,
		"l1a": &l1a, "l1b": &l1b,
	}) && cmd.action == "activate" && cmd.revision > 0 && cmd.revision <= 2147483647 &&
		(cmd.rules == "off" || cmd.rules == "observe" || cmd.rules == "required") && !l1a && l1b == "third_party"
	return cmd, ok
}

func (h *Handler) guardV2Execution(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	r := c.Request
	if r.URL.RawQuery != "" || r.URL.ForceQuery || (r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid guard v2 execution request"})
		return
	}
	ctrl := h.guardV2Control
	if r.Method == http.MethodPost {
		cmd, ok := readGuardV2Command(r.Body)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid guard v2 execution request"})
			return
		}
		if ctrl == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "guard v2 execution unavailable"})
			return
		}
		// Serialize check/probe/publish with local deactivation.
		h.guardV2ExecutionMu.Lock()
		defer h.guardV2ExecutionMu.Unlock()
		if cmd.action == "deactivate" {
			ctrl.Deactivate()
		} else if code := h.activateGuardV2(r.Context(), cmd); code != http.StatusOK {
			if code == http.StatusPreconditionFailed {
				c.JSON(code, gin.H{"error": "enable prompt_filter_enabled before activating external review"})
			} else if code == http.StatusConflict {
				c.JSON(code, gin.H{"error": "guard v2 execution conflict"})
			} else {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "guard v2 execution unavailable"})
			}
			return
		}
	}
	active, revision, rules := false, 0, "off"
	if ctrl != nil {
		active, revision, rules = ctrl.Snapshot()
	}
	c.JSON(http.StatusOK, gin.H{"enabled": ctrl != nil, "active": active, "revision": revision,
		"rules": rules, "l1a": false, "l1b": "third_party", "degraded": proxy.GuardV2DegradedCount()})
}

func (h *Handler) activateGuardV2(ctx context.Context, cmd guardV2Command) int {
	if h.store == nil {
		return http.StatusServiceUnavailable
	}
	// Pin a single normalized loopback origin and credential across both
	// exchanges and publication, even if server settings change mid-probe.
	cfg := h.store.GetPromptFilterConfigSnapshot()
	if !cfg.Enabled {
		return http.StatusPreconditionFailed
	}
	endpoint := guardV2StatusEndpoint(cfg.Advanced.Sidecar.BaseURL)
	token := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY"))
	if endpoint == "" || token == "" {
		return http.StatusServiceUnavailable
	}
	base := strings.TrimSuffix(endpoint, "/v1/guard/v2/status")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/guard/v2/profile", nil)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := guardV2StatusClient.Do(req)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return http.StatusServiceUnavailable
	}
	// The profile parser also bounds the draft timeout and both slot counts.
	p := readGuardV2Profile(resp.Body, true)
	if p == nil || !*p.Configured {
		return http.StatusServiceUnavailable
	}
	if p.Revision != int64(cmd.revision) {
		return http.StatusConflict
	}
	if *p.AvailableSlots != p.Draft.SlotCount {
		return http.StatusServiceUnavailable
	}
	timeout := time.Duration(p.Draft.TimeoutMS)*time.Millisecond + time.Second
	// Settings may have changed during either network exchange.
	if !h.store.GetPromptFilterConfigSnapshot().Enabled {
		return http.StatusPreconditionFailed
	}
	if code := confirmGuardV2Activation(ctx, base, token, cmd.revision, timeout); code != http.StatusOK {
		return code
	}
	if !h.store.GetPromptFilterConfigSnapshot().Enabled {
		return http.StatusPreconditionFailed
	}
	if ctx.Err() != nil || h.guardV2Control.Activate(base, token, cmd.revision, cmd.rules, timeout) != nil {
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}

func confirmGuardV2Activation(ctx context.Context, base, token string, revision int, timeout time.Duration) int {
	body := strings.NewReader(`{"revision":` + strconv.Itoa(revision) + `}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/guard/v2/activate", body)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: timeout, Transport: guardV2StatusClient.Transport, CheckRedirect: guardV2StatusClient.CheckRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return http.StatusConflict
	}
	if resp.StatusCode != http.StatusOK {
		return http.StatusServiceUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, guardV2ProfileLimit+1))
	var protocol, version string
	var applied int
	var ready bool
	if err != nil || len(data) > guardV2ProfileLimit || !guardV2Object(data, map[string]any{
		"protocol": &protocol, "policy_version": &version, "revision": &applied, "ready": &ready,
	}) || protocol != "guard-v2" || version != "local-v2-1" || !ready {
		return http.StatusServiceUnavailable
	}
	if applied != revision {
		return http.StatusConflict
	}
	return http.StatusOK
}
