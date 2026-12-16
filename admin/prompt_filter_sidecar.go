package admin

import (
	"net/http"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// Keep the legacy route and "sidecar" key for template counters only.
// External review has separate authenticated status and execution endpoints.
func (h *Handler) GetPromptFilterSidecarStatus(c *gin.Context) {
	if h == nil || h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "store unavailable"})
		return
	}
	cfg := h.store.GetPromptFilterConfigSnapshot()
	stats := promptfilter.LocalTemplateStats()
	c.JSON(http.StatusOK, gin.H{
		"source":  "local",
		"enabled": cfg.Enabled && cfg.Advanced.TemplateBlockEnabled,
		"healthy": stats.Ready,
		"sidecar": gin.H{
			"template_checks":       stats.Checks,
			"template_blocks":       stats.Blocks,
			"template_groups":       stats.Groups,
			"template_fingerprints": stats.Fingerprints,
		},
	})
}
