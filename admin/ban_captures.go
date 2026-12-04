package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/internal/bancapture"
	"github.com/gin-gonic/gin"
)

// SetBanCaptureManager wires the ban flight recorder manager into admin routes.
func (h *Handler) SetBanCaptureManager(mgr *bancapture.Manager) {
	h.banCapture = mgr
}

func (h *Handler) registerBanCaptureRoutes(api *gin.RouterGroup) {
	grp := api.Group("/ops/ban-captures")
	grp.GET("/status", h.GetBanCaptureStatus)
	grp.PUT("/settings", h.UpdateBanCaptureSettings)
	grp.POST("/arm", h.ArmBanCapture)
	grp.POST("/disarm", h.DisarmBanCapture)
	grp.GET("/archives", h.ListBanCaptureArchives)
	grp.GET("/archives/:id/records", h.GetBanCaptureArchiveRecords)
	grp.GET("/archives/:id/download", h.DownloadBanCaptureArchive)
	grp.DELETE("/archives/:id", h.DeleteBanCaptureArchive)
	grp.POST("/archives/prune", h.PruneBanCaptureArchives)
}

func (h *Handler) requireBanCaptureManager(c *gin.Context) *bancapture.Manager {
	if h.banCapture == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ban capture manager is not initialized"})
		return nil
	}
	return h.banCapture
}

func (h *Handler) GetBanCaptureStatus(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	c.JSON(http.StatusOK, mgr.Status())
}

func (h *Handler) UpdateBanCaptureSettings(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	var req bancapture.Settings
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid settings payload: " + err.Error()})
		return
	}
	normalized := bancapture.NormalizeSettings(req)
	rawJSON, err := bancapture.MarshalSettingsJSON(normalized)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "marshal settings failed: " + err.Error()})
		return
	}
	if h.db != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
		err = h.db.SaveBanCaptureSettingsJSON(ctx, rawJSON)
		cancel()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "save settings failed: " + err.Error()})
			return
		}
	}
	mgr.UpdateSettings(normalized)
	c.JSON(http.StatusOK, mgr.Status())
}

func (h *Handler) ArmBanCapture(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	var body struct {
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	armed := mgr.Arm(body.Minutes, body.Reason)
	c.JSON(http.StatusOK, gin.H{
		"armed":  armed,
		"status": mgr.Status(),
	})
}

func (h *Handler) DisarmBanCapture(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	armed := mgr.Disarm()
	c.JSON(http.StatusOK, gin.H{
		"armed":  armed,
		"status": mgr.Status(),
	})
}

func (h *Handler) ListBanCaptureArchives(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	kindFilter := strings.ToLower(strings.TrimSpace(c.Query("kind")))
	query := strings.ToLower(strings.TrimSpace(c.Query("q")))

	all, err := mgr.ListArchives()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list archives failed: " + err.Error()})
		return
	}
	filtered := make([]bancapture.ArchiveMeta, 0, len(all))
	for _, a := range all {
		if kindFilter != "" && kindFilter != "all" && !strings.EqualFold(a.Kind, kindFilter) {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(fmt.Sprintf("%s %d %s %s %s %s %s",
				a.ID, a.AccountID, a.AccountEmail, a.WorkspaceID, a.BanCode, a.BanMessage, a.TriggerReason))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		filtered = append(filtered, a)
	}
	c.JSON(http.StatusOK, gin.H{
		"archives": filtered,
		"total":    len(filtered),
	})
}

func (h *Handler) GetBanCaptureArchiveRecords(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	id := strings.TrimSpace(c.Param("id"))

	// Single full record mode when ?index=N is provided.
	if rawIdx := strings.TrimSpace(c.Query("index")); rawIdx != "" {
		idx, err := strconv.Atoi(rawIdx)
		if err != nil || idx < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid index"})
			return
		}
		rec, err := mgr.ReadArchiveRecord(id, idx)
		if err != nil {
			writeBanCaptureArchiveError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"archive_id": id,
			"index":      idx,
			"record":     rec,
		})
		return
	}

	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	previewLimit, _ := strconv.Atoi(c.DefaultQuery("preview_bytes", "8192"))
	if previewLimit <= 0 {
		previewLimit = 8192
	}
	res, err := mgr.ReadArchiveRecords(id, page, pageSize, previewLimit)
	if err != nil {
		writeBanCaptureArchiveError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (h *Handler) DownloadBanCaptureArchive(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "jsonl")))
	decompress := format != "zst" && format != "zstd"

	rc, filename, contentType, err := mgr.OpenArchiveDownload(id, decompress)
	if err != nil {
		writeBanCaptureArchiveError(c, err)
		return
	}
	defer rc.Close()

	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, rc)
}

func (h *Handler) DeleteBanCaptureArchive(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if err := mgr.DeleteArchive(id); err != nil {
		writeBanCaptureArchiveError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"deleted": id,
		"status":  mgr.Status(),
	})
}

func (h *Handler) PruneBanCaptureArchives(c *gin.Context) {
	mgr := h.requireBanCaptureManager(c)
	if mgr == nil {
		return
	}
	pruned, err := mgr.PruneExpiredArchives()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "prune archives failed: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"pruned": pruned,
		"status": mgr.Status(),
	})
}

func writeBanCaptureArchiveError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, bancapture.ErrInvalidArchiveID):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, bancapture.ErrArchiveNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}
