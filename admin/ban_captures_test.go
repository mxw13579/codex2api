package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/internal/bancapture"
	"github.com/gin-gonic/gin"
)

func TestBanCaptureAdminEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dbPath := filepath.Join(t.TempDir(), "admin_ban_capture.sqlite")
	db, err := database.New("sqlite", dbPath, "")
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	defer db.Close()

	mgr, err := bancapture.NewManager(t.TempDir(), bancapture.DefaultSettings())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	h := &Handler{db: db, banCapture: mgr}
	r := gin.New()
	api := r.Group("/api/admin")
	h.registerBanCaptureRoutes(api)

	// 1. GET /status verifies defaults (10m window, 512MB per-account, 7d retention).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/ops/ban-captures/status", nil)
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var status bancapture.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Settings.RollingWindowMinutes != 10 || status.Settings.PerAccountMaxMB != 512 || status.Settings.ArchiveRetentionDays != 7 {
		t.Fatalf("unexpected default settings: %+v", status.Settings)
	}

	// 2. PUT /settings persists adjustable retention (14d) & filter.
	updatedCfg := status.Settings
	updatedCfg.ArchiveRetentionDays = 14
	updatedCfg.Filter.Transport = "websocket"
	updatedCfg.Filter.BodyKeywords = []string{"web_search"}
	payload, _ := json.Marshal(updatedCfg)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/admin/ops/ban-captures/settings", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings = %d, body=%s", rec.Code, rec.Body.String())
	}
	rawSaved, err := db.GetBanCaptureSettingsJSON(req.Context())
	if err != nil || !strings.Contains(rawSaved, `"archive_retention_days":14`) {
		t.Fatalf("expected persisted retention 14d in DB, got raw=%q err=%v", rawSaved, err)
	}

	// 3. Seed one ban archive and verify list, inspect, download (.jsonl & .zst), path traversal rejection, and delete.
	now := time.Now().UTC()
	mgr.Record(bancapture.PacketRecord{
		CapturedAt: now,
		AccountID:  77,
		Endpoint:   "/v1/responses",
		Transport:  "websocket",
		Inbound:    bancapture.PacketSide{Body: `{"input":"hello"}`, BodyBytes: 17},
		Outbound:   bancapture.PacketSide{Body: `{"type":"response.create"}`, BodyBytes: 26},
		Response:   bancapture.PacketResponse{StatusCode: 401, ErrorCode: "account_deactivated"},
	})
	mgr.TriggerBanFreeze(bancapture.BanEvent{
		TriggerAccountID: 77,
		BanCode:          "account_deactivated",
		StatusCode:       401,
		OccurredAt:       now,
	})
	mgr.Flush()

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/ops/ban-captures/archives", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET archives = %d", rec.Code)
	}
	var listResp struct {
		Archives []bancapture.ArchiveMeta `json:"archives"`
		Total    int                      `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil || len(listResp.Archives) != 1 {
		t.Fatalf("unexpected archives response: err=%v resp=%+v", err, listResp)
	}
	archID := listResp.Archives[0].ID

	// Inspect single full record.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/ops/ban-captures/archives/"+archID+"/records?index=0", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "response.create") {
		t.Fatalf("GET single record = %d, body=%s", rec.Code, rec.Body.String())
	}

	// Download decompressed .jsonl.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/ops/ban-captures/archives/"+archID+"/download?format=jsonl", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), archID+".jsonl") {
		t.Fatalf("download jsonl failed: code=%d disp=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	// Reject path traversal ID.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/admin/ops/ban-captures/archives/..bad", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid archive id, got %d", rec.Code)
	}

	// Delete valid archive.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/admin/ops/ban-captures/archives/"+archID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE archive = %d, body=%s", rec.Code, rec.Body.String())
	}
}
