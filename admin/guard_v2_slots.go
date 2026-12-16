package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

const guardV2SlotsLimit = 32 << 10

var guardV2Generation = regexp.MustCompile(`^[0-9a-f]{32}$`)

type guardV2SlotUpdate struct {
	Generation string `json:"generation"`
	Revision   uint32 `json:"revision"`
	Slot       int    `json:"slot"`
	Enabled    bool   `json:"enabled"`
}

type guardV2Slot struct {
	Slot      int    `json:"slot"`
	Enabled   bool   `json:"enabled"`
	Calls     uint64 `json:"calls"`
	InFlight  uint64 `json:"in_flight"`
	HTTPOK    uint64 `json:"http_ok"`
	Failed    uint64 `json:"failed"`
	Cancelled uint64 `json:"cancelled"`
}

type guardV2SlotSnapshot struct {
	Generation string        `json:"generation"`
	Revision   uint32        `json:"revision"`
	Slots      []guardV2Slot `json:"slots"`
}

func readGuardV2SlotUpdate(r io.Reader) *guardV2SlotUpdate {
	body, err := io.ReadAll(io.LimitReader(r, guardV2ProfileLimit+1))
	var u guardV2SlotUpdate
	if err != nil || len(body) > guardV2ProfileLimit || !guardV2Object(body, map[string]any{
		"generation": &u.Generation, "revision": &u.Revision, "slot": &u.Slot, "enabled": &u.Enabled,
	}) || !guardV2Generation.MatchString(u.Generation) || u.Revision > 2147483647 || u.Slot < 1 || u.Slot > 64 {
		return nil
	}
	return &u
}

func readGuardV2Slots(r io.Reader, update *guardV2SlotUpdate) *guardV2SlotSnapshot {
	body, err := io.ReadAll(io.LimitReader(r, guardV2SlotsLimit+1))
	var p guardV2SlotSnapshot
	var rows []json.RawMessage
	if err != nil || len(body) > guardV2SlotsLimit || !guardV2Object(body, map[string]any{
		"generation": &p.Generation, "revision": &p.Revision, "slots": &rows,
	}) || !guardV2Generation.MatchString(p.Generation) || p.Revision > 2147483647 || len(rows) < 1 || len(rows) > 64 {
		return nil
	}
	p.Slots = make([]guardV2Slot, len(rows))
	anyEnabled := false
	for i, raw := range rows {
		s := &p.Slots[i]
		if !guardV2Object(raw, map[string]any{
			"slot": &s.Slot, "enabled": &s.Enabled, "calls": &s.Calls, "in_flight": &s.InFlight,
			"http_ok": &s.HTTPOK, "failed": &s.Failed, "cancelled": &s.Cancelled,
		}) || s.Slot != i+1 || s.Calls > 1<<53-1 || s.InFlight > s.Calls || s.HTTPOK > s.Calls ||
			s.Failed > s.Calls || s.Cancelled > s.Calls || s.Calls != s.InFlight+s.HTTPOK+s.Failed+s.Cancelled {
			return nil
		}
		anyEnabled = anyEnabled || s.Enabled
	}
	if !anyEnabled {
		return nil
	}
	// A no-op keeps the revision; a change advances it exactly once.
	if update != nil && (p.Generation != update.Generation || (p.Revision != update.Revision && p.Revision != update.Revision+1) ||
		update.Slot > len(p.Slots) || p.Slots[update.Slot-1].Enabled != update.Enabled) {
		return nil
	}
	return &p
}

func (h *Handler) guardV2Slots(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	snapshot, code := h.exchangeGuardV2Slots(c.Request)
	switch code {
	case http.StatusOK:
		c.JSON(code, snapshot)
	case http.StatusBadRequest:
		c.JSON(code, gin.H{"error": "invalid guard v2 slots request"})
	case http.StatusConflict:
		c.JSON(code, gin.H{"error": "guard v2 slots conflict"})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "guard v2 slots unavailable"})
	}
}

func (h *Handler) exchangeGuardV2Slots(r *http.Request) (*guardV2SlotSnapshot, int) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, http.StatusBadRequest
	}
	var update *guardV2SlotUpdate
	var body io.Reader
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return nil, http.StatusBadRequest
		}
	case http.MethodPost:
		update = readGuardV2SlotUpdate(r.Body)
		if update == nil {
			return nil, http.StatusBadRequest
		}
		if h.guardV2Control == nil {
			return nil, http.StatusServiceUnavailable
		}
		data, err := json.Marshal(update)
		if err != nil {
			return nil, http.StatusServiceUnavailable
		}
		body = bytes.NewReader(data)
	default:
		return nil, http.StatusBadRequest
	}
	if h.store == nil {
		return nil, http.StatusServiceUnavailable
	}
	endpoint := guardV2StatusEndpoint(h.store.GetPromptFilterConfig().Advanced.Sidecar.BaseURL)
	token := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY"))
	if endpoint == "" || token == "" {
		return nil, http.StatusServiceUnavailable
	}
	endpoint = strings.TrimSuffix(endpoint, "/status") + "/slots"
	req, err := http.NewRequestWithContext(r.Context(), r.Method, endpoint, body)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if update != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := guardV2StatusClient.Do(req)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusConflict:
		return nil, resp.StatusCode
	case http.StatusOK:
		if snapshot := readGuardV2Slots(resp.Body, update); snapshot != nil {
			return snapshot, http.StatusOK
		}
	}
	return nil, http.StatusServiceUnavailable
}
