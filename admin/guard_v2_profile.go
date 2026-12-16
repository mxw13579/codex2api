package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

const guardV2ProfileLimit = 4 << 10

type guardV2Draft struct {
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	SlotCount     int    `json:"slot_count"`
	MaxConcurrent int    `json:"max_concurrent"`
	RPMLimit      int    `json:"rpm_limit"`
	TimeoutMS     int    `json:"timeout_ms"`
}

type guardV2Profile struct {
	Revision       int64        `json:"revision"`
	Draft          guardV2Draft `json:"draft"`
	Configured     *bool        `json:"configured,omitempty"`
	AvailableSlots *int         `json:"available_slots,omitempty"`
	Storage        string       `json:"storage,omitempty"`
}

// Both directions use exact object schemas. Never relay the original JSON.
func readGuardV2Profile(r io.Reader, snapshot bool) *guardV2Profile {
	body, err := io.ReadAll(io.LimitReader(r, guardV2ProfileLimit+1))
	if err != nil || len(body) > guardV2ProfileLimit {
		return nil
	}
	var p guardV2Profile
	var raw json.RawMessage
	fields := map[string]any{"revision": &p.Revision, "draft": &raw}
	if snapshot {
		fields["configured"] = &p.Configured
		fields["available_slots"] = &p.AvailableSlots
	}
	if !guardV2Object(body, fields) {
		// Only snapshots have a second exact schema for durable storage.
		if !snapshot {
			return nil
		}
		fields["storage"] = &p.Storage
		if !guardV2Object(body, fields) || p.Storage != "sqlite" {
			return nil
		}
	}
	if p.Revision < 0 || p.Revision > 2147483647 ||
		(snapshot && (*p.AvailableSlots < 0 || *p.AvailableSlots > 64)) {
		return nil
	}
	d := &p.Draft
	if !guardV2Object(raw, map[string]any{
		"provider": &d.Provider, "model": &d.Model, "slot_count": &d.SlotCount,
		"max_concurrent": &d.MaxConcurrent, "rpm_limit": &d.RPMLimit, "timeout_ms": &d.TimeoutMS,
	}) || d.Provider != "openai_compatible" || d.Model != "omni-moderation-latest" ||
		d.SlotCount < 1 || d.SlotCount > 64 || d.MaxConcurrent < 1 || d.MaxConcurrent > 256 ||
		d.RPMLimit < 1 || d.RPMLimit > 100000 || d.TimeoutMS < 100 || d.TimeoutMS > 30000 {
		return nil
	}
	return &p
}

func (h *Handler) GuardV2Profile(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	profile, code := h.exchangeGuardV2Profile(c.Request)
	switch code {
	case http.StatusOK:
		c.JSON(code, profile)
	case http.StatusBadRequest:
		c.JSON(code, gin.H{"error": "invalid guard v2 profile"})
	case http.StatusConflict:
		c.JSON(code, gin.H{"error": "guard v2 profile revision conflict"})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "guard v2 profile unavailable"})
	}
}

func (h *Handler) exchangeGuardV2Profile(r *http.Request) (*guardV2Profile, int) {
	var update *guardV2Profile
	var body io.Reader
	if r.URL.RawQuery != "" {
		return nil, http.StatusBadRequest
	}
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return nil, http.StatusBadRequest
		}
	case http.MethodPut:
		update = readGuardV2Profile(r.Body, false)
		if update == nil {
			return nil, http.StatusBadRequest
		}
		data, err := json.Marshal(update)
		if err != nil {
			return nil, http.StatusServiceUnavailable
		}
		body = bytes.NewReader(data)
	default:
		return nil, http.StatusBadRequest
	}
	if h == nil || h.store == nil {
		return nil, http.StatusServiceUnavailable
	}
	endpoint := guardV2StatusEndpoint(h.store.GetPromptFilterConfig().Advanced.Sidecar.BaseURL)
	token := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY"))
	if endpoint == "" || token == "" {
		return nil, http.StatusServiceUnavailable
	}
	endpoint = strings.TrimSuffix(endpoint, "/status") + "/profile"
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
		p := readGuardV2Profile(resp.Body, true)
		if p == nil || (update != nil && (!*p.Configured || p.Revision != update.Revision+1 || p.Draft != update.Draft)) {
			return nil, http.StatusServiceUnavailable
		}
		return p, http.StatusOK
	default:
		return nil, http.StatusServiceUnavailable
	}
}
