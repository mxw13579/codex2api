package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const guardV2StatusLimit = 8 << 10

var guardV2StatusClient = &http.Client{
	Timeout: 2 * time.Second,
	Transport: &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (h *Handler) GetGuardV2Status(c *gin.Context) {
	if h != nil && h.store != nil {
		base := h.store.GetPromptFilterConfig().Advanced.Sidecar.BaseURL
		token := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY"))
		if status := fetchGuardV2Status(c.Request.Context(), base, token); status != nil {
			c.JSON(http.StatusOK, status)
			return
		}
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "guard v2 status unavailable"})
}

func guardV2StatusEndpoint(base string) string {
	// Only an absent override may reuse the legacy sidecar origin.
	if override, ok := os.LookupEnv("PROMPT_GUARD_V2_SIDECAR_URL"); ok {
		base = override
	}
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	// Pin localhost to a literal address; never use DNS or an environment proxy.
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return ""
	}
	port := u.Port()
	u.Host = ip.String()
	if ip.Is6() {
		u.Host = "[" + u.Host + "]"
	}
	if port != "" {
		u.Host += ":" + port
	}
	u.Path = "/v1/guard/v2/status"
	return u.String()
}

func fetchGuardV2Status(ctx context.Context, base, token string) map[string]any {
	endpoint := guardV2StatusEndpoint(base)
	if endpoint == "" || token == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := guardV2StatusClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, guardV2StatusLimit+1))
	if err != nil || len(body) > guardV2StatusLimit {
		return nil
	}
	return parseGuardV2Status(body)
}

// Decode only exact, unique keys. Ordinary struct decoding accepts case aliases,
// repeated fields and null for zero-valued scalars.
func guardV2Object(data []byte, fields map[string]any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || fields[key] == nil {
			return false
		}
		seen[key] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || string(raw) == "null" || json.Unmarshal(raw, fields[key]) != nil {
			return false
		}
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(seen) == len(fields) && d.Decode(new(any)) == io.EOF
}

func parseGuardV2Status(body []byte) map[string]any {
	var protocol, version, mode string
	var ready, configured bool
	var requests, calls, incomplete, violations uint64
	var flight, maxConcurrent, rpmLimit, used, cooldown uint64
	var rawQuota json.RawMessage
	status := map[string]any{
		"protocol": &protocol, "policy_version": &version, "mode": &mode, "provider_ready": &ready,
		"requests": &requests, "provider_calls": &calls, "incomplete": &incomplete,
		"violations": &violations, "quota": &rawQuota,
	}
	quota := map[string]any{
		"configured": &configured, "in_flight": &flight, "max_concurrent": &maxConcurrent,
		"rpm_limit": &rpmLimit, "rpm_used": &used, "cooldown_seconds": &cooldown,
	}
	if !guardV2Object(body, status) || !guardV2Object(rawQuota, quota) ||
		protocol != "guard-v2" || version != "local-v2-1" || mode != "v2" ||
		calls > requests || incomplete > requests || violations > requests ||
		flight > maxConcurrent || used > rpmLimit ||
		(configured && (maxConcurrent == 0 || rpmLimit == 0)) ||
		(!configured && (ready || maxConcurrent != 0 || rpmLimit != 0 || cooldown != 0)) {
		return nil
	}
	status["quota"] = quota
	return status
}
