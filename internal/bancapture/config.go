package bancapture

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultRollingWindowMinutes = 10
	MinRollingWindowMinutes     = 1
	MaxRollingWindowMinutes     = 60

	DefaultPerAccountMaxMB = 512
	MinPerAccountMaxMB     = 16
	MaxPerAccountMaxMB     = 4096

	DefaultGlobalRollingMaxGB = 32
	MinGlobalRollingMaxGB     = 1
	MaxGlobalRollingMaxGB     = 256

	DefaultArchiveRetentionDays = 7
	MinArchiveRetentionDays     = 1
	MaxArchiveRetentionDays     = 90

	DefaultArmedWindowMinutes = 15
	MinArmedWindowMinutes     = 1
	MaxArmedWindowMinutes     = 120

	DefaultArmedMaxRecords = 500
	MinArmedMaxRecords     = 10
	MaxArmedMaxRecords     = 5000

	DefaultArmedMaxMB = 1024
	MinArmedMaxMB     = 16
	MaxArmedMaxMB     = 8192
)

// CaptureFilter controls which traffic is recorded during an armed conditional
// capture window (auto-armed after a ban or manually armed from Admin UI).
type CaptureFilter struct {
	Endpoints       []string `json:"endpoints,omitempty"`
	Transport       string   `json:"transport,omitempty"` // "", "all", "websocket", "http"
	BodyKeywords    []string `json:"body_keywords,omitempty"`
	UAKeywords      []string `json:"ua_keywords,omitempty"`
	AccountIDs      []int64  `json:"account_ids,omitempty"`
	SessionKeywords []string `json:"session_keywords,omitempty"`
}

// Settings holds runtime-configurable parameters for the ban flight recorder
// and conditional packet capture panel.
type Settings struct {
	Enabled              bool `json:"enabled"`
	RollingWindowMinutes int  `json:"rolling_window_minutes"`
	// PerAccountMaxMB no longer limits anything: each account keeps exactly
	// its last RollingWindowMinutes of records. The field stays so stored
	// settings and the admin API remain compatible.
	PerAccountMaxMB      int           `json:"per_account_max_mb"`
	GlobalRollingMaxGB   int           `json:"global_rolling_max_gb"`
	ArchiveRetentionDays int           `json:"archive_retention_days"`
	AutoArmOnBan         bool          `json:"auto_arm_on_ban"`
	ArmedWindowMinutes   int           `json:"armed_window_minutes"`
	ArmedMaxRecords      int           `json:"armed_max_records"`
	ArmedMaxMB           int           `json:"armed_max_mb"`
	Filter               CaptureFilter `json:"filter"`
}

func DefaultSettings() Settings {
	return Settings{
		Enabled:              true,
		RollingWindowMinutes: DefaultRollingWindowMinutes,
		PerAccountMaxMB:      DefaultPerAccountMaxMB,
		GlobalRollingMaxGB:   DefaultGlobalRollingMaxGB,
		ArchiveRetentionDays: DefaultArchiveRetentionDays,
		AutoArmOnBan:         true,
		ArmedWindowMinutes:   DefaultArmedWindowMinutes,
		ArmedMaxRecords:      DefaultArmedMaxRecords,
		ArmedMaxMB:           DefaultArmedMaxMB,
		Filter: CaptureFilter{
			Transport: "all",
		},
	}
}

func NormalizeSettings(in Settings) Settings {
	out := in
	if out.RollingWindowMinutes <= 0 {
		out.RollingWindowMinutes = DefaultRollingWindowMinutes
	}
	if out.RollingWindowMinutes < MinRollingWindowMinutes {
		out.RollingWindowMinutes = MinRollingWindowMinutes
	}
	if out.RollingWindowMinutes > MaxRollingWindowMinutes {
		out.RollingWindowMinutes = MaxRollingWindowMinutes
	}

	if out.PerAccountMaxMB <= 0 {
		out.PerAccountMaxMB = DefaultPerAccountMaxMB
	}
	if out.PerAccountMaxMB < MinPerAccountMaxMB {
		out.PerAccountMaxMB = MinPerAccountMaxMB
	}
	if out.PerAccountMaxMB > MaxPerAccountMaxMB {
		out.PerAccountMaxMB = MaxPerAccountMaxMB
	}

	if out.GlobalRollingMaxGB <= 0 {
		out.GlobalRollingMaxGB = DefaultGlobalRollingMaxGB
	}
	if out.GlobalRollingMaxGB < MinGlobalRollingMaxGB {
		out.GlobalRollingMaxGB = MinGlobalRollingMaxGB
	}
	if out.GlobalRollingMaxGB > MaxGlobalRollingMaxGB {
		out.GlobalRollingMaxGB = MaxGlobalRollingMaxGB
	}

	if out.ArchiveRetentionDays <= 0 {
		out.ArchiveRetentionDays = DefaultArchiveRetentionDays
	}
	if out.ArchiveRetentionDays < MinArchiveRetentionDays {
		out.ArchiveRetentionDays = MinArchiveRetentionDays
	}
	if out.ArchiveRetentionDays > MaxArchiveRetentionDays {
		out.ArchiveRetentionDays = MaxArchiveRetentionDays
	}

	if out.ArmedWindowMinutes <= 0 {
		out.ArmedWindowMinutes = DefaultArmedWindowMinutes
	}
	if out.ArmedWindowMinutes < MinArmedWindowMinutes {
		out.ArmedWindowMinutes = MinArmedWindowMinutes
	}
	if out.ArmedWindowMinutes > MaxArmedWindowMinutes {
		out.ArmedWindowMinutes = MaxArmedWindowMinutes
	}

	if out.ArmedMaxRecords <= 0 {
		out.ArmedMaxRecords = DefaultArmedMaxRecords
	}
	if out.ArmedMaxRecords < MinArmedMaxRecords {
		out.ArmedMaxRecords = MinArmedMaxRecords
	}
	if out.ArmedMaxRecords > MaxArmedMaxRecords {
		out.ArmedMaxRecords = MaxArmedMaxRecords
	}

	if out.ArmedMaxMB <= 0 {
		out.ArmedMaxMB = DefaultArmedMaxMB
	}
	if out.ArmedMaxMB < MinArmedMaxMB {
		out.ArmedMaxMB = MinArmedMaxMB
	}
	if out.ArmedMaxMB > MaxArmedMaxMB {
		out.ArmedMaxMB = MaxArmedMaxMB
	}

	out.Filter = normalizeFilter(out.Filter)
	return out
}

func normalizeFilter(f CaptureFilter) CaptureFilter {
	out := CaptureFilter{
		Endpoints:       cleanStringSlice(f.Endpoints),
		BodyKeywords:    cleanStringSlice(f.BodyKeywords),
		UAKeywords:      cleanStringSlice(f.UAKeywords),
		SessionKeywords: cleanStringSlice(f.SessionKeywords),
	}
	switch strings.ToLower(strings.TrimSpace(f.Transport)) {
	case "websocket", "ws":
		out.Transport = "websocket"
	case "http", "sse":
		out.Transport = "http"
	default:
		out.Transport = "all"
	}
	seenIDs := make(map[int64]struct{}, len(f.AccountIDs))
	for _, id := range f.AccountIDs {
		if id <= 0 {
			continue
		}
		if _, ok := seenIDs[id]; ok {
			continue
		}
		seenIDs[id] = struct{}{}
		out.AccountIDs = append(out.AccountIDs, id)
	}
	return out
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

func ParseSettingsJSON(raw string) (Settings, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultSettings(), nil
	}
	cfg := DefaultSettings()
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return DefaultSettings(), err
	}
	return NormalizeSettings(cfg), nil
}

func MarshalSettingsJSON(cfg Settings) (string, error) {
	b, err := json.Marshal(NormalizeSettings(cfg))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Matches reports whether a PacketRecord satisfies all configured conditional
// capture filter clauses. An empty clause matches everything.
func (f CaptureFilter) Matches(rec PacketRecord) bool {
	return f.matchesBodies(&rec, []byte(rec.Inbound.Body), []byte(rec.Outbound.Body))
}

// matchesBodies is Matches with the bodies given as bytes (the worker passes
// the slimmed bodies; the record's Body strings are empty there).
func (f CaptureFilter) matchesBodies(rec *PacketRecord, inBody, outBody []byte) bool {
	if f.Transport != "" && f.Transport != "all" {
		if !strings.EqualFold(rec.Transport, f.Transport) {
			return false
		}
	}
	if len(f.AccountIDs) > 0 {
		found := false
		for _, id := range f.AccountIDs {
			if rec.AccountID == id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(f.Endpoints) > 0 {
		ep := strings.ToLower(strings.TrimSpace(rec.Endpoint))
		matched := false
		for _, want := range f.Endpoints {
			w := strings.ToLower(strings.TrimSpace(want))
			if w != "" && strings.Contains(ep, w) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(f.UAKeywords) > 0 {
		inUA := strings.ToLower(rec.Inbound.UserAgent)
		outUA := strings.ToLower(rec.Outbound.UserAgent)
		matched := false
		for _, kw := range f.UAKeywords {
			k := strings.ToLower(kw)
			if strings.Contains(inUA, k) || strings.Contains(outUA, k) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(f.SessionKeywords) > 0 {
		sess := strings.ToLower(rec.SessionID)
		matched := false
		for _, kw := range f.SessionKeywords {
			if strings.Contains(sess, strings.ToLower(kw)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(f.BodyKeywords) > 0 {
		inLower := bytes.ToLower(inBody)
		outLower := bytes.ToLower(outBody)
		matched := false
		for _, kw := range f.BodyKeywords {
			k := []byte(strings.ToLower(kw))
			if bytes.Contains(inLower, k) || bytes.Contains(outLower, k) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// ResolveDefaultDir chooses a persistent directory shared across blue/green
// containers when /data is mounted, or falls back to ./data/ban-captures.
func ResolveDefaultDir() string {
	if custom := strings.TrimSpace(os.Getenv("BAN_CAPTURE_DIR")); custom != "" {
		return filepath.Clean(custom)
	}
	if fi, err := os.Stat("/data"); err == nil && fi.IsDir() {
		candidate := "/data/ban-captures"
		if err := os.MkdirAll(candidate, 0o700); err == nil {
			return candidate
		}
	}
	return filepath.Clean("./data/ban-captures")
}
