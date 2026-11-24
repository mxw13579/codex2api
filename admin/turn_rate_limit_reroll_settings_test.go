package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
)

func TestCodexTurnRateLimitRerollSettingToggle(t *testing.T) {
	f := newUpstreamCookieAdminFixture(t)
	check := func(want bool) {
		t.Helper()
		rec := f.request(http.MethodGet, "/api/admin/settings", "", upstreamCookieAdminKey)
		var response map[string]json.RawMessage
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil {
			t.Fatalf("get settings status = %d", rec.Code)
		}
		var enabled bool
		if raw, ok := response["codex_turn_rate_limit_reroll_enabled"]; !ok || json.Unmarshal(raw, &enabled) != nil || enabled != want {
			t.Fatalf("settings response codex_turn_rate_limit_reroll_enabled = %s, want %v", response["codex_turn_rate_limit_reroll_enabled"], want)
		}
		saved, err := f.db.GetSystemSettings(context.Background())
		if err != nil || saved == nil || saved.CodexTurnRateLimitRerollEnabled != want {
			t.Fatalf("persisted setting = %#v, err = %v, want %v", saved, err, want)
		}
		if proxy.CurrentRuntimeSettings().CodexTurnRateLimitRerollEnabled != want {
			t.Fatalf("runtime setting != %v", want)
		}
	}
	check(false)
	for _, enabled := range []bool{true, false, true} {
		rec := f.request(http.MethodPut, "/api/admin/settings", fmt.Sprintf(`{"codex_turn_rate_limit_reroll_enabled":%t}`, enabled), upstreamCookieAdminKey)
		if rec.Code != http.StatusOK {
			t.Fatalf("toggle status = %d body=%s", rec.Code, rec.Body.String())
		}
		var response settingsResponse
		if json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.CodexTurnRateLimitRerollEnabled != enabled {
			t.Fatalf("PUT response flag = %v, want %v", response.CodexTurnRateLimitRerollEnabled, enabled)
		}
		check(enabled)
	}
	// Unrelated updates must not reset the flag.
	if rec := f.request(http.MethodPut, "/api/admin/settings", `{"site_name":"fixture update"}`, upstreamCookieAdminKey); rec.Code != http.StatusOK {
		t.Fatalf("unrelated update status = %d", rec.Code)
	}
	check(true)
}
