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

func TestCodexTurnRateLimitRerollTargetSetting(t *testing.T) {
	f := newUpstreamCookieAdminFixture(t)
	check := func(want string) {
		t.Helper()
		rec := f.request(http.MethodGet, "/api/admin/settings", "", upstreamCookieAdminKey)
		var response settingsResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.CodexTurnRateLimitRerollTarget != want {
			t.Fatalf("settings response target = %q (status %d), want %q", response.CodexTurnRateLimitRerollTarget, rec.Code, want)
		}
		saved, err := f.db.GetSystemSettings(context.Background())
		if err != nil || saved == nil || saved.CodexTurnRateLimitRerollTarget != want {
			t.Fatalf("persisted target = %#v, err = %v, want %q", saved, err, want)
		}
		if got := proxy.CurrentRuntimeSettings().CodexTurnRateLimitRerollTarget; got != want {
			t.Fatalf("runtime target = %q, want %q", got, want)
		}
	}
	check("root_turn_id")
	for _, tc := range []struct{ input, want string }{
		{"turn_id", "turn_id"},
		{"root_turn_id", "root_turn_id"},
		{" Turn_ID ", "turn_id"},
		{"", "root_turn_id"},
	} {
		rec := f.request(http.MethodPut, "/api/admin/settings", fmt.Sprintf(`{"codex_turn_rate_limit_reroll_target":%q}`, tc.input), upstreamCookieAdminKey)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %q status = %d body=%s", tc.input, rec.Code, rec.Body.String())
		}
		check(tc.want)
	}
	// Set turn_id, then an invalid value must be rejected and leave it untouched.
	if rec := f.request(http.MethodPut, "/api/admin/settings", `{"codex_turn_rate_limit_reroll_target":"turn_id"}`, upstreamCookieAdminKey); rec.Code != http.StatusOK {
		t.Fatalf("PUT turn_id status = %d", rec.Code)
	}
	for _, invalid := range []string{"both", "parent_turn_id", "off"} {
		rec := f.request(http.MethodPut, "/api/admin/settings", fmt.Sprintf(`{"codex_turn_rate_limit_reroll_target":%q,"codex_turn_rate_limit_reroll_enabled":true}`, invalid), upstreamCookieAdminKey)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid target %q status = %d, want 400", invalid, rec.Code)
		}
		check("turn_id")
		if proxy.CurrentRuntimeSettings().CodexTurnRateLimitRerollEnabled {
			t.Fatal("rejected request must not apply other fields")
		}
	}
	// Unrelated updates and the boolean toggle must not reset the target.
	if rec := f.request(http.MethodPut, "/api/admin/settings", `{"codex_turn_rate_limit_reroll_enabled":true}`, upstreamCookieAdminKey); rec.Code != http.StatusOK {
		t.Fatalf("toggle status = %d", rec.Code)
	}
	check("turn_id")
}
