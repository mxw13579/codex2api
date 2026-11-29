package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
)

func TestCodexTurnIDScopeModeSetting(t *testing.T) {
	f := newUpstreamCookieAdminFixture(t)
	check := func(want string) {
		t.Helper()
		rec := f.request(http.MethodGet, "/api/admin/settings", "", upstreamCookieAdminKey)
		var response settingsResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.CodexTurnIDScopeMode != want {
			t.Fatalf("settings response mode = %q (status %d), want %q", response.CodexTurnIDScopeMode, rec.Code, want)
		}
		saved, err := f.db.GetSystemSettings(context.Background())
		if err != nil || saved == nil || saved.CodexTurnIDScopeMode != want {
			t.Fatalf("persisted mode = %#v, err = %v, want %q", saved, err, want)
		}
		if got := proxy.CurrentRuntimeSettings().CodexTurnIDScopeMode; got != want {
			t.Fatalf("runtime mode = %q, want %q", got, want)
		}
	}
	check("off")
	for _, tc := range []struct{ input, want string }{
		{"turn_only", "turn_only"},
		{"consistent", "consistent"},
		{" Turn_Only ", "turn_only"},
		{"off", "off"},
		{"", "off"},
	} {
		rec := f.request(http.MethodPut, "/api/admin/settings", fmt.Sprintf(`{"codex_turn_id_scope_mode":%q}`, tc.input), upstreamCookieAdminKey)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %q status = %d body=%s", tc.input, rec.Code, rec.Body.String())
		}
		var response settingsResponse
		if json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.CodexTurnIDScopeMode != tc.want {
			t.Fatalf("PUT %q response mode = %q, want %q", tc.input, response.CodexTurnIDScopeMode, tc.want)
		}
		check(tc.want)
	}
	if rec := f.request(http.MethodPut, "/api/admin/settings", `{"codex_turn_id_scope_mode":"turn_only"}`, upstreamCookieAdminKey); rec.Code != http.StatusOK {
		t.Fatalf("PUT turn_only status = %d", rec.Code)
	}
	for _, invalid := range []string{"on", "turn_id", "turn-only", "both"} {
		rec := f.request(http.MethodPut, "/api/admin/settings", fmt.Sprintf(`{"codex_turn_id_scope_mode":%q,"codex_turn_rate_limit_reroll_enabled":true}`, invalid), upstreamCookieAdminKey)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid mode %q status = %d, want 400", invalid, rec.Code)
		}
		check("turn_only")
		if proxy.CurrentRuntimeSettings().CodexTurnRateLimitRerollEnabled {
			t.Fatal("rejected request must not apply other fields")
		}
	}
	// Unrelated updates must not reset the mode.
	if rec := f.request(http.MethodPut, "/api/admin/settings", `{"site_name":"fixture update"}`, upstreamCookieAdminKey); rec.Code != http.StatusOK {
		t.Fatalf("unrelated update status = %d", rec.Code)
	}
	check("turn_only")
}
