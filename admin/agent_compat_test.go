package admin

import (
	"context"
	"net/http"
	"testing"

	"github.com/codex2api/proxy"
)

func TestSmartAgentSettingsRoundTrip(t *testing.T) {
	previous := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() { proxy.ApplyRuntimeSettings(previous) })
	handler, db, _ := newResponseCacheSettingsAdminHandler(t)
	for _, mode := range []string{"smart", "force"} {
		update := invokeResponseCacheSettingsAdmin(t, handler, http.MethodPut, map[string]any{"client_compat_mode": mode})
		if update.Code != http.StatusOK {
			t.Fatalf("update mode %s: status %d", mode, update.Code)
		}
		read := invokeResponseCacheSettingsAdmin(t, handler, http.MethodGet, nil)
		settings, err := db.GetSystemSettings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := decodeResponseCacheSettingsResponse(t, read).ClientCompatMode; got != mode || settings.ClientCompatMode != mode || proxy.CurrentRuntimeSettings().ClientCompatMode != mode {
			t.Fatalf("mode %s: GET=%s db=%s runtime=%s", mode, got, settings.ClientCompatMode, proxy.CurrentRuntimeSettings().ClientCompatMode)
		}
	}
}
