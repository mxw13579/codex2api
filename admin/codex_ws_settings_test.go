package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
)

func TestDownstreamWSMaxConnectionsSettings(t *testing.T) {
	handler, db, path := newTransient429SettingsAdminHandler(t)
	check := func(method, body string, status, want int) {
		t.Helper()
		response := invokeTransient429SettingsAdmin(handler, method, body)
		if response.Code != status {
			t.Fatalf("%s %s: status=%d, want %d", method, body, response.Code, status)
		}
		if status == http.StatusOK {
			var result struct {
				Limit int `json:"downstream_ws_max_connections"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Limit != want {
				t.Fatalf("response limit=%d, want %d, err=%v", result.Limit, want, err)
			}
		}
		stored, err := db.GetSystemSettings(context.Background())
		if err != nil || stored.DownstreamWSMaxConnections != want || proxy.GetDownstreamWSStats().Limit != want {
			t.Fatalf("expected persisted and live limit %d after %s %s: %v", want, method, body, err)
		}
	}
	check(http.MethodGet, "", 200, 4096)
	check(http.MethodPut, `{"downstream_ws_max_connections":1}`, 200, 1)
	check(http.MethodPut, `{"downstream_ws_max_connections":65535}`, 200, 65535)
	check(http.MethodPut, `{"codex_force_websocket":true}`, 200, 65535)
	check(http.MethodPut, `{"downstream_ws_max_connections":512}`, 200, 512)
	if !proxy.CurrentRuntimeSettings().CodexForceWebsocket {
		t.Fatal("downstream limit changed forced upstream WS")
	}
	for _, v := range []string{"0", "-1", "65536", "1.5"} {
		check(http.MethodPut, `{"downstream_ws_max_connections":`+v+`}`, 400, 512)
	}
	installTransient429SettingsTrigger(t, path, `CREATE TRIGGER reject_ws_limit BEFORE INSERT ON system_settings
		BEGIN SELECT RAISE(ABORT, 'synthetic save failure'); END`)
	check(http.MethodPut, `{"downstream_ws_max_connections":64}`, 500, 512)
	stored, err := db.GetSystemSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	proxy.ApplyRuntimeSettings(proxy.DefaultRuntimeSettings())
	proxy.ApplyRuntimeSettingsFromSystem(stored)
	check(http.MethodGet, "", 200, 512)
}

func TestCodexWSChatRetentionSettingsPersistence(t *testing.T) {
	handler, db, _ := newTransient429SettingsAdminHandler(t)
	for _, tt := range []struct {
		name, body  string
		chat, blank int
	}{
		{"defaults preserved", `{"site_name":"retention test"}`, 8, 8},
		{"existing values preserved", `{"codex_ws_downstream_keepalive_slots":32,"codex_ws_stateless_slots":32}`, 32, 32},
		{"disabled", `{"codex_ws_downstream_keepalive_slots":0}`, 0, 32},
		{"negative restores default", `{"codex_ws_downstream_keepalive_slots":-1}`, 8, 32},
		{"above old maximum", `{"codex_ws_downstream_keepalive_slots":33}`, 33, 32},
		{"48 connections", `{"codex_ws_downstream_keepalive_slots":48}`, 48, 32},
		{"64 connections", `{"codex_ws_downstream_keepalive_slots":64}`, 64, 32},
		{"96 connections", `{"codex_ws_downstream_keepalive_slots":96}`, 96, 32},
		{"previous maximum", `{"codex_ws_downstream_keepalive_slots":128}`, 128, 32},
		{"above previous maximum", `{"codex_ws_downstream_keepalive_slots":129}`, 129, 32},
		{"256 connections", `{"codex_ws_downstream_keepalive_slots":256}`, 256, 32},
		{"new maximum", `{"codex_ws_downstream_keepalive_slots":512}`, 512, 32},
		{"above maximum clamps", `{"codex_ws_downstream_keepalive_slots":513}`, 512, 32},
		{"omitted preserves value", `{"site_name":"unrelated update"}`, 512, 32},
		{"null preserves value", `{"codex_ws_downstream_keepalive_slots":null}`, 512, 32},
		{"blank maximum unchanged", `{"codex_ws_stateless_slots":128}`, 512, 32},
		{"hot decrease", `{"codex_ws_downstream_keepalive_slots":32}`, 32, 32},
		{"hot disable", `{"codex_ws_downstream_keepalive_slots":0}`, 0, 32},
	} {
		t.Run(tt.name, func(t *testing.T) {
			put := invokeTransient429SettingsAdmin(handler, http.MethodPut, tt.body)
			get := invokeTransient429SettingsAdmin(handler, http.MethodGet, "")
			if put.Code != http.StatusOK || get.Code != http.StatusOK {
				t.Fatalf("PUT/GET status=%d/%d, body=%s", put.Code, get.Code, put.Body.String())
			}
			for _, body := range [][]byte{put.Body.Bytes(), get.Body.Bytes()} {
				var got struct {
					Chat  *int `json:"codex_ws_downstream_keepalive_slots"`
					Blank *int `json:"codex_ws_stateless_slots"`
				}
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatal(err)
				}
				if got.Chat == nil || got.Blank == nil || *got.Chat != tt.chat || *got.Blank != tt.blank {
					t.Fatalf("settings response chat/blank=%+v, want %d/%d", got, tt.chat, tt.blank)
				}
			}
			persisted, err := db.GetSystemSettings(context.Background())
			if err != nil || persisted == nil {
				t.Fatalf("GetSystemSettings: present=%t err=%v", persisted != nil, err)
			}
			if persisted.CodexWSDownstreamKeepaliveSlots != tt.chat || persisted.CodexWSStatelessSlots != tt.blank {
				t.Fatalf("persisted chat/blank=%d/%d, want %d/%d", persisted.CodexWSDownstreamKeepaliveSlots, persisted.CodexWSStatelessSlots, tt.chat, tt.blank)
			}
			reloaded := auth.NewStore(nil, nil, persisted)
			defer reloaded.Stop()
			for _, store := range []*auth.Store{handler.store, reloaded} {
				if store.CodexWSDownstreamKeepaliveSlots() != tt.chat || store.CodexWSStatelessSlots() != tt.blank {
					t.Fatalf("store chat/blank=%d/%d, want %d/%d", store.CodexWSDownstreamKeepaliveSlots(), store.CodexWSStatelessSlots(), tt.chat, tt.blank)
				}
			}
			runtime := proxy.CurrentRuntimeSettings()
			if runtime.CodexWSDownstreamKeepaliveSlots != tt.chat || runtime.CodexWSStatelessSlots != tt.blank {
				t.Fatalf("runtime chat/blank=%d/%d, want %d/%d", runtime.CodexWSDownstreamKeepaliveSlots, runtime.CodexWSStatelessSlots, tt.chat, tt.blank)
			}
		})
	}
}

func TestCodexWSChatRetentionSettingsRejectInvalidTypes(t *testing.T) {
	handler, db, _ := newTransient429SettingsAdminHandler(t)
	put := invokeTransient429SettingsAdmin(handler, http.MethodPut, `{"codex_ws_downstream_keepalive_slots":64}`)
	if put.Code != http.StatusOK {
		t.Fatalf("initial PUT: status=%d", put.Code)
	}
	for _, value := range []string{`"128"`, `64.5`, `true`, `{}`, `[]`, `9223372036854775808`} {
		response := invokeTransient429SettingsAdmin(handler, http.MethodPut, `{"codex_ws_downstream_keepalive_slots":`+value+`}`)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("value=%s status=%d, want 400", value, response.Code)
		}
		persisted, err := db.GetSystemSettings(context.Background())
		if err != nil || persisted == nil {
			t.Fatalf("GetSystemSettings: present=%t err=%v", persisted != nil, err)
		}
		if persisted.CodexWSDownstreamKeepaliveSlots != 64 || handler.store.CodexWSDownstreamKeepaliveSlots() != 64 || proxy.CurrentRuntimeSettings().CodexWSDownstreamKeepaliveSlots != 64 {
			t.Fatal("invalid update changed chat retention")
		}
	}
}

func TestCodexWSBusyOverflowSlotsSettingsPersistence(t *testing.T) {
	handler, db, _ := newTransient429SettingsAdminHandler(t)
	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"default", `{"site_name":"overflow slots test"}`, 4},
		{"set", `{"codex_ws_busy_overflow_slots":6}`, 6},
		{"omitted preserves value", `{"site_name":"unrelated update"}`, 6},
		{"null preserves value", `{"codex_ws_busy_overflow_slots":null}`, 6},
		{"minimum", `{"codex_ws_busy_overflow_slots":1}`, 1},
		{"zero restores default", `{"codex_ws_busy_overflow_slots":0}`, 4},
		{"maximum", `{"codex_ws_busy_overflow_slots":16}`, 16},
		{"negative restores default", `{"codex_ws_busy_overflow_slots":-2}`, 4},
		{"above maximum clamps", `{"codex_ws_busy_overflow_slots":17}`, 16},
		{"hot decrease", `{"codex_ws_busy_overflow_slots":2}`, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			put := invokeTransient429SettingsAdmin(handler, http.MethodPut, tt.body)
			get := invokeTransient429SettingsAdmin(handler, http.MethodGet, "")
			if put.Code != http.StatusOK || get.Code != http.StatusOK {
				t.Fatalf("PUT/GET status=%d/%d, body=%s", put.Code, get.Code, put.Body.String())
			}
			for _, body := range [][]byte{put.Body.Bytes(), get.Body.Bytes()} {
				var got struct {
					Slots *int `json:"codex_ws_busy_overflow_slots"`
				}
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatal(err)
				}
				if got.Slots == nil || *got.Slots != tt.want {
					t.Fatalf("settings response overflow slots=%v, want %d", got.Slots, tt.want)
				}
			}
			persisted, err := db.GetSystemSettings(context.Background())
			if err != nil || persisted == nil {
				t.Fatalf("GetSystemSettings: present=%t err=%v", persisted != nil, err)
			}
			if persisted.CodexWSBusyOverflowSlots != tt.want {
				t.Fatalf("persisted overflow slots=%d, want %d", persisted.CodexWSBusyOverflowSlots, tt.want)
			}
			reloaded := auth.NewStore(nil, nil, persisted)
			defer reloaded.Stop()
			for _, store := range []*auth.Store{handler.store, reloaded} {
				if store.CodexWSBusyOverflowSlots() != tt.want {
					t.Fatalf("store overflow slots=%d, want %d", store.CodexWSBusyOverflowSlots(), tt.want)
				}
			}
			if runtime := proxy.CurrentRuntimeSettings(); runtime.CodexWSBusyOverflowSlots != tt.want {
				t.Fatalf("runtime overflow slots=%d, want %d", runtime.CodexWSBusyOverflowSlots, tt.want)
			}
		})
	}
}

func TestCodexWSBusyOverflowSlotsRejectInvalidTypes(t *testing.T) {
	handler, db, _ := newTransient429SettingsAdminHandler(t)
	if put := invokeTransient429SettingsAdmin(handler, http.MethodPut, `{"codex_ws_busy_overflow_slots":5}`); put.Code != http.StatusOK {
		t.Fatalf("initial PUT: status=%d", put.Code)
	}
	for _, value := range []string{`"8"`, `2.5`, `true`, `{}`, `[]`, `9223372036854775808`} {
		response := invokeTransient429SettingsAdmin(handler, http.MethodPut, `{"codex_ws_busy_overflow_slots":`+value+`}`)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("value=%s status=%d, want 400", value, response.Code)
		}
		persisted, err := db.GetSystemSettings(context.Background())
		if err != nil || persisted == nil {
			t.Fatalf("GetSystemSettings: present=%t err=%v", persisted != nil, err)
		}
		if persisted.CodexWSBusyOverflowSlots != 5 || handler.store.CodexWSBusyOverflowSlots() != 5 || proxy.CurrentRuntimeSettings().CodexWSBusyOverflowSlots != 5 {
			t.Fatal("invalid update changed overflow slots")
		}
	}
}
