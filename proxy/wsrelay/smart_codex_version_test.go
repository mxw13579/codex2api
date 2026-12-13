package wsrelay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
)

func TestSmartCodexVersionWire(t *testing.T) {
	t.Setenv("CODEX_WS_SEND_USER_AGENT", "true")
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	wire := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	settings := proxy.CurrentRuntimeSettings()
	settings.ClientCompatMode = proxy.ClientCompatModeSmart
	settings.CodexForceWebsocket = true
	settings.CodexUserAgentConfig = "{}"
	settings.CodexMinCLIVersion = "0.177.1"
	settings.CodexSyncedCLIVersion = "0.177.4"
	proxy.ApplyRuntimeSettings(settings)

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 9473, AccountID: "fixture-smart-version", AccessToken: "synthetic", PlanType: "pro", Status: auth.StatusReady}
	store.AddAccount(account)
	device := &proxy.DeviceProfileConfig{StabilizeDeviceProfile: true}
	h := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, device)
	router := gin.New()
	var profile proxy.AgentProfile
	router.POST("/v1/responses", func(c *gin.Context) {
		h.Responses(c)
		profile, _ = proxy.RequestAgentProfile(c.Request.Context())
	})

	const cliSuffix = " (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"
	cli := http.Header{
		"User-Agent": {"codex_cli_rs/0.170.0" + cliSuffix},
		"Version":    {"0.170.0"},
		"Originator": {"codex_cli_rs"},
	}
	const base = `{"model":"gpt-5.5","stream":true,"input":"fixture"`
	const codex = base + `,
		"client_metadata":{"x-codex-installation-id":"install","x-codex-turn-metadata":"{\"installation_id\":\"install\",\"session_id\":\"session\",\"thread_id\":\"thread\",\"request_kind\":\"turn\"}"},
		"tools":[{"type":"function","name":"exec_command"},{"type":"function","name":"write_stdin"}]}`
	request := func(t *testing.T, body string, headers http.Header, kind proxy.AgentKind, status proxy.AgentStatus) http.Header {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header = headers.Clone()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Session-Id", "session")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("response status=%d", w.Code)
		}
		if profile.Declared != kind || profile.Status != status {
			t.Fatalf("agent=%s/%s, want %s/%s", profile.Declared, profile.Status, kind, status)
		}
		select {
		case got := <-wire.captures:
			if got.transport != "ws" {
				t.Fatalf("transport=%s, want ws", got.transport)
			}
			return got.headers
		default:
			t.Fatal("missing upstream capture")
			return nil
		}
	}

	checkIdentity := func(t *testing.T, headers http.Header, wantUA, wantVersion string) {
		t.Helper()
		ua, version := headers.Get("User-Agent"), headers.Get("Version")
		if ua != wantUA || version != wantVersion {
			t.Errorf("handshake UA=%q Version=%q, want %q %q", ua, version, wantUA, wantVersion)
		}
	}

	t.Run("consistent CLI follows sync", func(t *testing.T) {
		first := request(t, codex, cli, proxy.AgentCodex, proxy.AgentConsistent)
		checkIdentity(t, first, "codex_cli_rs/0.177.4"+cliSuffix, settings.CodexSyncedCLIVersion)

		synced := settings
		synced.CodexSyncedCLIVersion = "0.178.0"
		proxy.ApplyRuntimeSettings(synced)
		t.Cleanup(func() { proxy.ApplyRuntimeSettings(settings) })
		second := request(t, codex, cli, proxy.AgentCodex, proxy.AgentConsistent)
		checkIdentity(t, second, "codex_cli_rs/0.178.0"+cliSuffix, synced.CodexSyncedCLIVersion)
		if first.Get("Sec-WebSocket-Key") == second.Get("Sec-WebSocket-Key") {
			t.Fatal("expected a new handshake after version sync")
		}
	})

	t.Run("uncertain follows configured minimum across reloads", func(t *testing.T) {
		configured := settings
		t.Cleanup(func() { proxy.ApplyRuntimeSettings(settings) })
		for _, minimum := range []string{"0.177.1", "0.177.3"} {
			configured.CodexMinCLIVersion = minimum
			proxy.ApplyRuntimeSettings(configured)
			headers := request(t, base+`}`, cli, proxy.AgentCodex, proxy.AgentUncertain)
			if headers.Get("Version") != minimum || !strings.Contains(headers.Get("User-Agent"), "/"+minimum+" ") {
				t.Errorf("expected configured minimum %s, got %q / %q", minimum, headers.Get("User-Agent"), headers.Get("Version"))
			}
		}
	})

	t.Run("consistent OpenCode stays unchanged", func(t *testing.T) {
		const body = base + `,"tools":[
			{"type":"function","name":"read","parameters":{"type":"object","properties":{"filePath":{},"offset":{},"limit":{}},"required":["filePath"]}},
			{"type":"function","name":"edit","parameters":{"type":"object","properties":{"filePath":{},"oldString":{},"newString":{},"replaceAll":{}},"required":["filePath","oldString","newString"]}}]}`
		downstream := http.Header{"User-Agent": {"opencode/1.2.3"}, "Originator": {"opencode"}, "Version": {"1.2.3"}}
		headers := request(t, body, downstream, proxy.AgentOpenCode, proxy.AgentConsistent)
		checkIdentity(t, headers, "opencode/1.2.3", "1.2.3")
		if headers.Get("Originator") != "opencode" {
			t.Error("OpenCode Originator changed")
		}
	})
}
