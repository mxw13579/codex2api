package proxy

import (
	"context"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
)

func TestSmartCodexMinimumAndPreview(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	settings := DefaultRuntimeSettings()
	settings.ClientCompatMode = ClientCompatModeSmart
	settings.CodexMinCLIVersion = "0.177.1"
	settings.CodexSyncedCLIVersion = "0.177.4"
	settings.CodexUserAgentConfig = `{"raw_user_agent":"codex_cli_rs/0.170.0 (Linux; x86_64) terminal"}`
	input := CodexClientIdentityInput{Account: &auth.Account{DBID: 91572}, APIKey: t.Name(), DeviceConfig: DeviceProfileConfigFromEnv(nil)}
	ctx := context.WithValue(t.Context(), agentProfileKey{}, AgentProfile{smart: true, Status: AgentUncertain})
	for _, min := range []string{"0.177.1", "0.177.3"} {
		settings.CodexMinCLIVersion = min
		ApplyRuntimeSettings(settings)
		out := http.Header{}
		if err := ApplyCodexRequestIdentity(ctx, out, input, true); err != nil {
			t.Fatal(err)
		}
		want := "codex_cli_rs/" + min + " (Linux; x86_64) terminal"
		if out.Get("Version") != min || out.Get("User-Agent") != want {
			t.Fatalf("minimum %s: got %v", min, out)
		}
		preview, err := PreviewCodexUserAgentForMode(settings.CodexUserAgentConfig, settings.ClientCompatMode, min, nil)
		if err != nil || preview.Persona.Version != min || preview.Persona.UserAgent != want {
			t.Fatalf("preview differs from wire: %+v, %v", preview.Persona, err)
		}
		// A cached device from a different request must not change this decision.
		ResolveDeviceProfile(input.Account, input.APIKey, http.Header{"User-Agent": {"codex-tui/0.177.4"}}, input.DeviceConfig)
	}
}

func TestSmartCodexVersionSelection(t *testing.T) {
	codexTestIdentityCache(t)
	desktop := CodexClientVersionTarget{ClientKind: string(CodexClientKindDesktop), TargetPlatform: "win32-x64", Pairs: []CodexClientVersionPair{{CLIVersion: "0.177.3", AppVersion: "26.1201.1234"}}}
	codexClientVersions.Store(&codexClientVersionSnapshot{targets: map[string]CodexClientVersionTarget{codexClientVersionKey(desktop.ClientKind, desktop.TargetPlatform): desktop}})
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart, CodexSyncedCLIVersion: "0.177.4", CodexMinCLIVersion: "0.177.1"})
	for _, tc := range []struct{ ua, want, version string }{
		{"codex-tui/0.170.0 (Linux; x86_64) terminal/0.170.0 (codex-tui; 0.170.0)", "codex-tui/0.177.4 (Linux; x86_64) terminal/0.170.0 (codex-tui; 0.177.4)", "0.177.4"},
		{"codex_exec/0.177.4-alpha.1", "codex_exec/0.177.4", "0.177.4"},
		{"codex_cli_rs/0.180.0", "codex_cli_rs/0.180.0", "0.180.0"},
		{"Codex Desktop/0.170.0 (Windows 11; x86_64) unknown (Codex Desktop; 26.900.1)", "Codex Desktop/0.177.3 (Windows 11; x86_64) unknown (Codex Desktop; 26.1201.1234)", "0.177.3"},
		{"codex_vscode/0.180.0 (Windows 11; x86_64) unknown (VS Code; 26.1200.1)", "codex_vscode/0.180.0 (Windows 11; x86_64) unknown (VS Code; 26.1200.1)", "0.180.0"},
	} {
		ctx := context.WithValue(t.Context(), agentProfileKey{}, AgentProfile{smart: true, Kind: AgentCodex, Status: AgentConsistent})
		out := http.Header{}
		if err := ApplyCodexRequestIdentity(ctx, out, CodexClientIdentityInput{Headers: http.Header{"User-Agent": {tc.ua}}}, true); err != nil {
			t.Fatal(err)
		}
		if out.Get("User-Agent") != tc.want || out.Get("Version") != tc.version {
			t.Errorf("%s: got %v", tc.ua, out)
		}
	}
}
