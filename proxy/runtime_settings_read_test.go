package proxy

import (
	"reflect"
	"testing"

	"github.com/codex2api/database"
)

// currentRuntimeSettings skips normalization because everything published was
// normalized already. That is only sound while normalizing twice changes nothing.
func TestNormalizeRuntimeSettingsIsIdempotent(t *testing.T) {
	messy := DefaultRuntimeSettings()
	messy.ClientCompatMode, messy.StreamFlushPolicy, messy.FirstTokenMode, messy.BillingTierPolicy = " X ", "?", "", "REQUESTED"
	messy.CodexMinCLIVersion = "  1.2.3 "
	messy.CodexUserAgentConfig = ` {"client_name":" codex_cli_rs ","mode":"SINGLE","pool_mix":{" B ":2,"a":1}} `
	messy.CodexImagesMainModel = " gpt-5.5 "
	messy.StreamFlushIntervalMS, messy.FirstTokenTimeoutSec, messy.CodexWSSilentRetries = 1<<30, -5, 1<<20
	messy.CodexWSBusyMaxWaitSec, messy.CodexWSBusyPatienceSec, messy.CodexWSStatelessSlots = -1, 1<<20, -3
	messy.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, Categories: []string{"5xx", "429", "bogus", "4xx"},
		StatusCodes: []int{503, 7, 429, 503}, ErrorCodes: []string{" B ", "a", "a"}}
	invalid := messy
	invalid.CodexUserAgentConfig = "{not json"
	invalid.CodexImagesMainModel = "has space"
	for name, settings := range map[string]RuntimeSettings{"zero": {}, "default": DefaultRuntimeSettings(), "messy": messy, "invalid": invalid} {
		once := NormalizeRuntimeSettings(settings)
		if twice := NormalizeRuntimeSettings(once); !reflect.DeepEqual(once, twice) {
			t.Errorf("%s: normalizing twice differs:\n%+v\n%+v", name, once, twice)
		}
	}
}

func TestCurrentRuntimeSettingsMatchesNormalizedPublication(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	settings := DefaultRuntimeSettings()
	settings.CodexUserAgentConfig = `{"client_name":"codex_cli_rs","mode":"single"}`
	settings.CodexWSWeakNetworkMode = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, Categories: []string{"5xx", "429"}, StatusCodes: []int{503, 429}, ErrorCodes: []string{"b", "a"}}
	ApplyRuntimeSettings(settings)
	got := CurrentRuntimeSettings()
	if want := NormalizeRuntimeSettings(settings); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if !CodexWSWeakNetworkModeEnabled() {
		t.Fatal("weak network mode not visible")
	}

	// A caller editing its copy must not reach the published settings.
	got.ContinuousRetryPolicy.Categories[0] = "edited"
	got.ContinuousRetryPolicy.StatusCodes[0] = 1
	got.ContinuousRetryPolicy.ErrorCodes[0] = "edited"
	if again := CurrentRuntimeSettings(); !reflect.DeepEqual(again, NormalizeRuntimeSettings(settings)) {
		t.Fatalf("published settings were modified through a returned copy: %+v", again.ContinuousRetryPolicy)
	}
}

func TestCurrentRuntimeSettingsFollowsClientVersionSnapshot(t *testing.T) {
	oldVersions := codexClientVersions.Load()
	t.Cleanup(func() { codexClientVersions.Store(oldVersions) })
	target := CodexClientVersionTarget{ClientKind: string(CodexClientKindVSCode), TargetPlatform: "linux-x64"}
	target.Pairs = append(target.Pairs, CodexClientVersionPair{AppVersion: "9.9.9"})
	codexClientVersions.Store(&codexClientVersionSnapshot{targets: map[string]CodexClientVersionTarget{codexClientVersionKey(target.ClientKind, target.TargetPlatform): target}})
	if got := CurrentRuntimeSettings().CodexSyncedVSCodeBuild; got != "9.9.9" {
		t.Fatalf("build = %q, want the synced one without republishing settings", got)
	}
}

func BenchmarkCurrentRuntimeSettings(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CurrentRuntimeSettings()
	}
}

func BenchmarkCodexWSWeakNetworkModeEnabled(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CodexWSWeakNetworkModeEnabled()
	}
}
