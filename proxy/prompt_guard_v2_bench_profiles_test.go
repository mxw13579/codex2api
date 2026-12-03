package proxy

import (
	"testing"

	"github.com/codex2api/security/promptfilter"
)

// promptGuardV2BenchApplyProfile selects the benchmark configuration through
// PROMPT_GUARD_V2_BENCH_PROFILE on top of the production layer modes:
//   - online: the production layer modes unchanged;
//   - target: Cyber-Only plus explicit enforce on tool_arguments, tool_output,
//     system and developer (default thresholds and strict_only);
//   - *_large_cache: the same with the segment cache explicitly set to
//     32768 entries / 1800 seconds.
func promptGuardV2BenchApplyProfile(t testing.TB, cfg promptfilter.Config, profile string) promptfilter.Config {
	t.Helper()
	switch profile {
	case "online":
	case "online_large_cache":
		promptGuardV2BenchLargeCache(&cfg)
	case "target":
		promptGuardV2BenchTarget(&cfg)
	case "target_large_cache":
		promptGuardV2BenchTarget(&cfg)
		promptGuardV2BenchLargeCache(&cfg)
	default:
		t.Fatalf("unknown PROMPT_GUARD_V2_BENCH_PROFILE %q", profile)
	}
	return cfg
}

func promptGuardV2BenchTarget(cfg *promptfilter.Config) {
	cfg.Advanced.Guard.CyberOnlyEnforcement = true
	enforce := promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeEnforce}
	cfg.Advanced.Guard.Layers.ToolArguments = enforce
	cfg.Advanced.Guard.Layers.ToolOutput = enforce
	cfg.Advanced.Guard.Layers.System = enforce
	cfg.Advanced.Guard.Layers.Developer = enforce
}

func promptGuardV2BenchLargeCache(cfg *promptfilter.Config) {
	cfg.Advanced.Guard.Performance.ExactSegmentCacheEntries = 32768
	cfg.Advanced.Guard.Performance.ExactSegmentCacheTTLSeconds = 1800
}
