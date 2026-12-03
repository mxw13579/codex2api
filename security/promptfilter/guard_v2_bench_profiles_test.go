package promptfilter

import (
	"testing"
)

// guardV2BenchApplyProfile selects the benchmark configuration through
// PROMPT_GUARD_V2_BENCH_PROFILE on top of the production layer modes:
//   - online: the production layer modes unchanged;
//   - target: Cyber-Only plus explicit enforce on tool_arguments, tool_output,
//     system and developer (default thresholds and strict_only);
//   - *_large_cache: the same with the segment cache explicitly set to
//     32768 entries / 1800 seconds.
func guardV2BenchApplyProfile(t testing.TB, cfg Config, profile string) Config {
	t.Helper()
	switch profile {
	case "online":
	case "online_large_cache":
		guardV2BenchLargeCache(&cfg)
	case "target":
		guardV2BenchTarget(&cfg)
	case "target_large_cache":
		guardV2BenchTarget(&cfg)
		guardV2BenchLargeCache(&cfg)
	default:
		t.Fatalf("unknown PROMPT_GUARD_V2_BENCH_PROFILE %q", profile)
	}
	return cfg
}

func guardV2BenchTarget(cfg *Config) {
	cfg.Advanced.Guard.CyberOnlyEnforcement = true
	enforce := GuardLayerModeConfig{Mode: GuardModeEnforce}
	cfg.Advanced.Guard.Layers.ToolArguments = enforce
	cfg.Advanced.Guard.Layers.ToolOutput = enforce
	cfg.Advanced.Guard.Layers.System = enforce
	cfg.Advanced.Guard.Layers.Developer = enforce
}

func guardV2BenchLargeCache(cfg *Config) {
	cfg.Advanced.Guard.Performance.ExactSegmentCacheEntries = 32768
	cfg.Advanced.Guard.Performance.ExactSegmentCacheTTLSeconds = 1800
}
