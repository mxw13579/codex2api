package promptfilter

import (
	"reflect"
	"testing"
)

func TestPrepareConfigOnlyCompilesKeywords(t *testing.T) {
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.Mode = ModeBlock
	cfg.SensitiveWords = "synthetic-output-only"
	cfg.Advanced.Output.Enabled = true
	cfg.Advanced.Output.StrictOnly = false
	cfg.Advanced.KeywordPreblock = KeywordPreblockConfig{Mode: "block", Phrases: []string{"synthetic-keyword"}}
	cfg = NormalizeConfig(cfg)
	// Use an isolated cache so repeated test runs cannot reuse a prior scanner.
	previous := engineCache
	engineCache = newBoundedEngineCache(engineCacheMaxVersions)
	t.Cleanup(func() { engineCache = previous })
	snapshot := PrepareConfig(cfg)
	if !MatchKeywordPreblock(snapshot, []KeywordPreblockSegment{{"prompt", "synthetic-keyword"}}).Matched {
		t.Fatal("keyword missing from prepared snapshot")
	}
	if MatchKeywordPreblock(snapshot, []KeywordPreblockSegment{{"prompt", cfg.SensitiveWords}}).Matched {
		t.Fatal("output vocabulary was merged into preblock")
	}
	envelope := BuildEnvelopeWithModelsAndConfig([]byte(`{"input":"synthetic-output-only"}`), "/v1/responses", "", "", TransportHTTP, snapshot)
	if len(envelope.Segments) != 1 || engineCache.len() != 0 {
		t.Fatal("publication, preblocking and evidence extraction must not compile a regex engine")
	}
	scanner := NewOutputScannerFromNormalizedConfig(snapshot)
	if scanner == nil || scanner.engine == nil || engineCache.len() != 1 {
		t.Fatal("output scanner did not lazily acquire the independent matcher")
	}
}

func TestPrepareConfigRejectsUnnormalizedKeywordSnapshot(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Advanced.KeywordPreblock = KeywordPreblockConfig{Mode: "block", Phrases: []string{"  SYNTHETIC-keyword  "}}
	cfg = PrepareConfig(cfg)
	if cfg.prepared != nil || !MatchKeywordPreblock(cfg, []KeywordPreblockSegment{{"prompt", "synthetic-keyword"}}).Matched {
		t.Fatal("unnormalized draft bypassed keyword validation")
	}
}

func TestNormalizeGuardConfigIsIdempotent(t *testing.T) {
	inputs := []GuardConfig{
		DefaultGuardConfig(),
		RecommendedAdvancedConfig().Guard,
		{Mode: "ENFORCE", DefaultProfile: "Strict", ProviderProfiles: map[string]string{" OpenAI ": "research", "": "strict"}},
		{Performance: GuardPerformanceConfig{MaxSegments: 9999, MaxCurrentUserBytes: 1, MaxAuxiliaryBytes: -1, ScanChunkBytes: 1, ScanOverlapBytes: 99999, ExactSegmentCacheEntries: 999999, ExactSegmentCacheTTLSeconds: -1, ShadowWorkers: 99, ShadowQueueSize: -5, ShadowOverflowMode: "sync"}},
		{Layers: GuardLayerConfig{History: GuardLayerModeConfig{Mode: "enforce"}, ToolOutput: GuardLayerModeConfig{Mode: "bogus"}}},
	}
	for index, input := range inputs {
		once := NormalizeGuardConfig(input)
		if twice := NormalizeGuardConfig(once); !reflect.DeepEqual(once, twice) {
			t.Fatalf("input %d: NormalizeGuardConfig is not idempotent:\nonce=%+v\ntwice=%+v", index, once, twice)
		}
	}
}
