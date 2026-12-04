package promptfilter

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundedEngineCacheKeepsMostRecentVersions(t *testing.T) {
	cache := newBoundedEngineCache(engineCacheMaxVersions)
	var builds atomic.Int64
	build := func(key string) func() (*Engine, error) {
		return func() (*Engine, error) {
			builds.Add(1)
			return &Engine{cfg: Config{SensitiveWords: key}}, nil
		}
	}
	engines := map[string]*Engine{}
	for index := 0; index < engineCacheMaxVersions+2; index++ {
		key := fmt.Sprintf("version-%d", index)
		engine, err := cache.getOrCreate(key, build(key))
		if err != nil {
			t.Fatal(err)
		}
		engines[key] = engine
	}
	if got := cache.len(); got != engineCacheMaxVersions {
		t.Fatalf("cache retained %d engines, want %d", got, engineCacheMaxVersions)
	}
	// 最近的版本命中，不重新编译。
	recent := fmt.Sprintf("version-%d", engineCacheMaxVersions+1)
	before := builds.Load()
	if engine, _ := cache.getOrCreate(recent, build(recent)); engine != engines[recent] || builds.Load() != before {
		t.Fatal("most recent engine version was not reused")
	}
	// 最旧的版本已被淘汰，再次请求时重新编译。
	if engine, _ := cache.getOrCreate("version-0", build("version-0")); engine == engines["version-0"] || builds.Load() != before+1 {
		t.Fatal("oldest engine version was not evicted")
	}
}

func TestBoundedEngineCacheCoalescesConcurrentBuilds(t *testing.T) {
	cache := newBoundedEngineCache(engineCacheMaxVersions)
	var builds atomic.Int64
	release := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]*Engine, 16)
	for index := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			engine, err := cache.getOrCreate("same", func() (*Engine, error) {
				builds.Add(1)
				<-release
				return &Engine{}, nil
			})
			if err != nil {
				t.Error(err)
			}
			results[index] = engine
		}(index)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if builds.Load() != 1 {
		t.Fatalf("concurrent misses compiled %d engines, want 1", builds.Load())
	}
	for _, engine := range results {
		if engine != results[0] {
			t.Fatal("concurrent callers received different engines")
		}
	}
}

func TestBoundedEngineCacheDoesNotCacheErrors(t *testing.T) {
	cache := newBoundedEngineCache(engineCacheMaxVersions)
	calls := 0
	failing := func() (*Engine, error) {
		calls++
		return nil, fmt.Errorf("synthetic compile failure")
	}
	for range 2 {
		if engine, err := cache.getOrCreate("broken", failing); err == nil || engine != nil {
			t.Fatalf("engine=%v err=%v, want error", engine, err)
		}
	}
	if calls != 2 || cache.len() != 0 {
		t.Fatalf("failed builds were cached: calls=%d len=%d", calls, cache.len())
	}
}

func TestPreparedSnapshotEngineSurvivesEngineCacheEviction(t *testing.T) {
	snapshot := PrepareConfig(NormalizeConfig(guardV2BenchProductionConfig()))
	first := resolveGuardDetectionArtifacts(snapshot)
	// 用其他规则版本挤满有界缓存。
	for index := 0; index < engineCacheMaxVersions+1; index++ {
		other := NormalizeConfig(guardV2BenchProductionConfig())
		other.SensitiveWords = fmt.Sprintf("synthetic-eviction-%d", index)
		if _, err := engineForConfig(other); err != nil {
			t.Fatal(err)
		}
	}
	if again := resolveGuardDetectionArtifacts(snapshot); again.engine != first.engine {
		t.Fatal("published snapshot recompiled its detection engine after cache eviction")
	}
}

func TestExactSegmentCacheKeyUsesEngineConfigDigest(t *testing.T) {
	cfg := legacyRegexDetectionConfig(guardV2BenchProductionConfig())
	first, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || first.digest != second.digest {
		t.Fatal("independently compiled engines for the same rules must share one digest")
	}
	changedCfg := cfg
	changedCfg.SensitiveWords = "synthetic-changed-rule"
	changed, err := NewEngine(changedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if changed.digest == first.digest {
		t.Fatal("rule change did not change the engine digest")
	}

	cache := newExactGuardSegmentCache()
	performance := cfg.Advanced.Guard.Performance
	text := "ordinary synthetic tool output about caches and modules"
	hits, misses := guardStats.segmentCacheHits.Load(), guardStats.segmentCacheMisses.Load()
	_ = cache.inspect(first, text, performance)
	_ = cache.inspect(second, text, performance) // same digest: hit
	_ = cache.inspect(changed, text, performance)
	if cache.lru.Len() != 2 {
		t.Fatalf("cache entries = %d, want 2 (one per rule digest)", cache.lru.Len())
	}
	if gotHits, gotMisses := guardStats.segmentCacheHits.Load()-hits, guardStats.segmentCacheMisses.Load()-misses; gotHits != 1 || gotMisses != 2 {
		t.Fatalf("segment cache hits=%d misses=%d, want 1/2", gotHits, gotMisses)
	}
}

func TestExactSegmentCacheEnforcesByteLimit(t *testing.T) {
	engine, err := NewEngine(legacyRegexDetectionConfig(guardV2BenchProductionConfig()))
	if err != nil {
		t.Fatal(err)
	}
	cache := newExactGuardSegmentCache()
	performance := engine.cfg.Advanced.Guard.Performance
	performance.ExactSegmentCacheEnabled = true
	performance.ExactSegmentCacheEntries = 32768
	performance.ExactSegmentCacheTTLSeconds = 1800
	_ = cache.inspect(engine, "synthetic segment zero", performance)
	entryBytes := cache.totalBytes
	if entryBytes <= 0 {
		t.Fatalf("cache byte accounting = %d", entryBytes)
	}
	cache.maxBytes = entryBytes * 3
	for index := 1; index < 10; index++ {
		_ = cache.inspect(engine, fmt.Sprintf("synthetic segment %d", index), performance)
	}
	if cache.totalBytes > cache.maxBytes || cache.lru.Len() > 3 {
		t.Fatalf("byte limit not enforced: entries=%d bytes=%d max=%d", cache.lru.Len(), cache.totalBytes, cache.maxBytes)
	}
	for cache.lru.Len() > 0 {
		cache.removeElement(cache.lru.Back())
	}
	if cache.totalBytes != 0 || len(cache.entries) != 0 {
		t.Fatalf("byte accounting drifted: bytes=%d entries=%d", cache.totalBytes, len(cache.entries))
	}
}

// The serialized defaults stay at 4096 entries / 600 seconds so that the NewAPI
// rule_version of default-based configurations matches d482b408; 32768 / 1800
// is reached by explicit configuration and survives normalization.
func TestDefaultExactSegmentCacheLimits(t *testing.T) {
	performance := DefaultGuardConfig().Performance
	if performance.ExactSegmentCacheEntries != 4096 || performance.ExactSegmentCacheTTLSeconds != 600 {
		t.Fatalf("default segment cache = %d entries / %ds, want 4096 / 600s", performance.ExactSegmentCacheEntries, performance.ExactSegmentCacheTTLSeconds)
	}
	if normalized := NormalizeGuardConfig(GuardConfig{}).Performance; normalized.ExactSegmentCacheEntries != 4096 || normalized.ExactSegmentCacheTTLSeconds != 600 {
		t.Fatalf("normalized empty segment cache = %d / %d", normalized.ExactSegmentCacheEntries, normalized.ExactSegmentCacheTTLSeconds)
	}
	explicit := DefaultGuardConfig()
	explicit.Performance.ExactSegmentCacheEntries = 32768
	explicit.Performance.ExactSegmentCacheTTLSeconds = 1800
	if normalized := NormalizeGuardConfig(explicit).Performance; normalized.ExactSegmentCacheEntries != 32768 || normalized.ExactSegmentCacheTTLSeconds != 1800 {
		t.Fatalf("explicit 32768 / 1800 segment cache normalized to %d / %d", normalized.ExactSegmentCacheEntries, normalized.ExactSegmentCacheTTLSeconds)
	}
	if exactGuardSegmentCacheMaxBytes != 128*1024*1024 {
		t.Fatalf("segment cache byte limit = %d", exactGuardSegmentCacheMaxBytes)
	}
}
