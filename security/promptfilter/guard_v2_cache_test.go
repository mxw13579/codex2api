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
