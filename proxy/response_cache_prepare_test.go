package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/codex2api/cache"
)

func TestResponseCachePrepareDoesNotNeedWriteLock(t *testing.T) {
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)
	respCache.mu.RLock() // Would deadlock if preparation took the write lock.
	prepared := respCache.prepareResponseContextItems([]json.RawMessage{json.RawMessage(`"\u001b\u003c"`)}, false)
	respCache.mu.RUnlock()
	if !prepared.normalized || string(prepared.items[0]) != `"\u001b<"` || prepared.hashes[0] != sha256.Sum256(prepared.items[0]) {
		t.Fatalf("unexpected preparation %q", prepared.items)
	}
}

// Settings and interned bodies may both change between preparation and
// admission; neither may leave a stale trim or a reference to evicted state.
func TestResponseCachePrepareSurvivesInterveningChanges(t *testing.T) {
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)
	items := []json.RawMessage{json.RawMessage(`"\u003ca"`), json.RawMessage(`"\u003cb"`), json.RawMessage(`"<c"`)}
	setResponseCache("o", "interned", items)
	prepared := respCache.prepareResponseContextItems(items, false)

	respCache.mu.Lock()
	defer respCache.mu.Unlock()
	for _, entry := range respCache.store {
		respCache.removeEntryLocked(entry, responseCacheRemovalReplace)
	}
	got, hashes, ok := respCache.preparedResponseContextItemsLocked(items, prepared)
	if !ok || len(got) != 3 || string(got[0]) != `"<a"` || string(got[2]) != `"<c"` || hashes[2] != sha256.Sum256(got[2]) {
		t.Fatalf("eviction corrupted preparation: %q", got)
	}
	respCache.config.maxItems = 1
	for _, stale := range []*preparedResponseContextItems{prepared, nil} {
		got, hashes, ok = respCache.preparedResponseContextItemsLocked(items, stale)
		if !ok || len(got) != 1 || string(got[0]) != `"<c"` || len(hashes) != 1 || hashes[0] != sha256.Sum256(got[0]) {
			t.Fatalf("stale trim admitted: %q", got)
		}
	}
}

func TestResponseCachePrepareConcurrentAdmission(t *testing.T) {
	config := defaultResponseCacheConfig()
	config.maxEntries = 4 // Constant eviction and re-interning of shared items.
	resetResponseCacheStateForTest(config)
	t.Cleanup(resetResponseCacheForTest)

	shared := json.RawMessage(`{"type":"message","content":"\u001b[31m\u003cshared\u003e"}`)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				id := fmt.Sprintf("r%d", (worker+i)%8)
				items := []json.RawMessage{shared, json.RawMessage(fmt.Sprintf(`{"id":%q,"content":"\u001b\u0026\u001B"}`, id))}
				want, err := cache.NormalizeResponseContextItems(items)
				if err != nil {
					t.Error(err)
					return
				}
				setResponseCache("o", id, items)
				got := getResponseCacheForReplay("o", id).Items
				if got == nil {
					continue // Already evicted by another worker.
				}
				if len(got) != 2 || string(got[0]) != string(want[0]) || string(got[1]) != string(want[1]) {
					t.Errorf("%s: got %q, want %q", id, got, want)
					return
				}
			}
		}()
	}
	wg.Wait()

	respCache.mu.Lock()
	defer respCache.mu.Unlock()
	for _, entry := range respCache.store {
		respCache.removeEntryLocked(entry, responseCacheRemovalReplace)
	}
	if len(respCache.sharedItems) != 0 || respCache.stats.SharedPayloadBytes != 0 || respCache.stats.Bytes != 0 {
		t.Fatalf("leaked shared payloads: items=%d shared=%d bytes=%d", len(respCache.sharedItems), respCache.stats.SharedPayloadBytes, respCache.stats.Bytes)
	}
}
