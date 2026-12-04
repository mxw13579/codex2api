package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
)

// promptLockBarrierSharedCache holds every trigger-window read until the
// expected number of readers have arrived, so concurrent CYB decisions all read
// the shared record before any of them writes it back.
type promptLockBarrierSharedCache struct {
	*promptLockSharedCache
	readers int32
	arrived atomic.Int32
	release chan struct{}
	once    sync.Once
}

func (c *promptLockBarrierSharedCache) GetRuntime(ctx context.Context, namespace, key string) (json.RawMessage, bool, error) {
	if namespace == database.PromptConversationLockCacheNamespace && strings.HasPrefix(key, promptConversationLockHitsKeyPrefix) {
		if c.arrived.Add(1) >= c.readers {
			c.once.Do(func() { close(c.release) })
		}
		select {
		case <-c.release:
		case <-ctx.Done():
		}
	}
	return c.promptLockSharedCache.GetRuntime(ctx, namespace, key)
}

func TestConversationLockTriggerWindowCountsConcurrentDecisions(t *testing.T) {
	shared := &promptLockBarrierSharedCache{
		promptLockSharedCache: newPromptLockSharedCache(cache.NewMemory(1)),
		readers:               2,
		release:               make(chan struct{}),
	}
	runtime := newPromptConversationLockRuntime(nil)
	policy := promptfilter.ConversationLockPolicy{Enabled: true, TTL: time.Hour, UserCooldown: 30 * time.Minute, TriggerCount: 2, Window: 30 * time.Minute}

	counts := make([]int, 2)
	var wg sync.WaitGroup
	for index, decision := range []string{"decision-a", "decision-b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			counts[index] = runtime.recordConversationHit(context.Background(), shared, "conversation-1", decision, policy)
		}()
	}
	wg.Wait()
	if max(counts[0], counts[1]) != 2 {
		t.Fatalf("concurrent decisions counted %v, want one of them to see both", counts)
	}

	// Later reads skip the barrier; the window keeps both decisions plus the new
	// one even if the stale single-decision write landed last in the cache.
	shared.readers = 0
	if got := runtime.recordConversationHit(context.Background(), shared, "conversation-1", "decision-c", policy); got != 3 {
		t.Fatalf("third decision counted %d, want 3", got)
	}
	if got := runtime.recordConversationHit(context.Background(), shared, "conversation-1", "decision-a", policy); got != 3 {
		t.Fatalf("replayed decision counted %d, want 3", got)
	}
}
