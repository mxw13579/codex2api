package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/cache"
)

// methodRecordingResponseBackend records which write method each key used and
// the items it received.
type methodRecordingResponseBackend struct {
	cache.TokenCache
	mu      sync.Mutex
	methods map[string]string
	items   map[string][]json.RawMessage
}

func newMethodRecordingResponseBackend() *methodRecordingResponseBackend {
	return &methodRecordingResponseBackend{TokenCache: cache.NewMemory(1), methods: map[string]string{}, items: map[string][]json.RawMessage{}}
}

func (*methodRecordingResponseBackend) SharedAcrossInstances() bool { return true }

func (b *methodRecordingResponseBackend) record(method, key string, items []json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.methods[key] = method
	b.items[key] = cloneResponseContextItems(items)
	return nil
}

func (b *methodRecordingResponseBackend) SetResponseContext(_ context.Context, key string, items []json.RawMessage, _ time.Duration) error {
	return b.record("set", key, items)
}

func (b *methodRecordingResponseBackend) SetResponseContextReadOnly(_ context.Context, key string, items []json.RawMessage, _ time.Duration) error {
	return b.record("read_only", key, items)
}

func (b *methodRecordingResponseBackend) SetResponseContextNormalized(_ context.Context, key string, items []json.RawMessage, _ time.Duration) error {
	return b.record("normalized", key, items)
}

func (b *methodRecordingResponseBackend) written(key string) (string, []json.RawMessage) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.methods[key], b.items[key]
}

func TestResponseCacheBackendWriteSkipsNormalizationOnlyForNormalizedEntries(t *testing.T) {
	for _, tc := range []struct {
		name       string
		config     func() responseCacheConfig
		items      []json.RawMessage
		wantMethod string
		wantEntry  bool
		normalized bool
	}{
		{
			name:   "normalized_entry",
			config: defaultResponseCacheConfig,
			items: []json.RawMessage{
				json.RawMessage(`{"type":"message","content":"\u003cb\u003e \u0026 \u2028"}`),
				json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{}"}`),
			},
			wantMethod: "normalized", wantEntry: true, normalized: true,
		},
		{
			// Admission keeps items whose normalization failed; the backend
			// must still see them through its normalizing writer.
			name:   "unnormalizable_entry",
			config: defaultResponseCacheConfig,
			items: []json.RawMessage{
				json.RawMessage(`{"type":"message","content":"ok"}`),
				json.RawMessage(`{"type":"function_call","call_id":`),
			},
			wantMethod: "read_only", wantEntry: true, normalized: false,
		},
		{
			name: "not_admitted_to_l1",
			config: func() responseCacheConfig {
				config := defaultResponseCacheConfig()
				config.maxEntryBytes = 16
				return config
			},
			items:      []json.RawMessage{json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{}"}`)},
			wantMethod: "set", wantEntry: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetResponseCacheStateForTest(tc.config())
			backend := newMethodRecordingResponseBackend()
			SetResponseContextCache(backend)
			t.Cleanup(func() {
				drainResponseCacheBackendWrites()
				_ = backend.TokenCache.Close()
				resetResponseCacheForTest()
			})
			setResponseCache("owner", "resp", tc.items)
			drainResponseCacheBackendWrites()

			storeKey := responseCacheStoreKey("owner", "resp")
			respCache.mu.RLock()
			entry := respCache.store[storeKey]
			var entryItems []json.RawMessage
			entryNormalized := false
			if entry != nil {
				entryItems, entryNormalized = entry.items, entry.normalized
			}
			respCache.mu.RUnlock()
			if (entry != nil) != tc.wantEntry || entryNormalized != tc.normalized {
				t.Fatalf("entry present=%v normalized=%v, want %v/%v", entry != nil, entryNormalized, tc.wantEntry, tc.normalized)
			}
			method, written := backend.written(storeKey)
			if method != tc.wantMethod {
				t.Fatalf("backend write method = %q, want %q", method, tc.wantMethod)
			}
			if entry != nil {
				if len(written) != len(entryItems) {
					t.Fatalf("backend got %d items, entry holds %d", len(written), len(entryItems))
				}
				for i := range entryItems {
					if !bytes.Equal(written[i], entryItems[i]) {
						t.Fatalf("backend item %d = %s, entry item = %s", i, written[i], entryItems[i])
					}
				}
			}
			if tc.normalized {
				// The normalized writer receives exactly what normalization
				// would produce, so skipping it changes no stored byte.
				again, err := cache.NormalizeResponseContextItems(written)
				if err != nil {
					t.Fatal(err)
				}
				for i := range written {
					if !bytes.Equal(again[i], written[i]) || strings.Contains(string(written[i]), `\u003c`) {
						t.Fatalf("normalized writer received a non-normalized item %d: %s", i, written[i])
					}
				}
			}
		})
	}
}

// A backend without the optional method keeps the read-only path even for a
// normalized entry.
func TestResponseCacheBackendWriteWithoutNormalizedWriterKeepsReadOnly(t *testing.T) {
	resetResponseCacheForTest()
	backend := &readOnlyRecordingResponseBackend{newRecordingResponseContextBackend(true)}
	SetResponseContextCache(backend)
	t.Cleanup(func() {
		drainResponseCacheBackendWrites()
		_ = backend.TokenCache.Close()
		resetResponseCacheForTest()
	})
	items := []json.RawMessage{json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{}"}`)}
	setResponseCache("owner", "resp", items)
	drainResponseCacheBackendWrites()
	if setCalls, _ := backend.counts(); setCalls != 1 {
		t.Fatalf("backend set calls = %d, want 1", setCalls)
	}
	backend.mu.Lock()
	written := backend.writes[responseCacheStoreKey("owner", "resp")]
	backend.mu.Unlock()
	if len(written) != 1 || !bytes.Equal(written[0], items[0]) {
		t.Fatalf("backend items = %s", written)
	}
}
