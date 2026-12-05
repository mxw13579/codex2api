package proxy

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/codex2api/cache"
)

func writeStatsItems(text string) []json.RawMessage {
	return []json.RawMessage{
		json.RawMessage(`{"type":"message","role":"user","content":"` + text + `"}`),
		json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{}"}`),
	}
}

func writeStatsLogicalBytes(items []json.RawMessage) uint64 {
	normalized, err := cache.NormalizeResponseContextItems(items)
	if err != nil {
		panic(err)
	}
	return uint64(responseContextLogicalBytes(normalized))
}

func TestResponseCacheCompletedWriteCounters(t *testing.T) {
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)

	first, second := writeStatsItems("a <b> & c"), writeStatsItems("second")
	setResponseCache("owner", "resp_1", first)
	cacheCompletedResponse("owner", []byte(`[{"type":"message","role":"user","content":"second"}]`),
		[]byte(`{"response":{"id":"resp_2","output":[{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{}"}]}}`))
	stats := GetResponseCacheStats()
	wantBytes := writeStatsLogicalBytes(first) + writeStatsLogicalBytes(second)
	if stats.CompletedWrites != 2 || stats.CompletedWriteBytes != wantBytes || uint64(stats.Bytes) != wantBytes {
		t.Fatalf("after two writes: writes=%d bytes=%d l1=%d, want 2/%d/%d", stats.CompletedWrites, stats.CompletedWriteBytes, stats.Bytes, wantBytes, wantBytes)
	}

	// An oversize snapshot is still a completed write, though L1 skips it.
	config := defaultResponseCacheConfig()
	config.maxEntryBytes = 16
	configureResponseCacheForTest(config)
	setResponseCache("owner", "resp_big", first)
	stats = GetResponseCacheStats()
	if stats.CompletedWrites != 3 || stats.CompletedWriteBytes != wantBytes+writeStatsLogicalBytes(first) || stats.OversizeSkips != 1 {
		t.Fatalf("oversize write: writes=%d bytes=%d oversize=%d", stats.CompletedWrites, stats.CompletedWriteBytes, stats.OversizeSkips)
	}

	// A write skipped by the on_demand policy is not a completed write.
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())
	setResponseCache("unchained", "resp_skip", first)
	if stats := GetResponseCacheStats(); stats.CompletedWrites != 0 || stats.CompletedWriteBytes != 0 || stats.SkippedWrites != 1 {
		t.Fatalf("skipped write: writes=%d bytes=%d skipped=%d", stats.CompletedWrites, stats.CompletedWriteBytes, stats.SkippedWrites)
	}

	// Hydrating L1 from the shared backend is a read, not a write.
	resetResponseCacheForTest()
	backend := newRecordingResponseContextBackend(true)
	backend.bounded = cache.ResponseContextReadResult{Status: cache.ResponseContextReadFound, Items: first}
	SetResponseContextCache(backend)
	t.Cleanup(func() { _ = backend.TokenCache.Close() })
	if got := getResponseCacheResult("owner", "resp_remote"); got.Kind != responseCacheLookupHit || !got.Promoted {
		t.Fatalf("backend lookup = %+v, want promoted hit", got)
	}
	if stats := GetResponseCacheStats(); stats.CompletedWrites != 0 || stats.Entries != 1 {
		t.Fatalf("promotion: writes=%d entries=%d, want 0/1", stats.CompletedWrites, stats.Entries)
	}
}

func TestResponseCacheEvictedUnreadCounter(t *testing.T) {
	t.Cleanup(resetResponseCacheForTest)
	oneEntry := defaultResponseCacheConfig()
	oneEntry.maxEntries = 1

	t.Run("read_then_evicted", func(t *testing.T) {
		resetResponseCacheStateForTest(oneEntry)
		setResponseCache("owner", "resp_read", writeStatsItems("read"))
		if getResponseCache("owner", "resp_read") == nil {
			t.Fatal("entry was not readable")
		}
		setResponseCache("owner", "resp_next", writeStatsItems("next")) // count eviction
		if stats := GetResponseCacheStats(); stats.CountEvictions != 1 || stats.EvictedUnread != 0 {
			t.Fatalf("evictions=%d unread=%d, want 1/0", stats.CountEvictions, stats.EvictedUnread)
		}
	})

	t.Run("unread_evicted_replaced_expired", func(t *testing.T) {
		resetResponseCacheStateForTest(oneEntry)
		setResponseCache("owner", "resp_a", writeStatsItems("a"))
		setResponseCache("owner", "resp_b", writeStatsItems("b")) // evicts resp_a unread
		if stats := GetResponseCacheStats(); stats.CountEvictions != 1 || stats.EvictedUnread != 1 {
			t.Fatalf("eviction: evictions=%d unread=%d, want 1/1", stats.CountEvictions, stats.EvictedUnread)
		}
		setResponseCache("owner", "resp_b", writeStatsItems("b2")) // replaces resp_b unread
		if stats := GetResponseCacheStats(); stats.EvictedUnread != 2 {
			t.Fatalf("replacement: unread=%d, want 2", stats.EvictedUnread)
		}
		cleanupResponseCacheExpired(time.Now().Add(2 * responseCacheTTL)) // expires resp_b unread
		if stats := GetResponseCacheStats(); stats.Expirations != 1 || stats.Entries != 0 || stats.EvictedUnread != 3 {
			t.Fatalf("expiration: expirations=%d entries=%d unread=%d, want 1/0/3", stats.Expirations, stats.Entries, stats.EvictedUnread)
		}
	})

	t.Run("every_reader_marks_read", func(t *testing.T) {
		for name, read := range map[string]func(){
			"replay_lookup": func() { getResponseCacheForReplay("owner", "resp_r") },
			"ws_replay_source": func() {
				newResponsesWSReplaySource([]byte(`{"previous_response_id":"resp_r","input":[]}`), "owner")
			},
			"native_local_lookup": func() { nativeWSLocalLookup("owner", "resp_r") },
		} {
			resetResponseCacheStateForTest(oneEntry)
			setResponseCache("owner", "resp_r", writeStatsItems("r"))
			read()
			setResponseCache("owner", "resp_other", writeStatsItems("other"))
			if stats := GetResponseCacheStats(); stats.CountEvictions != 1 || stats.EvictedUnread != 0 {
				t.Fatalf("%s: evictions=%d unread=%d, want 1/0", name, stats.CountEvictions, stats.EvictedUnread)
			}
		}
	})

	t.Run("promoted_entry_counts_its_hydrating_read", func(t *testing.T) {
		resetResponseCacheStateForTest(oneEntry)
		backend := newRecordingResponseContextBackend(true)
		backend.bounded = cache.ResponseContextReadResult{Status: cache.ResponseContextReadFound, Items: writeStatsItems("remote")}
		SetResponseContextCache(backend)
		t.Cleanup(func() { _ = backend.TokenCache.Close() })
		if got := getResponseCacheResult("owner", "resp_remote"); !got.Promoted {
			t.Fatalf("lookup = %+v, want promotion", got)
		}
		setResponseCacheLocal(responseCacheStoreKey("owner", "resp_local"), writeStatsItems("local"))
		if stats := GetResponseCacheStats(); stats.CountEvictions != 1 || stats.EvictedUnread != 0 {
			t.Fatalf("evictions=%d unread=%d, want 1/0", stats.CountEvictions, stats.EvictedUnread)
		}
	})
}
