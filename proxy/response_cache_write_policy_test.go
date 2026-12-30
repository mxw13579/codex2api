package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func onDemandResponseCacheConfig() responseCacheConfig {
	config := defaultResponseCacheConfig()
	config.writePolicy = database.ResponseCacheWritePolicyOnDemand
	return config
}

func writePolicyTestItems() []json.RawMessage {
	return []json.RawMessage{
		json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"do","arguments":"{}"}`),
	}
}

func TestOnDemandHTTPResponseCacheCommitPerPromptKey(t *testing.T) {
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())
	t.Cleanup(resetResponseCacheForTest)
	priorSettings, priorResin := CurrentRuntimeSettings(), GetResinConfig()
	t.Cleanup(func() { ApplyRuntimeSettings(priorSettings); SetResinConfig(priorResin) })
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = false
	ApplyRuntimeSettings(settings)
	ids := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = readUpstreamRequestBody(r)
		w.Header().Set("Content-Type", "text/event-stream")
		select {
		case id := <-ids:
			fmt.Fprint(w, wsContextTestSSE(id, codexHTTPCacheTool))
		default:
			t.Error("unexpected upstream retry")
			http.Error(w, "unexpected retry", http.StatusBadRequest)
		}
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "cache-demand-test"})
	store := newContinuationCodexStore()
	t.Cleanup(store.Stop)
	h := NewHandler(store, nil, nil, nil)
	for _, stream := range []bool{true, false} {
		for _, key := range []string{"a", "b"} {
			key = fmt.Sprintf("%s_%t", key, stream)
			prior := ""
			if key[0] == 'a' {
				getResponseCache("key:1", "resp_unknown")
				setResponseCache("key:1", "resp_parent", []json.RawMessage{json.RawMessage(`{"role":"user","content":"hello"}`)})
				prior = `,"previous_response_id":"resp_parent"`
			}
			ids <- "resp_" + key
			body := fmt.Sprintf(`{"model":"gpt-5.5","input":"hello","store":false,"prompt_cache_key":%q,"stream":%t%s}`, key, stream, prior)
			recorder := invokeResponsesHandlerWithContext(t, func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(1))
				c.Request.Header.Set("Session-Id", "shared-gateway-session")
			}, h.Responses, []byte(body))
			if recorder.Code != 200 || !strings.Contains(recorder.Body.String(), "resp_"+key) {
				t.Fatalf("%s: %d %s", key, recorder.Code, recorder.Body.String())
			}
			cached := lookupResponseCacheResult("key:1", "resp_"+key)
			if (cached.Kind == responseCacheLookupHit) != (key[0] == 'a') {
				t.Fatalf("%s: unexpected cache lookup %s", key, cached.Kind)
			}
		}
	}
}

func TestOnDemandWritePolicySkipsWriteForUnchainedOwner(t *testing.T) {
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())

	setResponseCache("key:1", "resp_1", writePolicyTestItems())

	if cached := getResponseCache("key:1", "resp_1"); cached != nil {
		t.Fatalf("expected write to be skipped for unchained owner, got %d items", len(cached))
	}
	stats := GetResponseCacheStats()
	if stats.SkippedWrites != 1 {
		t.Fatalf("SkippedWrites = %d, want 1", stats.SkippedWrites)
	}
	if stats.Entries != 0 {
		t.Fatalf("Entries = %d, want 0", stats.Entries)
	}
}

func TestOnDemandWritePolicyAllowsWriteAfterOwnerChains(t *testing.T) {
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())

	// 任意一次续链查询（这里必然 miss）即赋予该 owner 写入资格。
	if cached := getResponseCache("key:1", "resp_unknown"); cached != nil {
		t.Fatalf("expected miss, got %d items", len(cached))
	}

	setResponseCache("key:1", "resp_1", writePolicyTestItems())

	if cached := getResponseCache("key:1", "resp_1"); len(cached) != 1 {
		t.Fatalf("expected 1 cached item after owner chained, got %d", len(cached))
	}
	if stats := GetResponseCacheStats(); stats.SkippedWrites != 0 {
		t.Fatalf("SkippedWrites = %d, want 0", stats.SkippedWrites)
	}
}

func TestOnDemandWritePolicyGatePerOwner(t *testing.T) {
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())

	getResponseCache("key:1", "resp_unknown")

	setResponseCache("key:1", "resp_a", writePolicyTestItems())
	setResponseCache("key:2", "resp_b", writePolicyTestItems())

	if cached := getResponseCache("key:1", "resp_a"); len(cached) != 1 {
		t.Fatalf("chained owner write missing: got %d items", len(cached))
	}
	if cached := getResponseCache("key:2", "resp_b"); cached != nil {
		t.Fatalf("unchained owner should be skipped, got %d items", len(cached))
	}
}

func TestAlwaysWritePolicyKeepsLegacyBehavior(t *testing.T) {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())

	setResponseCache("key:1", "resp_1", writePolicyTestItems())

	if cached := getResponseCache("key:1", "resp_1"); len(cached) != 1 {
		t.Fatalf("expected 1 cached item under always policy, got %d", len(cached))
	}
	if stats := GetResponseCacheStats(); stats.SkippedWrites != 0 {
		t.Fatalf("SkippedWrites = %d, want 0", stats.SkippedWrites)
	}
}

func TestChainOwnerExpiresAfterWindow(t *testing.T) {
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())

	getResponseCache("key:1", "resp_unknown")

	// 手动把资格窗口推到过去，模拟 1 小时无续链。
	respCache.mu.Lock()
	for _, record := range respCache.chainOwners {
		record.expiresAt = time.Now().Add(-time.Minute)
	}
	respCache.mu.Unlock()

	setResponseCache("key:1", "resp_1", writePolicyTestItems())
	if cached := getResponseCache("key:1", "resp_1"); cached != nil {
		t.Fatalf("expired chain owner should be gated, got %d items", len(cached))
	}

	// 清理循环应移除过期记录。
	cleanupResponseCacheExpired(time.Now())
	if stats := GetResponseCacheStats(); stats.ChainOwners != 1 {
		// getResponseCache 上面那次 miss 查询又重新标记了 owner，因此是 1。
		t.Fatalf("ChainOwners = %d, want 1 (re-marked by the gated lookup)", stats.ChainOwners)
	}
}

func TestApplyResponseCacheSettingsPropagatesWritePolicy(t *testing.T) {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())

	settings := database.DefaultResponseCacheSettings()
	settings.WritePolicy = database.ResponseCacheWritePolicyOnDemand
	settings.Generation = 2
	if !ApplyResponseCacheSettings(settings) {
		t.Fatal("ApplyResponseCacheSettings returned false")
	}
	if got := GetResponseCacheAppliedConfig().WritePolicy; got != database.ResponseCacheWritePolicyOnDemand {
		t.Fatalf("applied write policy = %q, want on_demand", got)
	}

	setResponseCache("key:9", "resp_1", writePolicyTestItems())
	if cached := getResponseCache("key:9", "resp_1"); cached != nil {
		t.Fatalf("write should be gated after applying on_demand policy, got %d items", len(cached))
	}
}
