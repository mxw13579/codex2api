package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const httpScopeToolItem = `{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"}`

func setupHTTPScopeTest(t *testing.T, upstream http.HandlerFunc) *Handler {
	t.Helper()
	gin.SetMode(gin.TestMode)
	resetResponseCacheStateForTest(onDemandResponseCacheConfig())
	t.Cleanup(resetResponseCacheForTest)
	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)
	previousResin := resinCfg.Load()
	t.Cleanup(func() { resinCfg.Store(previousResin) })
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "http-scope-test"})
	store := newContinuationCodexStore()
	t.Cleanup(store.Stop)
	return NewHandler(store, nil, nil, nil)
}

func serveHTTPScopeRequest(handler *Handler, w http.ResponseWriter, body string, headers map[string]string, setup ...func(*gin.Context)) {
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		c.Request.Header.Set(name, value)
	}
	for _, apply := range setup {
		apply(c)
	}
	handler.Responses(c)
}

// All requests below share one downstream key, as they do behind an aggregating
// gateway: a continuing client must not make full-context clients write.
func TestOnDemandHTTPWritesAreScopedWithinSharedKey(t *testing.T) {
	var calls atomic.Int64
	handler := setupHTTPScopeTest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, wsContextTestSSE(fmt.Sprintf("resp_%d", calls.Add(1)), httpScopeToolItem))
	})
	send := func(body string, headers map[string]string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		w := httptest.NewRecorder()
		serveHTTPScopeRequest(handler, w, body, headers)
		return w, fmt.Sprintf("resp_%d", calls.Load())
	}
	stored := func(id string) bool { return lookupResponseCacheResult("anon", id).Kind == responseCacheLookupHit }
	codexA := map[string]string{"User-Agent": "codex_cli_rs/1.0 (Mac)", "Session-Id": "session-a"}
	codexB := map[string]string{"User-Agent": "codex_cli_rs/1.1 (Linux)", "Session-Id": "session-b"}
	sdk := map[string]string{"User-Agent": "OpenAI/Python 2.0"}

	for _, stream := range []bool{true, false} {
		resetResponseCacheStateForTest(onDemandResponseCacheConfig())
		full := fmt.Sprintf(`{"model":"gpt-5.5","store":false,"stream":%t,"input":"full history"}`, stream)
		noStore := fmt.Sprintf(`{"model":"gpt-5.5","stream":%t,"input":"full history"}`, stream)
		chained := func(store string) string {
			return fmt.Sprintf(`{"model":"gpt-5.5",%s"stream":%t,"previous_response_id":"resp_unknown","input":"next"}`, store, stream)
		}

		// The SDK client continues once; its first parent is unknown.
		if w, _ := send(chained(""), sdk); w.Code != http.StatusConflict {
			t.Fatalf("stream=%t unknown parent status=%d body=%s", stream, w.Code, w.Body.String())
		}
		if w, id := send(noStore, sdk); w.Code != http.StatusOK || !stored(id) {
			t.Fatalf("stream=%t continuing client lost its snapshot: status=%d", stream, w.Code)
		}
		// Its snapshot really continues.
		_, parent := send(noStore, sdk)
		if w, id := send(strings.Replace(chained(""), "resp_unknown", parent, 1), sdk); w.Code != http.StatusOK || !stored(id) {
			t.Fatalf("stream=%t continuation failed: status=%d body=%s", stream, w.Code, w.Body.String())
		}

		before := GetResponseCacheStats().SkippedWrites
		if w, id := send(full, codexA); w.Code != http.StatusOK || stored(id) {
			t.Fatalf("stream=%t full-context client was qualified by another client: status=%d", stream, w.Code)
		}
		if got := GetResponseCacheStats().SkippedWrites; got != before+1 {
			t.Fatalf("stream=%t SkippedWrites=%d, want %d", stream, got, before+1)
		}

		// store:false qualifies only the session that continued.
		send(chained(`"store":false,`), codexA)
		if _, id := send(full, codexA); !stored(id) {
			t.Fatalf("stream=%t continuing store:false session lost its snapshot", stream)
		}
		if _, id := send(full, codexB); stored(id) {
			t.Fatalf("stream=%t another store:false session was qualified", stream)
		}
	}
}

func TestResponseCacheHTTPWriteScopeKeys(t *testing.T) {
	scope := func(body string, headers map[string]string) string {
		h := http.Header{}
		for name, value := range headers {
			h.Set(name, value)
		}
		return responseCacheHTTPWriteScope("key:1", h, nil, []byte(body))
	}
	ua := map[string]string{"User-Agent": "Client/1.0"}
	if scope(`{}`, ua) != scope(`{"store":true}`, map[string]string{"User-Agent": "client/2.0 (x)"}) {
		t.Fatal("version or store:true changed the client scope")
	}
	// Without a session ID, store:false must stay reachable by its continuation.
	if scope(`{"store":false}`, ua) != scope(`{"store":false,"previous_response_id":"r"}`, ua) {
		t.Fatal("sessionless store:false continuation cannot qualify its own scope")
	}
	if scope(`{"store":false,"prompt_cache_key":"a"}`, ua) == scope(`{"store":false,"prompt_cache_key":"b"}`, ua) {
		t.Fatal("store:false sessions share a scope")
	}
	if scope(`{}`, nil) == "" || strings.Contains(scope(`{"store":false,"prompt_cache_key":"secret-id"}`, ua), "secret-id") {
		t.Fatal("scope is empty or keeps the raw session ID")
	}
}

// Measures the request bodies still reachable while the upstream is generating.
func TestResponsesStreamingReleasesUnusedBodyCopies(t *testing.T) {
	const size = 8 << 20
	var calls atomic.Int64
	started, finish := make(chan struct{}), make(chan struct{})
	handler := setupHTTPScopeTest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if calls.Add(1) == 1 {
			_, _ = io.WriteString(w, wsContextTestSSE("resp_warmup"))
			return
		}
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_held\"}}\n\n")
		w.(http.Flusher).Flush()
		close(started)
		<-finish
		_, _ = io.WriteString(w, wsContextTestSSE("resp_held", httpScopeToolItem))
	})
	body := `{"model":"gpt-5.5","store":false,"stream":true,"tools":[{"type":"image_generation"},{"type":"function","name":"lookup","parameters":{"type":"object"}}],"input":[` +
		`{"type":"reasoning","summary":[],"encrypted_content":"opaque"},` +
		`{"type":"message","role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("x", size) + `"}]}]}`
	live := func() uint64 {
		var stats runtime.MemStats
		for range 3 {
			runtime.GC()
			time.Sleep(20 * time.Millisecond)
		}
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	// Production strips image tools per key, which rewrites the whole body once more.
	strip := func(c *gin.Context) {
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7, Limits: database.APIKeyLimits{ImageGenerationPolicy: database.ImageGenerationPolicyStrip}})
	}
	headers := map[string]string{"User-Agent": "codex_cli_rs/1.0", "Session-Id": "s"}
	// Fill process-wide buffers first: the shared zstd encoder rotates through a
	// fixed set of windows, which would otherwise count as request copies.
	t.Setenv("CODEX_REQUEST_COMPRESSION", "zstd")
	for range 8 {
		codexRequestZstdEncoder().EncodeAll([]byte(body), nil)
	}
	serveHTTPScopeRequest(handler, httptest.NewRecorder(), body, headers, strip)
	before := live()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveHTTPScopeRequest(handler, w, body, headers, strip)
	}()
	select {
	case <-started:
	case <-done:
		t.Fatalf("request ended early: status=%d body=%.300s", w.Code, w.Body.String())
	case <-time.After(30 * time.Second):
		t.Fatal("upstream was not reached")
	}
	time.Sleep(200 * time.Millisecond)
	during := live()
	close(finish)
	<-done
	runtime.KeepAlive(body)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "response.completed") {
		t.Fatalf("status=%d body=%.300s", w.Code, w.Body.String())
	}
	copies := float64(int64(during)-int64(before)) / size
	t.Logf("body copies alive while streaming: %.2f", copies)
	// Retries need the inbound body and the prepared body; nothing else may stay.
	if copies > 2.5 {
		t.Fatalf("%.2f body copies alive while streaming, want 2", copies)
	}
}
