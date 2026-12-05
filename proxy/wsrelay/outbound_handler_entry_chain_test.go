package wsrelay

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/internal/jsondepth"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
)

// The handler chain cases again, behind the entry middlewares in their
// production order (configureRequestBodyMiddleware in the root package,
// pinned by TestConfigureRequestBodyMiddlewareOrder). There the entry's
// validity record for raw_body seeds the handlers' body snapshot, for
// /v1/responses and /v1/chat/completions alike; the upstream requests must
// still match the baseline digests.

const chainPoisonValidityRecordHeader = "X-Test-Poison-Validity-Record"

// chainEntryValidityProbes are valid JSON bodies that each handler rejects
// through a check consulting the body's validity (with the message it
// rejects with).
var chainEntryValidityProbes = []struct{ path, body, rejection string }{
	{"/v1/responses", `{"model":"gpt-5.5","input":"hi","input":"hello","stream":true}`, `duplicate top-level field \"input\"`},
	{"/v1/chat/completions", `{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}],"messages":[{"role":"user","content":"hello"}],"stream":true}`, `duplicate top-level field \"messages\"`},
}

func TestHandlerOutboundEntryMiddlewareChainMatchesBaseline(t *testing.T) {
	if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
		t.Skip("digests are being printed; TestHandlerOutboundChainMatchesBaseline records them")
	}
	var mu sync.Mutex
	posts := 0
	// Behind the depth guard: every POST carries a record of its raw_body
	// slice matching ValidBytes; probes may ask for it to be inverted.
	check := func(c *gin.Context) {
		record, ok := api.GetJSONBodyValidity(c)
		raw := api.GetRawBody(c)
		mu.Lock()
		posts++
		mu.Unlock()
		sameSlice := len(record.Body) == len(raw) && len(raw) > 0 && &record.Body[0] == &raw[0]
		if !ok || !sameSlice || record.Valid != jsondepth.ValidBytes(raw) {
			t.Errorf("POST %s: record present=%v valid=%v for the raw_body slice=%v, want a record of the raw_body slice with valid=%v",
				c.Request.URL.Path, ok, record.Valid, sameSlice, jsondepth.ValidBytes(raw))
			return
		}
		if c.GetHeader(chainPoisonValidityRecordHeader) != "" {
			record.Valid = !record.Valid
			c.Set("json_body_validity", record)
		}
	}
	post := func(t *testing.T, server *httptest.Server, path, body string, poison bool) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if poison {
			req.Header.Set(chainPoisonValidityRecordHeader, "1")
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(respBody)
	}
	probes := 0
	got, order := runHandlerOutboundChain(t, handlerOutboundChainRun{
		middleware: func(router *gin.Engine) {
			maxSize := int64(security.MaxRequestBodySize)
			router.Use(api.CORSMiddleware())
			router.Use(security.RequestSizeLimiter(maxSize))
			router.Use(security.RequestBodyDecompressor(maxSize))
			router.Use(api.BodyCacheMiddleware())
			router.Use(api.JSONDepthGuardMiddleware())
			router.Use(check)
		},
		// The seed decides: with the honest record the duplicate-field check
		// rejects the body before any upstream request; with the record
		// inverted the snapshot reports the body invalid, the check stands
		// aside, and the request goes upstream. Were the record not taken as
		// the seed, both would be rejected alike.
		afterCases: func(t *testing.T, server *httptest.Server, drain func() []chainCapture) {
			for _, probe := range chainEntryValidityProbes {
				status, body := post(t, server, probe.path, probe.body, false)
				if status != http.StatusBadRequest || !strings.Contains(body, probe.rejection) {
					t.Fatalf("%s %s: status %d: %.300s; want 400 %s", probe.path, probe.body, status, body, probe.rejection)
				}
				if upstream := drain(); len(upstream) != 0 {
					t.Fatalf("%s %s: rejected body reached upstream %d times", probe.path, probe.body, len(upstream))
				}
				status, body = post(t, server, probe.path, probe.body, true)
				if status != http.StatusOK {
					t.Fatalf("%s %s with the record inverted: status %d: %.300s; the handler did not take the entry record as its seed", probe.path, probe.body, status, body)
				}
				if upstream := drain(); len(upstream) != 1 {
					t.Fatalf("%s %s with the record inverted: %d upstream requests, want 1", probe.path, probe.body, len(upstream))
				}
				probes += 2
			}
		},
	})
	checkHandlerOutboundChainDigests(t, got, order)
	if probes == 0 {
		t.Fatal("no validity probes ran")
	}
	// Every step of every case run, plus the probes.
	stepsByCase := map[string]int{}
	for _, tc := range chainCases() {
		stepsByCase[tc.name] = len(tc.steps)
	}
	wantPosts := probes
	for _, key := range order {
		wantPosts += stepsByCase[key[strings.LastIndex(key, "/")+1:]]
	}
	if posts != wantPosts {
		t.Fatalf("checked %d POST records, want %d", posts, wantPosts)
	}
}
