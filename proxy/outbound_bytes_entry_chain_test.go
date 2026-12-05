package proxy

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

// The outbound baseline cases again, behind the entry middlewares in their
// production order. There the entry's validity record for raw_body seeds the
// handler's body snapshot, a path the direct-handler run never takes; the
// upstream requests must still match the baseline digests.

// useEntryMiddlewareChain installs the request-body middlewares as
// configureRequestBodyMiddleware (root package) does in production; that
// order is pinned by TestConfigureRequestBodyMiddlewareOrder.
func useEntryMiddlewareChain(router *gin.Engine) {
	maxSize := int64(security.MaxRequestBodySize)
	router.Use(api.CORSMiddleware())
	router.Use(security.RequestSizeLimiter(maxSize))
	router.Use(security.RequestBodyDecompressor(maxSize))
	router.Use(api.BodyCacheMiddleware())
	router.Use(api.JSONDepthGuardMiddleware())
}

// poisonValidityRecordHeader asks the test middleware to invert the entry's
// validity record before the handler runs. The handler only behaves
// differently if its body snapshot really took the record as its seed.
const poisonValidityRecordHeader = "X-Test-Poison-Validity-Record"

// entryValidityRecordChecker returns a middleware for behind the depth guard
// that checks every POST carries a record for its raw_body slice, matching
// ValidBytes, and inverts it on request; and the number of POSTs seen.
func entryValidityRecordChecker(t *testing.T) (gin.HandlerFunc, func() int) {
	var mu sync.Mutex
	posts := 0
	check := func(c *gin.Context) {
		record, ok := api.GetJSONBodyValidity(c)
		raw := api.GetRawBody(c)
		if c.Request.Method != http.MethodPost {
			if ok {
				t.Errorf("%s %s: validity record without a request body", c.Request.Method, c.Request.URL.Path)
			}
			return
		}
		mu.Lock()
		posts++
		mu.Unlock()
		if !ok || !sameRequestBodySlice(record.Body, raw) || record.Valid != jsondepth.ValidBytes(raw) {
			t.Errorf("POST %s: record present=%v valid=%v for the raw_body slice=%v, want a record of the raw_body slice with valid=%v",
				c.Request.URL.Path, ok, record.Valid, sameRequestBodySlice(record.Body, raw), jsondepth.ValidBytes(raw))
			return
		}
		if c.GetHeader(poisonValidityRecordHeader) != "" {
			record.Valid = !record.Valid
			c.Set("json_body_validity", record)
		}
	}
	return check, func() int {
		mu.Lock()
		defer mu.Unlock()
		return posts
	}
}

// entryValidityPoisonBodies are valid JSON that the Responses handler rejects
// because of a check that consults the body's validity (and the message it
// rejects with).
var entryValidityPoisonBodies = []struct{ body, rejection string }{
	{`{"model":"gpt-5.5","input":"hi","input":"hello","stream":true}`, `duplicate top-level field \"input\"`},
	{`{"model":"gpt-5.5","input":"hi","Input":"hello","stream":true}`, `top-level field \"input\" must use its canonical spelling`},
}

func postEntryValidityProbe(t *testing.T, server *httptest.Server, path, body string, poison bool) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if poison {
		req.Header.Set(poisonValidityRecordHeader, "1")
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(respBody)
}

func TestOutboundEntryMiddlewareChainMatchesBaseline(t *testing.T) {
	if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
		t.Skip("digests are being printed; TestOutboundRequestBytesMatchBaseline records them")
	}
	check, posts := entryValidityRecordChecker(t)
	probes := 0
	got, order := runOutboundRequestBaseline(t, outboundBaselineRun{
		middleware: func(router *gin.Engine) {
			useEntryMiddlewareChain(router)
			router.Use(check)
		},
		// The seed decides: with the honest record the duplicate-field checks
		// reject the body before any upstream request; with the record
		// inverted the snapshot reports the body invalid, the checks stand
		// aside, and the request goes upstream. Were the record not taken as
		// the seed, both would be rejected alike.
		afterCases: func(t *testing.T, server *httptest.Server, take func(*testing.T) outboundCapture) {
			for _, probe := range entryValidityPoisonBodies {
				status, body := postEntryValidityProbe(t, server, "/v1/responses", probe.body, false)
				if status != http.StatusBadRequest || !strings.Contains(body, probe.rejection) {
					t.Fatalf("%s: status %d: %.300s; want 400 %s", probe.body, status, body, probe.rejection)
				}
				status, body = postEntryValidityProbe(t, server, "/v1/responses", probe.body, true)
				if status != http.StatusOK {
					t.Fatalf("%s with the record inverted: status %d: %.300s; the handler did not take the entry record as its seed", probe.body, status, body)
				}
				take(t) // exactly one upstream request: the poisoned one
				probes += 2
			}
		},
	})
	checkOutboundBaselineDigests(t, got, order)
	if want := len(order)/2 + probes; posts() != want || probes == 0 {
		t.Fatalf("checked %d POST records, want %d (%d probes)", posts(), want, probes)
	}
}
