package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const rootTurnRerollTestBody = `{"model":"gpt-5.5","stream":true,"input":"hello","client_metadata":{"turn_id":"11111111-1111-4111-8111-111111111111","root_turn_id":"11111111-1111-4111-8111-111111111111","x-codex-turn-metadata":"{\"turn_id\":\"11111111-1111-4111-8111-111111111111\",\"root_turn_id\":\"11111111-1111-4111-8111-111111111111\"}"}}`

const rootTurnRerollOriginalID = "11111111-1111-4111-8111-111111111111"

func TestIsCodexTurnRateLimitExceeded(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		payload string
		want    bool
	}{
		{"http body", 429, `{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`, true},
		{"ws response.failed", 429, `{"type":"response.failed","response":{"status":"failed","status_code":429,"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded"}}}`, true},
		{"status_details", 429, `{"type":"response.failed","response":{"status_details":{"error":{"code":"turn_rate_limit_exceeded"}}}}`, true},
		{"case and space", 429, `{"error":{"code":" Turn_Rate_Limit_Exceeded "}}`, true},
		{"top-level code", 429, `{"code":"turn_rate_limit_exceeded","message":"Codex is at capacity"}`, true},
		{"detail code", 429, `{"detail":{"code":"turn_rate_limit_exceeded","message":"Codex is at capacity"}}`, true},
		{"detail string only", 429, `{"detail":"turn_rate_limit_exceeded"}`, false},
		{"other 429 code", 429, `{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`, false},
		{"message only", 429, `{"error":{"message":"turn_rate_limit_exceeded: Codex is at capacity"}}`, false},
		{"non-429 status", 503, `{"error":{"code":"turn_rate_limit_exceeded"}}`, false},
		{"empty", 429, ``, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isCodexTurnRateLimitExceeded(tc.status, []byte(tc.payload)); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestRerollClientMetadataRootTurnID(t *testing.T) {
	t.Run("rewrites only root_turn_id", func(t *testing.T) {
		body := []byte(rootTurnRerollTestBody)
		original := append([]byte(nil), body...)
		next, ok := rerollClientMetadataRootTurnID(body)
		if !ok {
			t.Fatal("expected rewrite")
		}
		if !bytes.Equal(body, original) {
			t.Fatal("input slice was mutated")
		}
		newID := gjson.GetBytes(next, "client_metadata.root_turn_id").String()
		parsed, err := uuid.Parse(newID)
		if err != nil || parsed.Version() != 4 || newID == rootTurnRerollOriginalID {
			t.Fatalf("root_turn_id = %q, want fresh UUIDv4", newID)
		}
		// Every other byte must stay identical: swapping the new value back
		// reproduces the original body exactly.
		restored := bytes.Replace(next, []byte(`"root_turn_id":"`+newID+`"`), []byte(`"root_turn_id":"`+rootTurnRerollOriginalID+`"`), 1)
		if !bytes.Equal(restored, original) {
			t.Fatalf("other bytes changed:\n got %s\nwant %s", restored, original)
		}
		if gjson.GetBytes(next, "client_metadata.turn_id").String() != rootTurnRerollOriginalID {
			t.Fatal("turn_id changed")
		}
		if !strings.Contains(gjson.GetBytes(next, "client_metadata.x-codex-turn-metadata").String(), rootTurnRerollOriginalID) {
			t.Fatal("embedded turn metadata changed")
		}
	})
	t.Run("fresh value each time", func(t *testing.T) {
		seen := map[string]bool{}
		body := []byte(rootTurnRerollTestBody)
		for i := 0; i < 8; i++ {
			next, ok := rerollClientMetadataRootTurnID(body)
			if !ok {
				t.Fatal("expected rewrite")
			}
			id := gjson.GetBytes(next, "client_metadata.root_turn_id").String()
			if seen[id] {
				t.Fatalf("value reused: %s", id)
			}
			seen[id] = true
			body = next
		}
	})
	for _, tc := range []struct{ name, body string }{
		{"no client_metadata", `{"model":"gpt-5.5","input":"hi"}`},
		{"field missing", `{"client_metadata":{"turn_id":"abc"}}`},
		{"client_metadata not object", `{"client_metadata":"root_turn_id"}`},
		{"client_metadata array", `{"client_metadata":[{"root_turn_id":"abc"}]}`},
		{"non-string", `{"client_metadata":{"root_turn_id":123}}`},
		{"null", `{"client_metadata":{"root_turn_id":null}}`},
		{"empty string", `{"client_metadata":{"root_turn_id":""}}`},
		{"blank string", `{"client_metadata":{"root_turn_id":"  "}}`},
		{"empty body", ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			next, ok := rerollClientMetadataRootTurnID(body)
			if ok || !bytes.Equal(next, body) {
				t.Fatalf("unexpected rewrite: ok=%v body=%s", ok, next)
			}
		})
	}
}

func TestMaybeRerollRootTurnIDForRetryRespectsSwitch(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	failure := []byte(`{"error":{"code":"turn_rate_limit_exceeded"}}`)
	body := []byte(rootTurnRerollTestBody)

	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexTurnRateLimitRerollEnabled = false; return s })
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if got := maybeRerollTurnRateLimitForRetry(c, body, 429, failure, 1, 2, "http"); !bytes.Equal(got, body) || (turnRateLimitRerollNote(c) == rootTurnIDRerollUsageNote) {
		t.Fatal("disabled switch must keep body unchanged")
	}

	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings { s.CodexTurnRateLimitRerollEnabled = true; return s })
	if got := maybeRerollTurnRateLimitForRetry(c, body, 429, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), 1, 2, "http"); !bytes.Equal(got, body) || (turnRateLimitRerollNote(c) == rootTurnIDRerollUsageNote) {
		t.Fatal("other 429 codes must not trigger a rewrite")
	}
	got := maybeRerollTurnRateLimitForRetry(c, body, 429, failure, 1, 2, "http")
	if bytes.Equal(got, body) || !(turnRateLimitRerollNote(c) == rootTurnIDRerollUsageNote) {
		t.Fatal("enabled switch must rewrite and mark the request")
	}
}

type rootTurnRerollRoundTripper func(*http.Request) (*http.Response, error)

func (f rootTurnRerollRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newRootTurnRerollHandler builds a synthetic two-account Codex pool. All
// credentials are fake; HTTP goes to an in-memory RoundTripper and WS to a
// stubbed WebsocketExecuteFunc. Mutates process globals: not parallel-safe.
func newRootTurnRerollHandler(t *testing.T, forceWS, enabled bool, db *database.DB) (*Handler, []*auth.Account) {
	t.Helper()
	previousExec := WebsocketExecuteFunc
	previousSettings := CurrentRuntimeSettings()
	previousResin := resinCfg.Load()
	previousResinEnabled := auth.ResinEgressEnabled()
	previousLog := log.Writer()
	previousGinMode := gin.Mode()
	t.Cleanup(func() {
		WebsocketExecuteFunc = previousExec
		ApplyRuntimeSettings(previousSettings)
		resinCfg.Store(previousResin)
		auth.SetResinEgressEnabled(previousResinEnabled)
		log.SetOutput(previousLog)
		gin.SetMode(previousGinMode)
	})
	gin.SetMode(gin.TestMode)
	log.SetOutput(io.Discard)
	settings := DefaultRuntimeSettings()
	settings.CodexForceWebsocket = forceWS
	settings.CodexRequestCompression = false
	settings.CodexWSSizeRouter = false
	settings.CodexWSSilentRetry = false
	settings.CodexTelemetryEnabled = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{}
	settings.CodexTurnRateLimitRerollEnabled = enabled
	ApplyRuntimeSettings(settings)
	SetResinConfig(&ResinConfig{BaseURL: "http://127.0.0.1:1", PlatformName: "root-turn-reroll-fixture"})

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, TestConcurrency: 1, TestModel: "gpt-5.5"})
	t.Cleanup(store.Stop)
	store.SetMaxRetries(3)
	store.SetMaxRateLimitRetries(3)
	store.SetRetryIntervalMS(0)
	accounts := []*auth.Account{
		{DBID: 950001, AccessToken: "synthetic-token-1", PlanType: "pro", AccountID: "synthetic-account-1"},
		{DBID: 950002, AccessToken: "synthetic-token-2", PlanType: "pro", AccountID: "synthetic-account-2"},
		{DBID: 950003, AccessToken: "synthetic-token-3", PlanType: "pro", AccountID: "synthetic-account-3"},
	}
	for _, account := range accounts {
		store.AddAccount(account)
	}
	return NewHandler(store, db, &config.Config{AllowAnonymousV1: true}, nil), accounts
}

func mockRootTurnRerollHTTP(t *testing.T, accounts []*auth.Account, execute rootTurnRerollRoundTripper) {
	t.Helper()
	for _, account := range accounts {
		key := fmt.Sprintf("resin|%d", account.ID())
		entry := &poolEntry{client: &http.Client{Transport: execute}}
		entry.touch()
		previous, loaded := clientPool.Swap(key, entry)
		t.Cleanup(func() {
			if loaded {
				clientPool.Store(key, previous)
			} else {
				clientPool.Delete(key)
			}
		})
	}
}

func rootTurnRerollSuccessSSE() string {
	return `data: {"type":"response.created","response":{"id":"resp_reroll"}}` + "\n\n" +
		`data: {"type":"response.output_item.added","item":{"type":"message"}}` + "\n\n" +
		`data: {"type":"response.output_text.delta","delta":"ok"}` + "\n\n" +
		`data: {"type":"response.output_text.done"}` + "\n\n" +
		`data: {"type":"response.completed","response":{"id":"resp_reroll","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}` + "\n\n"
}

type rootTurnRerollRecorder struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (r *rootTurnRerollRecorder) add(body []byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, append([]byte(nil), body...))
	return len(r.bodies)
}

func (r *rootTurnRerollRecorder) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.bodies...)
}

func runRootTurnRerollResponses(t *testing.T, h *Handler) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(rootTurnRerollTestBody))
	c.Request.Header.Set("Content-Type", "application/json")
	h.Responses(c)
	return recorder
}

// withoutPromptCacheKey drops the per-attempt prompt_cache_key the anonymous
// fixture derives independently of this feature, so the remaining bytes can be
// compared exactly across attempts.
func withoutPromptCacheKey(body []byte) []byte {
	out, _ := sjson.DeleteBytes(body, "prompt_cache_key")
	return out
}

// assertRootTurnRerollAttempts checks the bodies the upstream actually saw.
func assertRootTurnRerollAttempts(t *testing.T, raw [][]byte, enabled bool) {
	t.Helper()
	if len(raw) != 3 {
		t.Fatalf("upstream attempts = %d, want 3", len(raw))
	}
	bodies := make([][]byte, len(raw))
	for i, body := range raw {
		bodies[i] = withoutPromptCacheKey(body)
	}
	first := gjson.GetBytes(bodies[0], "client_metadata.root_turn_id").String()
	if first != rootTurnRerollOriginalID {
		t.Fatalf("first attempt root_turn_id = %q, want original (body=%s)", first, bodies[0])
	}
	seen := map[string]bool{first: true}
	for i, body := range bodies[1:] {
		got := gjson.GetBytes(body, "client_metadata.root_turn_id").String()
		if gjson.GetBytes(body, "client_metadata.turn_id").String() != rootTurnRerollOriginalID {
			t.Fatalf("attempt %d turn_id changed", i+2)
		}
		if !strings.Contains(gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata").String(), rootTurnRerollOriginalID) {
			t.Fatalf("attempt %d embedded turn metadata changed", i+2)
		}
		if !enabled {
			if got != rootTurnRerollOriginalID || !bytes.Equal(body, bodies[0]) {
				t.Fatalf("switch off: attempt %d body changed:\n got %s\nwant %s", i+2, body, bodies[0])
			}
			continue
		}
		if seen[got] {
			t.Fatalf("attempt %d reused root_turn_id %q", i+2, got)
		}
		if _, err := uuid.Parse(got); err != nil {
			t.Fatalf("attempt %d root_turn_id %q is not a UUID", i+2, got)
		}
		seen[got] = true
		restored := bytes.Replace(body, []byte(`"root_turn_id":"`+got+`"`), []byte(`"root_turn_id":"`+rootTurnRerollOriginalID+`"`), 1)
		if !bytes.Equal(restored, bodies[0]) {
			t.Fatalf("attempt %d changed more than root_turn_id:\n got %s\nwant %s", i+2, restored, bodies[0])
		}
	}
}

func TestResponsesHTTPTurnRateLimitRerollsRootTurnID(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "root-turn-reroll.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			h, accounts := newRootTurnRerollHandler(t, false, enabled, db)
			recorder := &rootTurnRerollRecorder{}
			mockRootTurnRerollHTTP(t, accounts, func(r *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(r.Body)
				if n := recorder.add(body); n <= 2 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`)),
					}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			})
			rec := runRootTurnRerollResponses(t, h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "response.completed") {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			assertRootTurnRerollAttempts(t, recorder.snapshot(), enabled)

			db.FlushUsageLogs()
			logs, err := db.ListRecentUsageLogs(context.Background(), 20)
			if err != nil {
				t.Fatal(err)
			}
			var success, marked, marked429 int
			for _, entry := range logs {
				if entry.TurnStateRewriteNote == rootTurnIDRerollUsageNote {
					marked++
					if entry.StatusCode == http.StatusOK {
						success++
					} else {
						marked429++
					}
				} else if entry.TurnStateRewriteNote != "" {
					t.Fatalf("unexpected note %q", entry.TurnStateRewriteNote)
				}
			}
			if len(logs) != 3 {
				t.Fatalf("usage rows = %d, want 3", len(logs))
			}
			if !enabled {
				if marked != 0 {
					t.Fatalf("switch off must not mark usage rows: marked=%d", marked)
				}
				return
			}
			// Attempt 1 carried the original ID (unmarked); attempts 2 (429) and 3 (200) carried new IDs.
			if marked != 2 || success != 1 || marked429 != 1 {
				t.Fatalf("marked=%d success=%d marked429=%d, want 2/1/1", marked, success, marked429)
			}
		})
	}
}

func TestResponsesWebsocketTurnRateLimitRerollsRootTurnID(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			h, accounts := newRootTurnRerollHandler(t, true, enabled, nil)
			mockRootTurnRerollHTTP(t, accounts, func(*http.Request) (*http.Response, error) {
				t.Error("unexpected HTTP upstream attempt")
				return nil, ErrBadRequest("unexpected HTTP attempt")
			})
			recorder := &rootTurnRerollRecorder{}
			WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, requestBody []byte, _ string, _ string, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
				if n := recorder.add(requestBody); n <= 2 {
					// Shape produced by wsrelay.buildErrorEvent for an upstream error frame.
					failed := `data: {"type":"response.failed","response":{"created_at":1,"status":"failed","status_code":429,"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}}` + "\n\n"
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(failed))}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			}
			rec := runRootTurnRerollResponses(t, h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "response.completed") {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			assertRootTurnRerollAttempts(t, recorder.snapshot(), enabled)
		})
	}
}
