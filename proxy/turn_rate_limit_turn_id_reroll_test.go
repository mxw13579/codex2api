package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

const (
	turnIDRerollOriginalTurnID = "22222222-2222-4222-8222-222222222222"
	turnIDRerollOriginalRootID = "11111111-1111-4111-8111-111111111111"
	turnIDRerollParentTurnID   = "33333333-3333-4333-8333-333333333333"
)

// turnIDRerollTestBody mirrors the sub2api-style shape: turn_id differs from
// root_turn_id, and the embedded turn metadata repeats both plus other fields.
const turnIDRerollTestBody = `{"model":"gpt-5.5","stream":true,"input":"hello","client_metadata":{"turn_id":"` + turnIDRerollOriginalTurnID + `","root_turn_id":"` + turnIDRerollOriginalRootID + `","x-codex-turn-metadata":"{\"turn_id\":\"` + turnIDRerollOriginalTurnID + `\",\"root_turn_id\":\"` + turnIDRerollOriginalRootID + `\",\"parent_turn_id\":\"` + turnIDRerollParentTurnID + `\",\"turn_started_at_unix_ms\":1764000000000,\"request_kind\":\"turn\"}"}}`

const turnIDRerollTestHeader = `{"session_id":"sess-a","turn_id":"` + turnIDRerollOriginalTurnID + `","root_turn_id":"` + turnIDRerollOriginalRootID + `","parent_turn_id":"` + turnIDRerollParentTurnID + `","turn_started_at_unix_ms":1764000000000}`

// restoreTurnID swaps every occurrence of newID back to the original turn_id so
// the rest of the bytes can be compared exactly.
func restoreTurnID(data []byte, newID string) []byte {
	return bytes.ReplaceAll(data, []byte(newID), []byte(turnIDRerollOriginalTurnID))
}

func assertFreshUUIDv4(t *testing.T, label, value string) {
	t.Helper()
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.Version() != 4 || value == turnIDRerollOriginalTurnID || value == turnIDRerollOriginalRootID {
		t.Fatalf("%s = %q, want fresh UUIDv4", label, value)
	}
}

func TestRerollClientMetadataTurnID(t *testing.T) {
	t.Run("rewrites both body carriers with the same value", func(t *testing.T) {
		body := []byte(turnIDRerollTestBody)
		original := append([]byte(nil), body...)
		newID := uuid.NewString()
		next, ok := rerollClientMetadataTurnID(body, newID)
		if !ok {
			t.Fatal("expected rewrite")
		}
		if !bytes.Equal(body, original) {
			t.Fatal("input slice was mutated")
		}
		if got := gjson.GetBytes(next, "client_metadata.turn_id").String(); got != newID {
			t.Fatalf("client_metadata.turn_id = %q, want %q", got, newID)
		}
		embedded := gjson.GetBytes(next, "client_metadata.x-codex-turn-metadata").String()
		if got := gjson.Get(embedded, "turn_id").String(); got != newID {
			t.Fatalf("embedded turn_id = %q, want %q", got, newID)
		}
		if gjson.GetBytes(next, "client_metadata.root_turn_id").String() != turnIDRerollOriginalRootID ||
			gjson.Get(embedded, "root_turn_id").String() != turnIDRerollOriginalRootID ||
			gjson.Get(embedded, "parent_turn_id").String() != turnIDRerollParentTurnID {
			t.Fatalf("root/parent turn ids changed: %s", next)
		}
		if bytes.Count(next, []byte(newID)) != 2 {
			t.Fatalf("new id should appear exactly twice: %s", next)
		}
		if restored := restoreTurnID(next, newID); !bytes.Equal(restored, original) {
			t.Fatalf("other bytes changed:\n got %s\nwant %s", restored, original)
		}
	})
	t.Run("fresh value each retry", func(t *testing.T) {
		body := []byte(turnIDRerollTestBody)
		seen := map[string]bool{turnIDRerollOriginalTurnID: true}
		for i := 0; i < 4; i++ {
			newID := uuid.NewString()
			next, ok := rerollClientMetadataTurnID(body, newID)
			if !ok {
				t.Fatal("expected rewrite")
			}
			got := gjson.GetBytes(next, "client_metadata.turn_id").String()
			if seen[got] {
				t.Fatalf("value reused: %s", got)
			}
			seen[got] = true
			body = next
		}
	})
	t.Run("only top-level turn_id present", func(t *testing.T) {
		body := []byte(`{"client_metadata":{"turn_id":"abc","root_turn_id":"root"}}`)
		next, ok := rerollClientMetadataTurnID(body, "N")
		if !ok || string(next) != `{"client_metadata":{"turn_id":"N","root_turn_id":"root"}}` {
			t.Fatalf("got ok=%v body=%s", ok, next)
		}
	})
	t.Run("only embedded turn_id present", func(t *testing.T) {
		body := []byte(`{"client_metadata":{"root_turn_id":"root","x-codex-turn-metadata":"{\"turn_id\":\"abc\",\"root_turn_id\":\"root\"}"}}`)
		next, ok := rerollClientMetadataTurnID(body, "N")
		if !ok || string(next) != `{"client_metadata":{"root_turn_id":"root","x-codex-turn-metadata":"{\"turn_id\":\"N\",\"root_turn_id\":\"root\"}"}}` {
			t.Fatalf("got ok=%v body=%s", ok, next)
		}
	})
	t.Run("invalid embedded JSON is left alone while turn_id is rewritten", func(t *testing.T) {
		body := []byte(`{"client_metadata":{"turn_id":"abc","x-codex-turn-metadata":"{not json \"turn_id\":\"abc\""}}`)
		next, ok := rerollClientMetadataTurnID(body, "N")
		if !ok || string(next) != `{"client_metadata":{"turn_id":"N","x-codex-turn-metadata":"{not json \"turn_id\":\"abc\""}}` {
			t.Fatalf("got ok=%v body=%s", ok, next)
		}
	})
	for _, tc := range []struct{ name, body string }{
		{"empty body", ``},
		{"no client_metadata", `{"model":"gpt-5.5","input":"hi"}`},
		{"client_metadata not object", `{"client_metadata":"turn_id"}`},
		{"client_metadata array", `{"client_metadata":[{"turn_id":"abc"}]}`},
		{"only root_turn_id", `{"client_metadata":{"root_turn_id":"abc"}}`},
		{"non-string turn_id", `{"client_metadata":{"turn_id":123}}`},
		{"null turn_id", `{"client_metadata":{"turn_id":null}}`},
		{"blank turn_id", `{"client_metadata":{"turn_id":"  "}}`},
		{"embedded non-string", `{"client_metadata":{"x-codex-turn-metadata":{"turn_id":"abc"}}}`},
		{"embedded invalid JSON", `{"client_metadata":{"x-codex-turn-metadata":"{\"turn_id\":"}}`},
		{"embedded array", `{"client_metadata":{"x-codex-turn-metadata":"[{\"turn_id\":\"abc\"}]"}}`},
		{"embedded without turn_id", `{"client_metadata":{"x-codex-turn-metadata":"{\"root_turn_id\":\"abc\"}"}}`},
		{"embedded non-string turn_id", `{"client_metadata":{"x-codex-turn-metadata":"{\"turn_id\":7}"}}`},
		{"embedded blank turn_id", `{"client_metadata":{"x-codex-turn-metadata":"{\"turn_id\":\"\"}"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			next, ok := rerollClientMetadataTurnID(body, "N")
			if ok || !bytes.Equal(next, body) {
				t.Fatalf("unexpected rewrite: ok=%v body=%s", ok, next)
			}
		})
	}
}

func TestApplyCodexTurnIDHeaderOverride(t *testing.T) {
	newID := uuid.NewString()
	ctx := context.WithValue(context.Background(), codexTurnIDHeaderOverrideKey{}, newID)

	headers := http.Header{}
	headers.Set(codexTurnMetadataHeader, turnIDRerollTestHeader)
	ApplyCodexTurnIDHeaderOverride(ctx, headers)
	got := headers.Get(codexTurnMetadataHeader)
	if gjson.Get(got, "turn_id").String() != newID || gjson.Get(got, "root_turn_id").String() != turnIDRerollOriginalRootID ||
		gjson.Get(got, "parent_turn_id").String() != turnIDRerollParentTurnID {
		t.Fatalf("header = %s", got)
	}
	if string(restoreTurnID([]byte(got), newID)) != turnIDRerollTestHeader {
		t.Fatalf("other header bytes changed: %s", got)
	}

	// No override in context: no-op.
	untouched := http.Header{}
	untouched.Set(codexTurnMetadataHeader, turnIDRerollTestHeader)
	ApplyCodexTurnIDHeaderOverride(context.Background(), untouched)
	if untouched.Get(codexTurnMetadataHeader) != turnIDRerollTestHeader {
		t.Fatal("header changed without override")
	}
	for _, raw := range []string{"", "not json", `["turn_id"]`, `{"root_turn_id":"abc"}`, `{"turn_id":1}`, `{"turn_id":""}`} {
		h := http.Header{}
		if raw != "" {
			h.Set(codexTurnMetadataHeader, raw)
		}
		ApplyCodexTurnIDHeaderOverride(ctx, h)
		if h.Get(codexTurnMetadataHeader) != raw {
			t.Fatalf("header %q changed to %q", raw, h.Get(codexTurnMetadataHeader))
		}
		if raw == "" && len(h) != 0 {
			t.Fatal("header must not be added when absent")
		}
	}
}

func TestMaybeRerollTurnRateLimitForRetryTargets(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	failure := []byte(`{"error":{"code":"turn_rate_limit_exceeded"}}`)
	body := []byte(turnIDRerollTestBody)
	set := func(enabled bool, target string) {
		UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
			s.CodexTurnRateLimitRerollEnabled = enabled
			s.CodexTurnRateLimitRerollTarget = target
			return s
		})
	}

	t.Run("switch off ignores target", func(t *testing.T) {
		set(false, database.CodexTurnRateLimitRerollTargetTurnID)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		if got := maybeRerollTurnRateLimitForRetry(c, body, 429, failure, 1, 2, "http"); !bytes.Equal(got, body) || turnRateLimitRerollNote(c) != "" {
			t.Fatal("disabled switch must keep body unchanged")
		}
		if _, exists := c.Get(contextTurnRateLimitTurnIDOverride); exists {
			t.Fatal("disabled switch must not store a header override")
		}
	})
	t.Run("turn_id target", func(t *testing.T) {
		set(true, database.CodexTurnRateLimitRerollTargetTurnID)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		if got := maybeRerollTurnRateLimitForRetry(c, body, 429, []byte(`{"error":{"code":"rate_limit_exceeded"}}`), 1, 2, "http"); !bytes.Equal(got, body) {
			t.Fatal("other 429 codes must not trigger a rewrite")
		}
		got := maybeRerollTurnRateLimitForRetry(c, body, 429, failure, 1, 2, "http")
		newID := gjson.GetBytes(got, "client_metadata.turn_id").String()
		assertFreshUUIDv4(t, "turn_id", newID)
		if gjson.GetBytes(got, "client_metadata.root_turn_id").String() != turnIDRerollOriginalRootID {
			t.Fatal("root_turn_id must stay unchanged")
		}
		if turnRateLimitRerollNote(c) != turnIDRerollUsageNote {
			t.Fatalf("note = %q", turnRateLimitRerollNote(c))
		}
		override, _ := c.Get(contextTurnRateLimitTurnIDOverride)
		if override != newID {
			t.Fatalf("override = %v, want %s", override, newID)
		}
		ctx := withCodexTurnIDHeaderOverride(context.Background(), c)
		if ctx.Value(codexTurnIDHeaderOverrideKey{}) != newID {
			t.Fatal("override not carried into upstream context")
		}
	})
	t.Run("turn_id target without carriers is not a rewrite", func(t *testing.T) {
		set(true, database.CodexTurnRateLimitRerollTargetTurnID)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		only := []byte(`{"client_metadata":{"root_turn_id":"abc"}}`)
		if got := maybeRerollTurnRateLimitForRetry(c, only, 429, failure, 1, 2, "http"); !bytes.Equal(got, only) || turnRateLimitRerollNote(c) != "" {
			t.Fatal("no turn_id carrier must not rewrite or mark")
		}
		if _, exists := c.Get(contextTurnRateLimitTurnIDOverride); exists {
			t.Fatal("no header override expected")
		}
		if ctx := context.Background(); withCodexTurnIDHeaderOverride(ctx, c) != ctx {
			t.Fatal("context must be unchanged without override")
		}
	})
	for _, target := range []string{"", "unknown", database.CodexTurnRateLimitRerollTargetRootTurnID} {
		t.Run("root target "+target, func(t *testing.T) {
			set(true, target)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			got := maybeRerollTurnRateLimitForRetry(c, body, 429, failure, 1, 2, "websocket")
			if gjson.GetBytes(got, "client_metadata.turn_id").String() != turnIDRerollOriginalTurnID {
				t.Fatal("root target must keep turn_id")
			}
			assertFreshUUIDv4(t, "root_turn_id", gjson.GetBytes(got, "client_metadata.root_turn_id").String())
			if turnRateLimitRerollNote(c) != rootTurnIDRerollUsageNote {
				t.Fatalf("note = %q", turnRateLimitRerollNote(c))
			}
			if _, exists := c.Get(contextTurnRateLimitTurnIDOverride); exists {
				t.Fatal("root target must not store a header override")
			}
		})
	}
}

type turnIDRerollAttempt struct {
	body   []byte
	header string
	ctxID  string
}

type turnIDRerollRecorder struct {
	mu       sync.Mutex
	attempts []turnIDRerollAttempt
}

func (r *turnIDRerollRecorder) add(attempt turnIDRerollAttempt) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	attempt.body = append([]byte(nil), attempt.body...)
	r.attempts = append(r.attempts, attempt)
	return len(r.attempts)
}

func (r *turnIDRerollRecorder) snapshot() []turnIDRerollAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]turnIDRerollAttempt(nil), r.attempts...)
}

func newTurnIDRerollHandler(t *testing.T, forceWS, enabled bool, db *database.DB) (*Handler, []*auth.Account) {
	t.Helper()
	h, accounts := newRootTurnRerollHandler(t, forceWS, enabled, db)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexTurnRateLimitRerollTarget = database.CodexTurnRateLimitRerollTargetTurnID
		return s
	})
	return h, accounts
}

func runTurnIDRerollResponses(t *testing.T, h *Handler) (*httptest.ResponseRecorder, *gin.Context) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(turnIDRerollTestBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set(codexTurnMetadataHeader, turnIDRerollTestHeader)
	h.Responses(c)
	return recorder, c
}

// assertTurnIDRerollAttempts checks what the upstream actually received on each
// attempt: with the switch on, attempts 2+ carry one fresh turn_id in all three
// carriers, distinct per retry, with every root_turn_id and other byte intact.
// strictHeaderBytes compares the rest of the header byte-for-byte; leave it off
// when fingerprint convergence rewrites per-account identity fields.
func assertTurnIDRerollAttempts(t *testing.T, attempts []turnIDRerollAttempt, enabled, checkHeader, strictHeaderBytes bool) {
	t.Helper()
	if len(attempts) != 3 {
		t.Fatalf("upstream attempts = %d, want 3", len(attempts))
	}
	firstBody := withoutPromptCacheKey(attempts[0].body)
	if gjson.GetBytes(firstBody, "client_metadata.turn_id").String() != turnIDRerollOriginalTurnID {
		t.Fatalf("first attempt turn_id changed: %s", firstBody)
	}
	if checkHeader && gjson.Get(attempts[0].header, "turn_id").String() != turnIDRerollOriginalTurnID {
		t.Fatalf("first attempt header changed: %s", attempts[0].header)
	}
	if attempts[0].ctxID != "" {
		t.Fatal("first attempt must not carry an override")
	}
	seen := map[string]bool{turnIDRerollOriginalTurnID: true}
	for i, attempt := range attempts[1:] {
		label := fmt.Sprintf("attempt %d", i+2)
		body := withoutPromptCacheKey(attempt.body)
		bodyID := gjson.GetBytes(body, "client_metadata.turn_id").String()
		embedded := gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata").String()
		if gjson.GetBytes(body, "client_metadata.root_turn_id").String() != turnIDRerollOriginalRootID ||
			gjson.Get(embedded, "root_turn_id").String() != turnIDRerollOriginalRootID {
			t.Fatalf("%s body root_turn_id changed: %s", label, body)
		}
		if checkHeader && gjson.Get(attempt.header, "root_turn_id").String() != turnIDRerollOriginalRootID {
			t.Fatalf("%s header root_turn_id changed: %s", label, attempt.header)
		}
		if !enabled {
			if !bytes.Equal(body, firstBody) || attempt.ctxID != "" {
				t.Fatalf("switch off: %s body changed:\n got %s\nwant %s", label, body, firstBody)
			}
			if checkHeader && attempt.header != attempts[0].header {
				t.Fatalf("switch off: %s header changed: %s", label, attempt.header)
			}
			continue
		}
		assertFreshUUIDv4(t, label+" turn_id", bodyID)
		if seen[bodyID] {
			t.Fatalf("%s reused turn_id %s", label, bodyID)
		}
		seen[bodyID] = true
		if gjson.Get(embedded, "turn_id").String() != bodyID || attempt.ctxID != bodyID {
			t.Fatalf("%s carriers disagree: body=%s embedded=%s ctx=%s", label, bodyID, embedded, attempt.ctxID)
		}
		if checkHeader && gjson.Get(attempt.header, "turn_id").String() != bodyID {
			t.Fatalf("%s header turn_id = %s, want %s", label, attempt.header, bodyID)
		}
		if restored := restoreTurnID(body, bodyID); !bytes.Equal(restored, firstBody) {
			t.Fatalf("%s changed more than turn_id:\n got %s\nwant %s", label, restored, firstBody)
		}
		if checkHeader && strictHeaderBytes && string(restoreTurnID([]byte(attempt.header), bodyID)) != attempts[0].header {
			t.Fatalf("%s header changed more than turn_id: %s", label, attempt.header)
		}
	}
}

func TestResponsesHTTPTurnRateLimitRerollsTurnID(t *testing.T) {
	for _, tc := range []struct {
		enabled         bool
		fingerprintMode string
	}{{false, ""}, {true, ""}, {true, auth.CodexFingerprintModeSession}} {
		enabled := tc.enabled
		t.Run(fmt.Sprintf("enabled=%v/fingerprint=%q", enabled, tc.fingerprintMode), func(t *testing.T) {
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "turn-id-reroll.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			h, accounts := newTurnIDRerollHandler(t, false, enabled, db)
			// With convergence on, the identity fields in the header are rewritten
			// after the override; turn_id must survive and stay aligned with the body.
			for _, account := range accounts {
				account.CodexFingerprintMode = tc.fingerprintMode
			}
			recorder := &turnIDRerollRecorder{}
			mockRootTurnRerollHTTP(t, accounts, func(r *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(r.Body)
				ctxID, _ := r.Context().Value(codexTurnIDHeaderOverrideKey{}).(string)
				if n := recorder.add(turnIDRerollAttempt{body: body, header: r.Header.Get(codexTurnMetadataHeader), ctxID: ctxID}); n <= 2 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`)),
					}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			})
			rec, c := runTurnIDRerollResponses(t, h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "response.completed") {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			assertTurnIDRerollAttempts(t, recorder.snapshot(), enabled, true, tc.fingerprintMode == "")
			if tc.fingerprintMode != "" {
				for i, attempt := range recorder.snapshot() {
					if gjson.Get(attempt.header, "session_id").String() == "sess-a" {
						t.Fatalf("attempt %d: convergence did not run on the overridden header: %s", i+1, attempt.header)
					}
				}
			}
			if c.Request.Header.Get(codexTurnMetadataHeader) != turnIDRerollTestHeader {
				t.Fatalf("inbound header was modified: %s", c.Request.Header.Get(codexTurnMetadataHeader))
			}

			db.FlushUsageLogs()
			logs, err := db.ListRecentUsageLogs(context.Background(), 20)
			if err != nil {
				t.Fatal(err)
			}
			if len(logs) != 3 {
				t.Fatalf("usage rows = %d, want 3", len(logs))
			}
			marked := 0
			for _, entry := range logs {
				switch entry.TurnStateRewriteNote {
				case turnIDRerollUsageNote:
					marked++
				case "":
				default:
					t.Fatalf("unexpected note %q", entry.TurnStateRewriteNote)
				}
			}
			want := 0
			if enabled {
				want = 2
			}
			if marked != want {
				t.Fatalf("marked rows = %d, want %d", marked, want)
			}
		})
	}
}

// The handler-side WS test stubs WebsocketExecuteFunc, so it asserts the frame
// body and the override carried in the attempt context. The wsrelay package
// tests that the real handshake builder applies that override on a new dial.
func TestResponsesWebsocketTurnRateLimitRerollsTurnID(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			h, accounts := newTurnIDRerollHandler(t, true, enabled, nil)
			mockRootTurnRerollHTTP(t, accounts, func(*http.Request) (*http.Response, error) {
				t.Error("unexpected HTTP upstream attempt")
				return nil, ErrBadRequest("unexpected HTTP attempt")
			})
			recorder := &turnIDRerollRecorder{}
			WebsocketExecuteFunc = func(ctx context.Context, _ *auth.Account, requestBody []byte, _ string, _ string, _ string, _ *DeviceProfileConfig, headers http.Header, _ string) (*http.Response, error) {
				// headers is the downstream view handed to wsrelay: it must still
				// carry the client's original turn metadata.
				if headers.Get(codexTurnMetadataHeader) != turnIDRerollTestHeader {
					t.Errorf("downstream headers handed to wsrelay changed: %s", headers.Get(codexTurnMetadataHeader))
				}
				handshake := http.Header{}
				handshake.Set(codexTurnMetadataHeader, headers.Get(codexTurnMetadataHeader))
				ApplyCodexTurnIDHeaderOverride(ctx, handshake)
				ctxID, _ := ctx.Value(codexTurnIDHeaderOverrideKey{}).(string)
				if n := recorder.add(turnIDRerollAttempt{body: requestBody, header: handshake.Get(codexTurnMetadataHeader), ctxID: ctxID}); n <= 2 {
					failed := `data: {"type":"response.failed","response":{"created_at":1,"status":"failed","status_code":429,"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}}` + "\n\n"
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(failed))}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			}
			rec, c := runTurnIDRerollResponses(t, h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "response.completed") {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			assertTurnIDRerollAttempts(t, recorder.snapshot(), enabled, true, true)
			if c.Request.Header.Get(codexTurnMetadataHeader) != turnIDRerollTestHeader {
				t.Fatal("inbound header was modified")
			}
		})
	}
}

func TestApplyRuntimeSettingsNormalizesTurnRateLimitRerollTarget(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	if DefaultRuntimeSettings().CodexTurnRateLimitRerollTarget != database.CodexTurnRateLimitRerollTargetRootTurnID {
		t.Fatal("default target must be root_turn_id")
	}
	for input, want := range map[string]string{
		"":        database.CodexTurnRateLimitRerollTargetRootTurnID,
		"bogus":   database.CodexTurnRateLimitRerollTargetRootTurnID,
		"turn_id": database.CodexTurnRateLimitRerollTargetTurnID,
	} {
		got := ApplyRuntimeSettingsFromSystem(&database.SystemSettings{CodexTurnRateLimitRerollEnabled: true, CodexTurnRateLimitRerollTarget: input})
		if got.CodexTurnRateLimitRerollTarget != want || !got.CodexTurnRateLimitRerollEnabled {
			t.Fatalf("target %q -> %q, want %q", input, got.CodexTurnRateLimitRerollTarget, want)
		}
	}
}

// A continue-thinking hidden round reuses the attempt's (already rerolled) body
// on a fresh upstream context. That context must carry the header override too,
// otherwise the hidden round's body has the new turn_id while the outbound
// X-Codex-Turn-Metadata header falls back to the client's original value.
func TestResponsesHTTPTurnIDRerollHiddenRoundKeepsHeaderAligned(t *testing.T) {
	h, accounts := newTurnIDRerollHandler(t, false, true, nil)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexContinueThinking = true
		s.CodexContinueMaxRounds = 4
		return s
	})
	sse := func(events ...string) *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: sseBody(events...)}
	}
	recorder := &turnIDRerollRecorder{}
	mockRootTurnRerollHTTP(t, accounts, func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		ctxID, _ := r.Context().Value(codexTurnIDHeaderOverrideKey{}).(string)
		switch recorder.add(turnIDRerollAttempt{body: body, header: r.Header.Get(codexTurnMetadataHeader), ctxID: ctxID}) {
		case 1:
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`)),
			}, nil
		case 2:
			// 516 reasoning tokens = truncation fingerprint: the fold opens a hidden round.
			return sse(evCreated(), evReasoningAdded(1, 0), evReasoningDone(2, 0, "enc-a"),
				evMessageAdded(3, 1), evMessageDelta(4, 1, "junk"), evMessageDone(5, 1, "junk"),
				evCompleted(6, 100, 600, 516)), nil
		default:
			return sse(evCreated(), evReasoningAdded(1, 0), evReasoningDone(2, 0, "enc-b"),
				evMessageAdded(3, 1), evMessageDelta(4, 1, "answer"), evMessageDone(5, 1, "answer"),
				evCompleted(6, 120, 900, 400)), nil
		}
	})
	rec, c := runTurnIDRerollResponses(t, h)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "answer") {
		t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
	}
	attempts := recorder.snapshot()
	if len(attempts) != 3 {
		t.Fatalf("upstream requests = %d, want 3 (429, retry, hidden round)", len(attempts))
	}
	retryID := gjson.GetBytes(attempts[1].body, "client_metadata.turn_id").String()
	assertFreshUUIDv4(t, "retry turn_id", retryID)
	hidden := attempts[2]
	if !strings.Contains(string(hidden.body), "enc-a") {
		t.Fatalf("third request is not the hidden round: %s", hidden.body)
	}
	bodyID := gjson.GetBytes(hidden.body, "client_metadata.turn_id").String()
	embeddedID := gjson.Get(gjson.GetBytes(hidden.body, "client_metadata.x-codex-turn-metadata").String(), "turn_id").String()
	headerID := gjson.Get(hidden.header, "turn_id").String()
	if bodyID != retryID || embeddedID != retryID || headerID != retryID || hidden.ctxID != retryID {
		t.Fatalf("hidden round carriers disagree: body=%s embedded=%s header=%s ctx=%s want=%s", bodyID, embeddedID, headerID, hidden.ctxID, retryID)
	}
	if gjson.Get(hidden.header, "root_turn_id").String() != turnIDRerollOriginalRootID ||
		gjson.GetBytes(hidden.body, "client_metadata.root_turn_id").String() != turnIDRerollOriginalRootID {
		t.Fatalf("hidden round root_turn_id changed: header=%s", hidden.header)
	}
	if c.Request.Header.Get(codexTurnMetadataHeader) != turnIDRerollTestHeader {
		t.Fatal("inbound header was modified")
	}
}

func TestRerolledTurnIDBodyFieldsListsOnlyChangedBodyCarriers(t *testing.T) {
	const newID = "44444444-4444-4444-8444-444444444444"
	embedded := `"x-codex-turn-metadata":"{\"turn_id\":\"` + turnIDRerollOriginalTurnID + `\"}"`
	for _, tc := range []struct {
		name, body, want string
	}{
		{"both", turnIDRerollTestBody, "client_metadata.turn_id / client_metadata.x-codex-turn-metadata.turn_id"},
		{"turn_id only", `{"client_metadata":{"turn_id":"` + turnIDRerollOriginalTurnID + `"}}`, "client_metadata.turn_id"},
		{"embedded only", `{"client_metadata":{` + embedded + `}}`, "client_metadata.x-codex-turn-metadata.turn_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rewritten, ok := rerollClientMetadataTurnID([]byte(tc.body), newID)
			if !ok {
				t.Fatal("expected a rewrite")
			}
			got := rerolledTurnIDBodyFields([]byte(tc.body), rewritten)
			if got != tc.want {
				t.Fatalf("fields = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "X-Codex-Turn-Metadata") || strings.Contains(got, newID) || strings.Contains(got, turnIDRerollOriginalTurnID) {
				t.Fatalf("fields must list body paths only, without IDs: %q", got)
			}
		})
	}
}
