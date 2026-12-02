package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

// 经 handler 的出站路径：换号重试、WS 失败回退 HTTP、续想隐藏轮、与 429 改写组合。
// 每条都断言上游实际收到的头和体，且派生只发生一次。

type scopeAttempt struct {
	accountID string
	transport string
	header    string
	body      []byte
	ctxID     string
}

type scopeAttemptRecorder struct {
	mu   sync.Mutex
	meta []scopeAttempt
}

func (r *scopeAttemptRecorder) add(a scopeAttempt) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	a.body = append([]byte(nil), a.body...)
	r.meta = append(r.meta, a)
	return len(r.meta)
}

func (r *scopeAttemptRecorder) snapshot() []scopeAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]scopeAttempt(nil), r.meta...)
}

func newTurnScopeHandler(t *testing.T, forceWS bool, mode string) (*Handler, map[string]*auth.Account) {
	t.Helper()
	h, accounts := newRootTurnRerollHandler(t, forceWS, false, nil)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexTurnIDScopeMode = mode
		return s
	})
	byAccountID := map[string]*auth.Account{}
	for _, account := range accounts {
		account.CodexFingerprintMode = auth.CodexFingerprintModeSession
		byAccountID[account.AccountID] = account
	}
	return h, byAccountID
}

func accountsList(m map[string]*auth.Account) []*auth.Account {
	out := make([]*auth.Account, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	return out
}

func runTurnScopeResponses(t *testing.T, h *Handler) (*httptest.ResponseRecorder, *gin.Context) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(scopeTurnBody)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set(codexTurnMetadataHeader, scopeTurnMetadata)
	c.Request.Header.Set("Session-Id", "sess-scope")
	h.Responses(c)
	return recorder, c
}

func turnRateLimit429() *http.Response {
	return &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"rate_limit_error","code":"turn_rate_limit_exceeded","message":"Codex is at capacity, please try again later"}}`)),
	}
}

func scopeHTTPAttempt(r *http.Request) scopeAttempt {
	body, _ := io.ReadAll(r.Body)
	ctxID, _ := r.Context().Value(codexTurnIDHeaderOverrideKey{}).(string)
	return scopeAttempt{accountID: r.Header.Get("Chatgpt-Account-Id"), transport: "http", header: r.Header.Get(codexTurnMetadataHeader), body: body, ctxID: ctxID}
}

func TestTurnScopeRetryAcrossAccounts(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			h, accounts := newTurnScopeHandler(t, false, mode)
			recorder := &scopeAttemptRecorder{}
			mockRootTurnRerollHTTP(t, accountsList(accounts), func(r *http.Request) (*http.Response, error) {
				if n := recorder.add(scopeHTTPAttempt(r)); n <= 2 {
					return turnRateLimit429(), nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			})
			rec, c := runTurnScopeResponses(t, h)
			if rec.Code != http.StatusOK {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			attempts := recorder.snapshot()
			if len(attempts) != 3 {
				t.Fatalf("attempts = %d, want 3", len(attempts))
			}
			byAccount := map[string]string{}
			for i, attempt := range attempts {
				account := accounts[attempt.accountID]
				if account == nil {
					t.Fatalf("attempt %d: unknown account %q", i+1, attempt.accountID)
				}
				assertScopedOutbound(t, fmt.Sprintf("attempt %d", i+1), mode, account.ID(), attempt.header, attempt.body)
				turnID := gjson.GetBytes(attempt.body, "client_metadata.turn_id").String()
				if previous, seen := byAccount[attempt.accountID]; seen && previous != turnID {
					t.Fatalf("same account must derive the same turn_id on retry: %s vs %s", previous, turnID)
				}
				byAccount[attempt.accountID] = turnID
			}
			distinct := map[string]bool{}
			for _, turnID := range byAccount {
				distinct[turnID] = true
			}
			if len(byAccount) < 2 || len(distinct) != len(byAccount) {
				t.Fatalf("retries must reach different accounts with different turn_ids: %v", byAccount)
			}
			if c.Request.Header.Get(codexTurnMetadataHeader) != scopeTurnMetadata {
				t.Fatal("inbound header was modified")
			}
		})
	}
}

func TestTurnScopeWebsocketFallbackToHTTP(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			t.Cleanup(func() { globalWSSizeRouter = websocketSizeRouter{} })
			globalWSSizeRouter = websocketSizeRouter{}
			h, accounts := newTurnScopeHandler(t, true, mode)
			recorder := &scopeAttemptRecorder{}
			WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, _ string, _ string, _ string, _ *DeviceProfileConfig, headers http.Header, _ string) (*http.Response, error) {
				handshake := http.Header{}
				handshake.Set(codexTurnMetadataHeader, headers.Get(codexTurnMetadataHeader))
				ApplyCodexTurnIDHeaderOverride(ctx, handshake)
				ApplyCodexFingerprintHeaders(handshake, account, headers, "")
				recorder.add(scopeAttempt{accountID: account.AccountID, transport: "ws", header: handshake.Get(codexTurnMetadataHeader), body: requestBody})
				return nil, errors.New("websocket send error: websocket: close 1009 (message too big)")
			}
			mockRootTurnRerollHTTP(t, accountsList(accounts), func(r *http.Request) (*http.Response, error) {
				recorder.add(scopeHTTPAttempt(r))
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			})
			rec, _ := runTurnScopeResponses(t, h)
			if rec.Code != http.StatusOK {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			attempts := recorder.snapshot()
			if len(attempts) != 2 || attempts[0].transport != "ws" || attempts[1].transport != "http" {
				t.Fatalf("want one WS attempt then one HTTP fallback, got %d", len(attempts))
			}
			if attempts[0].accountID != attempts[1].accountID {
				t.Fatal("1009 fallback keeps the account lease")
			}
			account := accounts[attempts[0].accountID]
			for _, attempt := range attempts {
				assertScopedOutbound(t, attempt.transport, mode, account.ID(), attempt.header, attempt.body)
			}
		})
	}
}

func TestTurnScopeContinueThinkingHiddenRound(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			h, accounts := newTurnScopeHandler(t, false, mode)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.CodexContinueThinking = true
				s.CodexContinueMaxRounds = 4
				return s
			})
			sse := func(events ...string) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: sseBody(events...)}
			}
			recorder := &scopeAttemptRecorder{}
			mockRootTurnRerollHTTP(t, accountsList(accounts), func(r *http.Request) (*http.Response, error) {
				switch recorder.add(scopeHTTPAttempt(r)) {
				case 1:
					return sse(evCreated(), evReasoningAdded(1, 0), evReasoningDone(2, 0, "enc-a"),
						evMessageAdded(3, 1), evMessageDelta(4, 1, "junk"), evMessageDone(5, 1, "junk"),
						evCompleted(6, 100, 600, 516)), nil
				default:
					return sse(evCreated(), evReasoningAdded(1, 0), evReasoningDone(2, 0, "enc-b"),
						evMessageAdded(3, 1), evMessageDelta(4, 1, "answer"), evMessageDone(5, 1, "answer"),
						evCompleted(6, 120, 900, 400)), nil
				}
			})
			rec, _ := runTurnScopeResponses(t, h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "answer") {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			attempts := recorder.snapshot()
			if len(attempts) != 2 || !strings.Contains(string(attempts[1].body), "enc-a") {
				t.Fatalf("want main request then hidden round, got %d", len(attempts))
			}
			if attempts[0].accountID != attempts[1].accountID {
				t.Fatal("hidden round must stay on the same account")
			}
			account := accounts[attempts[0].accountID]
			for i, attempt := range attempts {
				assertScopedOutbound(t, fmt.Sprintf("round %d", i+1), mode, account.ID(), attempt.header, attempt.body)
			}
		})
	}
}

// 与 429 turn_id 改写组合：改写先作用在原值上，派生再作用在改写后的值上；三处载体
// 一致，且等于"改写值按本次账号派生一次"。turn_only 下所有 root_turn_id 仍是原值。
func TestTurnScopeWithTurnIDReroll(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			h, accounts := newTurnScopeHandler(t, false, mode)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.CodexTurnRateLimitRerollEnabled = true
				s.CodexTurnRateLimitRerollTarget = database.CodexTurnRateLimitRerollTargetTurnID
				return s
			})
			recorder := &scopeAttemptRecorder{}
			mockRootTurnRerollHTTP(t, accountsList(accounts), func(r *http.Request) (*http.Response, error) {
				if n := recorder.add(scopeHTTPAttempt(r)); n <= 2 {
					return turnRateLimit429(), nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(rootTurnRerollSuccessSSE()))}, nil
			})
			rec, _ := runTurnScopeResponses(t, h)
			if rec.Code != http.StatusOK {
				t.Fatalf("downstream status=%d body=%s", rec.Code, rec.Body.String())
			}
			attempts := recorder.snapshot()
			if len(attempts) != 3 {
				t.Fatalf("attempts = %d, want 3", len(attempts))
			}
			first := accounts[attempts[0].accountID]
			assertScopedOutbound(t, "attempt 1", mode, first.ID(), attempts[0].header, attempts[0].body)
			for i, attempt := range attempts[1:] {
				label := fmt.Sprintf("attempt %d", i+2)
				account := accounts[attempt.accountID]
				if attempt.ctxID == "" {
					t.Fatalf("%s: reroll override missing", label)
				}
				want := scopedCodexTurnID(account.ID(), attempt.ctxID)
				embedded := gjson.Parse(scopeEmbedded(attempt.body))
				for name, got := range map[string]string{
					"header":   gjson.Get(attempt.header, "turn_id").String(),
					"embedded": embedded.Get("turn_id").String(),
					"flat":     gjson.GetBytes(attempt.body, "client_metadata.turn_id").String(),
				} {
					if got != want {
						t.Fatalf("%s %s turn_id = %q, want rerolled value derived once %q", label, name, got, want)
					}
				}
				if mode == database.CodexTurnIDScopeModeTurnOnly {
					for name, got := range map[string]string{
						"header":   gjson.Get(attempt.header, "root_turn_id").String(),
						"embedded": embedded.Get("root_turn_id").String(),
						"flat":     gjson.GetBytes(attempt.body, "client_metadata.root_turn_id").String(),
					} {
						if got != scopeTurnID {
							t.Fatalf("%s %s root_turn_id = %q, want original", label, name, got)
						}
					}
				}
			}
		})
	}
}
