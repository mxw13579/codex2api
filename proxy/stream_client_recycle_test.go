package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/iotest"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const streamRecycleProxy = "http://stream-recycle.invalid:8080"

func seedStreamRecyclePool(t *testing.T, account *auth.Account) string {
	t.Helper()
	key := clientPoolKey(account, streamRecycleProxy, codexTransportModeFromEnv())
	entry := &poolEntry{client: &http.Client{Transport: &http.Transport{}}}
	entry.touch()
	if _, loaded := clientPool.LoadOrStore(key, entry); loaded {
		t.Fatal("stream recycle test pool key already in use")
	}
	t.Cleanup(func() { clientPool.CompareAndDelete(key, entry) })
	return key
}

func TestStreamClientRecycleOnFailure(t *testing.T) {
	reset := errors.New("read tcp: connection reset by peer")
	for _, tc := range []struct {
		name        string
		readErr     error
		outcome     streamOutcome
		wantRecycle bool
	}{
		{name: "HTTP2 shutdown", readErr: errors.New("http2: client connection is shutting down"), wantRecycle: true},
		{name: "broken pipe", readErr: errors.New("write: broken pipe"), wantRecycle: true},
		{name: "WS read error", readErr: errors.New("websocket read error: connection reset by peer")},
		{name: "missing terminal"},
		{name: "unexpected EOF", readErr: io.ErrUnexpectedEOF},
		{name: "read timeout", readErr: errors.New("read tcp: i/o timeout")},
		{name: "downstream write failure", outcome: classifyStreamOutcome(nil, nil, reset, false)},
		// 终态分类优先于同时出现的底层读错误。
		{name: "first token timeout", readErr: reset, outcome: firstTokenTimeoutOutcome(time.Second)},
		{
			name:    "overloaded",
			readErr: reset,
			outcome: classifyResponseFailedOutcome([]byte(`{"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}`)),
		},
		{
			name:    "rate limited",
			outcome: classifyResponseFailedOutcome([]byte(`{"type":"error","status":429,"error":{"code":"rate_limit_exceeded"}}`)),
		},
		{
			name:    "server message mentions reset",
			outcome: classifyResponseFailedOutcome([]byte(`{"type":"response.failed","response":{"error":{"code":"server_error","message":"connection reset"}}}`)),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := &auth.Account{DBID: 910872}
			key := seedStreamRecyclePool(t, account)
			outcome := tc.outcome
			if outcome.logStatusCode == 0 {
				outcome = classifyStreamOutcome(nil, tc.readErr, nil, false)
			}
			recycleStreamClientOnFailure(account, streamRecycleProxy, false, outcome, tc.readErr)
			_, kept := clientPool.Load(key)
			if recycled := !kept; recycled != tc.wantRecycle {
				t.Fatalf("recycled = %t, want %t", recycled, tc.wantRecycle)
			}
		})
	}
}

func TestStreamClientRecycleResponsesWSUpstream(t *testing.T) {
	for _, tc := range []struct {
		name         string
		viaWebsocket bool
	}{
		{name: "WS upstream keeps HTTP pool", viaWebsocket: true},
		{name: "HTTP upstream recycles on reset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store := newRetryTestHandler(t)
			account := &auth.Account{DBID: 910873}
			store.AddAccount(account)
			account.ActiveRequests.Add(1)
			key := seedStreamRecyclePool(t, account)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(iotest.ErrReader(errors.New("read tcp: connection reset by peer"))),
			}
			err := h.streamResponsesWSUpstream(c.Request.Context(), c, nil, resp, account, streamRecycleProxy, "", auth.SessionAffinityGuard{},
				false, false, "test", "test", "test", "", "", "", "", nil, time.Now(), nil,
				false, false, tc.viaWebsocket, nil, 1, nil, &preflightRelay{}, database.ContinuousRetryPolicy{}, nil, nil)
			var closeErr *responsesWSCloseError
			if !errors.As(err, &closeErr) {
				t.Fatalf("expected stream failure, got %v", err)
			}
			if _, kept := clientPool.Load(key); kept != tc.viaWebsocket {
				t.Fatalf("HTTP client kept = %t, want %t", kept, tc.viaWebsocket)
			}
		})
	}
}
