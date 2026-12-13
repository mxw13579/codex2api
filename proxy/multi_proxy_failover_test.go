package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

const failoverResponsesBody = `{"model":"gpt-5.5","input":"synthetic","stream":true}`

type multiProxyFailoverFixture struct {
	handler   *Handler
	store     *auth.Store
	high, low *auth.Account
	a, b      string
	session   string
	key       string
}

func newMultiProxyFailoverFixture(t *testing.T, retries int) *multiProxyFailoverFixture {
	t.Helper()
	unexpected := func(w http.ResponseWriter, _ *http.Request, _ int) {
		t.Error("unexpected HTTP fallback")
		w.WriteHeader(http.StatusBadRequest)
	}
	a := spAcceptanceNewHarness(t, 0, nil, unexpected)
	b := spAcceptanceNewHarness(t, 0, nil, unexpected)
	store, high := newMultiProxyResponsesStore(t, a, b)
	store.SetSchedulerEngine("legacy")
	store.SetSessionAffinitySpread(true)
	store.SetLazyMode(true)
	high.SetSchedulerPriority(100)
	low := &auth.Account{DBID: 940021, AccessToken: "synthetic", PlanType: "pro", ProxyURL: a.proxyURL, SchedulerPriority: 90}
	store.AddAccount(low)
	seedMultiProxyTransports(t, low, a, b)
	store.SetTransportRetryPolicy("rotate")
	store.SetMaxRetries(retries)
	store.SetRetryIntervalMS(0)
	settings := CurrentRuntimeSettings()
	settings.CodexSafePreflightRetry = false
	settings.CodexForceWebsocket = true
	ApplyRuntimeSettings(settings)

	headers := make(http.Header)
	headers.Set(downstreamAffinityHeader, a.affinitySignal)
	identity := resolveRequestSessionIdentity(headers, []byte(failoverResponsesBody))
	return &multiProxyFailoverFixture{
		handler: NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil),
		store:   store, high: high, low: low, a: a.proxyURL, b: b.proxyURL,
		session: a.affinitySignal, key: sessionAffinityKey(identity.affinityID, 0),
	}
}

func (f *multiProxyFailoverFixture) holdB(t *testing.T) *auth.MultiProxyLease {
	t.Helper()
	lease := f.high.AcquireMultiProxy(t.Context(), "busy", f.b, 0, true, nil)
	if lease == nil {
		t.Fatal("could not occupy B")
	}
	t.Cleanup(lease.Release)
	return lease
}

// Between the created and completed frames the handler has received a 200,
// but it must not have published the alternative route yet.
type failoverBeforeTerminal func()

func (check failoverBeforeTerminal) Read([]byte) (int, error) {
	check()
	return 0, io.EOF
}

// Fail the first N WS executions before sending anything. Observe both the
// account and the actual URL: the low-priority account also uses A's address.
func (f *multiProxyFailoverFixture) request(t *testing.T, ctx context.Context, session, want string, failures ...error) {
	t.Helper()
	previous := WebsocketExecuteFunc
	defer func() { WebsocketExecuteFunc = previous }()
	var calls []string
	// Fresh requests provisionally bind A on their first send, just like
	// existing sessions. A must still be the route until B actually succeeds.
	checkBinding := failoverBeforeTerminal(func() {
		if f.store.SessionProxyForAccount(f.key, f.high.ID()) != f.a {
			t.Error("session binding changed before B completed")
		}
	})
	WebsocketExecuteFunc = func(_ context.Context, account *auth.Account, _ []byte, _, url, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		route := "unexpected"
		switch {
		case account.ID() == f.high.ID() && url == f.a:
			route = "A"
		case account.ID() == f.high.ID() && url == f.b:
			route = "B"
		case account.ID() == f.low.ID() && url == f.a:
			route = "low"
		}
		calls = append(calls, route)
		alternative := len(calls) == 2 && route == "B"
		if alternative {
			checkBinding()
		}
		if len(calls) <= len(failures) {
			return nil, failures[len(calls)-1]
		}
		id := fmt.Sprintf("resp_failover_%d", len(calls))
		var body io.Reader = strings.NewReader(spAcceptanceCompleted(id))
		if alternative {
			body = io.MultiReader(strings.NewReader(spAcceptanceCreated(id)), checkBinding, body)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(body),
		}, nil
	}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/responses", strings.NewReader(failoverResponsesBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set(downstreamAffinityHeader, session)
	f.handler.Responses(c)
	if got := strings.Join(calls, "->"); got != want {
		t.Fatalf("WS attempts = %s, want %s (HTTP %d)", got, want, recorder.Code)
	}
	completed := strings.Contains(recorder.Body.String(), "response.completed")
	if len(calls) > len(failures) {
		if recorder.Code != http.StatusOK || !completed {
			t.Fatalf("missing successful terminal (HTTP %d)", recorder.Code)
		}
	} else if completed || (ctx.Err() == nil && recorder.Code < 400) {
		t.Fatalf("expected failure after %d attempts (HTTP %d)", len(calls), recorder.Code)
	}
	if f.high.GetOccupiedRequests() != 0 || f.low.GetOccupiedRequests() != 0 {
		t.Fatal("account still occupied after handler returned")
	}
}

func TestMultiProxyFailoverEvidence(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&net.OpError{Op: "proxyconnect", Err: dial}, true},
		{ErrUpstream(0, "connection", syscall.ECONNREFUSED), true},
		{syscall.Errno(10054), runtime.GOOS == "windows"},
		{&websocket.CloseError{Code: 1006, Text: "unexpected EOF"}, true},
		{&websocket.CloseError{Code: 1008, Text: "unexpected EOF"}, false},
		{&net.OpError{Op: "read", Err: context.DeadlineExceeded}, false},
		{ErrUpstream(403, "denied", syscall.ECONNRESET), false},
		{ErrUpstream(429, "rate limit", io.ErrUnexpectedEOF), false},
		{errors.New("connection reset by peer"), false},
		{io.EOF, false}, {context.Canceled, false},
	} {
		if got := exitConnectionFailure(tc.err); got != tc.want {
			t.Errorf("%v: connection failure = %t, want %t", tc.err, got, tc.want)
		}
	}
}

func TestMultiProxyFailoverResponses(t *testing.T) {
	reset := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
	t.Run("fresh session", func(t *testing.T) {
		f := newMultiProxyFailoverFixture(t, 1)
		f.holdB(t) // B is half full, so a fresh request must choose idle A.
		f.request(t, t.Context(), f.session, "A->B", reset)
		if f.store.SessionProxyForAccount(f.key, f.high.ID()) != f.b {
			t.Fatal("successful B did not become the session route")
		}
		f.request(t, t.Context(), f.session, "B")
	})
	t.Run("full alternative", func(t *testing.T) {
		f := newMultiProxyFailoverFixture(t, 1)
		first, second := f.holdB(t), f.holdB(t)
		f.store.BindSessionAffinity(f.key, f.high, f.a)
		f.request(t, t.Context(), f.session, "A->low", reset)
		first.Release()
		if id, ok := f.store.SessionAffinityAccountID(f.key); !ok || id != f.low.ID() {
			t.Fatal("fallback did not bind the low-priority account")
		}
		// Prove high is available to new sessions without reclaiming this one.
		f.request(t, t.Context(), f.session+"-fresh", "A")
		second.Release()
		f.request(t, t.Context(), f.session, "low")
	})
	for _, tc := range []struct {
		name     string
		retries  int
		failures []error
		want     string
	}{
		{"second reset rotates account", 2, []error{reset, syscall.ECONNRESET}, "A->B->low"},
		{"one retry spent on B", 1, []error{reset, syscall.ECONNRESET}, "A->B"},
		{"no retry budget", 0, []error{reset}, "A"},
		{"no network evidence", 1, []error{errors.New("synthetic adapter failure")}, "A->low"},
		{"HTTP rejection", 1, []error{ErrUpstream(http.StatusServiceUnavailable, "synthetic", nil)}, "A->low"},
		{"busy WS slot", 1, []error{errors.New("acquire websocket connection timed out after 30s waiting for busy session")}, "A->low"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultiProxyFailoverFixture(t, tc.retries)
			f.store.BindSessionAffinity(f.key, f.high, f.a)
			f.request(t, t.Context(), f.session, tc.want, tc.failures...)
		})
	}
}

func TestMultiProxyFailoverResponsesRoutes(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"manual", "A->B"},
		{"draining B", "A->low"},
		{"pool and manual share address", "A->low"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultiProxyFailoverFixture(t, 1)
			cfg := auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
				{ProxyURL: f.a, Concurrency: 1}, {ProxyURL: f.b, Concurrency: 1},
			}}
			switch tc.name {
			case "draining B":
				cfg.DrainingIDs = []int64{cfg.Proxies[1].RouteID()}
			case "pool and manual share address":
				exits := f.store.MultiProxySnapshots([]int64{f.high.ID()}, time.Now())[f.high.ID()].Exits
				cfg.Proxies[0] = auth.MultiProxyEntry{ProxyID: exits[0].ProxyID, Concurrency: 1}
				cfg.Proxies[1].ProxyURL = f.a
			}
			f.store.ApplyAccountMultiProxy(f.high.ID(), cfg)
			f.store.BindSessionAffinity(f.key, f.high, f.a)
			f.request(t, t.Context(), f.session, tc.want, syscall.ECONNRESET)
		})
	}
}

func TestMultiProxyFailoverStream(t *testing.T) {
	for _, tc := range []struct {
		name, want                   string
		busy, committed, secondBreak bool
	}{
		{"before output", "AB", false, false, false},
		{"no B keeps finite stream reselection", "AA", true, false, false},
		{"two breaks rotate account", "ABL", false, false, true},
		{"committed output never replays", "A", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMultiProxyFailoverFixture(t, 2)
			f.store.BindSessionAffinity(f.key, f.high, f.a)
			if tc.busy {
				f.holdB(t)
				f.holdB(t)
			}
			previous := WebsocketExecuteFunc
			defer func() { WebsocketExecuteFunc = previous }()
			var routes string
			WebsocketExecuteFunc = func(_ context.Context, a *auth.Account, _ []byte, _, url, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
				switch {
				case a == f.low:
					routes += "L"
				case url == f.a:
					routes += "A"
				case url == f.b:
					routes += "B"
				}
				var body io.Reader = strings.NewReader(spAcceptanceCompleted("resp_ok"))
				if len(routes) == 1 || (tc.secondBreak && len(routes) == 2) {
					body = iotest.ErrReader(io.ErrUnexpectedEOF)
					if tc.committed {
						delta := spAcceptanceFrame(`{"type":"response.output_text.delta","delta":"visible"}`)
						body = io.MultiReader(strings.NewReader(delta), body)
					}
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(body)}, nil
			}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/responses", strings.NewReader(failoverResponsesBody))
			c.Request.Header.Set(downstreamAffinityHeader, f.session)
			f.handler.Responses(c)
			if tc.committed && !strings.Contains(recorder.Body.String(), "visible") {
				t.Fatal("expected a committed delta before the stream break")
			}
			if routes != tc.want || strings.Contains(recorder.Body.String(), "response.completed") == tc.committed {
				t.Fatalf("stream routes = %s, want %s; status=%d", routes, tc.want, recorder.Code)
			}
		})
	}
}

func TestMultiProxyFailoverResponsesBackoff(t *testing.T) {
	for _, cancelDuringWait := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%t", cancelDuringWait), func(t *testing.T) {
			f := newMultiProxyFailoverFixture(t, 1)
			f.store.SetRetryIntervalMS(1000)
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				f.store.BindSessionAffinity(f.key, f.high, f.a)
				want := "A->B"
				if cancelDuringWait {
					want = "A"
				}
				start := time.Now()
				timer := time.AfterFunc(500*time.Millisecond, func() {
					if f.high.GetOccupiedRequests() != 0 || f.low.GetOccupiedRequests() != 0 {
						t.Error("account reserved during backoff")
					}
					exits := f.store.MultiProxySnapshots([]int64{f.high.ID()}, time.Now())[f.high.ID()].Exits
					if len(exits) != 2 || exits[0].Occupied != 0 || exits[1].Occupied != 0 {
						t.Error("expected both exits idle during backoff")
					}
					if f.store.SessionProxyForAccount(f.key, f.high.ID()) != f.a {
						t.Error("lost A binding during backoff")
					}
					if cancelDuringWait {
						cancel()
					}
				})
				defer timer.Stop()
				f.request(t, ctx, f.session, want, syscall.ECONNRESET)
				if cancelDuringWait {
					if ctx.Err() == nil || time.Since(start) >= time.Second {
						t.Error("cancellation did not interrupt backoff")
					}
					return
				}
				if time.Since(start) < time.Second || f.store.SessionProxyForAccount(f.key, f.high.ID()) != f.b {
					t.Fatal("expected backoff followed by replacement of prebound A with B")
				}
				f.request(t, ctx, f.session, "B")
			})
		})
	}
}
