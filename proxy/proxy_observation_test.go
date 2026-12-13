package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const observationCompleted = `{"type":"response.completed","response":{"id":"resp_observation","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"synthetic-success"}]}],"usage":{"input_tokens":81,"output_tokens":17,"total_tokens":98,"input_tokens_details":{"cached_tokens":31},"output_tokens_details":{"reasoning_tokens":7}}}}`

func newObservationWSHarness(t *testing.T, route *spAcceptanceHarness, retries int) (*spAcceptanceHarness, func(bool)) {
	t.Helper()
	store, multi, db := newMultiProxyTestStore(t, &database.SystemSettings{MaxConcurrency: 1, TestConcurrency: 1}, 2, route.proxyURL)
	store.SetMaxRetries(retries)
	store.SetMaxRateLimitRetries(0)
	id, err := db.InsertAccountWithCredentials(t.Context(), "synthetic", map[string]any{
		"access_token": "synthetic-access-only", "account_id": route.account.AccountID,
		"plan_type": route.account.PlanType, "custom_headers": route.account.CustomHeaders,
	}, route.proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	h := &spAcceptanceHarness{
		store: store, account: store.FindByID(id), proxyURL: route.proxyURL,
		handler: NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil),
	}
	seedMultiProxyTransports(t, h.account, route)
	setMode := func(single bool) {
		t.Helper()
		if h.account.MultiProxyEnabled() == !single {
			return
		}
		cfg := multi
		if single {
			cfg = auth.MultiProxyConfig{}
		}
		// WS retries can reconcile dispatch state from SQLite. Keep the same
		// pool ID across mode changes so the original counters are restored.
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.UpdateCredentials(t.Context(), id, map[string]any{auth.MultiProxyCredentialKey: string(raw)}); err != nil {
			t.Fatal(err)
		}
		if !store.ApplyAccountMultiProxy(id, cfg) {
			t.Fatal("could not change proxy mode")
		}
	}
	return h, setMode
}

func observationFailure(code string) string {
	return `{"type":"response.failed","response":{"id":"resp_observation_failure","status":"failed","error":{"code":"` + code + `","status_code":503,"message":"synthetic server_is_overloaded"},"usage":{"input_tokens":13,"output_tokens":0,"total_tokens":13,"input_tokens_details":{"cached_tokens":5}}}}`
}

func observationSnapshot(t *testing.T, h *spAcceptanceHarness, single bool) auth.MultiProxySnapshot {
	t.Helper()
	id := h.account.ID()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s := h.store.ProxyObservationSnapshots([]int64{id}, time.Now(), id)[id]
		if s.Single != single || len(s.Exits) != 1 || len(s.History) != 15 || s.Exits[0].RouteURL != h.proxyURL {
			t.Fatal("missing selected route or minute history")
		}
		if s.Exits[0].Occupied == 0 && h.account.GetOccupiedRequests() == 0 {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatal("handler did not release the route")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func checkObservationUsage(t *testing.T, e auth.MultiProxyExitSnapshot, samples, input, output, cached int64) {
	t.Helper()
	if e.UsageSamples60s != samples || e.InputTokens60s != input || e.OutputTokens60s != output || e.CachedTokens60s != cached {
		t.Errorf("reported samples/input/output/cached = %d/%d/%d/%d, want %d/%d/%d/%d", e.UsageSamples60s, e.InputTokens60s, e.OutputTokens60s, e.CachedTokens60s, samples, input, output, cached)
	}
}

func TestProxyObservationHTTPHandlers(t *testing.T) {
	spAcceptanceIsolateCache(t)
	for _, stream := range []bool{true, false} {
		for _, endpoint := range []string{"responses", "chat"} {
			for _, tc := range []struct {
				name       string
				status     int
				code       string
				overloaded int64
			}{
				{"success", 200, "", 0},
				{"sse_overload", 200, "server_is_overloaded", 1},
				{"sse_slow_down", 200, "slow_down", 0},
				{"sse_other", 200, "server_error", 0},
				{"http_overload", 503, "server_is_overloaded", 1},
				{"http_other", 503, "server_error", 0},
				{"http_slow_down", 429, "slow_down", 0},
			} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", endpoint, stream, tc.name), func(t *testing.T) {
					h := spAcceptanceNewHarness(t, 0, nil, func(w http.ResponseWriter, _ *http.Request, _ int) {
						if tc.status != 200 {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(tc.status)
							fmt.Fprintf(w, `{"error":{"code":%q,"message":"synthetic server_is_overloaded"}}`, tc.code)
							return
						}
						frame := observationCompleted
						if tc.code != "" {
							frame = observationFailure(tc.code)
						}
						spAcceptanceFlush(w, spAcceptanceFrame(frame))
					})
					var response *httptest.ResponseRecorder
					if endpoint == "chat" {
						response = invokeChatCompletionsWithBody(t, h.handler, fmt.Sprintf(`{"model":"gpt-5.5","stream":%t,"messages":[{"role":"user","content":"synthetic"}]}`, stream))
					} else {
						response = invokeResponsesWithBody(t, h.handler, fmt.Sprintf(`{"model":"gpt-5.5","stream":%t,"input":"synthetic"}`, stream))
					}
					e := observationSnapshot(t, h, true).Exits[0]
					if h.badRoute.Load() || h.calls.Load() != 1 || e.TotalDispatches != 1 || e.Sent60s != 1 || e.HTTPSent60s != 1 || e.WSSent60s != 0 || e.HTTPNew60s != 1 || e.Retries60s != 0 {
						t.Fatalf("calls/dispatches/sent/HTTP/new/retries = %d/%d/%d/%d/%d/%d", h.calls.Load(), e.TotalDispatches, e.Sent60s, e.HTTPSent60s, e.HTTPNew60s, e.Retries60s)
					}
					if e.Overloaded60s != tc.overloaded || e.HTTPOverloaded60s != tc.overloaded || e.TotalOverloaded != tc.overloaded || e.WSOverloaded60s != 0 || e.TransportErrors60s != 0 {
						t.Errorf("overload/HTTP/WS/transport = %d/%d/%d/%d", e.Overloaded60s, e.HTTPOverloaded60s, e.WSOverloaded60s, e.TransportErrors60s)
					}
					if tc.code == "" {
						if response.Code != 200 || response.Body.Len() == 0 || e.Success60s != 1 || e.HTTPSuccess60s != 1 || e.Errors60s != 0 || e.Accepted60s != 1 {
							t.Fatalf("status/success/HTTP/errors/accepted = %d/%d/%d/%d/%d", response.Code, e.Success60s, e.HTTPSuccess60s, e.Errors60s, e.Accepted60s)
						}
						checkObservationUsage(t, e, 1, 81, 17, 31)
						return
					}
					if e.Errors60s != 1 || e.Success60s != 0 || e.HTTPSuccess60s != 0 {
						t.Errorf("errors/success/HTTP success = %d/%d/%d", e.Errors60s, e.Success60s, e.HTTPSuccess60s)
					}
					if e.RateLimited60s != e.Total429 || e.Total429+e.Total5xx != 1 || (tc.status == 429) != (e.Total429 == 1) {
						t.Errorf("rate limited/429/5xx = %d/%d/%d", e.RateLimited60s, e.Total429, e.Total5xx)
					}
					if tc.status == 200 {
						if e.Accepted60s != 1 {
							t.Error("missing HTTP acceptance before SSE failure")
						}
						checkObservationUsage(t, e, 1, 13, 0, 5)
					} else {
						if e.Accepted60s != 0 {
							t.Error("HTTP rejection counted as accepted")
						}
						checkObservationUsage(t, e, 0, 0, 0, 0)
					}
				})
			}
		}
	}
}

func TestProxyObservationSSETerminal(t *testing.T) {
	spAcceptanceIsolateCache(t)
	const delta = `{"type":"response.output_text.delta","delta":"synthetic text without usage"}`
	for _, tc := range []struct {
		name                string
		frame               string
		success, overloaded int64
	}{
		{"no_usage", `{"type":"response.completed","response":{"id":"resp_untallied","status":"completed","output":[]}}`, 1, 0},
		{"null_usage", `{"type":"response.completed","response":{"id":"resp_untallied","status":"completed","output":[],"usage":null}}`, 1, 0},
		{"nested_overload", `{"type":"response.failed","response":{"status":"failed","status_details":{"error":{"code":"server_is_overloaded","status_code":503,"message":"synthetic"}}}}`, 0, 1},
		{"canceled", `{"type":"response.failed","response":{"status":"cancelled","error":{"code":"cancelled","message":"synthetic"}}}`, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := spAcceptanceNewHarness(t, 0, nil, func(w http.ResponseWriter, _ *http.Request, _ int) {
				spAcceptanceFlush(w, spAcceptanceFrame(delta)+spAcceptanceFrame(tc.frame))
			})
			invokeResponsesWithBody(t, h.handler, `{"model":"gpt-5.5","input":"synthetic","stream":true}`)
			e := observationSnapshot(t, h, true).Exits[0]
			if h.calls.Load() != 1 || e.HTTPSent60s != 1 || e.Accepted60s != 1 || e.HTTPSuccess60s != tc.success || e.Errors60s != tc.overloaded || e.HTTPOverloaded60s != tc.overloaded {
				t.Errorf("sent/accepted/success/errors/overloads = %d/%d/%d/%d/%d", e.HTTPSent60s, e.Accepted60s, e.HTTPSuccess60s, e.Errors60s, e.HTTPOverloaded60s)
			}
			checkObservationUsage(t, e, 0, 0, 0, 0)
		})
	}
}

func TestProxyObservationHTTPRetry(t *testing.T) {
	spAcceptanceIsolateCache(t)
	h := spAcceptanceNewHarness(t, 1, nil, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			spAcceptanceFlush(w, spAcceptanceRate+spAcceptanceFrame(spAcceptanceError)+spAcceptanceFrame(observationFailure("server_is_overloaded")))
			return
		}
		spAcceptanceFlush(w, spAcceptanceFrame(observationCompleted))
	})
	_, reader, _ := h.request(t)
	wire := spAcceptanceReadRest(t, reader)
	h.wait(t)
	h.provePath(t, 2)
	spAcceptanceTerminal(t, wire, "response.completed", "resp_observation")
	spAcceptanceNoPrivateA(t, wire)
	e := observationSnapshot(t, h, true).Exits[0]
	if h.calls.Load() != 2 || e.TotalDispatches != 2 || e.HTTPSent60s != 2 || e.Accepted60s != 2 || e.Retries60s != 1 || e.HTTPNew60s+e.HTTPReused60s != 2 {
		t.Errorf("calls/dispatches/HTTP/accepted/retries = %d/%d/%d/%d/%d", h.calls.Load(), e.TotalDispatches, e.HTTPSent60s, e.Accepted60s, e.Retries60s)
	}
	if e.Errors60s != 1 || e.HTTPOverloaded60s != 1 || e.HTTPSuccess60s != 1 {
		t.Errorf("errors/overloaded/success = %d/%d/%d", e.Errors60s, e.HTTPOverloaded60s, e.HTTPSuccess60s)
	}
	if e.BeforeContentOverloaded60s != 1 || e.CommittedOverloaded60s != 1 {
		t.Errorf("before content/after metadata = %d/%d", e.BeforeContentOverloaded60s, e.CommittedOverloaded60s)
	}
	checkObservationUsage(t, e, 2, 94, 17, 36)
}

func TestProxyObservationHTTPCancel(t *testing.T) {
	gate := spAcceptanceNewGate()
	h := spAcceptanceNewHarness(t, 1, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
		spAcceptanceFlush(w, spAcceptanceRate)
		if gate.wait(r.Context()) {
			spAcceptanceFlush(w, spAcceptanceFrame(spAcceptanceFailed))
		}
	})
	t.Cleanup(gate.open)
	resp, reader, cancel := h.request(t)
	if spAcceptanceReadEnvelope(t, reader) != spAcceptanceRate {
		t.Fatal("missing initial frame")
	}
	cancel()
	resp.Body.Close()
	select {
	case <-h.canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("downstream cancellation did not reach handler")
	}
	gate.open()
	h.wait(t)
	e := observationSnapshot(t, h, true).Exits[0]
	if h.calls.Load() != 1 || e.HTTPSent60s != 1 || e.Accepted60s != 1 || e.Retries60s != 0 || e.Errors60s != 0 || e.Success60s != 0 || e.TotalOverloaded != 0 {
		t.Fatalf("canceled HTTP sent/accepted/retries/errors/success/overloads = %d/%d/%d/%d/%d/%d", e.HTTPSent60s, e.Accepted60s, e.Retries60s, e.Errors60s, e.Success60s, e.TotalOverloaded)
	}
	checkObservationUsage(t, e, 0, 0, 0, 0)
}

func TestProxyObservationNativeWS(t *testing.T) {
	spAcceptanceIsolateCache(t)
	for _, tc := range []struct {
		code       string
		retries    int
		overloaded int64
		singleWS   bool
	}{
		{"slow_down", 0, 0, true},
		{"server_error", 0, 0, false},
		{"server_is_overloaded", 0, 1, true},
		{"server_is_overloaded", 1, 1, false},
	} {
		t.Run(fmt.Sprintf("%s/retries=%d", tc.code, tc.retries), func(t *testing.T) {
			route := spAcceptanceNewHarness(t, tc.retries, nil, func(w http.ResponseWriter, _ *http.Request, _ int) {
				spAcceptanceFlush(w, spAcceptanceFrame(observationCompleted))
			})
			h, setMode := newObservationWSHarness(t, route, tc.retries)
			// Use the same account and URL for both modes, then restore the
			// initial mode and verify that its HTTP history is still isolated.
			setMode(!tc.singleWS)
			if w := invokeResponsesWithBody(t, h.handler, spAcceptanceBody); w.Code != 200 {
				t.Fatalf("initial HTTP request returned %d", w.Code)
			}
			setMode(tc.singleWS)
			settings := CurrentRuntimeSettings()
			settings.CodexWSHideErrors = false
			settings.CodexWSSilentRetry = false
			// A finite WS failure excludes this sole account. Continuous retry
			// permits reselection, and the fixture completes on the next send.
			if tc.retries > 0 {
				settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{
					Enabled: true, Categories: []string{database.ContinuousRetryCategoryResponseFailed},
				}
			}
			ApplyRuntimeSettings(settings)
			previous := WebsocketExecuteFunc
			t.Cleanup(func() { WebsocketExecuteFunc = previous })
			var calls atomic.Int32
			WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, _ []byte, _ string, route, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
				n := calls.Add(1)
				lease := ProxyObservationLease(ctx)
				if account != h.account || route != h.proxyURL || lease == nil || lease.URL != route || (lease.ProxyID == 0) != tc.singleWS {
					t.Error("WS attempt missing its selected lease")
					return nil, context.Canceled
				}
				// Simulate only the transport callbacks normally emitted by wsrelay.
				lease.RecordSend(true, n > 1)
				frame := observationFailure(tc.code)
				if n > 1 {
					lease.RecordAccepted()
					frame = observationCompleted
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(spAcceptanceFrame(frame)))}, nil
			}
			done := make(chan struct{})
			router := gin.New()
			router.Use(func(c *gin.Context) {
				defer close(done)
				c.Next()
			})
			h.handler.RegisterRoutes(router)
			server := httptest.NewServer(router)
			t.Cleanup(server.Close)
			fixture := nativeWSFixture{url: "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"}
			conn := fixture.connect(t)
			terminal := nativeWSTurn(t, conn, `{"input":[{"role":"user","content":"synthetic"}]}`)
			kind := gjson.GetBytes(terminal, "type").String()
			if tc.retries == 1 && kind != "response.completed" || tc.retries == 0 && kind != "response.failed" && kind != "error" {
				t.Errorf("unexpected WS terminal %q", kind)
			}
			// Wait for terminal accounting before closing the downstream socket.
			// Closing earlier can cancel the turn after its last frame is read.
			wsSnapshot := observationSnapshot(t, h, tc.singleWS)
			conn.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("WS handler did not finish")
			}
			e := wsSnapshot.Exits[0]
			wantRetries := int64(tc.retries)
			if int64(calls.Load()) != 1+wantRetries || e.WSSent60s != 1+wantRetries || e.HTTPSent60s != 0 || e.Retries60s != wantRetries || e.Accepted60s != wantRetries {
				t.Errorf("calls/WS/HTTP/retries/accepted = %d/%d/%d/%d/%d", calls.Load(), e.WSSent60s, e.HTTPSent60s, e.Retries60s, e.Accepted60s)
			}
			if e.Errors60s != 1 || e.WSOverloaded60s != tc.overloaded || e.TotalOverloaded != tc.overloaded || e.WSSuccess60s != wantRetries || e.HTTPSuccess60s != 0 {
				t.Errorf("WS errors/overloads/success = %d/%d/%d", e.Errors60s, e.WSOverloaded60s, e.WSSuccess60s)
			}
			if tc.retries == 1 {
				checkObservationUsage(t, e, 2, 94, 17, 36)
			} else {
				checkObservationUsage(t, e, 1, 13, 0, 5)
			}
			setMode(!tc.singleWS)
			httpSnapshot := observationSnapshot(t, h, !tc.singleWS)
			e = httpSnapshot.Exits[0]
			if route.calls.Load() != 1 || e.HTTPSuccess60s != 1 || e.WSSent60s != 0 || e.Errors60s != 0 || e.TotalDispatches != 1 {
				t.Error("WS results crossed into the other mode's HTTP counters")
			}
			checkObservationUsage(t, e, 1, 81, 17, 31)
			for i := range httpSnapshot.History {
				if httpSnapshot.History[i].WSSent != 0 || wsSnapshot.History[i].HTTPSent != 0 {
					t.Fatal("fixed and multi minute series overlap")
				}
			}
		})
	}
}
