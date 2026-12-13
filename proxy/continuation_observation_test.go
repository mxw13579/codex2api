package proxy

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
)

func TestProxyObservationContinuationFailure(t *testing.T) {
	spAcceptanceIsolateCache(t)
	spAcceptanceSettings(t)
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexSafePreflightRetry = false
		s.CodexContinueThinking = true
		s.CodexContinueMaxRounds = 2
		return s
	})

	httpFailure := func(code string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(fmt.Sprintf(`{"error":{"code":%q}}`, code))),
		}
	}
	// The folded response keeps the first input/cache counts. The lease must
	// also include the hidden round's reported usage, even on failure.
	sseFailure := func(code string) *http.Response {
		return sseResponse(fmt.Sprintf(`{"type":"response.failed","response":{"status":"failed","status_details":{"error":{"code":%q}},"usage":{"input_tokens":13,"output_tokens":7,"total_tokens":20,"input_tokens_details":{"cached_tokens":5}}}}`, code))
	}
	limited := httpFailure("server_is_overloaded")
	limited.StatusCode = http.StatusTooManyRequests
	for _, tc := range []struct {
		name                  string
		hidden                *http.Response
		overloads             int64
		input, output, cached int64
	}{
		{"http_429_overload", limited, 1, 100, 516, 40},
		{"http_503_overload", httpFailure("server_is_overloaded"), 1, 100, 516, 40},
		{"http_503_other", httpFailure("server_error"), 0, 100, 516, 40},
		{"sse_status_details_overload", sseFailure("server_is_overloaded"), 1, 113, 523, 45},
		{"sse_status_details_other", sseFailure("server_error"), 0, 113, 523, 45},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := &auth.Account{
				DBID: 971032, ProxyURL: "http://127.0.0.1:1", PlanType: "pro",
				AccountID: "synthetic-continuation", AccessToken: "synthetic-only",
			}
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1})
			t.Cleanup(store.Stop)
			store.SetMaxRetries(0)
			store.SetMaxRateLimitRetries(0)
			store.AddAccount(account)
			handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)

			var leases []*auth.MultiProxyLease
			transport := rootTurnRerollRoundTripper(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				lease := ProxyObservationLease(req.Context())
				leases = append(leases, lease)
				if len(leases) == 1 {
					// 模拟外层重试命中续想条件。隐藏轮仍需计入发送。
					lease.SetRetry(true)
					lease.RecordSend(false, false)
					return fingerprintFirstRound(), nil
				}
				lease.RecordSend(false, true)
				return tc.hidden, nil
			})
			for _, prefix := range []string{"", "account-bound|"} {
				key := prefix + clientPoolKey(account, account.ProxyURL, codexTransportModeStandard)
				entry := &poolEntry{client: &http.Client{Transport: transport}}
				entry.touch()
				previous, existed := clientPool.Swap(key, entry)
				t.Cleanup(func() {
					if existed {
						clientPool.Store(key, previous)
					} else {
						clientPool.Delete(key)
					}
				})
			}

			invokeResponsesWithBody(t, handler, `{"model":"gpt-5.5","stream":true,"input":"synthetic"}`)
			if len(leases) != 2 || leases[0] == nil || leases[0] != leases[1] {
				t.Fatalf("expected two rounds on one lease, got %d requests", len(leases))
			}
			if got, want := leases[0].UpstreamOverloaded(), tc.overloads == 1; got != want {
				t.Errorf("lease overload after fold = %t, want %t", got, want)
			}
			id := account.ID()
			snapshot := store.ProxyObservationSnapshots([]int64{id}, time.Now(), 0)[id]
			if len(snapshot.Exits) != 1 {
				t.Fatalf("observed exits = %d, want 1", len(snapshot.Exits))
			}
			exit := snapshot.Exits[0]
			if exit.Overloaded60s != tc.overloads {
				t.Errorf("overloads = %d, want %d", exit.Overloaded60s, tc.overloads)
			}
			if exit.Sent60s != 2 || exit.Retries60s != 1 || exit.RetryOverloaded60s != 0 {
				t.Errorf("sent/retries/retry overloads = %d/%d/%d", exit.Sent60s, exit.Retries60s, exit.RetryOverloaded60s)
			}
			if tc.hidden.StatusCode == 429 && (exit.Total429 != 1 || exit.Total5xx != 0 || exit.RateLimited60s != 1) {
				t.Error("fold hid the 429 status")
			}
			checkObservationUsage(t, exit, 1, tc.input, tc.output, tc.cached)
		})
	}
}
