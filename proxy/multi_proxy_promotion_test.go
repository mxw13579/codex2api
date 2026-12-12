package proxy

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestMultiProxyPromotionWhileFixedWorkerCloses(t *testing.T) {
	withResin(t, nil)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1})
	t.Cleanup(store.Stop)
	const fixed = "http://127.0.0.1:18001"
	account := &auth.Account{DBID: 1, AccessToken: "synthetic", ProxyURL: fixed}
	store.AddAccount(account)
	h := &Handler{store: store}
	synctest.Test(t, func(t *testing.T) {
		c := &gin.Context{Request: httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)}
		var attempt multiProxyAttempt
		if store.Next() != account {
			t.Fatal("fixed account unavailable")
		}
		if url, ok := attempt.acquire(h, c, account, multiProxyRoute{}); !ok || url != fixed {
			t.Fatal("failed to acquire the fixed route")
		}
		finish := make(chan struct{})
		startContinuousRetryWorker(attempt.withLease(t.Context()), func() { <-finish })
		attempt.release()
		store.Release(account)
		row := &database.AccountRow{ID: 1, ProxyURL: fixed}
		cfg := auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
			{ProxyURL: fixed, Concurrency: 1}, {ProxyURL: "http://127.0.0.1:18002", Concurrency: 1},
		}}
		if err := store.CommitAccountEgress(t.Context(), row, cfg, fixed, false, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if extra := account.AcquireMultiProxy(t.Context(), "", fixed, 0, true, nil); extra != nil {
			t.Fatal("fixed worker released capacity before it finished")
		}
		close(finish)
		synctest.Wait()
		lease := account.AcquireMultiProxy(t.Context(), "", fixed, 0, true, nil)
		if lease == nil {
			t.Fatal("fixed worker did not release capacity after it finished")
		}
		lease.Release()
	})
}

func TestMultiProxyPromotionWithFixedRequestsInFlight(t *testing.T) {
	withResin(t, nil)
	previousClientID := auth.ConfiguredGrokOAuthClientID()
	t.Cleanup(func() { auth.SetConfiguredGrokOAuthClientID(previousClientID) })
	const (
		a        = "http://127.0.0.1:18001"
		b        = "http://127.0.0.1:18002"
		limit    = 84
		inFlight = 74
	)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: limit})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 1, AccessToken: "synthetic", PlanType: "pro", ProxyURL: a}
	store.AddAccount(account)
	h := &Handler{store: store}

	// Pinned attempts wait for a busy exit. Use virtual time for those waits.
	synctest.Test(t, func(t *testing.T) {
		c := &gin.Context{Request: httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)}
		acquire := func(preferred string, wantOK bool) func() {
			t.Helper()
			selected := store.Next()
			if selected == nil {
				t.Fatalf("no account slot for %q at %d occupied", preferred, account.GetOccupiedRequests())
			}
			var attempt multiProxyAttempt
			url, ok := attempt.acquire(h, c, selected, multiProxyRoute{preferred: preferred, pinned: preferred != ""})
			release := func() {
				attempt.release()
				store.Release(selected)
			}
			wantURL := preferred
			if wantURL == "" {
				wantURL = a
			}
			if ok != wantOK || (ok && url != wantURL) {
				release()
				t.Fatalf("acquire %q returned (%q, %t), want success=%t", wantURL, url, ok, wantOK)
			}
			if !ok {
				release()
				return nil
			}
			return release
		}
		check := func(wantA, wantB int64) {
			t.Helper()
			exits := store.MultiProxySnapshots([]int64{account.ID()}, time.Now())[account.ID()].Exits
			occupied := make(map[string]int64)
			for _, exit := range exits {
				occupied[exit.RouteURL] = exit.Occupied
			}
			want := map[string]int64{a: wantA, b: wantB}
			if !maps.Equal(occupied, want) || account.GetOccupiedRequests() != wantA+wantB {
				t.Fatalf("monitor=%v account=%d, want A=%d B=%d", occupied, account.GetOccupiedRequests(), wantA, wantB)
			}
		}

		if got := account.GetBaseConcurrencyEffective(); got != limit {
			t.Fatalf("fixed A concurrency = %d, want %d", got, limit)
		}
		var fixed [inFlight]func()
		for i := range fixed {
			fixed[i] = acquire("", true)
		}
		row := &database.AccountRow{ID: account.ID(), Enabled: true, ProxyURL: a}
		cfg := auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
			{ProxyURL: a, Concurrency: limit}, {ProxyURL: b, Concurrency: limit},
		}}
		if err := store.CommitAccountEgress(t.Context(), row, cfg, a, true, func() error { return nil }); err != nil {
			t.Fatalf("promote fixed A with %d/%d occupied: %v", account.GetOccupiedRequests(), limit, err)
		}
		check(inFlight, 0)

		var newA, newB [limit]func()
		for i := inFlight; i < limit; i++ {
			newA[i] = acquire(a, true)
		}
		acquire(a, false)
		for i := range newB {
			newB[i] = acquire(b, true)
		}
		check(limit, limit)
		if extra := store.Next(); extra != nil {
			store.Release(extra)
			t.Fatal("admitted more than 168 requests")
		}

		// Return all new A requests in reverse order before any fixed request.
		for i := limit - 1; i >= inFlight; i-- {
			newA[i]()
		}
		check(inFlight, limit)
		acquire(b, false)
		for i := inFlight; i < limit; i++ {
			newA[i] = acquire(a, true)
		}

		// Leave one account slot free when probing the opposite full exit.
		for i := inFlight - 1; i >= 0; i-- {
			newB[i]()
			check(limit, limit-1)
			acquire(a, false)
			newB[i] = acquire(b, true)
			fixed[i]()
			check(limit-1, limit)
			acquire(b, false)
			newA[i] = acquire(a, true)
		}
		check(limit, limit)
		for i := range newA {
			newA[i]()
			newB[i]()
		}
		check(0, 0)
	})
}
