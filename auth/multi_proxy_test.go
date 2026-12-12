package auth

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
)

const multiProxyManualURL = "http://manual.invalid:8080"

func multiProxyTestURL(id int64) string {
	return fmt.Sprintf("http://proxy-%d.invalid:8080", id)
}

func reloadMultiProxyTestPool(t *testing.T, store *Store, ids ...int64) {
	t.Helper()
	store.proxyPoolLoader = func(context.Context) ([]*database.ProxyRow, error) {
		var rows []*database.ProxyRow
		for _, id := range ids {
			rows = append(rows, &database.ProxyRow{ID: id, URL: multiProxyTestURL(id), Enabled: true})
		}
		return rows, nil
	}
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatalf("ReloadProxyPool: %v", err)
	}
}

func newMultiProxyTestStore(t *testing.T, entries ...MultiProxyEntry) (*Store, *Account) {
	t.Helper()
	store := NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	store.SetProxyPoolEnabled(true)
	reloadMultiProxyTestPool(t, store, 1, 2, 3, 4)
	manual := int64(7)
	account := &Account{
		DBID:                    101,
		AccessToken:             "synthetic-token",
		ProxyURL:                multiProxyManualURL,
		BaseConcurrencyOverride: &manual,
	}
	account.SetMultiProxyConfig(MultiProxyConfig{Enabled: true, Proxies: entries})
	store.AddAccount(account)
	if !account.MultiProxyEnabled() {
		t.Fatal("multi_proxy disabled after AddAccount")
	}
	return store, account
}

func newThreeProxyTestStore(t *testing.T) (*Store, *Account) {
	t.Helper()
	return newMultiProxyTestStore(t,
		MultiProxyEntry{ProxyID: 1, Concurrency: 30},
		MultiProxyEntry{ProxyID: 2, Concurrency: 30},
		MultiProxyEntry{ProxyID: 3, Concurrency: 30},
	)
}

func TestMultiProxyInitSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		multi      bool
		loadFails  bool
		wantReload int
	}{
		{name: "disabled before watermark", multi: true, wantReload: 1},
		{name: "reload failure", multi: true, loadFails: true, wantReload: 1},
		{name: "legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "init.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			proxyID, err := db.InsertProxy(ctx, multiProxyTestURL(1), "synthetic")
			if err != nil {
				t.Fatal(err)
			}
			secondID, err := db.InsertProxy(ctx, multiProxyTestURL(2), "secondary")
			if err != nil {
				t.Fatal(err)
			}
			id, err := db.InsertATAccount(ctx, "synthetic", "synthetic-token", "")
			if err != nil {
				t.Fatal(err)
			}
			if tc.multi {
				raw := fmt.Sprintf(`{"enabled":true,"proxies":[{"proxy_id":%d,"concurrency":2},{"proxy_id":%d,"concurrency":1}]}`, proxyID, secondID)
				if err := db.UpdateCredentials(ctx, id, map[string]any{MultiProxyCredentialKey: raw}); err != nil {
					t.Fatal(err)
				}
			}
			store := NewStore(db, nil, nil)
			defer store.Stop()
			enabled := false
			if err := db.UpdateProxy(ctx, proxyID, nil, nil, &enabled); err != nil {
				t.Fatal(err)
			}
			updatedURL := multiProxyTestURL(3)
			if err := db.UpdateProxy(ctx, secondID, &updatedURL, nil, nil); err != nil {
				t.Fatal(err)
			}
			reloads := 0
			store.proxyPoolLoader = func(ctx context.Context) ([]*database.ProxyRow, error) {
				reloads++
				if tc.loadFails {
					return nil, context.DeadlineExceeded
				}
				return db.ListEnabledProxies(ctx)
			}
			if err := store.Init(ctx); err != nil {
				t.Fatal(err)
			}
			account := store.FindByID(id)
			if account == nil || account.MultiProxyEnabled() != tc.multi {
				t.Fatal("unexpected account mode after Init")
			}
			if tc.loadFails {
				assertAccountConcurrency(t, account, 0)
			} else if tc.multi {
				assertAccountConcurrency(t, account, 1)
				if account.MultiProxyURL(proxyID) != "" || account.MultiProxyURL(secondID) != updatedURL {
					t.Fatal("startup used stale proxy routes")
				}
			}
			if reloads != tc.wantReload {
				t.Fatalf("startup reloads = %d, want %d", reloads, tc.wantReload)
			}
		})
	}
}

func TestMultiProxySchedulerRecomputeUsesSnapshot(t *testing.T) {
	store, _ := newThreeProxyTestStore(t)
	// Simulate the proxy pool writer. Recomputing published accounts needs only account locks.
	store.mu.Lock()
	defer store.mu.Unlock()
	done := make(chan struct{})
	go func() {
		store.recomputeAllAccountSchedulerState()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler recomputation blocked on Store.mu")
	}
}

func TestMultiProxyConcurrentAcquisition(t *testing.T) {
	_, account := newThreeProxyTestStore(t)
	const contenders = 128
	start := make(chan struct{})
	results := make(chan *MultiProxyLease, contenders)
	for i := range contenders {
		go func() {
			key := fmt.Sprintf("concurrent-%d", i)
			<-start
			results <- account.AcquireMultiProxy(t.Context(), key, "", 0, false, &SessionAffinityGuard{})
		}()
	}
	close(start)

	// 所有抢占结束前保留成功的租约，避免释放后补位掩盖超卖。
	counts := make(map[int64]int)
	for range contenders {
		lease := <-results
		defer lease.Release()
		if lease == nil {
			continue
		}
		if lease.URL != multiProxyTestURL(lease.ProxyID) {
			t.Errorf("proxy %d returned URL %q", lease.ProxyID, lease.URL)
		}
		counts[lease.ProxyID]++
	}
	if want := map[int64]int{1: 30, 2: 30, 3: 30}; !maps.Equal(counts, want) {
		t.Fatalf("concurrent leases = %v, want %v", counts, want)
	}
}

func TestMultiProxyDispatchAfterPoolReload(t *testing.T) {
	store, account := newThreeProxyTestStore(t)
	checkCapacity := func(capacity int, want map[int64]int) {
		t.Helper()
		counts := make(map[int64]int)
		for i := range capacity {
			key := fmt.Sprintf("dispatch-%d", i)
			selected, preferred, guard := store.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
			if selected != account {
				t.Fatalf("dispatch %d/%d selected %p, want %p", i+1, capacity, selected, account)
			}
			lease := selected.AcquireMultiProxy(t.Context(), key, preferred, 0, false, &guard)
			defer lease.Release()
			defer store.ReleaseForSessionWithGuard(selected, key, guard)
			if lease == nil || lease.URL != multiProxyTestURL(lease.ProxyID) {
				t.Fatalf("dispatch %d/%d did not acquire a matching proxy URL", i+1, capacity)
			}
			store.BindSessionAffinityWithGuard(key, selected, lease.URL, guard)
			counts[lease.ProxyID]++
		}
		if !maps.Equal(counts, want) {
			t.Fatalf("dispatched leases = %v, want %v", counts, want)
		}
		if extra, _, guard := store.NextForSessionWithDispatchGuard("extra", 0, nil, nil, DispatchPolicyStandard); extra != nil {
			store.ReleaseForSessionWithGuard(extra, "extra", guard)
			t.Fatalf("scheduler exceeded capacity %d", capacity)
		}
	}

	checkCapacity(90, map[int64]int{1: 30, 2: 30, 3: 30})
	reloadMultiProxyTestPool(t, store, 1, 3, 4)
	assertAccountConcurrency(t, account, 60)
	checkCapacity(60, map[int64]int{1: 30, 3: 30})
	// 池中仍有未配置的代理 4，账号也有旧手动代理。
	reloadMultiProxyTestPool(t, store, 4)
	checkCapacity(0, nil)
	if !account.MultiProxyEnabled() {
		t.Fatal("empty eligible pool disabled multi_proxy")
	}
	if url, usable := store.ResolveUsableProxyForAccount(account); usable || url != "" {
		t.Fatalf("empty eligible pool resolved URL %q, usable=%v", url, usable)
	}
	if lease := account.AcquireMultiProxy(t.Context(), "dispatch-0", multiProxyManualURL, 0, false, &SessionAffinityGuard{}); lease != nil {
		lease.Release()
		t.Fatal("acquired a proxy outside the configured set")
	}
}

func TestMultiProxyUnavailableDispatch(t *testing.T) {
	previous := ResinEgressEnabled()
	t.Cleanup(func() { SetResinEgressEnabled(previous) })
	SetResinEgressEnabled(false)
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
	store.BindSessionAffinity("bound", account, multiProxyTestURL(1))
	checkBlocked := func() {
		t.Helper()
		if account.IsAvailable() || store.AccountHasUsableEgress(account) {
			t.Fatal("account advertised a usable route")
		}
		if lease := account.AcquireMultiProxy(t.Context(), "bound", multiProxyTestURL(1), 0, true, nil); lease != nil {
			lease.Release()
			t.Fatal("unavailable route granted a lease")
		}
		for _, lazy := range []bool{false, true} {
			store.SetLazyMode(lazy)
			for _, policy := range []DispatchPolicy{DispatchPolicyStandard, DispatchPolicySpark} {
				if store.HasDispatchCandidate("", 0, nil, nil, false, policy) ||
					store.NextExcludingWithDispatch(0, nil, nil, policy) != nil ||
					store.TakePreferredAccountWithDispatch(account.DBID, 0, nil, nil, policy) != nil {
					t.Fatalf("unavailable account selected (lazy=%v policy=%v)", lazy, policy)
				}
				if selected, _ := store.NextForContinuationWithDispatch("bound", 0, nil, nil, policy); selected != nil {
					t.Fatalf("unavailable continuation selected (lazy=%v policy=%v)", lazy, policy)
				}
			}
			if selected, failure := store.AcquirePinnedAccount(account.DBID, 0, nil); selected != nil || failure != PinnedAccountEgressUnavailable {
				t.Fatalf("unexpected pinned result (lazy=%v failure=%v)", lazy, failure)
			}
		}
		if account.GetOccupiedRequests() != 0 || account.GetTotalRequests() != 0 {
			t.Fatal("rejected requests consumed slots or dispatches")
		}
	}
	store.RemoveProxyURLs([]string{multiProxyTestURL(1)})
	assertAccountConcurrency(t, account, 0)
	checkBlocked()
	SetResinEgressEnabled(true)
	reloadMultiProxyTestPool(t, store, 1)
	checkBlocked()
	SetResinEgressEnabled(false)
	selected, bound := store.NextForContinuationWithDispatch("bound", 0, nil, nil, DispatchPolicySpark)
	if selected != account || bound != multiProxyTestURL(1) {
		t.Fatal("bound route did not recover after Resin was disabled")
	}
	store.Release(selected)
}

func TestMultiProxyContinuationAfterRouteRemoval(t *testing.T) {
	for _, source := range []string{"local", "cached"} {
		t.Run(source, func(t *testing.T) {
			store, account := newThreeProxyTestStore(t)
			store.SetAffinityMode(AffinityModeStrict)
			const key = "strict"
			bound := multiProxyTestURL(1)
			if source == "cached" {
				memory := cache.NewMemory(1)
				defer memory.Close()
				store.tokenCache = memory
				binding := cache.SessionAffinityBinding{AccountID: account.DBID, ProxyURL: bound}
				if err := memory.SetSessionAffinity(t.Context(), key, binding, time.Hour); err != nil {
					t.Fatal(err)
				}
			} else {
				store.BindSessionAffinity(key, account, bound)
			}
			reloadMultiProxyTestPool(t, store, 2, 3)
			if selected, _ := store.NextForContinuationWithFilter(key, 0, nil, nil); selected != nil {
				store.Release(selected)
				t.Error("continuation lost its required route and selected another")
			}
			if store.HasDispatchCandidate(key, 0, nil, nil, true, DispatchPolicyStandard) {
				t.Error("removed continuation route advertised as a candidate")
			}
			if account.GetTotalRequests() != 0 || store.SessionProxyForAccount(key, account.DBID) != bound {
				t.Fatal("rejected continuation consumed a dispatch or lost its binding")
			}
			reloadMultiProxyTestPool(t, store, 1, 2, 3)
			selected, preferred := store.NextForContinuationWithFilter(key, 0, nil, nil)
			if selected != account || preferred != bound {
				t.Fatal("continuation did not resume on its original route")
			}
			store.Release(selected)
		})
	}
}

func TestMultiProxyOutboxReplay(t *testing.T) {
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
	selected := store.Next()
	if selected != account {
		t.Fatal("initial dispatch failed")
	}
	defer store.Release(selected)
	acquire := func() *MultiProxyLease {
		return account.AcquireMultiProxy(t.Context(), "replay", multiProxyTestURL(1), 0, true, nil)
	}
	lease := acquire()
	if lease == nil {
		t.Fatal("initial lease failed")
	}
	defer lease.Release()
	now := time.Now().Truncate(time.Second)
	row := &database.AccountRow{ID: account.DBID, Enabled: true, ProxyURL: multiProxyManualURL, Credentials: map[string]any{
		"access_token":                 "synthetic-token",
		"codex_spark_used_percent":     "20",
		"codex_spark_usage_updated_at": now.Add(-time.Minute).Format(time.RFC3339),
		MultiProxyCredentialKey:        `{"enabled":true,"proxies":[{"proxy_id":1,"concurrency":1},{"proxy_id":2,"concurrency":2}]}`,
	}}
	fresh := store.buildAccountFromRow(t.Context(), row, nil)
	if fresh == nil || !fresh.MultiProxyEnabled() {
		t.Fatal("failed to hydrate multi-proxy snapshot")
	}
	store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{})
	reloadMultiProxyTestPool(t, store, 2)
	store.applyPersistentAccountSnapshot(account, fresh, true)
	assertAccountConcurrency(t, account, 2)
	account.SetUsageSnapshotSparkAt(100, now.Add(time.Hour), now)
	store.applyPersistentAccountSnapshot(account, fresh, true)
	assertAccountConcurrency(t, account, 2)
	reloadMultiProxyTestPool(t, store, 1, 2)
	store.applyPersistentAccountSnapshot(account, fresh, true)
	assertAccountConcurrency(t, account, 3)
	if account.GetActiveRequests() != 1 || account.GetOccupiedRequests() != 1 || account.GetTotalRequests() != 1 {
		t.Fatal("outbox replay changed request counters")
	}
	if extra := acquire(); extra != nil {
		extra.Release()
		t.Fatal("re-added route lost its outstanding lease")
	}
	lease.Release()
	resumed := acquire()
	defer resumed.Release()
	if resumed == nil {
		t.Fatal("route stayed occupied after release")
	}
	if account.SparkDispatchEligible() {
		t.Fatal("older outbox snapshot reopened an exhausted Spark window")
	}
	fresh.SetUsageSnapshotSparkAt(10, now.Add(time.Hour), now.Add(time.Minute))
	store.applyPersistentAccountSnapshot(account, fresh, true)
	if !account.SparkDispatchEligible() {
		t.Fatal("newer Spark snapshot was ignored")
	}
}

func TestMultiProxyReloadRetainsInFlightLeases(t *testing.T) {
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 2})
	acquire := func() *MultiProxyLease {
		return account.AcquireMultiProxy(t.Context(), "reload", multiProxyTestURL(1), 0, true, &SessionAffinityGuard{})
	}
	first, second := acquire(), acquire()
	if first == nil || second == nil {
		t.Fatal("expected two initial leases")
	}
	workerDone := second.Hold()
	second.Release()
	second.Release()
	reloadMultiProxyTestPool(t, store, 1, 2)
	if extra := acquire(); extra != nil {
		extra.Release()
		t.Fatal("pool reload lost an in-flight lease or worker hold")
	}
	cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{
		{ProxyID: 1, Concurrency: 1},
		{ProxyID: 2, Concurrency: 1},
	}}
	if !store.ApplyAccountMultiProxy(account.DBID, cfg) {
		t.Fatal("ApplyAccountMultiProxy failed")
	}
	first.Release()
	if extra := acquire(); extra != nil {
		extra.Release()
		t.Fatal("lowered limit admitted a request while the worker still held proxy 1")
	}
	other := account.AcquireMultiProxy(t.Context(), "other", "", 0, false, &SessionAffinityGuard{})
	if other == nil || other.ProxyID != 2 {
		t.Fatal("new proxy 2 was unavailable while proxy 1 was full")
	}
	defer other.Release()
	workerDone()
	resumed := acquire()
	if resumed == nil || resumed.ProxyID != 1 {
		t.Fatal("proxy 1 did not recover after worker completion")
	}
	defer resumed.Release()
	if extra := acquire(); extra != nil {
		extra.Release()
		t.Fatal("proxy 1 exceeded its new limit of one")
	}
}

func TestMultiProxySessionSpilloverAndStrictContinuation(t *testing.T) {
	store, account := newMultiProxyTestStore(t,
		MultiProxyEntry{ProxyID: 1, Concurrency: 1},
		MultiProxyEntry{ProxyID: 2, Concurrency: 1},
	)
	const key = "sticky-session"
	dispatch := func(preferred string, strict, preserve bool) string {
		t.Helper()
		selected, bound, guard := store.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
		if selected != account || bound != preferred {
			t.Fatalf("selected %p with URL %q, want %p with %q", selected, bound, account, preferred)
		}
		lease := selected.AcquireMultiProxy(t.Context(), key, bound, 0, strict, &guard)
		defer lease.Release()
		defer store.ReleaseForSessionWithGuard(selected, key, guard)
		if lease == nil {
			t.Fatal("expected a session proxy")
		}
		if guard.PreservesExisting() != preserve {
			t.Fatalf("PreservesExisting = %v, want %v", guard.PreservesExisting(), preserve)
		}
		store.BindSessionAffinityWithGuard(key, selected, lease.URL, guard)
		return lease.URL
	}

	original := dispatch("", false, false)
	blocker := account.AcquireMultiProxy(t.Context(), "busy", original, 0, true, &SessionAffinityGuard{})
	if blocker == nil || blocker.URL != original {
		t.Fatal("failed to saturate the bound proxy")
	}
	defer blocker.Release()
	if lease := account.AcquireMultiProxy(t.Context(), key, original, 0, true, &SessionAffinityGuard{}); lease != nil {
		lease.Release()
		t.Fatal("strict continuation switched proxies while the bound proxy was full")
	}
	if borrowed := dispatch(original, false, true); borrowed == original {
		t.Fatal("spillover reused the saturated proxy")
	}
	blocker.Release()
	if resumed := dispatch(original, true, false); resumed != original {
		t.Fatalf("continuation resumed on %q, want %q", resumed, original)
	}
}

func TestMultiProxyRetiresOnlyRemovedRoutes(t *testing.T) {
	store, account := newThreeProxyTestStore(t)
	var calls int
	store.SetAccountConnectionRetirer(func(id int64, urls ...string) {
		calls++
		if id != account.ID() || len(urls) != 1 || urls[0] != multiProxyTestURL(2) {
			t.Fatal("retirement affected a healthy route")
		}
	})
	reloadMultiProxyTestPool(t, store, 1, 3)
	reloadMultiProxyTestPool(t, store, 1, 2, 3)
	if calls != 1 {
		t.Fatalf("retirement count = %d, want 1", calls)
	}
}

func TestMultiProxySessionReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
		store.SetSessionSlotBuffer(time.Second)
		store.SetSessionSlotBufferEnabled(true)
		const key = "reserved-session"
		for round := range 2 {
			selected, preferred, guard := store.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
			if selected != account || (round == 1 && preferred != multiProxyTestURL(1)) {
				t.Fatal("could not reclaim original route")
			}
			lease := account.AcquireMultiProxy(t.Context(), key, preferred, 0, true, &guard)
			if lease == nil {
				t.Fatal("original session lost its reserved proxy")
			}
			store.BindSessionAffinityWithGuard(key, account, lease.URL, guard)
			store.ReleaseForSessionWithGuard(account, key, guard)
			lease.Release()
			if other := account.AcquireMultiProxy(t.Context(), "other", "", 0, false, nil); other != nil {
				other.Release()
				t.Fatal("another session consumed a reserved proxy")
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		free := account.AcquireMultiProxy(t.Context(), "other", "", 0, false, nil)
		defer free.Release()
		if account.GetOccupiedRequests() != 0 || free == nil {
			t.Fatal("expired reservation still occupies capacity")
		}
	})
}

func TestMultiProxyBoundedWaitAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
		acquire := func(ctx context.Context, wait time.Duration) *MultiProxyLease {
			return account.AcquireMultiProxy(ctx, "wait", "", wait, false, &SessionAffinityGuard{})
		}
		busy := acquire(t.Context(), 0)
		if busy == nil {
			t.Fatal("failed to occupy the only slot")
		}
		const wait = time.Second
		start := time.Now()
		if lease := acquire(t.Context(), wait); lease != nil || time.Since(start) != wait {
			t.Fatalf("full pool returned lease=%v after %v, want timeout at %v", lease != nil, time.Since(start), wait)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const delay = 50 * time.Millisecond
		time.AfterFunc(delay, cancel)
		start = time.Now()
		if lease := acquire(ctx, wait); lease != nil || time.Since(start) != delay {
			t.Fatalf("canceled wait returned lease=%v after %v", lease != nil, time.Since(start))
		}

		time.AfterFunc(delay, busy.Release)
		start = time.Now()
		lease := acquire(t.Context(), wait)
		defer lease.Release()
		if lease == nil || time.Since(start) < delay || time.Since(start) >= wait {
			t.Fatalf("release returned lease=%v after %v, want acquisition before timeout", lease != nil, time.Since(start))
		}
	})
}

func TestMultiProxyDisableRestoresManualConcurrency(t *testing.T) {
	store, account := newThreeProxyTestStore(t)
	const legacyURL = "http://legacy.invalid:8080"
	manual := int64(3)
	legacy := &Account{
		DBID:                    102,
		AccessToken:             "synthetic-legacy",
		ProxyURL:                legacyURL,
		BaseConcurrencyOverride: &manual,
	}
	store.AddAccount(legacy)
	checkManual := func(a *Account, limit int64, wantURL string) {
		t.Helper()
		if a.MultiProxyEnabled() {
			t.Fatalf("account %d unexpectedly enabled multi_proxy", a.DBID)
		}
		assertAccountConcurrency(t, a, limit)
		if url, usable := store.ResolveUsableProxyForAccount(a); !usable || url != wantURL {
			t.Fatalf("account %d resolved URL %q, usable=%v, want %q", a.DBID, url, usable, wantURL)
		}
	}
	assertAccountConcurrency(t, account, 90)
	checkManual(legacy, 3, legacyURL)
	if !store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{}) {
		t.Fatal("failed to disable multi_proxy")
	}
	checkManual(account, 7, multiProxyManualURL)
	reloadMultiProxyTestPool(t, store, 4)
	checkManual(account, 7, multiProxyManualURL)
	checkManual(legacy, 3, legacyURL)
}
