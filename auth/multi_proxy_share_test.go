package auth

import (
	"fmt"
	"testing"
)

func TestMultiProxyShare(t *testing.T) {
	for _, engine := range []string{"indexed", "legacy"} {
		for _, spread := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/spread=%t", engine, spread), func(t *testing.T) {
				t.Run("fresh", func(t *testing.T) {
					store, _ := newMultiProxyShareStore(t, engine, spread)
					checkMultiProxyShare(t, store, false, [3]int{3000, 1500, 1500}, 240)
				})
				if !spread {
					t.Run("held", func(t *testing.T) {
						store, _ := newMultiProxyShareStore(t, engine, spread)
						checkMultiProxyShare(t, store, true, [3]int{60, 30, 30}, 6)
					})
				}
				t.Run("drained", func(t *testing.T) {
					store, cfg := newMultiProxyShareStore(t, engine, spread)
					cfg.DrainingIDs = []int64{cfg.Proxies[1].RouteID()}
					if !store.ApplyAccountMultiProxy(1, cfg) {
						t.Fatal("could not drain second exit")
					}
					checkMultiProxyShare(t, store, false, [3]int{2000, 2000, 2000}, 240)
				})
			})
		}
	}
}

func newMultiProxyShareStore(t *testing.T, engine string, spread bool) (*Store, MultiProxyConfig) {
	t.Helper()
	store := NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	store.SetSchedulerEngine(engine)
	store.SetSchedulerMode("round_robin")
	store.SetSessionAffinitySpread(spread)
	store.SetMaxConcurrency(84)
	reloadMultiProxyTestPool(t, store, 1)

	cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{
		{ProxyID: 1, Concurrency: 84},
		{ProxyURL: multiProxyTestURL(2), Concurrency: 84},
	}}
	accounts := []*Account{
		{DBID: 1, AccessToken: "synthetic-1"},
		{DBID: 2, AccessToken: "synthetic-2", ProxyURL: multiProxyTestURL(3)},
		{DBID: 3, AccessToken: "synthetic-3", ProxyURL: multiProxyTestURL(4)},
	}
	accounts[0].SetMultiProxyConfig(cfg)
	for _, acc := range accounts {
		// 三个账号均已获得 ProvenBonus，避免某个账号先跨过加分门槛。
		acc.TotalRequests.Store(100)
	}
	store.AddAccounts(accounts)
	assertAccountConcurrency(t, accounts[0], 168)
	assertAccountConcurrency(t, accounts[1], 84)
	assertAccountConcurrency(t, accounts[2], 84)
	return store, cfg
}

func checkMultiProxyShare(t *testing.T, store *Store, hold bool, want [3]int, tolerance int) {
	t.Helper()
	var counts [3]int
	for i := range want[0] + want[1] + want[2] {
		key := fmt.Sprintf("share-%d", i)
		acc, preferred := store.NextForSession(key, 0, nil)
		if acc == nil {
			t.Fatalf("no account at session %d, counts %v", i+1, counts)
		}
		counts[acc.DBID-1]++
		if !hold {
			store.Release(acc)
			continue
		}
		defer store.Release(acc)
		if acc.MultiProxyEnabled() {
			lease := acc.AcquireMultiProxy(t.Context(), key, preferred, 0, false, nil)
			if lease == nil {
				t.Fatalf("no proxy lease at session %d", i+1)
			}
			defer lease.Release()
		}
	}
	t.Logf("[multi single1 single2] = %v", counts)
	for i, n := range counts {
		if n < want[i]-tolerance || n > want[i]+tolerance {
			t.Errorf("got %v, want %v ±%d per account", counts, want, tolerance)
			break
		}
	}
}

func TestMultiProxyShareIndexedExcluded(t *testing.T) {
	for _, spread := range []bool{false, true} {
		store, _ := newMultiProxyShareStore(t, "indexed", spread)
		for _, excluded := range []int64{1, 2} {
			exclude := map[int64]bool{excluded: true}
			var counts [3]int
			for i := range 6000 {
				acc, _ := store.NextForSession(fmt.Sprintf("filtered-%d", i), 0, exclude)
				if acc == nil || acc.DBID == excluded {
					t.Fatalf("invalid selection after excluding %d", excluded)
				}
				counts[acc.DBID-1]++
				store.Release(acc)
			}
			t.Logf("spread=%t excluded=%d counts=%v", spread, excluded, counts)
			want := 3000
			if excluded == 2 {
				want = 2000
			}
			if counts[2] < want-180 || counts[2] > want+180 {
				t.Errorf("spread=%t excluded=%d counts=%v, want account 3 at %d ±180", spread, excluded, counts, want)
			}
		}
	}
}

func TestMultiProxyShareStrictSessionTraffic(t *testing.T) {
	for _, engine := range []string{"legacy", "indexed"} {
		t.Run(engine, func(t *testing.T) {
			store, cfg := newMultiProxyShareStore(t, engine, true)
			store.SetAffinityMode(AffinityModeStrict)
			store.SetLazyMode(true)
			var exits [4]int
			for i := range 6000 {
				key := fmt.Sprintf("multi-turn-%d", i)
				acc, preferred, guard := store.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
				if acc == nil {
					t.Fatalf("no account for session %d", i)
				}
				url := acc.GetProxyURL()
				if acc.MultiProxyEnabled() {
					lease := acc.AcquireMultiProxy(t.Context(), key, preferred, 0, false, &guard)
					if lease == nil {
						t.Fatal("missing lease")
					}
					url = lease.URL
					if lease.ProxyID == cfg.Proxies[0].RouteID() {
						exits[0]++
					} else {
						exits[1]++
					}
					lease.Release()
				} else {
					exits[acc.DBID]++
				}
				store.BindSessionAffinityWithGuard(key, acc, url, guard)
				store.Release(acc)
				reused, route := store.NextForContinuationWithFilter(key, 0, nil, nil)
				if reused != acc || route != url {
					t.Fatalf("session %d lost its bound account or route", i)
				}
				store.Release(reused)
			}
			t.Logf("fresh sessions by 84-slot exit: %v", exits)
			for _, count := range exits {
				if count < 1320 || count > 1680 {
					t.Fatalf("expected four comparable shares, got %v", exits)
				}
			}
		})
	}
}

func TestMultiProxyShareLegacyStrictSpreadLazy(t *testing.T) {
	store, cfg := newMultiProxyShareStore(t, "legacy", true)
	store.RemoveAccount(3)
	store.SetMaxConcurrency(20)
	store.SetAffinityMode(AffinityModeStrict)
	store.SetLazyMode(true)
	for _, id := range []int64{1, 2} {
		if !store.ApplyAccountSchedulerOverrides(id, nil, int64Ptr(84), nil) {
			t.Fatalf("could not override concurrency for account %d", id)
		}
	}
	multi := store.FindByID(1)
	assertAccountConcurrency(t, multi, 168)
	assertAccountConcurrency(t, store.FindByID(2), 84)
	checkMultiProxyShare(t, store, false, [3]int{4000, 2000, 0}, 240)

	const key = "strict-lazy-bound"
	exit := cfg.Proxies[1]
	exitURL := multi.MultiProxyURL(exit.RouteID())
	store.BindSessionAffinity(key, multi, exitURL)
	cfg.DrainingIDs = []int64{exit.RouteID()}
	if !store.ApplyAccountMultiProxy(multi.DBID, cfg) {
		t.Fatal("could not drain the bound exit")
	}
	selected, preferred := store.NextForContinuationWithFilter(key, 0, nil, nil)
	if selected == nil {
		t.Fatal("strict continuation lost its bound account during drain")
	}
	defer store.Release(selected)
	if selected != multi || preferred != exitURL {
		t.Fatal("strict continuation changed account or preferred exit during drain")
	}
	lease := selected.AcquireMultiProxy(t.Context(), key, preferred, 0, true, nil)
	defer lease.Release()
	if lease == nil || lease.ProxyID != exit.RouteID() || lease.URL != exitURL {
		t.Fatal("strict continuation failed to lease the bound draining exit")
	}
}
