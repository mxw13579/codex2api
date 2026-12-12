package auth

import "testing"

func TestMultiProxySparseRoutingShareHotUpdate(t *testing.T) {
	const apiKeyID int64 = 42
	store, cfg := newMultiProxyShareStore(t, "indexed", false)
	for id := int64(1); id <= 3; id++ {
		store.ApplyAccountGroups(id, []int64{9})
	}
	for id := int64(4); id <= 16; id++ {
		acc := newFastSchedulerTestAccount(id, HealthTierHealthy, 100, 84)
		acc.GroupIDs = []int64{1}
		acc.ProxyURL = multiProxyTestURL(id + 1)
		acc.TotalRequests.Store(100)
		store.AddAccount(acc)
	}
	store.SetAPIKeyAllowedGroups(apiKeyID, []int64{9})

	check := func(phase string, capacity int64, want [3]int) {
		t.Helper()
		if got := store.FindByID(1).GetBaseConcurrencyEffective(); got != capacity {
			t.Fatalf("%s: new request capacity = %d, want %d", phase, got, capacity)
		}
		before := store.GetSchedulerMetrics()
		var counts [3]int
		for i := range 6000 {
			acc := store.NextExcluding(apiKeyID, nil)
			if acc == nil {
				t.Fatalf("%s: no account at pick %d", phase, i+1)
			}
			store.Release(acc)
			if acc.DBID < 1 || acc.DBID > 3 {
				t.Fatalf("%s: selected out-of-group account %d", phase, acc.DBID)
			}
			counts[acc.DBID-1]++
		}
		t.Logf("%s [multi single1 single2] = %v", phase, counts)
		after := store.GetSchedulerMetrics()
		hits := after.RoutingCacheHits - before.RoutingCacheHits
		fast := after.SelectionFastHit - before.SelectionFastHit
		if after.RoutingCacheAccounts != 3 || hits == 0 || fast != 6000 {
			t.Errorf("%s: cached accounts = %d, cache hits = %d, fast picks = %d", phase, after.RoutingCacheAccounts, hits, fast)
		}
		for i, n := range counts {
			if n < want[i]-240 || n > want[i]+240 {
				t.Errorf("%s: got %v, want %v ±240 per account", phase, counts, want)
				break
			}
		}
	}

	check("initial", 168, [3]int{3000, 1500, 1500})
	cfg.DrainingIDs = []int64{cfg.Proxies[1].RouteID()}
	if !store.ApplyAccountMultiProxy(1, cfg) {
		t.Fatal("could not drain second exit")
	}
	check("drained", 84, [3]int{2000, 2000, 2000})
	cfg.DrainingIDs = nil
	if !store.ApplyAccountMultiProxy(1, cfg) {
		t.Fatal("could not restore second exit")
	}
	check("restored", 168, [3]int{3000, 1500, 1500})
}
