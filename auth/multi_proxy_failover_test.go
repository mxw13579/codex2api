package auth

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestMultiProxyFailoverReloadAndDrain(t *testing.T) {
	manual := MultiProxyEntry{ProxyURL: multiProxyManualURL, Concurrency: 1}
	entries := []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}, {ProxyID: 2, Concurrency: 1}, manual}
	store, a := newMultiProxyTestStore(t, entries...)
	guard := SessionAffinityGuard{preserveAccountID: 202}
	old := a.AcquireMultiProxy(t.Context(), "reload", multiProxyTestURL(1), 0, true, &guard)
	if old == nil {
		t.Fatal("missing initial route")
	}
	old.Release()
	store.enabledProxies.Store(&enabledProxyIndex{1: multiProxyTestURL(3), 2: old.URL})
	cfg := MultiProxyConfig{Enabled: true, Proxies: entries, DrainingIDs: []int64{manual.RouteID()}}
	store.ApplyAccountMultiProxy(a.DBID, cfg)
	try := func(ctx context.Context) *MultiProxyLease {
		return a.TryAcquireAlternateProxy(ctx, "reload", old.ProxyID, old.URL, &guard)
	}
	if try(t.Context()) != nil || guard.proxyLease != old {
		t.Fatal("reused failed ID, failed address or draining route, or changed guard on miss")
	}
	cfg.DrainingIDs = nil
	store.ApplyAccountMultiProxy(a.DBID, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if try(ctx) != nil || guard.proxyLease != old {
		t.Fatal("canceled attempt acquired a lease or changed guard")
	}
	alt := try(t.Context())
	if alt == nil || alt.ProxyID >= 0 || alt.ProxyID != manual.RouteID() || !alt.failover {
		t.Fatal("expected manual alternate")
	}
	defer alt.Release()
	if guard.proxyLease != alt || guard.preserveAccountID != 202 {
		t.Fatal("alternate did not replace only the guarded lease")
	}
	finish := alt.Hold()
	alt.Release()
	if try(t.Context()) != nil || guard.proxyLease != alt {
		t.Fatal("worker hold did not retain the last alternate slot")
	}
	finish()
	// A fixed protocol downgrade re-acquires the same route. It isn't a
	// second failover, but it must still defer publishing this binding.
	pinned := a.AcquireMultiProxy(t.Context(), "reload", alt.URL, 0, true, &guard)
	if pinned == nil || pinned.failover || !guard.IsProxyFailover() || !guard.PreservesExisting() {
		t.Fatal("fixed retry lost the alternate binding guard or counted another failover")
	}
	pinned.Release()
}

func TestMultiProxyFailoverManualIDAndLoad(t *testing.T) {
	manual := MultiProxyEntry{ProxyURL: multiProxyManualURL, Concurrency: 1}
	_, a := newMultiProxyTestStore(t, manual,
		MultiProxyEntry{ProxyID: 1, Concurrency: 2}, MultiProxyEntry{ProxyID: 2, Concurrency: 4})
	for _, id := range []int64{1, 2} {
		lease := a.AcquireMultiProxy(t.Context(), "load", multiProxyTestURL(id), 0, true, nil)
		if lease == nil {
			t.Fatal("missing initial route")
		}
		defer lease.Release()
	}
	var guard SessionAffinityGuard
	alt := a.TryAcquireAlternateProxy(t.Context(), "load", manual.RouteID(), "", &guard)
	if alt == nil || alt.ProxyID != 2 {
		t.Fatal("expected lower utilization after excluding the idle negative ID")
	}
	defer alt.Release()
	if guard.PreservesExisting() || guard.proxyLease != alt {
		t.Fatal("ordinary alternate created a binding protection or lost its lease")
	}
}

func TestMultiProxyFailoverConcurrentStats(t *testing.T) {
	store, a := newMultiProxyTestStore(t,
		MultiProxyEntry{ProxyID: 1, Concurrency: 1}, MultiProxyEntry{ProxyID: 2, Concurrency: 3})
	old := a.AcquireMultiProxy(t.Context(), "stats", multiProxyTestURL(1), 0, true, nil)
	if old == nil {
		t.Fatal("missing initial route")
	}
	old.RecordResult(0, "transport")
	old.Release()
	start := make(chan struct{})
	results := make(chan *MultiProxyLease, 32)
	for range cap(results) {
		go func() {
			<-start
			results <- a.TryAcquireAlternateProxy(t.Context(), "stats", old.ProxyID, old.URL, nil)
		}()
	}
	close(start)
	var leases []*MultiProxyLease
	for range cap(results) {
		if lease := <-results; lease != nil {
			leases = append(leases, lease)
		}
	}
	snapshot := func() []MultiProxyExitSnapshot {
		return store.MultiProxySnapshots([]int64{a.DBID}, time.Now())[a.DBID].Exits
	}
	exits := snapshot()
	if len(leases) != 3 || exits[1].Occupied != 3 || exits[1].TotalFailovers != 3 || exits[1].TotalFailoverSuccess != 0 {
		t.Fatal("alternate capacity or dispatch counters incorrect before results")
	}
	for i, failure := range []string{"", "transport", "canceled"} {
		leases[i].Release()
		leases[i].RecordResult(200, failure)
		leases[i].RecordResult(200, "")
	}
	exits = snapshot()
	if exits[0].TotalTransportErrors != 1 || exits[0].TotalFailovers != 0 || exits[0].TotalFailoverSuccess != 0 {
		t.Fatal("incorrect original route counters")
	}
	alt := exits[1]
	if alt.Occupied != 0 || alt.TotalDispatches != 3 || alt.TotalTransportErrors != 1 || alt.TotalSuccess != 1 || alt.TotalFailovers != 3 || alt.TotalFailoverSuccess != 1 {
		t.Fatal("incorrect alternate outcome counters")
	}
	data, err := json.Marshal(alt)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["total_failovers"]) != "3" || string(fields["total_failover_success"]) != "1" {
		t.Fatal("incorrect failover JSON counters")
	}
}
