package auth

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestMultiProxyMonitorResults(t *testing.T) {
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
	snapshot := func() MultiProxyExitSnapshot {
		return store.MultiProxySnapshots([]int64{account.DBID}, time.Now())[account.DBID].Exits[0]
	}
	for i, tc := range []struct {
		status  int
		failure string
		last    string
	}{
		{200, "canceled", ""},
		{299, "", ""},
		{429, "", "rate_limit"},
		{503, "", "server"},
		{598, "transport", "transport"},
		{0, "dial_failed", "dial_failed"},
		{0, "dial_timeout", "dial_timeout"},
		{429, "rate_limit", "rate_limit"},
		{500, "server", "server"},
		{300, "", "upstream"},
		{200, "upstream", "upstream"},
		{200, "arbitrary synthetic detail", "upstream"},
	} {
		lease := account.AcquireMultiProxy(t.Context(), "result", "", 0, false, nil)
		if lease == nil {
			t.Fatal("expected a lease")
		}
		lease.Release()
		lease.RecordResult(tc.status, tc.failure)
		lease.RecordResult(200, "")
		got := snapshot()
		if got.LastError != tc.last || got.Occupied != 0 || got.TotalDispatches != int64(i+1) {
			t.Fatalf("incorrect result at index %d", i)
		}
		if i == 0 && (got.LastErrorAt != nil || got.LastSuccessAt != nil || got.Success60s != 0 || got.Errors60s != 0) {
			t.Fatal("cancellation was scored")
		}
	}
	got := snapshot()
	if got.TotalSuccess != 1 || got.Total429 != 2 || got.Total5xx != 2 || got.TotalTransportErrors != 3 || got.TotalDialTimeouts != 1 ||
		got.Dispatches60s != 12 || got.Success60s != 1 || got.Success10s != 1 || got.Errors60s != 10 || got.LastErrorAt == nil || got.LastSuccessAt == nil {
		t.Fatal("unexpected outcome counters or timestamps")
	}
}

func TestMultiProxyMonitorWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 2})
		snapshot := func() MultiProxyExitSnapshot {
			return store.MultiProxySnapshots([]int64{account.DBID}, time.Now())[account.DBID].Exits[0]
		}
		dispatch := func() *MultiProxyLease {
			lease := account.AcquireMultiProxy(t.Context(), "window", "", 0, false, nil)
			if lease == nil {
				t.Fatal("expected a lease")
			}
			return lease
		}
		time.Sleep(375 * time.Millisecond)
		start := time.Now()
		pending := dispatch()
		var want [12]int64
		for i := range want {
			// At the sample time, these successes sit exactly on 5s boundaries.
			time.Sleep(5 * time.Second)
			want[i] = int64(i + 1)
			for range i + 1 {
				lease := dispatch()
				lease.RecordResult(204, "")
				lease.Release()
			}
		}
		pending.RecordResult(504, "")
		pending.Release()
		got := snapshot()
		if got.Buckets5s != want || got.Success10s != 23 || got.Success60s != 78 || got.Dispatches60s != 78 || got.Errors60s != 1 || got.TotalDispatches != 79 {
			t.Fatalf("unexpected buckets %v or rolling counters", got.Buckets5s)
		}
		if !got.LastSuccessAt.Equal(start.Add(time.Minute)) || !got.LastErrorAt.Equal(time.Now()) {
			t.Fatal("results used dispatch time")
		}
		time.Sleep(5*time.Second - time.Nanosecond)
		if snapshot().Buckets5s != want {
			t.Fatal("success expired before the rolling boundary")
		}
		time.Sleep(time.Nanosecond)
		got = snapshot()
		if got.Success60s != 77 || got.Success10s != 12 || got.Buckets5s[0] != 2 || got.Buckets5s[11] != 0 {
			t.Fatal("success did not move at the rolling boundary")
		}
		time.Sleep(55 * time.Second)
		got = snapshot()
		if got.Success60s != 0 || got.Errors60s != 0 || got.Dispatches60s != 0 || got.Buckets5s != [12]int64{} || got.TotalSuccess != 78 || got.Total5xx != 1 {
			t.Fatal("expired events or lifetime totals are incorrect")
		}
	})
}

func TestMultiProxyMonitorReload(t *testing.T) {
	first := MultiProxyEntry{ProxyID: 1, Concurrency: 1}
	second := MultiProxyEntry{ProxyID: 2, Concurrency: 2}
	store, account := newMultiProxyTestStore(t, first, second)
	ids := []int64{account.DBID}
	lease := account.AcquireMultiProxy(t.Context(), "busy", multiProxyTestURL(1), 0, true, nil)
	if lease == nil {
		t.Fatal("expected a lease")
	}
	done := lease.Hold()
	lease.Release()
	reloadMultiProxyTestPool(t, store, 2)
	exit := store.MultiProxySnapshots(ids, time.Now())[account.DBID].Exits[0]
	if exit.Available || exit.Occupied != 1 || exit.TotalDispatches != 1 || exit.RouteURL != "" {
		t.Fatal("pool reload lost occupied state or exposed an unavailable URL")
	}
	store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{second}})
	lease.RecordResult(200, "")
	store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{})
	if len(store.MultiProxySnapshots(ids, time.Now())) != 0 {
		t.Fatal("disabled account was included")
	}
	reloadMultiProxyTestPool(t, store, 1, 2)
	store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{second, first}})
	if extra := account.AcquireMultiProxy(t.Context(), "busy", multiProxyTestURL(1), 0, true, nil); extra != nil {
		extra.Release()
		t.Fatal("busy route granted a second lease")
	}
	exits := store.MultiProxySnapshots(ids, time.Now())[account.DBID].Exits
	if exits[0].TotalDispatches != 0 || !exits[1].Available || exits[1].Occupied != 1 || exits[1].TotalDispatches != 1 || exits[1].TotalSuccess != 1 {
		t.Fatal("re-added route lost or misattributed its in-flight result")
	}
	done()
	if store.MultiProxySnapshots(ids, time.Now())[account.DBID].Exits[1].Occupied != 0 {
		t.Fatal("worker hold was retained")
	}
}

func TestMultiProxyMonitorSnapshot(t *testing.T) {
	const pooled = "socks5h://synthetic-user:synthetic-pass@[2001:db8::1]:8080/private?token=synthetic-query"
	store, account := newMultiProxyTestStore(t,
		MultiProxyEntry{ProxyID: 99, Concurrency: 4},
		MultiProxyEntry{ProxyID: 2, Concurrency: 3},
		MultiProxyEntry{ProxyID: 3, Concurrency: 2},
		MultiProxyEntry{ProxyID: 1, Concurrency: 1},
		MultiProxyEntry{ProxyID: 4},
	)
	store.enabledProxies.Store(&enabledProxyIndex{
		1: multiProxyTestURL(1), 2: pooled, 3: "invalid-synthetic-url", 4: multiProxyTestURL(4),
	})
	store.refreshMultiProxyAccounts()
	other := &Account{DBID: 102, AccessToken: "synthetic-token"}
	other.SetMultiProxyConfig(MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 2, Concurrency: 1}}})
	store.AddAccount(other)
	store.AddAccount(&Account{DBID: 103, AccessToken: "synthetic-token"})
	store.BindSessionAffinity("one", account, pooled)
	store.BindSessionAffinity("two", account, pooled)
	store.BindSessionAffinity("other", other, pooled)
	lease := account.AcquireMultiProxy(t.Context(), "pooled", pooled, 0, true, nil)
	if lease == nil || lease.ProxyID != 2 {
		t.Fatal("expected pool route 2")
	}
	defer lease.Release()
	lease.RecordResult(200, pooled)
	now := time.Now()
	store.sessionMu.Lock()
	store.sessionBindings["expired"] = sessionAffinity{accountID: account.DBID, proxyURL: pooled, expiresAt: now}
	store.sessionBindings["removed"] = sessionAffinity{accountID: account.DBID, proxyURL: multiProxyTestURL(2), expiresAt: now.Add(time.Hour)}
	store.sessionMu.Unlock()
	ids := []int64{101, 101, 102, 103, 104}
	got := store.MultiProxySnapshots(ids, now)
	if len(got) != 2 || got[101].SampledAt != now || len(got[101].Exits) != 5 || got[102].Exits[0].StickySessions != 1 || got[102].Exits[0].TotalDispatches != 0 {
		t.Fatal("unexpected selection or cross-account statistics")
	}
	exits := got[101].Exits
	if exits[0].ProxyID != 99 || exits[0].Available || exits[0].Concurrency != 4 || exits[2].Available || exits[3].Endpoint != multiProxyTestURL(1) {
		t.Fatal("configured order or availability was lost")
	}
	if exits[4].ProxyID != 4 || exits[4].Available || exits[4].Endpoint != "" || exits[4].RouteURL != "" {
		t.Fatal("inactive pool entry was lost or treated as a route")
	}
	exit := exits[1]
	if exit.Index != 1 || exit.ProxyID != 2 || exit.RouteURL != pooled || exit.Endpoint != "socks5h://[2001:db8::1]:8080" || !exit.Available ||
		exit.StickySessions != 2 || exit.Occupied != 1 || exit.TotalDispatches != 1 || exit.LastError != "upstream" {
		t.Fatal("incorrect pool route statistics or redaction")
	}
	data, err := json.Marshal(exit)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"synthetic", "private", "proxy_url", "last_success_at", "RouteURL", "route_url"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatal("unexpected private or optional field in JSON")
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range strings.Fields(`index proxy_id endpoint draining available concurrency occupied sticky_sessions dispatches_60s
		success_60s success_10s total_dispatches total_success total_429 total_5xx total_transport_errors
		total_dial_timeouts errors_60s last_error_at last_error buckets_5s ws_busy ws_idle ws_dialing`) {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing JSON field %s", key)
		}
	}
	if multiProxyEndpoint("http://synthetic-user:123#synthetic-pass@proxy.invalid:8080") != "" {
		t.Fatal("ambiguous credentials exposed as a host")
	}
	store.SetAffinityMode(AffinityModeOff)
	if store.MultiProxySnapshots(ids, now)[101].Exits[1].StickySessions != 0 {
		t.Fatal("disabled affinity was counted")
	}
}

func TestMultiProxyMonitorReplacedAddress(t *testing.T) {
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 2})
	old := account.AcquireMultiProxy(t.Context(), "old", "", 0, false, nil)
	if old == nil {
		t.Fatal("expected initial lease")
	}
	defer old.Release()
	store.enabledProxies.Store(&enabledProxyIndex{1: multiProxyTestURL(4)})
	store.refreshMultiProxyAccounts()
	old.RecordResult(0, "dial_timeout")
	exit := store.MultiProxySnapshots([]int64{101}, time.Now())[101].Exits[0]
	if exit.TotalDispatches != 0 || exit.Errors60s != 0 || exit.Endpoint != multiProxyTestURL(4) {
		t.Fatal("replaced endpoint inherited a previous dial failure")
	}
}

func TestMultiProxyMonitorConcurrentResults(t *testing.T) {
	store, account := newMultiProxyTestStore(t, MultiProxyEntry{ProxyID: 1, Concurrency: 1})
	lease := account.AcquireMultiProxy(t.Context(), "concurrent", "", 0, false, nil)
	if lease == nil {
		t.Fatal("expected a lease")
	}
	ids := []int64{account.DBID}
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := range 64 {
		workers.Go(func() {
			<-start
			if i%2 == 0 {
				lease.RecordResult(200, "")
			} else {
				lease.RecordResult(429, "rate_limit")
			}
			lease.Release()
			store.MultiProxySnapshots(ids, time.Now())
		})
	}
	workers.Go(func() {
		<-start
		for range 8 {
			store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{Enabled: true})
			store.ApplyAccountMultiProxy(account.DBID, MultiProxyConfig{
				Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}},
			})
		}
	})
	close(start)
	workers.Wait()
	exit := store.MultiProxySnapshots(ids, time.Now())[account.DBID].Exits[0]
	if exit.TotalDispatches != 1 || exit.Occupied != 0 || exit.TotalSuccess+exit.Total429 != 1 || exit.Success60s+exit.Errors60s != 1 {
		t.Fatal("concurrent reports counted more than one business result")
	}
}
