package auth

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestProxyObservationSingle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, multi := newThreeProxyTestStore(t)
		const raw = "http://synthetic:synthetic@single.invalid:8000/private?synthetic"
		a := &Account{DBID: 102, AccessToken: "synthetic", ProxyURL: raw}
		store.AddAccount(a)
		store.AddAccount(&Account{DBID: 103, UpstreamType: "other"})
		ids := []int64{multi.DBID, a.DBID, 103, 104, a.DBID}
		if len(store.MultiProxySnapshots(ids, time.Now())) != 1 {
			t.Fatal("legacy snapshot selection changed")
		}
		list := store.ProxyObservationSnapshots(ids, time.Now(), 0)
		if len(list) != 2 || !list[a.DBID].Single || list[multi.DBID].Single || list[a.DBID].History != nil || a.multiProxy != nil {
			t.Fatal("unexpected list selection or eager allocation")
		}
		store.BindSessionAffinity("synthetic", a, raw)
		lease, ok := a.AcquireFixedProxy(raw, nil)
		if !ok || lease == nil {
			t.Fatal("missing fixed lease")
		}
		hold := lease.Hold()
		lease.Release()
		observer := lease.WSObserver()
		observer.RecordHandshake(false)
		observer.RecordHandshake(true)
		observer.RecordReadClose(false, true)
		observer.RecordReadClose(true, false)
		lease.RecordSend(true, false)
		lease.SetRetry(true)
		lease.RecordSend(true, true)
		lease.RecordAccepted()
		lease.RecordAccepted()
		lease.RecordUsage(101, 12, 21)
		lease.RecordUsage(901, 904, 902)
		lease.RecordResult(200, "overloaded")
		lease.RecordResult(200, "")
		got := store.ProxyObservationSnapshots(ids, time.Now(), a.DBID)
		s := got[a.DBID]
		if len(s.Exits) != 1 || len(s.History) != 15 || got[multi.DBID].History != nil {
			t.Fatal("unexpected detail selection")
		}
		e := s.Exits[0]
		if !e.Available || e.Endpoint != "http://single.invalid:8000" || e.Concurrency != a.GetDynamicConcurrencyLimit() || e.Occupied != 1 || e.StickySessions != 1 || e.PeakOccupied60s != 1 {
			t.Fatal("incorrect fixed route snapshot")
		}
		if e.TotalDispatches != 1 || e.Sent1s != 2 || e.Sent10s != 2 || e.Sent60s != 2 || e.Accepted60s != 1 || e.Retries60s != 1 || e.WSSent60s != 2 || e.WSNew60s != 1 || e.WSReused60s != 1 || e.HTTPSent60s != 0 {
			t.Fatal("incorrect write, acceptance or retry counts")
		}
		if e.TotalOverloaded != 1 || e.Total5xx != 1 || e.Errors60s != 1 || e.LastError != "overloaded" || e.Overloaded10s != 1 || e.Overloaded60s != 1 || e.WSOverloaded60s != 1 || e.HTTPOverloaded60s != 0 {
			t.Fatal("overload classification or deduplication failed")
		}
		if e.BeforeContentOverloaded60s != 0 || e.CommittedOverloaded60s != 0 || e.RetryOverloaded60s != 1 {
			t.Fatal("legacy results should report known retries without inferring a content stage")
		}
		if e.UsageSamples60s != 1 || e.InputTokens60s != 101 || e.OutputTokens60s != 12 || e.CachedTokens60s != 21 {
			t.Fatal("incorrect usage accounting")
		}
		if e.WSHandshakes60s != 1 || e.WSHandshakeFailures60s != 1 || e.WSReadFailures60s != 1 || e.WSIdleFailedFrames60s != 1 || e.WSPeerCloses60s != 1 {
			t.Fatal("incorrect handshake or close counts")
		}
		want := ProxyObservationMinute{
			Minute: time.Now().Truncate(time.Minute).Unix(), Sent: 2, WSSent: 2, Errors: 1, Overloaded: 1,
			InputTokens: 101, OutputTokens: 12, CachedTokens: 21, PeakOccupied: 1, Retries: 1, WSReused: 1, RetryOverloaded: 1,
			proxyWSCounts: proxyWSCounts{WSHandshakes: 1, WSHandshakeFailures: 1, WSReadFailures: 1, WSIdleFailedFrames: 1, WSPeerCloses: 1},
		}
		if s.History[14] != want || s.History[0].Minute != want.Minute-14*60 {
			t.Fatal("minute series does not end at the current minute")
		}
		data, err := json.Marshal(s)
		if err != nil || strings.Contains(string(data), "synthetic") || strings.Contains(string(data), "private") {
			t.Fatal("unredacted single snapshot")
		}
		var fields map[string]json.RawMessage
		data, err = json.Marshal(e)
		if err != nil || json.Unmarshal(data, &fields) != nil {
			t.Fatal("invalid exit JSON")
		}
		for _, key := range strings.Fields(`peak_occupied_60s sent_1s sent_10s sent_60s accepted_60s retries_60s
			overloaded_60s overloaded_10s total_overloaded input_tokens_60s output_tokens_60s cached_tokens_60s usage_samples_60s
			before_content_overloaded_60s committed_overloaded_60s retry_overloaded_60s
			ws_sent_60s http_sent_60s ws_overloaded_60s http_overloaded_60s ws_new_60s ws_reused_60s http_new_60s http_reused_60s
			ws_success_60s http_success_60s rate_limited_60s transport_errors_60s`) {
			if _, exists := fields[key]; !exists {
				t.Fatalf("missing exit field %s", key)
			}
		}
		hold()
		time.Sleep(time.Second)
		snapshot := func() MultiProxyExitSnapshot {
			return store.ProxyObservationSnapshots(ids, time.Now(), 0)[a.DBID].Exits[0]
		}
		if e = snapshot(); e.Sent1s != 0 || e.Sent10s != 2 || e.Occupied != 0 || e.PeakOccupied60s != 1 {
			t.Fatal("unexpected one-second boundary or hold release")
		}
		time.Sleep(9 * time.Second)
		if e = snapshot(); e.Sent10s != 0 || e.Overloaded10s != 0 || e.Sent60s != 2 {
			t.Fatal("unexpected ten-second boundary")
		}
		time.Sleep(50 * time.Second)
		if e = snapshot(); e.PeakOccupied60s != 0 || e.Sent60s != 0 || e.Overloaded60s != 0 || e.TotalOverloaded != 1 || e.UsageSamples60s != 0 {
			t.Fatal("expired second counters or lost lifetime total")
		}
	})
}

func TestProxyObservationRollingWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		const gap = 200 * time.Millisecond
		time.Sleep(5*time.Second - gap)
		start := time.Now()
		for i := range 3 {
			if i > 0 {
				time.Sleep(gap)
			}
			lease := a.AcquireMultiProxy(t.Context(), "rolling", multiProxyTestURL(1), 0, true, nil)
			if i == 0 {
				lease.SetRetry(true)
			}
			lease.RecordSend(i != 2, i == 1)
			lease.RecordOverloadStage(i == 2, i != 1)
			lease.RecordResult(503, "overloaded")
			lease.Release()
		}

		// The five-second sample includes both sides of the second boundary,
		// but excludes the HTTP write that occurred after sampled_at.
		for _, tc := range []struct {
			age                 time.Duration
			one, ten, minute    int64
			wsNew, reused, http int64
		}{
			{gap, 2, 2, 2, 1, 1, 0},
			{time.Second - time.Nanosecond, 3, 3, 3, 1, 1, 1},
			{time.Second, 2, 3, 3, 1, 1, 1},
			{10*time.Second - time.Nanosecond, 0, 3, 3, 1, 1, 1},
			{10 * time.Second, 0, 2, 3, 1, 1, 1},
			{time.Minute - time.Nanosecond, 0, 0, 3, 1, 1, 1},
			{time.Minute, 0, 0, 2, 0, 1, 1},
			{time.Minute + gap, 0, 0, 1, 0, 0, 1},
			{time.Minute + 2*gap, 0, 0, 0, 0, 0, 0},
		} {
			at := start.Add(tc.age)
			e := store.ProxyObservationSnapshots([]int64{a.DBID}, at, 0)[a.DBID].Exits[0]
			if e.Sent1s != tc.one || e.Sent10s != tc.ten || e.Overloaded10s != tc.ten || e.Sent60s != tc.minute || e.Overloaded60s != tc.minute || e.Dispatches60s != tc.minute || e.Errors60s != tc.minute {
				t.Fatalf("age %v: sent %d/%d/%d, overloads %d/%d, dispatches %d, errors %d", tc.age, e.Sent1s, e.Sent10s, e.Sent60s, e.Overloaded10s, e.Overloaded60s, e.Dispatches60s, e.Errors60s)
			}
			if e.WSNew60s != tc.wsNew || e.WSReused60s != tc.reused || e.WSSent60s != tc.wsNew+tc.reused || e.HTTPSent60s != tc.http || e.WSOverloaded60s != e.WSSent60s || e.HTTPOverloaded60s != e.HTTPSent60s {
				t.Fatalf("age %v: inconsistent transport counts", tc.age)
			}
			if e.BeforeContentOverloaded60s != tc.wsNew+tc.reused || e.CommittedOverloaded60s != tc.wsNew || e.RetryOverloaded60s != tc.wsNew || e.Retries60s != tc.wsNew {
				t.Fatalf("age %v: incorrect content, commit or retry classification", tc.age)
			}
		}
	})
}

func TestProxyObservationBurstExpiry(t *testing.T) {
	start := time.Unix(1000, 0)
	stats := multiProxyStats{history: &proxyObservationHistory{}}
	stats.dispatch(start)
	const burst = 4096
	for range burst {
		stats.wsNew.add(start)
		stats.httpSent.add(start)
	}
	stats.httpSent.add(start.Add(time.Second))
	at := start.Add(time.Minute)
	stats.dispatch(at)
	stats.httpSent.add(at)
	if stats.wsNew != nil || stats.httpSent.lastMinute(at) != 2 || cap(stats.httpSent) >= burst {
		t.Fatal("expired burst retained on an idle or active transport")
	}
}

func TestProxyObservationOverloadResultTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		lease := a.AcquireMultiProxy(t.Context(), "stage", multiProxyTestURL(1), 0, true, nil)
		defer lease.Release()
		snapshot := func() MultiProxyExitSnapshot {
			return store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), 0)[a.DBID].Exits[0]
		}
		lease.RecordOverloadStage(false, true)
		if e := snapshot(); e.BeforeContentOverloaded60s != 0 || e.CommittedOverloaded60s != 0 {
			t.Fatal("stage recorded without an outcome")
		}
		time.Sleep(time.Second)
		lease.RecordResult(503, "overloaded")
		time.Sleep(59 * time.Second)
		e := snapshot()
		if e.Dispatches60s != 0 || e.Errors60s != 1 || e.Overloaded60s != 1 || e.BeforeContentOverloaded60s != 1 || e.CommittedOverloaded60s != 1 || e.RetryOverloaded60s != 0 || e.HTTPOverloaded60s+e.WSOverloaded60s != 0 {
			t.Fatal("unsent overload must use the result timestamp and have no transport")
		}
	})
}

func TestProxyObservationConcurrentHTTP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		acquire := func() *MultiProxyLease {
			return a.AcquireMultiProxy(t.Context(), "http", multiProxyTestURL(1), 0, true, nil)
		}
		lease := acquire()
		lease.SetRetry(true)
		lease.RecordHTTPConnection(false)
		lease.RecordHTTPConnection(true)
		lease.RecordHTTPConnection(true)
		lease.RecordSend(false, false)
		lease.RecordOverloadStage(false, true)
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				lease.RecordAccepted()
				lease.RecordUsage(200, 10, 50)
				lease.RecordResult(503, "overloaded")
				lease.Release()
				store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), a.DBID)
			})
		}
		wg.Wait()
		for _, result := range []struct {
			status  int
			failure string
			ws      bool
		}{{200, "", true}, {200, "", false}, {429, "", false}, {0, "dial_timeout", false}, {503, "", false}, {200, "canceled", false}} {
			attempt := acquire()
			if result.status != 0 {
				attempt.RecordSend(result.ws, false)
			}
			attempt.Release()
			attempt.RecordResult(result.status, result.failure)
		}
		s := store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), a.DBID)[a.DBID]
		e := s.Exits[0]
		if e.HTTPNew60s != 1 || e.HTTPReused60s != 2 || e.HTTPSent60s != 5 || e.Retries60s != 1 || e.Accepted60s != 1 || e.UsageSamples60s != 1 || e.InputTokens60s != 200 {
			t.Fatal("HTTP connection, write or concurrent deduplication error")
		}
		if e.WSSuccess60s != 1 || e.HTTPSuccess60s != 1 || e.RateLimited60s != 1 || e.TransportErrors60s != 1 || e.Total5xx != 2 || e.HTTPOverloaded60s != 1 || e.TotalOverloaded != 1 || e.Errors60s != 4 {
			t.Fatal("terminal categories overlap or lost results")
		}
		if e.BeforeContentOverloaded60s != 1 || e.CommittedOverloaded60s != 1 || e.RetryOverloaded60s != 1 {
			t.Fatal("overload details were lost or counted more than once")
		}
		if m := s.History[14]; m.Success != 2 || m.Errors != 4 || m.Overloaded != 1 || m.HTTPSent != 5 || m.WSSent != 1 {
			t.Fatal("account history is inconsistent with terminal events")
		}
	})
}

func TestProxyObservationHeldPeaks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		acquire := func(id int64) *MultiProxyLease {
			return a.AcquireMultiProxy(t.Context(), "peak", multiProxyTestURL(id), 0, true, nil)
		}
		snapshot := func() MultiProxySnapshot {
			return store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), a.DBID)[a.DBID]
		}
		first, second := acquire(1), acquire(1)
		first.Release()
		third, fourth := acquire(2), acquire(2)
		third.Release()
		fourth.Release()
		second.RecordSend(true, false)
		s := snapshot()
		if s.History[14].PeakOccupied != 3 || s.Exits[0].PeakOccupied60s != 2 || s.Exits[1].PeakOccupied60s != 2 {
			t.Fatal("peaks must reflect simultaneous occupancy")
		}
		time.Sleep(17*time.Minute + time.Second)
		s = snapshot()
		for _, minute := range s.History {
			if minute.PeakOccupied != 1 || minute.Sent != 0 {
				t.Fatal("missing carry-over or stale history after wrapping")
			}
		}
		second.RecordAccepted()
		second.RecordUsage(12, 13, 0)
		second.Release()
		second.RecordResult(200, "")
		s = snapshot()
		if e := s.Exits[0]; e.Sent60s != 0 || e.Accepted60s != 1 || e.Success60s != 1 || e.WSSuccess60s != 1 || e.PeakOccupied60s != 1 || e.Occupied != 0 {
			t.Fatal("late stream events used dispatch time")
		}
		if s.History[0].PeakOccupied != 1 || s.History[14].OutputTokens != 13 || s.History[14].Success != 1 {
			t.Fatal("lease release lost quiet minutes or usage")
		}
	})
}

func TestProxyObservationRingReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		lease := a.AcquireMultiProxy(t.Context(), "reuse", multiProxyTestURL(1), 0, true, nil)
		defer lease.Release()
		for i := range 16*60 + 1 {
			if i != 0 {
				time.Sleep(time.Second)
			}
			lease.RecordSend(i%2 == 0, true)
		}
		s := store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), a.DBID)[a.DBID]
		e := s.Exits[0]
		if e.Sent1s != 1 || e.Sent10s != 10 || e.Sent60s != 60 || e.WSReused60s != 30 || e.HTTPSent60s != 30 {
			t.Fatal("rewritten second buckets retained stale counts")
		}
		for i, minute := range s.History {
			want := int64(60)
			if i == 14 {
				want = int64(time.Now().Second() + 1)
			}
			if minute.Sent != want || minute.WSSent+minute.HTTPSent != want || minute.PeakOccupied != 1 {
				t.Fatal("rewritten minute buckets retained stale counts or lost occupancy")
			}
		}
	})
}

func TestProxyObservationConfigIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, a := newThreeProxyTestStore(t)
		store.ApplyAccountMultiProxy(a.DBID, MultiProxyConfig{})
		store.ApplyAccountProxyURL(a.DBID, "")
		snapshot := func() MultiProxySnapshot {
			return store.ProxyObservationSnapshots([]int64{a.DBID}, time.Now(), a.DBID)[a.DBID]
		}
		for i := range 100 {
			lease, _ := a.AcquireFixedProxy(multiProxyTestURL(int64(i)), nil)
			lease.RecordSend(false, false)
			lease.Release()
		}
		if e := snapshot().Exits[0]; e.Sent60s != 100 || e.Endpoint != "" || len(a.multiProxy.stats) != 0 || len(a.multiProxy.fixed) != 0 {
			t.Fatal("pool selections must share a single account aggregate")
		}
		old, _ := a.AcquireFixedProxy("", nil)
		url := multiProxyTestURL(1)
		store.ApplyAccountProxyURL(a.DBID, url)
		if e := snapshot().Exits[0]; e.TotalDispatches != 0 || e.Occupied != 0 {
			t.Fatal("new fixed configuration inherited old counters")
		}
		fixed, _ := a.AcquireFixedProxy(url, nil)
		old.RecordResult(503, "overloaded")
		old.Release()
		fixed.RecordSend(false, false)
		store.ApplyAccountMultiProxy(a.DBID, MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 1, Concurrency: 3}}})
		multi := a.AcquireMultiProxy(t.Context(), "multi", url, 0, true, nil)
		multi.RecordSend(true, false)
		fixed.RecordResult(200, "")
		fixed.Release()
		s := snapshot()
		if s.Single || s.Exits[0].Occupied != 1 || s.Exits[0].PeakOccupied60s != 2 || s.Exits[0].TotalSuccess != 0 || s.History[14].Sent != 1 || s.History[14].PeakOccupied != 2 || s.History[14].Success != 0 {
			t.Fatal("promotion mixed results or lost retained capacity")
		}
		store.ApplyAccountMultiProxy(a.DBID, MultiProxyConfig{})
		multi.RecordResult(503, "overloaded")
		multi.Release()
		s = snapshot()
		if !s.Single || s.Exits[0].TotalSuccess != 1 || s.Exits[0].TotalOverloaded != 0 || s.Exits[0].Occupied != 0 || s.History[14].Sent != 1 || s.History[14].WSSent != 0 {
			t.Fatal("fixed stats mixed with late pooled or multi-exit events")
		}
	})
}
