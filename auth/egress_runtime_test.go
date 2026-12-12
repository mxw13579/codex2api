package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
)

type countingEgressCache struct {
	cache.TokenCache
	calls int
}

func (c *countingEgressCache) AccountEgressBindings(ctx context.Context, id int64, fresh bool) (cache.EgressBindings, error) {
	c.calls++
	return c.TokenCache.(cache.EgressBindingReader).AccountEgressBindings(ctx, id, fresh)
}

func TestMultiProxyDrainReloadAndBindingSources(t *testing.T) {
	s, a := newThreeProxyTestStore(t)
	memory := cache.NewMemory(1)
	defer memory.Close()
	s.tokenCache = memory
	row := &database.AccountRow{ID: a.ID(), Enabled: true, ProxyURL: a.ProxyURL, Credentials: map[string]any{
		"access_token":          "synthetic-token",
		MultiProxyCredentialKey: `{"enabled":true,"proxies":[{"proxy_id":1,"concurrency":1},{"proxy_id":2,"concurrency":1}],"draining_ids":[1]}`,
	}}
	fresh := s.buildAccountFromRow(t.Context(), row, nil)
	s.applyPersistentAccountSnapshot(a, fresh, true)
	if a.GetBaseConcurrencyEffective() != 1 || a.GetSchedulerDebugSnapshot(2).BaseConcurrencyEffective != 1 {
		t.Fatal("draining proxy advertised for new work")
	}
	lease := a.AcquireMultiProxy(t.Context(), "new", multiProxyTestURL(1), 0, false, nil)
	if lease == nil || lease.ProxyID != 2 {
		t.Fatal("drain lost on outbox replay")
	}
	defer lease.Release()
	check := func(removable bool) {
		t.Helper()
		r := s.AccountEgressRuntime(t.Context(), row)
		if r.CanSwitch || (len(r.RemovableIDs) > 0) != removable {
			t.Fatalf("unexpected runtime: %+v", r)
		}
	}
	check(true) // unrelated route in use
	busy := a.AcquireMultiProxy(t.Context(), "continuation", multiProxyTestURL(1), 0, true, nil)
	if busy == nil {
		t.Fatal("missing continuation lease")
	}
	counter := &countingEgressCache{TokenCache: memory}
	s.tokenCache = counter
	check(false)
	if counter.calls != 0 {
		t.Fatal("queried shared bindings when all draining exits were busy")
	}
	busy.Release()
	s.tokenCache = memory
	binding := cache.SessionAffinityBinding{AccountID: a.ID(), ProxyURL: multiProxyTestURL(1)}
	if err := memory.SetSessionAffinity(t.Context(), "cached-only", binding, time.Hour); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := memory.DeleteSessionAffinity(t.Context(), "cached-only", a.ID()); err != nil {
		t.Fatal(err)
	}
	s.SetEgressBindings(func(id int64) []string { return []string{multiProxyTestURL(1)} })
	check(false)
	s.SetEgressBindings(nil)
	check(true)
	cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 2, Concurrency: 1}}}
	if err := s.CommitAccountEgress(t.Context(), row, cfg, a.ProxyURL, true, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if a.MultiProxyURL(1) != "" || a.AcquireMultiProxy(t.Context(), "other", "", 0, false, nil) != nil {
		t.Fatal("removing one route released another's lease")
	}
}

func TestMultiProxyDrainPreservesContinuationCapacity(t *testing.T) {
	entries := []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}, {ProxyID: 2, Concurrency: 1}}
	s, a := newMultiProxyTestStore(t, entries...)
	const key = "draining-session"
	original := multiProxyTestURL(1)
	s.BindSessionAffinity(key, a, original)
	s.ApplyAccountMultiProxy(a.ID(), MultiProxyConfig{Enabled: true, Proxies: entries, DrainingIDs: []int64{1}})
	selected, preferred, guard := s.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
	if selected != a || preferred != original {
		t.Fatal("missing original binding")
	}
	borrowed := a.AcquireMultiProxy(t.Context(), key, preferred, 0, false, &guard)
	if borrowed == nil || borrowed.ProxyID != 2 {
		t.Fatal("new work did not use the serving exit")
	}
	defer borrowed.Release()
	defer s.ReleaseForSessionWithGuard(a, key, guard)
	s.BindSessionAffinityWithGuard(key, a, borrowed.URL, guard)
	if s.SessionProxyForAccount(key, a.ID()) != original {
		t.Fatal("borrowed exit overwrote the continuation binding")
	}
	if fresh, _ := s.NextForSession("fresh", 0, nil); fresh != nil {
		s.Release(fresh)
		t.Fatal("ordinary selection consumed reserved continuation capacity")
	}
	continued, route := s.NextForContinuationWithDispatch(key, 0, nil, nil, DispatchPolicyStandard)
	if continued != a || route != original {
		t.Fatal("strict continuation could not reach the draining exit")
	}
	s.Release(continued)
}

func TestMultiProxyPromotionKeepsFixedHolds(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		s, a := newThreeProxyTestStore(t)
		s.ApplyAccountMultiProxy(a.ID(), MultiProxyConfig{})
		fixed := multiProxyTestURL(1)
		s.ApplyAccountProxyURL(a.ID(), fixed)
		s.SetLazyMode(lazy)
		s.SetSessionSlotBuffer(time.Minute)
		s.SetSessionSlotBufferEnabled(true)
		const key = "fixed-owner"
		selected, _, guard := s.NextForSessionWithDispatchGuard(key, 0, nil, nil, DispatchPolicyStandard)
		if selected != a {
			t.Fatal("fixed account unavailable")
		}
		lease, ok := a.AcquireFixedProxy(fixed, &guard)
		if !ok || lease == nil {
			t.Fatal("missing fixed lease")
		}
		s.BindSessionAffinityWithGuard(key, a, fixed, guard)
		s.ReleaseForSessionWithGuard(a, key, guard)
		lease.Release()
		row := &database.AccountRow{ID: a.ID(), ProxyURL: fixed}
		cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}, {ProxyID: 2, Concurrency: 1}}}
		if !s.AccountEgressRuntime(t.Context(), row).CanSwitch {
			t.Fatal("fixed reservation should permit expansion retaining its route")
		}
		if err := s.CommitAccountEgress(t.Context(), row, cfg, fixed, false, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if _, single := a.AcquireFixedProxy(fixed, nil); single {
			t.Fatal("stale single-mode selection bypassed the new route limit")
		}
		if s.Next() != a {
			t.Fatal("second route unavailable")
		}
		other := a.AcquireMultiProxy(t.Context(), "other", "", 0, false, nil)
		if other == nil || other.ProxyID != 2 {
			t.Fatal("new work consumed fixed reservation")
		}
		owner, preferred := s.NextForSession(key, 0, nil)
		if owner != a || preferred != fixed {
			t.Fatalf("owner lost reservation at full capacity (lazy=%v)", lazy)
		}
		resumed := a.AcquireMultiProxy(t.Context(), key, fixed, 0, true, nil)
		if resumed == nil {
			t.Fatal("fixed reservation did not transfer to the owner")
		}
		resumed.Release()
		other.Release()
		s.Release(owner)
		s.Release(a)
	}
}

func TestMultiProxyPromotionAdmissionAndRollback(t *testing.T) {
	s, a := newThreeProxyTestStore(t)
	s.ApplyAccountMultiProxy(a.ID(), MultiProxyConfig{})
	s.ApplyAccountProxyURL(a.ID(), multiProxyTestURL(1))
	row := &database.AccountRow{ID: a.ID(), ProxyURL: a.ProxyURL}
	cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}}}
	finished := a.HoldFixedLiveCall()
	if err := s.CommitAccountEgress(t.Context(), row, cfg, a.ProxyURL, true, func() error { return nil }); !errors.Is(err, database.ErrEgressConflict) || err != liveConflict {
		t.Fatal("promoted during a fixed Live call")
	}
	finished()
	lease, _ := a.AcquireFixedProxy(a.ProxyURL, nil)
	finishWorker := lease.Hold()
	lease.Release()
	failure := errors.New("fixture rollback")
	err := s.CommitAccountEgress(t.Context(), row, cfg, a.ProxyURL, true, func() error {
		if reserveOccupiedAccountSlot(a, 1) {
			t.Fatal("admitted an old-mode request while committing")
		}
		return failure
	})
	if !errors.Is(err, failure) || a.MultiProxyEnabled() || !reserveOccupiedAccountSlot(a, 1) {
		t.Fatal("failed transaction affected routing or admission")
	}
	s.Release(a)
	if err := s.CommitAccountEgress(t.Context(), row, cfg, a.ProxyURL, true, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if extra := a.AcquireMultiProxy(t.Context(), "", a.ProxyURL, 0, true, nil); extra != nil {
		t.Fatal("abandoned fixed worker lost its slot after promotion")
	}
	finishWorker()
	resumed := a.AcquireMultiProxy(t.Context(), "", a.ProxyURL, 0, true, nil)
	if resumed == nil {
		t.Fatal("worker failed to return its fixed slot")
	}
	resumed.Release()
}
