package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
)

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

func TestMultiProxyPromotionAdmissionAndRollback(t *testing.T) {
	s, a := newThreeProxyTestStore(t)
	s.ApplyAccountMultiProxy(a.ID(), MultiProxyConfig{})
	s.ApplyAccountProxyURL(a.ID(), multiProxyTestURL(1))
	row := &database.AccountRow{ID: a.ID(), ProxyURL: a.ProxyURL}
	cfg := MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{{ProxyID: 1, Concurrency: 1}}}
	finished := a.HoldSingleProxyWorker()
	if err := s.CommitAccountEgress(t.Context(), row, cfg, a.ProxyURL, true, func() error { return nil }); !errors.Is(err, database.ErrEgressConflict) {
		t.Fatal("promoted during abandoned worker")
	}
	finished()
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
}
