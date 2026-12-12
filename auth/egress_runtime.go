package auth

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
)

type EgressRuntime struct {
	Revision         string  `json:"revision"`
	RemovableIDs     []int64 `json:"removable_ids"`
	DrainingIDs      []int64 `json:"draining_ids"`
	DrainingIndexes  []int   `json:"draining_indexes"`
	RemovableIndexes []int   `json:"removable_indexes"`
	CanSwitch        bool    `json:"can_switch"`
	FixedPinned      bool    `json:"fixed_pinned"`
}

// SetEgressBindings registers the WS continuation lookup before Store.Init.
func (s *Store) SetEgressBindings(lookup func(int64) []string) {
	s.egressBindings = lookup
}

// A cancelled handler may give back its ordinary slot before the worker
// finishes closing a late HTTP response. Single mode has no per-route lease.
func (a *Account) HoldSingleProxyWorker() func() {
	a.singleProxyWorkers.Add(1)
	return func() { a.singleProxyWorkers.Add(-1) }
}

func (s *Store) cachedEgressBindings(ctx context.Context, id int64, fresh bool) (cache.EgressBindings, error) {
	if s.tokenCache == nil {
		return cache.EgressBindings{Sessions: make(map[string]bool)}, nil
	}
	reader, ok := s.tokenCache.(cache.EgressBindingReader)
	if !ok {
		return cache.EgressBindings{}, database.ErrEgressConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return reader.AccountEgressBindings(ctx, id, fresh)
}

func (a *Account) matchesEgressLocked(row *database.AccountRow, cfg MultiProxyConfig) bool {
	current := a.multiProxyConfigLocked()
	return a.isNativeCodexBearerLocked() && current.Enabled == cfg.Enabled &&
		slices.Equal(current.Proxies, cfg.Proxies) && slices.Equal(current.DrainingIDs, cfg.DrainingIDs) &&
		strings.TrimSpace(a.ProxyURL) == strings.TrimSpace(row.ProxyURL)
}

func (s *Store) egressRuntimeLocked(a *Account, row *database.AccountRow, cfg MultiProxyConfig, bindings cache.EgressBindings, retained string) EgressRuntime {
	r := emptyEgressRuntime(row, cfg)
	var occupied map[int64]int64
	if a.multiProxy != nil {
		occupied = a.multiProxy.occupied
	}
	r.CanSwitch = accountOccupiedRequests(a) == 0 && a.singleProxyWorkers.Load() == 0 && len(occupied) == 0 && len(bindings.Live) == 0
	now := time.Now()
	s.sessionMu.RLock()
	for _, b := range s.sessionBindings {
		if b.accountID == a.DBID && b.expiresAt.After(now) {
			bindings.Sessions[b.proxyURL] = true
		}
	}
	s.sessionMu.RUnlock()
	if s.egressBindings != nil {
		for _, url := range s.egressBindings(a.DBID) {
			bindings.Sessions[url] = true
		}
	}
	r.FixedPinned = !cfg.Enabled && bindings.Sessions[strings.TrimSpace(row.ProxyURL)]
	for url := range bindings.Sessions {
		if retained == "" || url != retained {
			r.CanSwitch = false
		}
	}
	for _, i := range r.DrainingIndexes {
		id := cfg.Proxies[i].RouteID()
		url := a.multiProxyURLLocked(id)
		if occupied[id] == 0 && !bindings.Live[id] && !bindings.Live[0] && !bindings.Sessions[url] && (url != "" || len(bindings.Sessions) == 0) {
			r.RemovableIndexes = append(r.RemovableIndexes, i)
			if id > 0 {
				r.RemovableIDs = append(r.RemovableIDs, id)
			}
		}
	}
	slices.Sort(r.RemovableIDs)
	return r
}

func emptyEgressRuntime(row *database.AccountRow, cfg MultiProxyConfig) EgressRuntime {
	r := EgressRuntime{
		Revision: row.EgressRevision(), RemovableIDs: []int64{}, DrainingIDs: []int64{},
		DrainingIndexes: []int{}, RemovableIndexes: []int{},
	}
	for i, entry := range cfg.Proxies {
		if cfg.IsDraining(entry) {
			r.DrainingIndexes = append(r.DrainingIndexes, i)
			if entry.ProxyID > 0 {
				r.DrainingIDs = append(r.DrainingIDs, entry.ProxyID)
			}
		}
	}
	slices.Sort(r.DrainingIDs)
	return r
}

func (s *Store) AccountEgressRuntime(ctx context.Context, row *database.AccountRow) EgressRuntime {
	cfg := ParseMultiProxyConfig(row.GetCredential(MultiProxyCredentialKey))
	a := s.FindByID(row.ID)
	if a == nil || (len(cfg.DrainingIDs) == 0 && accountOccupiedRequests(a) > 0) {
		return emptyEgressRuntime(row, cfg)
	}
	fixed := strings.TrimSpace(row.ProxyURL)
	// During drain polling, local leases and continuations often rule out
	// every action. Only consult shared bindings for remaining candidates.
	if len(cfg.DrainingIDs) > 0 {
		a.mu.RLock()
		if !a.matchesEgressLocked(row, cfg) {
			a.mu.RUnlock()
			return emptyEgressRuntime(row, cfg)
		}
		local := s.egressRuntimeLocked(a, row, cfg, cache.EgressBindings{Sessions: make(map[string]bool)}, fixed)
		a.mu.RUnlock()
		if s.tokenCache == nil || (!local.CanSwitch && len(local.RemovableIndexes) == 0) {
			return local
		}
	}
	bindings, err := s.cachedEgressBindings(ctx, row.ID, false)
	if err != nil {
		return emptyEgressRuntime(row, cfg)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.matchesEgressLocked(row, cfg) {
		return emptyEgressRuntime(row, cfg)
	}
	return s.egressRuntimeLocked(a, row, cfg, bindings, fixed)
}

// Preserve the exact fixed URL for both managed and hand-entered routes.
func (s *Store) retainedEgress(old, next MultiProxyConfig, fixed, target string) string {
	if fixed == "" || fixed != target {
		return ""
	}
	if !old.Enabled && next.Enabled {
		index := s.enabledProxies.Load()
		for _, entry := range next.Proxies {
			if strings.TrimSpace(entry.ProxyURL) == fixed || (index != nil && (*index)[entry.ProxyID] == fixed) {
				return fixed
			}
		}
		return ""
	}
	return fixed
}

// CommitAccountEgress serializes DB publication with outbox/reconciliation.
// A guarded shrink holds the same mutex as lease acquisition until publication.
// Mode changes also fence ordinary account admission, which uses atomic slots.
func (s *Store) CommitAccountEgress(ctx context.Context, row *database.AccountRow, next MultiProxyConfig, target string, guarded bool, save func() error) error {
	old := ParseMultiProxyConfig(row.GetCredential(MultiProxyCredentialKey))
	fixed := strings.TrimSpace(row.ProxyURL)
	switching := old.Enabled != next.Enabled || fixed != target
	var removedIndexes []int
	for i, entry := range old.Proxies {
		id := entry.RouteID()
		if !slices.ContainsFunc(next.Proxies, func(p MultiProxyEntry) bool { return id == p.RouteID() }) {
			removedIndexes = append(removedIndexes, i)
		}
	}
	// A legacy form must not bypass an already active drain. Read remote
	// bindings before taking the publication lock; recheck local state and
	// the database revision before committing.
	guarded = guarded || len(old.DrainingIDs) > 0
	check := guarded && (switching || len(removedIndexes) > 0)
	var bindings cache.EgressBindings
	if check {
		var err error
		bindings, err = s.cachedEgressBindings(ctx, row.ID, true)
		if err != nil {
			return database.ErrEgressConflict
		}
	}
	s.egressConfigMu.Lock()
	defer s.egressConfigMu.Unlock()
	a := s.FindByID(row.ID)
	if a == nil {
		if guarded {
			return database.ErrEgressConflict
		}
		return save()
	}
	a.mu.Lock()
	if (guarded && !a.matchesEgressLocked(row, old)) || (next.Enabled && !a.isNativeCodexBearerLocked()) {
		a.mu.Unlock()
		return database.ErrEgressConflict
	}
	// Legacy patches can also promote a busy fixed route. Its old requests
	// have no multi-proxy leases, so wait for them before reusing capacity.
	reusingFixed := !old.Enabled && next.Enabled && s.retainedEgress(old, next, fixed, target) != ""
	if (check && switching) || reusingFixed {
		a.egressSwitching.Store(true)
	}
	unlock := func() {
		a.egressSwitching.Store(false)
		a.mu.Unlock()
	}
	if reusingFixed && (accountOccupiedRequests(a) > 0 || a.singleProxyWorkers.Load() > 0) {
		unlock()
		return database.ErrEgressConflict
	}
	if check {
		retained := s.retainedEgress(old, next, fixed, target)
		r := s.egressRuntimeLocked(a, row, old, bindings, retained)
		if switching && !r.CanSwitch {
			unlock()
			return database.ErrEgressConflict
		}
		for _, i := range removedIndexes {
			if !next.Enabled && target != "" && a.multiProxyURLLocked(old.Proxies[i].RouteID()) == target {
				continue
			}
			if !slices.Contains(r.RemovableIndexes, i) {
				unlock()
				return database.ErrEgressConflict
			}
		}
	}
	if err := save(); err != nil {
		unlock()
		return err
	}
	proxyChanged := a.setProxyURLLocked(target)
	changed, removed, retireAll := s.setMultiProxyLocked(a, next)
	if changed {
		a.recomputeSchedulerLocked(s.maxConcurrency.Load())
	}
	unlock()
	if proxyChanged || retireAll {
		s.retireAccountConnections(row.ID)
	} else if len(removed) > 0 {
		s.retireAccountConnections(row.ID, removed...)
	}
	if changed {
		s.invalidateRoutingSchedulers()
		s.fastSchedulerUpdate(a)
	}
	return nil
}
