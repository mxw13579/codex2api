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

// 单出口 Live 记录没有多代理线路 ID。创建请求和已建立的通话都需要
// 保留单出口模式，直到失败或 finalize 归还。与切换共用账号锁。
func (a *Account) HoldFixedLiveCall() func() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.MultiProxyEnabled() {
		return nil
	}
	a.fixedLiveCalls++
	return func() {
		a.mu.Lock()
		a.fixedLiveCalls--
		a.mu.Unlock()
	}
}

type egressConflict string

func (e egressConflict) Error() string { return string(e) }
func (e egressConflict) Unwrap() error { return database.ErrEgressConflict }

const (
	liveConflict    = egressConflict("账号仍有 Live 通话，请在通话结束后切换出口")
	busyConflict    = egressConflict("原出口仍有在途请求或预留槽位，请保留原出口扩容，或等待排空后重试")
	bindingConflict = egressConflict("原出口仍有会话或 WebSocket 续链绑定，请保留原出口或等待绑定失效")
)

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

func (a *Account) removalConflict(id int64, bindings cache.EgressBindings) egressConflict {
	url := a.multiProxyURLLocked(id)
	switch {
	case bindings.Live[id] || bindings.Live[0]:
		return liveConflict
	case a.multiProxy.used(id, url) > 0 || (url == "" && len(a.multiProxy.fixed) > 0):
		return busyConflict
	case bindings.Sessions[url] || (url == "" && len(bindings.Sessions) > 0):
		return bindingConflict
	}
	return ""
}

func (s *Store) egressRuntimeLocked(a *Account, row *database.AccountRow, cfg MultiProxyConfig, bindings cache.EgressBindings, retained string) EgressRuntime {
	r := emptyEgressRuntime(row, cfg)
	var occupied map[int64]int64
	var fixed map[string]int64
	if a.multiProxy != nil {
		occupied = a.multiProxy.occupied
		fixed = a.multiProxy.fixed
	}
	// 只有保留原固定线路的扩容能继续承载旧请求。已选号但尚未取租约的
	// 请求在 AcquireFixedProxy 中复核模式，切换之后按新配置准入。
	promoting := !cfg.Enabled && retained != "" && len(fixed) == 1 && fixed[retained] > 0
	idle := accountOccupiedRequests(a) == 0 && len(fixed) == 0
	r.CanSwitch = (idle || promoting) && a.fixedLiveCalls == 0 && len(occupied) == 0 && len(bindings.Live) == 0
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
		if a.removalConflict(id, bindings) == "" {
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
	if a == nil || (cfg.Enabled && len(cfg.DrainingIDs) == 0 && accountOccupiedRequests(a) > 0) {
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
	// 快速设置也要核对在途请求和续链。显式版本或已开始排空的客户端
	// 还需先声明待移除线路，旧表单可直接移除已空闲且无绑定的线路。
	requireDrain := guarded || len(old.DrainingIDs) > 0
	check := switching || len(removedIndexes) > 0
	guarded = requireDrain || check
	var bindings cache.EgressBindings
	if check {
		var err error
		bindings, err = s.cachedEgressBindings(ctx, row.ID, true)
		if err != nil {
			return egressConflict("暂时无法核对共享会话和 Live 绑定，请稍后重试")
		}
	}
	s.egressConfigMu.Lock()
	defer s.egressConfigMu.Unlock()
	a := s.FindByID(row.ID)
	if a == nil {
		if guarded {
			return egressConflict("账号尚未加载到调度器，请刷新账号状态后重试")
		}
		return save()
	}
	a.mu.Lock()
	if (guarded && !a.matchesEgressLocked(row, old)) || (next.Enabled && !a.isNativeCodexBearerLocked()) {
		a.mu.Unlock()
		return egressConflict("账号出口配置与调度器尚未同步，请刷新后重试")
	}
	if switching {
		a.egressSwitching.Store(true)
	}
	unlock := func() {
		a.egressSwitching.Store(false)
		a.mu.Unlock()
	}
	if check {
		retained := s.retainedEgress(old, next, fixed, target)
		r := s.egressRuntimeLocked(a, row, old, bindings, retained)
		if switching && !r.CanSwitch {
			reason := busyConflict
			if a.fixedLiveCalls > 0 || len(bindings.Live) > 0 {
				reason = liveConflict
			} else if len(bindings.Sessions) > 0 && (retained == "" || len(bindings.Sessions) > 1 || !bindings.Sessions[retained]) {
				reason = bindingConflict
			}
			unlock()
			return reason
		}
		for _, i := range removedIndexes {
			if !next.Enabled && target != "" && a.multiProxyURLLocked(old.Proxies[i].RouteID()) == target {
				continue
			}
			if requireDrain && !old.IsDraining(old.Proxies[i]) {
				unlock()
				return egressConflict("请先在代理出口监控中排空要移除的出口")
			}
			if reason := a.removalConflict(old.Proxies[i].RouteID(), bindings); reason != "" {
				unlock()
				return reason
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
