package auth

import (
	"context"
	"encoding/json"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security"
)

const MultiProxyCredentialKey = "multi_proxy"

type MultiProxyEntry struct {
	ProxyID     int64  `json:"proxy_id,omitempty"`
	ProxyURL    string `json:"proxy_url,omitempty"`
	Concurrency int64  `json:"concurrency"`
	CountryCode string `json:"country_code,omitempty"`
}

type MultiProxyConfig struct {
	Enabled     bool              `json:"enabled"`
	Proxies     []MultiProxyEntry `json:"proxies"`
	DrainingIDs []int64           `json:"draining_ids,omitempty"`
}

func ParseMultiProxyConfig(raw string) MultiProxyConfig {
	var cfg MultiProxyConfig
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			// A damaged explicit route must not silently fall back to direct egress.
			log.Print("多代理配置无法解析，暂停该账号出站")
			return MultiProxyConfig{Enabled: true, Proxies: []MultiProxyEntry{}}
		}
	}
	return cfg
}

// RouteID is the lease and drain key. Manual IDs stay internal because an
// int64 hash cannot be round-tripped through a JavaScript number.
func (entry MultiProxyEntry) RouteID() int64 {
	if entry.ProxyID == 0 && strings.TrimSpace(entry.ProxyURL) != "" {
		return manualProxyID(strings.TrimSpace(entry.ProxyURL))
	}
	return entry.ProxyID
}

func (cfg MultiProxyConfig) IsDraining(entry MultiProxyEntry) bool {
	return len(cfg.DrainingIDs) != 0 && slices.Contains(cfg.DrainingIDs, entry.RouteID())
}

func manualProxyID(url string) int64 {
	return int64(affinityKeyHash(url)) | (-1 << 63)
}

type multiProxyRoute struct {
	MultiProxyEntry
	url      string
	draining bool
}

// All mutable state belongs to the account mutex. Counts survive a config
// change, even when a busy proxy is removed and immediately re-added.
type multiProxyState struct {
	config    MultiProxyConfig
	routes    []multiProxyRoute
	capacity  int64
	occupied  map[int64]int64
	fixed     map[string]int64 // 切换前的请求以实际地址归还，兼容池 ID 与手填地址
	stats     map[int64]*multiProxyStats
	history   *proxyObservationHistory
	single    *multiProxyStats
	singleKey uint64 // Fingerprint of the configured URL, independent of pool selections.
	wake      chan struct{}
}

func (m *multiProxyState) notify() {
	if m.wake != nil {
		close(m.wake)
		m.wake = nil
	}
}

// Preferred accounts bypass session selection. Recover the existing proxy
// for compaction without changing the account or the upstream cache key.
func (s *Store) SessionProxyForAccount(key string, accountID int64) string {
	if s == nil || s.GetAffinityMode() == AffinityModeOff {
		return ""
	}
	binding, ok := s.lookupSessionAffinity(key)
	if ok && binding.accountID == accountID && time.Now().Before(binding.expiresAt) {
		return binding.proxyURL
	}
	return ""
}

func (a *Account) PreserveSessionAffinity() SessionAffinityGuard {
	return SessionAffinityGuard{preserveAccountID: a.DBID}
}

// IsProxyFailover marks attempts whose route must not be published before success.
func (g SessionAffinityGuard) IsProxyFailover() bool {
	return g.deferProxyBinding
}

// A borrowed proxy may share the account ID with the healthy original binding.
func (s *Store) UnbindSessionAffinityWithGuard(key string, accountID int64, guard SessionAffinityGuard) {
	if guard.preserveAccountID != accountID {
		s.UnbindSessionAffinity(key, accountID)
	}
}

func (a *Account) MultiProxyEnabled() bool {
	return a != nil && a.multiProxyEnabled.Load()
}

// SetMultiProxyConfig is for newly constructed accounts, before AddAccounts.
func (a *Account) SetMultiProxyConfig(cfg MultiProxyConfig) {
	if cfg.Enabled {
		a.multiProxy = &multiProxyState{config: cfg, occupied: make(map[int64]int64)}
		a.multiProxyEnabled.Store(true)
	}
}

func (a *Account) multiProxyConfigLocked() MultiProxyConfig {
	if a.multiProxy == nil {
		return MultiProxyConfig{}
	}
	return a.multiProxy.config
}

func (a *Account) MultiProxyURL(proxyID int64) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.multiProxyURLLocked(proxyID)
}

func (a *Account) multiProxyURLLocked(proxyID int64) string {
	if a.multiProxy != nil {
		for _, route := range a.multiProxy.routes {
			if route.ProxyID == proxyID {
				return route.url
			}
		}
	}
	return ""
}

// The index is immutable after publication. Resolving it under the account
// lock never needs to nest the store lock inside the account lock.
type enabledProxyIndex map[int64]string

func indexEnabledProxies(rows []*database.ProxyRow) enabledProxyIndex {
	index := make(enabledProxyIndex, len(rows))
	for _, row := range rows {
		if row != nil && row.ID > 0 {
			index[row.ID] = strings.TrimSpace(row.URL)
		}
	}
	return index
}

// Promotion and route publication must agree on which exits are usable.
func (index *enabledProxyIndex) resolve(entry MultiProxyEntry) string {
	url := strings.TrimSpace(entry.ProxyURL)
	if entry.ProxyID > 0 && index != nil {
		url = (*index)[entry.ProxyID]
	} else if entry.ProxyID != 0 {
		return ""
	}
	if url == "" || entry.Concurrency <= 0 {
		return ""
	}
	if _, err := security.ParseProxyURL(url); err != nil {
		return ""
	}
	return url
}

// Retire only routes that actually disappear. The fixed maintenance route
// can also carry a live WS binding across a change of business routing mode.
func (s *Store) setMultiProxyLocked(a *Account, cfg MultiProxyConfig) (changed bool, removed []string, retireAll bool) {
	wasEnabled := a.MultiProxyEnabled()
	if !cfg.Enabled && !wasEnabled {
		return false, nil, false
	}
	if a.multiProxy == nil {
		a.SetMultiProxyConfig(cfg)
	}
	m := a.multiProxy
	m.config = cfg
	var routes []multiProxyRoute
	var capacity int64
	if index := s.enabledProxies.Load(); cfg.Enabled {
		for _, entry := range cfg.Proxies {
			url := index.resolve(entry)
			if url == "" {
				continue
			}
			// 手填出口只在运行时分配稳定的负数标识，供重试、在途计数和 Live 续接使用。
			entry.ProxyID = entry.RouteID()
			// 国家标注只保存在配置和监控快照中，不参与运行时线路比较。
			entry.CountryCode = ""
			routes = append(routes, multiProxyRoute{MultiProxyEntry: entry, url: url, draining: cfg.IsDraining(entry)})
			capacity += entry.Concurrency
		}
	}
	if wasEnabled == cfg.Enabled && slices.Equal(m.routes, routes) {
		return false, nil, false
	}
	now := time.Now()
	if len(m.fixed) != 0 {
		m.trackFixed(m.routes, now, -1)
	}
	fixed := strings.TrimSpace(a.ProxyURL)
	if !wasEnabled {
		retireAll = !slices.ContainsFunc(routes, func(r multiProxyRoute) bool { return r.url == fixed })
	} else {
		for _, old := range m.routes {
			if !cfg.Enabled && old.url == fixed {
				continue
			}
			if !slices.ContainsFunc(routes, func(r multiProxyRoute) bool { return old.url == r.url }) {
				removed = append(removed, old.url)
				// 同一池 ID 更换地址时，旧请求仍向旧统计对象回报。
				if slices.ContainsFunc(routes, func(r multiProxyRoute) bool { return old.ProxyID == r.ProxyID }) {
					delete(m.stats, old.ProxyID)
				}
			}
		}
	}
	if len(m.fixed) != 0 {
		m.trackFixed(routes, now, 1)
	}
	m.routes, m.capacity = routes, capacity
	a.multiProxyEnabled.Store(cfg.Enabled)
	m.notify()
	return true, removed, retireAll
}

func (s *Store) ApplyAccountMultiProxy(id int64, cfg MultiProxyConfig) bool {
	a := s.FindByID(id)
	if a == nil {
		return false
	}
	s.updateMultiProxy(a, &cfg)
	return true
}

func (s *Store) updateMultiProxy(a *Account, cfg *MultiProxyConfig) bool {
	a.mu.Lock()
	if cfg == nil {
		cfg = &a.multiProxy.config
	}
	if cfg.Enabled && !a.isNativeCodexBearerLocked() {
		cfg = &MultiProxyConfig{}
	}
	changed, removed, retireAll := s.setMultiProxyLocked(a, *cfg)
	if changed {
		a.recomputeSchedulerLocked(s.maxConcurrency.Load())
	}
	a.mu.Unlock()
	if retireAll || len(removed) > 0 {
		s.retireAccountConnections(a.DBID, removed...)
	}
	if changed {
		s.invalidateRoutingSchedulers()
		s.fastSchedulerUpdate(a)
	}
	return changed
}

func (s *Store) refreshMultiProxyAccounts() {
	// Synchronize snapshot capture with an AddAccounts already resolving routes.
	s.accountMutationMu.Lock()
	accounts := s.accountSnapshotAccounts()
	s.accountMutationMu.Unlock()
	for _, a := range accounts {
		if a.MultiProxyEnabled() {
			s.updateMultiProxy(a, nil)
		}
	}
}

// AcquireFixedProxy 在发布多出口配置的同一把锁下登记单出口请求。
// 若选号后配置刚好已切换，调用方须重新按多出口规则取得租约。
func (a *Account) AcquireFixedProxy(url string, guard *SessionAffinityGuard) (*MultiProxyLease, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.MultiProxyEnabled() {
		return nil, false
	}
	if !a.isNativeCodexBearerLocked() {
		return nil, true
	}
	if a.multiProxy == nil {
		a.multiProxy = &multiProxyState{occupied: make(map[int64]int64)}
	}
	m := a.multiProxy
	if m.fixed == nil {
		m.fixed = make(map[string]int64)
	}
	m.fixed[url]++
	key := affinityKeyHash(strings.TrimSpace(a.ProxyURL))
	if m.single == nil || m.singleKey != key {
		m.singleKey = key
		m.single = &multiProxyStats{history: &proxyObservationHistory{}}
	}
	m.single.dispatch(time.Now())
	lease := &MultiProxyLease{account: a, URL: url, stats: m.single}
	lease.refs.Store(1)
	if guard != nil {
		guard.proxyLease = lease
	}
	return lease, true
}

func (m *multiProxyState) used(id int64, url string) int64 {
	return m.occupied[id] + m.fixed[url]
}

// A lease counts a business attempt, including any worker that is still
// finishing an abandoned response. HTTP/2 streams count separately.
type MultiProxyLease struct {
	URL        string
	ProxyID    int64
	account    *Account
	refs       atomic.Int64
	released   atomic.Bool
	stats      *multiProxyStats
	failover   bool
	recorded   atomic.Bool
	overloaded atomic.Bool

	// Protected by account.mu, including callbacks from background workers.
	accepted, usageRecorded, retry bool
	sent, ws                       bool
	beforeContent, committed       bool
}

func (l *MultiProxyLease) Hold() func() {
	for refs := l.refs.Load(); refs > 0; refs = l.refs.Load() {
		if l.refs.CompareAndSwap(refs, refs+1) {
			return sync.OnceFunc(l.drop)
		}
	}
	return nil
}

func (l *MultiProxyLease) Release() {
	if l != nil && !l.released.Swap(true) {
		l.drop()
	}
}

func (l *MultiProxyLease) drop() {
	if l.refs.Add(-1) != 0 {
		return
	}
	a := l.account
	a.mu.Lock()
	m := a.multiProxy
	if l.stats != nil {
		l.recordRelease(m, time.Now())
	}
	if l.ProxyID == 0 {
		m.fixed[l.URL]--
		if m.fixed[l.URL] == 0 {
			delete(m.fixed, l.URL)
		}
	} else {
		m.occupied[l.ProxyID]--
		if m.occupied[l.ProxyID] == 0 {
			delete(m.occupied, l.ProxyID)
		}
	}
	m.notify()
	a.mu.Unlock()
}

// The account-wide limit reserves space for strict continuations. Fresh
// selection must not spend that space when the remaining routes are full.
func (a *Account) hasFreshEgressCapacity() bool {
	if !a.MultiProxyEnabled() {
		return true
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	m := a.multiProxy
	if len(m.config.DrainingIDs) == 0 && len(m.fixed) == 0 {
		return true
	}
	for _, route := range m.routes {
		if !route.draining && m.used(route.ProxyID, route.url) < route.Concurrency {
			return true
		}
	}
	return false
}

type failedProxyRoute struct {
	id  int64
	url string
}

// Fresh sessions prefer the lowest utilization. Stable tie-breaking keeps
// repeated prefixes on the same route even before affinity is published.
func (m *multiProxyState) choose(key, preferred string, strict, wait bool, failed *failedProxyRoute) (multiProxyRoute, bool) {
	start := int(affinityKeyHash(key) % uint64(len(m.routes)))
	var best multiProxyRoute
	var preferredBusy bool
	bestLoad := 1.0
	for i := range m.routes {
		r := m.routes[(start+i)%len(m.routes)]
		if failed != nil && (r.ProxyID == failed.id || r.url == failed.url) {
			continue
		}
		if r.draining && (!strict || r.url != preferred) {
			continue
		}
		used := m.used(r.ProxyID, r.url)
		if r.url == preferred {
			if used < r.Concurrency {
				return r, false
			}
			preferredBusy = true
		}
		if used < r.Concurrency {
			load := float64(used) / float64(r.Concurrency)
			if best.url == "" || load < bestLoad {
				best, bestLoad = r, load
			}
		}
	}
	if (strict && preferred != "") || (preferredBusy && wait) {
		return multiProxyRoute{}, preferredBusy
	}
	return best, preferredBusy
}

func (a *Account) AcquireMultiProxy(ctx context.Context, key, preferred string, wait time.Duration, strict bool, guard *SessionAffinityGuard) *MultiProxyLease {
	return a.acquireMultiProxy(ctx, key, preferred, wait, strict, guard, nil)
}

// TryAcquireAlternateProxy never waits for capacity. A pool reload can move
// the failed address to a different ID, so exclude both independently.
func (a *Account) TryAcquireAlternateProxy(ctx context.Context, key string, failedID int64, failedURL string, guard *SessionAffinityGuard) *MultiProxyLease {
	failed := failedProxyRoute{id: failedID, url: strings.TrimSpace(failedURL)}
	return a.acquireMultiProxy(ctx, key, "", 0, false, guard, &failed)
}

func (a *Account) acquireMultiProxy(ctx context.Context, key, preferred string, wait time.Duration, strict bool, guard *SessionAffinityGuard, failed *failedProxyRoute) *MultiProxyLease {
	var timer *time.Timer
	for {
		a.mu.Lock()
		m := a.multiProxy
		if !a.MultiProxyEnabled() || len(m.routes) == 0 || ResinEgressEnabled() || ctx.Err() != nil || accountDispatchBlocked(a) {
			a.mu.Unlock()
			return nil
		}
		r, busy := m.choose(key, preferred, strict, wait > 0, failed)
		if r.url != "" {
			m.occupied[r.ProxyID]++
			stats := m.recordDispatch(r.ProxyID, time.Now())
			if failed != nil {
				stats.totalFailovers++
			}
			a.mu.Unlock()
			lease := &MultiProxyLease{account: a, ProxyID: r.ProxyID, URL: r.url, stats: stats, failover: failed != nil}
			lease.refs.Store(1)
			if guard != nil {
				guard.proxyLease = lease
				if failed != nil {
					guard.deferProxyBinding = true
				}
				// Borrowing another exit during drain must not move a sticky
				// binding still required by a strict continuation.
				if preferred != "" && r.url != preferred {
					guard.preserveAccountID = a.DBID
				}
			}
			return lease
		}
		if wait <= 0 || (strict && preferred != "" && !busy) {
			a.mu.Unlock()
			return nil
		}
		if m.wake == nil {
			m.wake = make(chan struct{})
		}
		wake := m.wake
		a.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(wait)
			defer timer.Stop()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-timer.C:
			wait = 0
		}
	}
}
