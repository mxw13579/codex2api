package auth

import (
	"sort"
	"strings"
	"time"

	"github.com/codex2api/security"
)

type MultiProxySnapshot struct {
	SampledAt time.Time                `json:"sampled_at"`
	Exits     []MultiProxyExitSnapshot `json:"exits"`
}

type MultiProxyExitSnapshot struct {
	Index                int        `json:"index"`
	ProxyID              int64      `json:"proxy_id,omitempty"`
	CountryCode          string     `json:"country_code,omitempty"`
	Endpoint             string     `json:"endpoint"`
	Draining             bool       `json:"draining"`
	Available            bool       `json:"available"`
	Concurrency          int64      `json:"concurrency"`
	Occupied             int64      `json:"occupied"`
	StickySessions       int        `json:"sticky_sessions"`
	Dispatches60s        int64      `json:"dispatches_60s"`
	Success60s           int64      `json:"success_60s"`
	Success10s           int64      `json:"success_10s"`
	TotalDispatches      int64      `json:"total_dispatches"`
	TotalSuccess         int64      `json:"total_success"`
	Total429             int64      `json:"total_429"`
	Total5xx             int64      `json:"total_5xx"`
	TotalTransportErrors int64      `json:"total_transport_errors"`
	TotalDialTimeouts    int64      `json:"total_dial_timeouts"`
	Errors60s            int64      `json:"errors_60s"`
	LastSuccessAt        *time.Time `json:"last_success_at,omitempty"`
	LastErrorAt          *time.Time `json:"last_error_at,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
	Buckets5s            [12]int64  `json:"buckets_5s"`
	WSBusy               int        `json:"ws_busy"`
	WSIdle               int        `json:"ws_idle"`
	WSDialing            int        `json:"ws_dialing"`
	RouteURL             string     `json:"-"`
}

// Each series is appended under Account.mu. Keep exact event times so the
// windows end at sampled_at, including when it falls between whole seconds.
type multiProxyTimes []int64

func (times *multiProxyTimes) add(now time.Time) {
	cutoff := now.Add(-time.Minute).UnixNano()
	for len(*times) > 0 && (*times)[0] <= cutoff {
		*times = (*times)[1:]
	}
	*times = append(*times, now.UnixNano())
}

func (times multiProxyTimes) through(at time.Time) int {
	end := at.UnixNano()
	return sort.Search(len(times), func(i int) bool { return times[i] > end })
}

func (times multiProxyTimes) lastMinute(now time.Time) int64 {
	return int64(times.through(now) - times.through(now.Add(-time.Minute)))
}

type multiProxyStats struct {
	dispatches, successes, errors multiProxyTimes
	totalDispatches, totalSuccess int64
	total429, total5xx            int64
	transportErrors, dialTimeouts int64
	lastSuccessAt, lastErrorAt    time.Time
	lastError                     string
}

func (m *multiProxyState) recordDispatch(id int64, now time.Time) *multiProxyStats {
	if m.stats == nil {
		m.stats = make(map[int64]*multiProxyStats)
	}
	stats := m.stats[id]
	if stats == nil {
		stats = &multiProxyStats{}
		m.stats[id] = stats
	}
	stats.totalDispatches++
	stats.dispatches.add(now)
	return stats
}

// RecordResult accepts the first business outcome independently of Release
// and worker holds. A cancellation consumes the outcome without scoring it.
func (l *MultiProxyLease) RecordResult(status int, failure string) {
	if l == nil || l.stats == nil || l.recorded.Swap(true) || failure == "canceled" {
		return
	}
	a := l.account
	a.mu.Lock()
	defer a.mu.Unlock()
	stats := l.stats
	now := time.Now()
	if status >= 200 && status < 300 && failure == "" {
		stats.totalSuccess++
		stats.successes.add(now)
		stats.lastSuccessAt = now
		return
	}

	// Never retain arbitrary upstream or transport error text.
	switch failure {
	case "dial_timeout", "dial_failed", "transport":
		stats.transportErrors++
		if failure == "dial_timeout" {
			stats.dialTimeouts++
		}
	case "rate_limit", "server", "upstream":
	default:
		switch {
		case status == 429:
			failure = "rate_limit"
		case status >= 500 && status < 600:
			failure = "server"
		default:
			failure = "upstream"
		}
	}
	if failure == "rate_limit" {
		stats.total429++
	}
	if failure == "server" {
		stats.total5xx++
	}
	stats.errors.add(now)
	stats.lastErrorAt, stats.lastError = now, failure
}

func (stats *multiProxyStats) snapshot(exit *MultiProxyExitSnapshot, now time.Time) {
	exit.TotalDispatches = stats.totalDispatches
	exit.TotalSuccess = stats.totalSuccess
	exit.Total429 = stats.total429
	exit.Total5xx = stats.total5xx
	exit.TotalTransportErrors = stats.transportErrors
	exit.TotalDialTimeouts = stats.dialTimeouts
	exit.Dispatches60s = stats.dispatches.lastMinute(now)
	exit.Errors60s = stats.errors.lastMinute(now)
	if at := stats.lastErrorAt; !at.IsZero() {
		exit.LastErrorAt = &at
		exit.LastError = stats.lastError
	}
	if at := stats.lastSuccessAt; !at.IsZero() {
		exit.LastSuccessAt = &at
		end := stats.successes.through(now)
		for i := len(exit.Buckets5s) - 1; i >= 0 && end > 0; i-- {
			now = now.Add(-5 * time.Second)
			start := stats.successes.through(now)
			exit.Buckets5s[i] = int64(end - start)
			exit.Success60s += exit.Buckets5s[i]
			end = start
		}
		exit.Success10s = exit.Buckets5s[10] + exit.Buckets5s[11]
	}
}

func multiProxyEndpoint(raw string) string {
	u, err := security.ParseProxyURL(raw)
	if err != nil {
		return ""
	}
	// An unescaped separator inside userinfo may make a numeric password
	// look like a port and leave the real host in the path, query or fragment.
	if strings.Contains(u.Path, "@") || strings.Contains(u.RawQuery, "@") || strings.Contains(u.Fragment, "@") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (a *Account) multiProxySnapshot(now time.Time) (MultiProxySnapshot, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.MultiProxyEnabled() {
		return MultiProxySnapshot{}, false
	}
	m := a.multiProxy
	urls := make(map[int64]string, len(m.routes))
	for _, route := range m.routes {
		urls[route.ProxyID] = route.url
	}
	resin := ResinEgressEnabled()
	exits := make([]MultiProxyExitSnapshot, len(m.config.Proxies))
	for i, entry := range m.config.Proxies {
		exit := &exits[i]
		exit.Index, exit.Concurrency = i, entry.Concurrency
		exit.CountryCode = entry.CountryCode
		id := entry.RouteID()
		exit.Draining = m.config.IsDraining(entry)
		if id > 0 {
			exit.ProxyID = id
		} else if id < 0 {
			if urls[id] == "" {
				exit.Endpoint = multiProxyEndpoint(entry.ProxyURL)
			}
		} else {
			continue
		}
		exit.RouteURL = urls[id]
		exit.Available = exit.RouteURL != "" && entry.Concurrency > 0 && !resin
		exit.Occupied = m.used(id, exit.RouteURL)
		if stats := m.stats[id]; stats != nil {
			stats.snapshot(exit, now)
		}
	}
	return MultiProxySnapshot{SampledAt: now, Exits: exits}, true
}

// MultiProxySnapshots reads local state only. Index the requested routes
// before taking sessionMu so each binding is visited once without nested locks.
func (s *Store) MultiProxySnapshots(ids []int64, now time.Time) map[int64]MultiProxySnapshot {
	snapshots := make(map[int64]MultiProxySnapshot, len(ids))
	type routeKey struct {
		accountID int64
		url       string
	}
	routes := make(map[routeKey]*MultiProxyExitSnapshot)
	for _, id := range ids {
		if _, ok := snapshots[id]; ok {
			continue
		}
		account := s.FindByID(id)
		if account == nil {
			continue
		}
		snapshot, ok := account.multiProxySnapshot(now)
		if !ok {
			continue
		}
		snapshots[id] = snapshot
		for i := range snapshot.Exits {
			exit := &snapshot.Exits[i]
			if exit.RouteURL == "" {
				continue
			}
			exit.Endpoint = multiProxyEndpoint(exit.RouteURL)
			if exit.Available {
				routes[routeKey{id, exit.RouteURL}] = exit
			}
		}
	}
	if len(routes) == 0 || s.GetAffinityMode() == AffinityModeOff {
		return snapshots
	}
	s.sessionMu.RLock()
	for _, binding := range s.sessionBindings {
		if !binding.expiresAt.After(now) {
			continue
		}
		if exit := routes[routeKey{binding.accountID, binding.proxyURL}]; exit != nil {
			exit.StickySessions++
		}
	}
	s.sessionMu.RUnlock()
	return snapshots
}
