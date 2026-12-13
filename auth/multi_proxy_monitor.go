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
	Single    bool                     `json:"single,omitempty"`
	History   []ProxyObservationMinute `json:"history,omitempty"`
}

type MultiProxyExitSnapshot struct {
	Index                  int        `json:"index"`
	ProxyID                int64      `json:"proxy_id,omitempty"`
	CountryCode            string     `json:"country_code,omitempty"`
	Endpoint               string     `json:"endpoint"`
	Draining               bool       `json:"draining"`
	Available              bool       `json:"available"`
	Concurrency            int64      `json:"concurrency"`
	Occupied               int64      `json:"occupied"`
	StickySessions         int        `json:"sticky_sessions"`
	Dispatches60s          int64      `json:"dispatches_60s"`
	Success60s             int64      `json:"success_60s"`
	Success10s             int64      `json:"success_10s"`
	TotalDispatches        int64      `json:"total_dispatches"`
	TotalSuccess           int64      `json:"total_success"`
	TotalFailovers         int64      `json:"total_failovers"`
	TotalFailoverSuccess   int64      `json:"total_failover_success"`
	Total429               int64      `json:"total_429"`
	Total5xx               int64      `json:"total_5xx"`
	TotalTransportErrors   int64      `json:"total_transport_errors"`
	TotalDialTimeouts      int64      `json:"total_dial_timeouts"`
	Errors60s              int64      `json:"errors_60s"`
	LastSuccessAt          *time.Time `json:"last_success_at,omitempty"`
	LastErrorAt            *time.Time `json:"last_error_at,omitempty"`
	LastError              string     `json:"last_error,omitempty"`
	Buckets5s              [12]int64  `json:"buckets_5s"`
	WSBusy                 int        `json:"ws_busy"`
	WSIdle                 int        `json:"ws_idle"`
	WSDialing              int        `json:"ws_dialing"`
	PeakOccupied60s        int64      `json:"peak_occupied_60s"`
	Sent1s                 int64      `json:"sent_1s"`
	Sent10s                int64      `json:"sent_10s"`
	Sent60s                int64      `json:"sent_60s"`
	Accepted60s            int64      `json:"accepted_60s"`
	Retries60s             int64      `json:"retries_60s"`
	Overloaded60s          int64      `json:"overloaded_60s"`
	Overloaded10s          int64      `json:"overloaded_10s"`
	TotalOverloaded        int64      `json:"total_overloaded"`
	InputTokens60s         int64      `json:"input_tokens_60s"`
	OutputTokens60s        int64      `json:"output_tokens_60s"`
	CachedTokens60s        int64      `json:"cached_tokens_60s"`
	UsageSamples60s        int64      `json:"usage_samples_60s"`
	WSSent60s              int64      `json:"ws_sent_60s"`
	HTTPSent60s            int64      `json:"http_sent_60s"`
	WSOverloaded60s        int64      `json:"ws_overloaded_60s"`
	HTTPOverloaded60s      int64      `json:"http_overloaded_60s"`
	WSNew60s               int64      `json:"ws_new_60s"`
	WSHandshakes60s        int64      `json:"ws_handshakes_60s"`
	WSHandshakeFailures60s int64      `json:"ws_handshake_failures_60s"`
	WSReadFailures60s      int64      `json:"ws_read_failures_60s"`
	WSIdleFailedFrames60s  int64      `json:"ws_idle_failed_frames_60s"`
	WSPeerCloses60s        int64      `json:"ws_peer_closes_60s"`
	WSReused60s            int64      `json:"ws_reused_60s"`
	HTTPNew60s             int64      `json:"http_new_60s"`
	HTTPReused60s          int64      `json:"http_reused_60s"`
	WSSuccess60s           int64      `json:"ws_success_60s"`
	HTTPSuccess60s         int64      `json:"http_success_60s"`
	RateLimited60s         int64      `json:"rate_limited_60s"`
	TransportErrors60s     int64      `json:"transport_errors_60s"`
	RouteURL               string     `json:"-"`

	History                    []ProxyObservationMinute `json:"history,omitempty"`
	BeforeContentOverloaded60s int64                    `json:"before_content_overloaded_60s"`
	CommittedOverloaded60s     int64                    `json:"committed_overloaded_60s"`
	RetryOverloaded60s         int64                    `json:"retry_overloaded_60s"`
}

// Each series is appended under Account.mu. Keep exact event times so the
// windows end at sampled_at, including when it falls between whole seconds.
type multiProxyTimes []int64

func (times *multiProxyTimes) add(now time.Time) {
	series := *times
	expired := series.through(now.Add(-time.Minute))
	if expired > len(series)/2 {
		// Force append to move a small surviving tail off a burst-sized array.
		series = series[:len(series):len(series)]
	}
	*times = append(series[expired:], now.UnixNano())
}

func (times multiProxyTimes) through(at time.Time) int {
	end := at.UnixNano()
	if len(times) == 0 || times[0] > end {
		return 0
	}
	if times[len(times)-1] <= end {
		return len(times)
	}
	return sort.Search(len(times), func(i int) bool { return times[i] > end })
}

func (times multiProxyTimes) inWindow(now time.Time, width time.Duration) int64 {
	return int64(times.through(now) - times.through(now.Add(-width)))
}

func (times multiProxyTimes) lastMinute(now time.Time) int64 {
	return times.inWindow(now, time.Minute)
}

type multiProxyStats struct {
	dispatches, successes, errors multiProxyTimes
	totalDispatches, totalSuccess int64
	totalFailovers                int64
	totalFailoverSuccess          int64
	total429, total5xx            int64
	transportErrors, dialTimeouts int64
	lastSuccessAt, lastErrorAt    time.Time
	lastError                     string
	routeHistory                  *proxyObservationHistory
	nextPrune                     int64
	totalOverloaded               int64
	seconds                       [60]*proxyObservationSecond
	history                       *proxyObservationHistory

	wsNew, wsReused, httpSent, retries multiProxyTimes
	wsOverloaded, httpOverloaded       multiProxyTimes
	unsentOverloaded                   multiProxyTimes
	uncommittedOverloaded              multiProxyTimes
	committedOverloaded                multiProxyTimes
	retryOverloaded                    multiProxyTimes
}

func (m *multiProxyState) recordDispatch(id int64, now time.Time) *multiProxyStats {
	stats := m.routeStats(id)
	stats.dispatch(now)
	return stats
}

func (m *multiProxyState) routeStats(id int64) *multiProxyStats {
	if m.stats == nil {
		m.stats = make(map[int64]*multiProxyStats)
	}
	if m.stats[id] == nil {
		m.stats[id] = &multiProxyStats{history: m.multiHistory(), routeHistory: &proxyObservationHistory{}}
	}
	return m.stats[id]
}

func (stats *multiProxyStats) dispatch(now time.Time) {
	// After a traffic change some series may never receive another append.
	// Check only their newest timestamps, at most once per minute per exit.
	if now.Unix() >= stats.nextPrune {
		stats.nextPrune = now.Unix() + 60
		cutoff := now.Add(-time.Minute).UnixNano()
		for _, series := range [...]*multiProxyTimes{
			&stats.successes, &stats.errors, &stats.retries,
			&stats.wsNew, &stats.wsReused, &stats.httpSent,
			&stats.wsOverloaded, &stats.httpOverloaded, &stats.unsentOverloaded,
			&stats.uncommittedOverloaded, &stats.committedOverloaded, &stats.retryOverloaded,
		} {
			if n := len(*series); n > 0 && (*series)[n-1] <= cutoff {
				*series = nil
			}
		}
	}
	stats.totalDispatches++
	stats.dispatches.add(now)
	stats.history.changeOccupied(now, 1)
	if stats.routeHistory != nil {
		stats.routeHistory.changeOccupied(now, 1)
	}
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
	second := stats.second(now)
	success := status >= 200 && status < 300 && failure == ""
	stats.eachMinute(now, func(minute *ProxyObservationMinute) {
		if success {
			minute.Success++
		} else {
			minute.Errors++
			if failure == "overloaded" {
				minute.Overloaded++
				if l.retry {
					minute.RetryOverloaded++
				}
			}
		}
	})
	if success {
		if l.sent {
			if l.ws {
				second.wsSuccess++
			} else {
				second.httpSuccess++
			}
		}
		stats.totalSuccess++
		if l.failover {
			stats.totalFailoverSuccess++
		}
		stats.successes.add(now)
		stats.lastSuccessAt = now
		return
	}

	// Never retain arbitrary upstream or transport error text.
	switch failure {
	case "overloaded":
		stats.totalOverloaded++
		if status != 429 {
			stats.total5xx++
		}
		switch {
		case !l.sent:
			stats.unsentOverloaded.add(now)
		case l.ws:
			stats.wsOverloaded.add(now)
		default:
			stats.httpOverloaded.add(now)
		}
		if l.beforeContent {
			if l.committed {
				stats.committedOverloaded.add(now)
			} else {
				stats.uncommittedOverloaded.add(now)
			}
		}
		if l.retry {
			stats.retryOverloaded.add(now)
		}
	case "dial_timeout", "dial_failed", "transport":
		second.transportErrors++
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
	if failure == "rate_limit" || (failure == "overloaded" && status == 429) {
		second.rateLimited++
		stats.total429++
	}
	if failure == "server" {
		stats.total5xx++
	}
	stats.errors.add(now)
	stats.lastErrorAt, stats.lastError = now, failure
}

func (stats *multiProxyStats) snapshot(exit *MultiProxyExitSnapshot, now time.Time) {
	stats.snapshotObservations(exit, now)
	exit.TotalDispatches = stats.totalDispatches
	exit.TotalSuccess = stats.totalSuccess
	exit.TotalFailovers = stats.totalFailovers
	exit.TotalFailoverSuccess = stats.totalFailoverSuccess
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

func (a *Account) proxyObservationSnapshot(now time.Time, includeSingle, detail bool) (MultiProxySnapshot, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.MultiProxyEnabled() {
		if !includeSingle || !a.isNativeCodexBearerLocked() {
			return MultiProxySnapshot{}, false
		}
		return a.singleProxySnapshotLocked(now, detail), true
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
		exit.PeakOccupied60s = exit.Occupied
		stats := m.stats[id]
		if stats != nil {
			stats.snapshot(exit, now)
		}
		if detail {
			var history *proxyObservationHistory
			if stats != nil {
				history = stats.routeHistory
			}
			exit.History = history.snapshot(now)
		}
	}
	snapshot := MultiProxySnapshot{SampledAt: now, Exits: exits}
	if detail {
		snapshot.History = m.history.snapshot(now)
	}
	return snapshot, true
}

// MultiProxySnapshots reads local state only. Index the requested routes
// before taking sessionMu so each binding is visited once without nested locks.
func (s *Store) MultiProxySnapshots(ids []int64, now time.Time) map[int64]MultiProxySnapshot {
	return s.proxySnapshots(ids, now, false, 0)
}

// ProxyObservationSnapshots includes native single exits. Only the selected
// account needs the minute series, and list reads never allocate stored buckets.
func (s *Store) ProxyObservationSnapshots(ids []int64, now time.Time, detailID int64) map[int64]MultiProxySnapshot {
	return s.proxySnapshots(ids, now, true, detailID)
}

func (s *Store) proxySnapshots(ids []int64, now time.Time, includeSingle bool, detailID int64) map[int64]MultiProxySnapshot {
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
		snapshot, ok := account.proxyObservationSnapshot(now, includeSingle, detailID > 0 && id == detailID)
		if !ok {
			continue
		}
		snapshots[id] = snapshot
		for i := range snapshot.Exits {
			exit := &snapshot.Exits[i]
			if exit.RouteURL != "" {
				exit.Endpoint = multiProxyEndpoint(exit.RouteURL)
			} else if !snapshot.Single {
				continue
			}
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
		exit := routes[routeKey{binding.accountID, binding.proxyURL}]
		if exit == nil {
			exit = routes[routeKey{binding.accountID, ""}]
		}
		if exit != nil {
			exit.StickySessions++
		}
	}
	s.sessionMu.RUnlock()
	return snapshots
}
