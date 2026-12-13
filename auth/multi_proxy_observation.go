package auth

import (
	"strings"
	"sync"
	"time"
)

// All rings and lease observation flags are protected by Account.mu. A lease
// keeps its original stats (and hence its mode's history) even after a reload.
type ProxyObservationMinute struct {
	Minute          int64 `json:"minute"`
	Sent            int64 `json:"sent"`
	Success         int64 `json:"success"`
	Errors          int64 `json:"errors"`
	Overloaded      int64 `json:"overloaded"`
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	PeakOccupied    int64 `json:"peak_occupied"`
	WSSent          int64 `json:"ws_sent"`
	HTTPSent        int64 `json:"http_sent"`
	Retries         int64 `json:"retries"`
	RetryOverloaded int64 `json:"retry_overloaded"`
	CachedTokens    int64 `json:"cached_tokens"`
	WSReused        int64 `json:"ws_reused"`
	proxyWSCounts
}

type proxyWSCounts struct {
	WSHandshakes        int64 `json:"ws_handshakes"`
	WSHandshakeFailures int64 `json:"ws_handshake_failures"`
	WSReadFailures      int64 `json:"ws_read_failures"`
	WSIdleFailedFrames  int64 `json:"ws_idle_failed_frames"`
	WSPeerCloses        int64 `json:"ws_peer_closes"`
}

// A connection can outlive its first request. Keep only the original counters
// and their lock, so a late close never retains a request or charges a new route.
type ProxyWSObserver struct {
	mu    *sync.RWMutex
	stats *multiProxyStats
}

func (l *MultiProxyLease) WSObserver() *ProxyWSObserver {
	if l == nil || l.stats == nil {
		return nil
	}
	return &ProxyWSObserver{mu: &l.account.mu, stats: l.stats}
}

func (o *ProxyWSObserver) update(record func(*proxyWSCounts)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	record(&o.stats.second(now).proxyWSCounts)
	o.stats.eachMinute(now, func(m *ProxyObservationMinute) { record(&m.proxyWSCounts) })
}

func (o *ProxyWSObserver) RecordHandshake(success bool) {
	o.update(func(c *proxyWSCounts) {
		if success {
			c.WSHandshakes++
		} else {
			c.WSHandshakeFailures++
		}
	})
}

func (o *ProxyWSObserver) RecordReadClose(peer, idleFailedFrame bool) {
	o.update(func(c *proxyWSCounts) {
		if peer {
			c.WSPeerCloses++
			return
		}
		c.WSReadFailures++
		if idleFailedFrame {
			c.WSIdleFailedFrames++
		}
	})
}

const proxyHistoryMinutes = 15

type proxyObservationHistory struct {
	minutes       [proxyHistoryMinutes]ProxyObservationMinute
	occupied      int64
	occupiedSince int64 // minute of the last occupancy change
}

func (h *proxyObservationHistory) minute(index int64) *ProxyObservationMinute {
	bucket := &h.minutes[index%proxyHistoryMinutes]
	if bucket.Minute != index*60 {
		*bucket = ProxyObservationMinute{Minute: index * 60}
	}
	return bucket
}

// Carry a held reservation across quiet minutes without timers. Updating one
// account-wide gauge at lease transitions avoids summing unrelated exit peaks.
func (h *proxyObservationHistory) changeOccupied(now time.Time, delta int64) {
	current := now.Unix() / 60
	if h.occupied > 0 {
		last := now.Add(-time.Nanosecond).Unix() / 60
		for i := max(h.occupiedSince+1, current-proxyHistoryMinutes+1); i <= last; i++ {
			bucket := h.minute(i)
			bucket.PeakOccupied = max(bucket.PeakOccupied, h.occupied)
		}
	}
	h.occupied += delta
	h.occupiedSince = current
	bucket := h.minute(current)
	bucket.PeakOccupied = max(bucket.PeakOccupied, h.occupied)
}

func (h *proxyObservationHistory) snapshot(now time.Time) []ProxyObservationMinute {
	out := make([]ProxyObservationMinute, proxyHistoryMinutes)
	start := now.Unix()/60 - proxyHistoryMinutes + 1
	for i := range out {
		index := start + int64(i)
		out[i].Minute = index * 60
		if h == nil || index < 0 {
			continue
		}
		bucket := &h.minutes[index%proxyHistoryMinutes]
		if bucket.Minute == out[i].Minute {
			out[i] = *bucket
		}
		if index >= h.occupiedSince {
			out[i].PeakOccupied = max(out[i].PeakOccupied, h.occupied)
		}
	}
	return out
}

func (a *Account) singleProxySnapshotLocked(now time.Time, detail bool) MultiProxySnapshot {
	url := strings.TrimSpace(a.ProxyURL)
	exit := MultiProxyExitSnapshot{RouteURL: url, Available: true, Concurrency: a.DynamicConcurrencyLimit}
	var history *proxyObservationHistory
	if m := a.multiProxy; m != nil && m.single != nil && m.singleKey == affinityKeyHash(url) {
		history = m.single.history
		exit.Occupied = history.occupied
		m.single.snapshot(&exit, now)
	}
	snapshot := MultiProxySnapshot{SampledAt: now, Single: true, Exits: []MultiProxyExitSnapshot{exit}}
	if detail {
		snapshot.History = history.snapshot(now)
	}
	return snapshot
}

func (stats *multiProxyStats) eachMinute(now time.Time, update func(*ProxyObservationMinute)) {
	index := now.Unix() / 60
	update(stats.history.minute(index))
	if stats.routeHistory != nil {
		update(stats.routeHistory.minute(index))
	}
}

func (m *multiProxyState) multiHistory() *proxyObservationHistory {
	if m.history == nil {
		m.history = &proxyObservationHistory{}
	}
	return m.history
}

// Fixed holds are visible while their URL belongs to an active route.
func (m *multiProxyState) trackFixed(routes []multiProxyRoute, now time.Time, sign int64) {
	for _, route := range routes {
		if n := m.fixed[route.url]; n > 0 {
			stats := m.routeStats(route.ProxyID)
			stats.routeHistory.changeOccupied(now, sign*n)
			stats.history.changeOccupied(now, sign*n)
		}
	}
}

func (l *MultiProxyLease) recordRelease(m *multiProxyState, now time.Time) {
	stats := l.stats
	if l.ProxyID != 0 {
		stats.recordPeak(now, m.used(l.ProxyID, l.URL))
		stats.routeHistory.changeOccupied(now, -1)
	} else {
		stats.recordPeak(now, stats.history.occupied)
		retained := false
		for _, route := range m.routes {
			if route.url == l.URL {
				current := m.routeStats(route.ProxyID)
				current.recordPeak(now, m.used(route.ProxyID, route.url))
				current.routeHistory.changeOccupied(now, -1)
				retained = true
				break
			}
		}
		if retained {
			m.history.changeOccupied(now, -1)
		}
	}
	stats.history.changeOccupied(now, -1)
}

// A peak is either still occupied at sampling time or immediately preceded
// a decrement. No per-second timer is needed for long-lived leases.
func (stats *multiProxyStats) recordPeak(now time.Time, occupied int64) {
	second := stats.second(now)
	second.peakOccupied = max(second.peakOccupied, occupied)
}

type proxyObservationSecond struct {
	proxyWSCounts
	unix, peakOccupied                                    int64
	accepted, httpNew, httpReused                         int64
	inputTokens, outputTokens, cachedTokens, usageSamples int64
	wsSuccess, httpSuccess, rateLimited, transportErrors  int64
}

func (stats *multiProxyStats) second(now time.Time) *proxyObservationSecond {
	unix := now.Unix()
	index := unix % int64(len(stats.seconds))
	bucket := stats.seconds[index]
	if bucket == nil {
		bucket = &proxyObservationSecond{}
		stats.seconds[index] = bucket
	}
	if bucket.unix != unix {
		*bucket = proxyObservationSecond{unix: unix}
	}
	return bucket
}

func (stats *multiProxyStats) snapshotObservations(exit *MultiProxyExitSnapshot, now time.Time) {
	// Each write and each overload belongs to exactly one transport series.
	// Derive totals from those series at the same sampled_at as dispatches.
	for _, sent := range [...]multiProxyTimes{stats.wsNew, stats.wsReused, stats.httpSent} {
		exit.Sent1s += sent.inWindow(now, time.Second)
		exit.Sent10s += sent.inWindow(now, 10*time.Second)
	}
	exit.WSNew60s = stats.wsNew.lastMinute(now)
	exit.WSReused60s = stats.wsReused.lastMinute(now)
	exit.WSSent60s = exit.WSNew60s + exit.WSReused60s
	exit.HTTPSent60s = stats.httpSent.lastMinute(now)
	exit.Sent60s = exit.WSSent60s + exit.HTTPSent60s
	exit.Retries60s = stats.retries.lastMinute(now)

	for _, overloaded := range [...]multiProxyTimes{stats.wsOverloaded, stats.httpOverloaded, stats.unsentOverloaded} {
		exit.Overloaded10s += overloaded.inWindow(now, 10*time.Second)
	}
	exit.WSOverloaded60s = stats.wsOverloaded.lastMinute(now)
	exit.HTTPOverloaded60s = stats.httpOverloaded.lastMinute(now)
	exit.Overloaded60s = exit.WSOverloaded60s + exit.HTTPOverloaded60s + stats.unsentOverloaded.lastMinute(now)
	exit.CommittedOverloaded60s = stats.committedOverloaded.lastMinute(now)
	exit.BeforeContentOverloaded60s = exit.CommittedOverloaded60s + stats.uncommittedOverloaded.lastMinute(now)
	exit.RetryOverloaded60s = stats.retryOverloaded.lastMinute(now)
	exit.TotalOverloaded = stats.totalOverloaded
	exit.PeakOccupied60s = exit.Occupied
	for _, bucket := range &stats.seconds {
		if bucket == nil {
			continue
		}
		age := now.Unix() - bucket.unix
		if age < 0 || age >= 60 {
			continue
		}
		exit.PeakOccupied60s = max(exit.PeakOccupied60s, bucket.peakOccupied)
		exit.Accepted60s += bucket.accepted
		exit.InputTokens60s += bucket.inputTokens
		exit.OutputTokens60s += bucket.outputTokens
		exit.CachedTokens60s += bucket.cachedTokens
		exit.UsageSamples60s += bucket.usageSamples
		exit.HTTPNew60s += bucket.httpNew
		exit.HTTPReused60s += bucket.httpReused
		exit.WSHandshakes60s += bucket.WSHandshakes
		exit.WSHandshakeFailures60s += bucket.WSHandshakeFailures
		exit.WSReadFailures60s += bucket.WSReadFailures
		exit.WSIdleFailedFrames60s += bucket.WSIdleFailedFrames
		exit.WSPeerCloses60s += bucket.WSPeerCloses
		exit.WSSuccess60s += bucket.wsSuccess
		exit.HTTPSuccess60s += bucket.httpSuccess
		exit.RateLimited60s += bucket.rateLimited
		exit.TransportErrors60s += bucket.transportErrors
	}
}

// RecordSend counts a completed write. HTTP connection acquisition is a
// separate event and can occur multiple times before the first write.
func (l *MultiProxyLease) RecordSend(ws bool, reused bool) {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	defer l.account.mu.Unlock()
	now := time.Now()
	stats := l.stats
	stats.eachMinute(now, func(minute *ProxyObservationMinute) {
		minute.Sent++
		if l.retry {
			minute.Retries++
		}
		if ws {
			minute.WSSent++
			if reused {
				minute.WSReused++
			}
		} else {
			minute.HTTPSent++
		}
	})
	l.sent, l.ws = true, ws
	if l.retry {
		stats.retries.add(now)
	}
	if ws {
		if reused {
			stats.wsReused.add(now)
		} else {
			stats.wsNew.add(now)
		}
	} else {
		stats.httpSent.add(now)
	}
}

// MarkUpstreamOverloaded retains only the classification before a WS adapter
// or a continuation fold replaces the original error with a synthetic frame.
func (l *MultiProxyLease) MarkUpstreamOverloaded() {
	if l != nil {
		l.overloaded.Store(true)
	}
}

func (l *MultiProxyLease) UpstreamOverloaded() bool {
	return l != nil && l.overloaded.Load()
}

// RecordOverloadStage annotates an overload before RecordResult. Only the
// first terminal result can publish these flags, at the result timestamp.
func (l *MultiProxyLease) RecordOverloadStage(contentStarted bool, committed bool) {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	defer l.account.mu.Unlock()
	if !l.recorded.Load() {
		l.beforeContent = !contentStarted
		l.committed = committed
	}
}

func (l *MultiProxyLease) SetRetry(retry bool) {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	l.retry = retry
	l.account.mu.Unlock()
}

func (l *MultiProxyLease) RecordAccepted() {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	defer l.account.mu.Unlock()
	if !l.accepted {
		l.accepted = true
		l.stats.second(time.Now()).accepted++
	}
}

func (l *MultiProxyLease) RecordHTTPConnection(reused bool) {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	defer l.account.mu.Unlock()
	second := l.stats.second(time.Now())
	if reused {
		second.httpReused++
	} else {
		second.httpNew++
	}
}

func (l *MultiProxyLease) RecordUsage(input, output, cached int) {
	if l == nil || l.stats == nil {
		return
	}
	l.account.mu.Lock()
	defer l.account.mu.Unlock()
	if l.usageRecorded {
		return
	}
	l.usageRecorded = true
	now := time.Now()
	second := l.stats.second(now)
	input = max(0, input)
	output = max(0, output)
	second.usageSamples++
	second.inputTokens += int64(input)
	second.outputTokens += int64(output)
	second.cachedTokens += int64(max(0, cached))
	l.stats.eachMinute(now, func(minute *ProxyObservationMinute) {
		minute.InputTokens += int64(input)
		minute.OutputTokens += int64(output)
		minute.CachedTokens += int64(max(0, cached))
	})
}
