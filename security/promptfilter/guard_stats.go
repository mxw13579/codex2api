package promptfilter

import (
	"fmt"
	"log"
	"math/bits"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// [PromptGuard-Stats] 聚合日志：每个统计窗口（默认 60 秒）输出一行进程级计数。
// 只记录次数与耗时，绝不携带请求内容、Key、IP 或会话标识。所有写入都是无锁原子
// 操作；耗时用对数分桶的轻量直方图近似分位数（相对误差约 12.5%）。

const (
	guardStatsDefaultInterval = 60 * time.Second
	// 0–15µs 逐微秒一个桶；之后每个 2 的幂区间再分 8 个子桶。
	guardStatsLinearBuckets   = 16
	guardStatsSubBuckets      = 8
	guardStatsBucketCount     = 160
	guardStatsFirstExponent   = 4
	guardStatsSubBucketShift  = 3
	guardStatsPercentileScale = 1000
)

type guardStatsCounters struct {
	checks             atomic.Uint64
	blocks             atomic.Uint64
	totalNanos         atomic.Uint64
	maxNanos           atomic.Uint64
	segmentCacheHits   atomic.Uint64
	segmentCacheMisses atomic.Uint64
	buckets            [guardStatsBucketCount]atomic.Uint64
}

var (
	guardStats                 guardStatsCounters
	guardStatsReporterOnce     sync.Once
	guardStatsInterval         = guardStatsDefaultInterval
	guardStatsLogf             = log.Printf
	guardStatsLastSkippedTotal atomic.Uint64
)

// RecordGuardCheck 记录一次同步提示词防护检查的本地耗时（请求结构提取 + 判定管线）
// 以及最终是否拦截。首次调用时启动进程级的周期统计输出。
func RecordGuardCheck(elapsed time.Duration, blocked bool) {
	if elapsed < 0 {
		elapsed = 0
	}
	guardStats.checks.Add(1)
	if blocked {
		guardStats.blocks.Add(1)
	}
	nanos := uint64(elapsed)
	guardStats.totalNanos.Add(nanos)
	for {
		current := guardStats.maxNanos.Load()
		if nanos <= current || guardStats.maxNanos.CompareAndSwap(current, nanos) {
			break
		}
	}
	guardStats.buckets[guardStatsBucketIndex(elapsed)].Add(1)
	startGuardStatsReporter()
}

func recordExactGuardSegmentCacheLookup(hit bool) {
	if hit {
		guardStats.segmentCacheHits.Add(1)
		return
	}
	guardStats.segmentCacheMisses.Add(1)
}

func startGuardStatsReporter() {
	guardStatsReporterOnce.Do(func() {
		guardStatsLastSkippedTotal.Store(SkippedLogCount())
		go runGuardStatsReporter(guardStatsInterval, guardStatsLogf, nil)
	})
}

// runGuardStatsReporter 每个 interval 输出一行统计并清零窗口计数；stop 为 nil 时
// 随进程常驻。
func runGuardStatsReporter(interval time.Duration, logf func(string, ...any), stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			logf("%s", formatGuardStatsLine(takeGuardStatsSnapshot(interval)))
		case <-stop:
			return
		}
	}
}

func guardStatsBucketIndex(elapsed time.Duration) int {
	micros := uint64(elapsed / time.Microsecond)
	if micros < guardStatsLinearBuckets {
		return int(micros)
	}
	exponent := bits.Len64(micros) - 1
	mantissa := int((micros >> uint(exponent-guardStatsSubBucketShift)) & (guardStatsSubBuckets - 1))
	index := guardStatsLinearBuckets + (exponent-guardStatsFirstExponent)*guardStatsSubBuckets + mantissa
	if index >= guardStatsBucketCount {
		return guardStatsBucketCount - 1
	}
	return index
}

// guardStatsBucketUpperBound 返回分桶的上界（不含），用于把分位数报告为保守值。
func guardStatsBucketUpperBound(index int) time.Duration {
	if index < guardStatsLinearBuckets {
		return time.Duration(index+1) * time.Microsecond
	}
	offset := index - guardStatsLinearBuckets
	exponent := guardStatsFirstExponent + offset/guardStatsSubBuckets
	mantissa := uint64(offset%guardStatsSubBuckets) + 1
	base := uint64(1) << uint(exponent)
	step := base >> guardStatsSubBucketShift
	return time.Duration(base+mantissa*step) * time.Microsecond
}

type guardStatsSnapshot struct {
	interval           time.Duration
	checks             uint64
	blocks             uint64
	totalNanos         uint64
	maxNanos           uint64
	segmentCacheHits   uint64
	segmentCacheMisses uint64
	skippedLogs        uint64
	skippedLogsTotal   uint64
	buckets            [guardStatsBucketCount]uint64
}

func takeGuardStatsSnapshot(interval time.Duration) guardStatsSnapshot {
	snapshot := guardStatsSnapshot{
		interval:           interval,
		checks:             guardStats.checks.Swap(0),
		blocks:             guardStats.blocks.Swap(0),
		totalNanos:         guardStats.totalNanos.Swap(0),
		maxNanos:           guardStats.maxNanos.Swap(0),
		segmentCacheHits:   guardStats.segmentCacheHits.Swap(0),
		segmentCacheMisses: guardStats.segmentCacheMisses.Swap(0),
	}
	for index := range guardStats.buckets {
		snapshot.buckets[index] = guardStats.buckets[index].Swap(0)
	}
	skippedTotal := SkippedLogCount()
	previous := guardStatsLastSkippedTotal.Swap(skippedTotal)
	if skippedTotal >= previous {
		snapshot.skippedLogs = skippedTotal - previous
	}
	snapshot.skippedLogsTotal = skippedTotal
	return snapshot
}

// percentile 返回累计计数首次达到 permille/1000 的分桶上界；最大值用观测到的
// 实际最大耗时封顶，避免最后一个桶夸大尾部。
func (s guardStatsSnapshot) percentile(permille uint64) time.Duration {
	var observed uint64
	for _, count := range s.buckets {
		observed += count
	}
	if observed == 0 {
		return 0
	}
	target := (observed*permille + guardStatsPercentileScale - 1) / guardStatsPercentileScale
	if target == 0 {
		target = 1
	}
	var cumulative uint64
	for index, count := range s.buckets {
		cumulative += count
		if cumulative >= target {
			upper := guardStatsBucketUpperBound(index)
			if maxObserved := time.Duration(s.maxNanos); maxObserved > 0 && upper > maxObserved {
				return maxObserved
			}
			return upper
		}
	}
	return time.Duration(s.maxNanos)
}

func formatGuardStatsLine(s guardStatsSnapshot) string {
	lookups := s.segmentCacheHits + s.segmentCacheMisses
	hitRate := "n/a"
	if lookups > 0 {
		hitRate = strconv.FormatFloat(float64(s.segmentCacheHits)*100/float64(lookups), 'f', 1, 64) + "%"
	}
	avg := time.Duration(0)
	if s.checks > 0 {
		avg = time.Duration(s.totalNanos / s.checks)
	}
	return fmt.Sprintf(
		"[PromptGuard-Stats] window=%s checks=%d latency_p50=%s latency_p90=%s latency_p99=%s latency_avg=%s latency_max=%s segment_cache_hit_rate=%s segment_cache_hits=%d segment_cache_misses=%d blocks=%d skipped_invalid_logs=%d skipped_invalid_logs_total=%d",
		s.interval,
		s.checks,
		formatGuardStatsDuration(s.percentile(500)),
		formatGuardStatsDuration(s.percentile(900)),
		formatGuardStatsDuration(s.percentile(990)),
		formatGuardStatsDuration(avg),
		formatGuardStatsDuration(time.Duration(s.maxNanos)),
		hitRate,
		s.segmentCacheHits,
		s.segmentCacheMisses,
		s.blocks,
		s.skippedLogs,
		s.skippedLogsTotal,
	)
}

func formatGuardStatsDuration(value time.Duration) string {
	return strconv.FormatFloat(float64(value)/float64(time.Millisecond), 'f', 3, 64) + "ms"
}
