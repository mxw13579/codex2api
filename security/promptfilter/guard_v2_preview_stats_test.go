package promptfilter

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// 测试进程不启动真实的 60 秒 reporter：它会周期性清零窗口计数，干扰本包里对
// 统计计数的断言。周期行为由 TestGuardStatsReporterEmitsPeriodicLine 单独覆盖。
func init() { guardStatsReporterOnce.Do(func() {}) }

// BoundedRedactedPreview 必须与 RedactedPreview 逐字相同：先截断再脱敏只是省去对
// 大文本的全文正则扫描。随机拼接秘密、邮箱、令牌、空白与多字节文本做对照。
func TestBoundedRedactedPreviewMatchesFullRedaction(t *testing.T) {
	fragments := []string{
		"ordinary words about caches and modules",
		"中文说明文本，包含配置与日志",
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
		"authorization = basic dXNlcjpwYXNzd29yZA==",
		`"password": "s3cr3t value with spaces"`,
		"api_key=sk-ABCDEFGHIJKLMNOPQRSTUVWX12345678",
		"token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"Cookie: session=abc; theme=dark; other=value with spaces",
		"contact someone.name+tag@example.co.uk now",
		"AKIAABCDEFGHIJKLMNOP",
		"xoxb-1234567890-abcdefghij",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU",
		"session_id: 0123456789abcdef0123456789abcdef",
		strings.Repeat(" ", 300),
		strings.Repeat("\n\t", 200),
		strings.Repeat("x", 3000),
		strings.Repeat("y", 9000),
		"🙂🙃 emoji run 😀😁😂",
		"-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEA\n-----END PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
	}
	rng := rand.New(rand.NewPCG(20261203, 7))
	maxRunesOptions := []int{1, 10, 500, 2000}
	for iteration := 0; iteration < 600; iteration++ {
		var builder strings.Builder
		target := 1 + rng.IntN(24000)
		for builder.Len() < target {
			builder.WriteString(fragments[rng.IntN(len(fragments))])
			switch rng.IntN(4) {
			case 0:
				builder.WriteString(" ")
			case 1:
				builder.WriteString("\n")
			case 2:
				builder.WriteString(", ")
			}
		}
		text := builder.String()
		maxRunes := maxRunesOptions[rng.IntN(len(maxRunesOptions))]
		if got, want := BoundedRedactedPreview(text, maxRunes), RedactedPreview(text, maxRunes); got != want {
			t.Fatalf("iteration %d maxRunes=%d len=%d: bounded preview differs\n got=%q\nwant=%q", iteration, maxRunes, len(text), got, want)
		}
	}
	for _, edge := range []string{"", "   ", "short"} {
		if BoundedRedactedPreview(edge, 500) != RedactedPreview(edge, 500) {
			t.Fatalf("edge %q differs", edge)
		}
	}
	if BoundedRedactedPreview("text", 0) != RedactedPreview("text", 0) {
		t.Fatal("zero maxRunes differs")
	}
}

func TestGuardStatsBucketsAreMonotonic(t *testing.T) {
	previousIndex := -1
	for micros := uint64(0); micros < 1<<23; micros = micros*9/8 + 1 {
		elapsed := time.Duration(micros) * time.Microsecond
		index := guardStatsBucketIndex(elapsed)
		if index < previousIndex {
			t.Fatalf("bucket index decreased at %s", elapsed)
		}
		previousIndex = index
		if index < guardStatsBucketCount-1 && elapsed >= guardStatsBucketUpperBound(index) {
			t.Fatalf("%s is not below bucket %d upper bound %s", elapsed, index, guardStatsBucketUpperBound(index))
		}
		if index > 0 && index < guardStatsBucketCount-1 && elapsed < guardStatsBucketUpperBound(index-1) {
			t.Fatalf("%s belongs below bucket %d", elapsed, index)
		}
	}
	if guardStatsBucketIndex(time.Hour) != guardStatsBucketCount-1 {
		t.Fatal("overflow durations must land in the last bucket")
	}
}

func TestGuardStatsSnapshotPercentilesAndReset(t *testing.T) {
	guardStatsTestReset()
	for index := 1; index <= 100; index++ {
		RecordGuardCheck(time.Duration(index)*time.Millisecond, index%25 == 0)
	}
	recordExactGuardSegmentCacheLookup(true)
	recordExactGuardSegmentCacheLookup(true)
	recordExactGuardSegmentCacheLookup(true)
	recordExactGuardSegmentCacheLookup(false)
	before := SkippedLogCount()
	guardStatsLastSkippedTotal.Store(before)
	IncSkippedLog()
	IncSkippedLog()

	snapshot := takeGuardStatsSnapshot(time.Minute)
	if snapshot.checks != 100 || snapshot.blocks != 4 || snapshot.segmentCacheHits != 3 || snapshot.segmentCacheMisses != 1 || snapshot.skippedLogs != 2 || snapshot.skippedLogsTotal != before+2 {
		t.Fatalf("snapshot counters = %+v", snapshot)
	}
	assertNear := func(name string, got time.Duration, want time.Duration) {
		t.Helper()
		if got < want || got > want+want/8+time.Millisecond {
			t.Fatalf("%s = %s, want about %s", name, got, want)
		}
	}
	assertNear("p50", snapshot.percentile(500), 50*time.Millisecond)
	assertNear("p90", snapshot.percentile(900), 90*time.Millisecond)
	assertNear("p99", snapshot.percentile(990), 99*time.Millisecond)
	if snapshot.percentile(1000) != 100*time.Millisecond {
		t.Fatalf("p100 = %s, want observed max", snapshot.percentile(1000))
	}

	line := formatGuardStatsLine(snapshot)
	for _, want := range []string{"[PromptGuard-Stats]", "checks=100", "blocks=4", "segment_cache_hit_rate=75.0%", "skipped_invalid_logs=2", "latency_p99="} {
		if !strings.Contains(line, want) {
			t.Fatalf("stats line %q missing %q", line, want)
		}
	}

	empty := takeGuardStatsSnapshot(time.Minute)
	if empty.checks != 0 || empty.segmentCacheHits != 0 || empty.skippedLogs != 0 || empty.percentile(500) != 0 {
		t.Fatalf("snapshot did not reset counters: %+v", empty)
	}
	if line := formatGuardStatsLine(empty); !strings.Contains(line, "segment_cache_hit_rate=n/a") || !strings.Contains(line, "checks=0") {
		t.Fatalf("empty stats line = %q", line)
	}
}

// 统计行只能由固定键名与数值组成，不得携带任何请求内容、Key、IP 或会话标识。
func TestGuardStatsLineCarriesOnlyCounters(t *testing.T) {
	guardStatsTestReset()
	RecordGuardCheck(3*time.Millisecond, true)
	line := formatGuardStatsLine(takeGuardStatsSnapshot(time.Minute))
	pattern := regexp.MustCompile(`^\[PromptGuard-Stats\]( [a-z0-9_]+=(?:[0-9]+(?:\.[0-9]+)?(?:ms|%)?|n/a|[0-9]+m[0-9]+s))+$`)
	if !pattern.MatchString(line) {
		t.Fatalf("stats line contains unexpected fields: %q", line)
	}
}

func TestGuardStatsReporterEmitsPeriodicLine(t *testing.T) {
	if guardStatsInterval != 60*time.Second {
		t.Fatalf("stats interval = %s, want 60s", guardStatsInterval)
	}
	// 进程级 reporter 由 sync.Once 启动且周期为 60 秒；这里用同一个周期函数以
	// 短周期驱动，验证每个周期一行、窗口计数清零。
	guardStatsTestReset()
	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	guardStats.checks.Add(1)
	guardStats.buckets[guardStatsBucketIndex(time.Millisecond)].Add(1)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runGuardStatsReporter(20*time.Millisecond, logf, stop)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(lines)
		mu.Unlock()
		if count >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(lines) < 2 {
		t.Fatalf("reporter emitted %d lines, want >= 2", len(lines))
	}
	if !strings.HasPrefix(lines[0], "[PromptGuard-Stats] window=20ms checks=1 ") || !strings.Contains(lines[1], " checks=0 ") {
		t.Fatalf("reporter lines = %q", lines)
	}
}

func guardStatsTestReset() {
	_ = takeGuardStatsSnapshot(time.Minute)
}
