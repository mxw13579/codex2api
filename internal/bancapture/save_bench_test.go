package bancapture

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fastText fills n bytes of random JSON-safe text quickly.
func fastText(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		v := rng.Uint64()
		for j := 0; j < 8 && i+j < n; j++ {
			b[i+j] = alnum[int(v&0xff)%len(alnum)]
			v >>= 8
		}
	}
	return string(b)
}

// BenchmarkBanArchiveSave4000 saves one account's window of 4,000 records
// holding about 300 MB of distinct content: 400 conversations x 10 turns,
// every turn adds a 75 KB item and resends the history on both sides.
// Sub-benchmarks: the save itself, and the first page (50 records, 8 KB
// previews, as the admin page asks) of the saved archive.
func BenchmarkBanArchiveSave4000(b *testing.B) {
	const (
		sessions  = 400
		turns     = 10
		itemBytes = 75 * 1024
	)
	start := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(b, cfg, &now)
	rng := rand.New(rand.NewPCG(4000, 1))
	hist := make([][]string, sessions)
	step := 9 * time.Minute / (sessions * turns)
	buildStart := time.Now()
	var rawBodies int64
	for turn := 0; turn < turns; turn++ {
		for s := 0; s < sessions; s++ {
			hist[s] = append(hist[s], `{"type":"message","role":"user","content":[{"type":"input_text","text":"`+fastText(rng, itemBytes)+`"}]}`)
			items := strings.Join(hist[s], ",")
			in := []byte(`{"model":"gpt-5-codex","instructions":"short","input":[` + items + `],"stream":true}`)
			out := []byte(`{"type":"response.create","model":"gpt-5-codex","instructions":"short","input":[` + items + `]}`)
			rawBodies += int64(len(in) + len(out))
			m.handleRecord(storeTestRecord(fmt.Sprintf("s%03d-t%d", s, turn), now, 77, in, out))
			now = now.Add(step)
		}
	}
	buildTook := time.Since(buildStart)
	if got := len(m.accounts[77].entries); got != sessions*turns {
		b.Fatalf("window holds %d records, want %d", got, sessions*turns)
	}
	b.Logf("window: %d records, raw bodies %.0f MB, rolling segments %.0f MB, index %d entries, built in %v (%.2f ms/record)",
		sessions*turns, float64(rawBodies)/(1<<20), float64(rollingDiskBytes(m))/(1<<20), len(m.index), buildTook,
		float64(buildTook.Microseconds())/1000/float64(sessions*turns))

	var lastID string
	b.Run("save", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			if lastID != "" {
				_ = m.DeleteArchive(lastID)
			}
			b.StartTimer()
			m.handleBanFreeze(BanEvent{TriggerAccountID: 77, BanCode: "account_deactivated"})
			b.StopTimer()
			archives, err := m.ListArchives()
			if err != nil || len(archives) != 1 || archives[0].RecordCount != sessions*turns {
				b.Fatalf("archives = %+v err %v", archives, err)
			}
			lastID = archives[0].ID
			b.ReportMetric(float64(archives[0].CompressedBytes)/(1<<20), "archive_MB")
			b.ReportMetric(float64(archives[0].RawBytes)/(1<<20), "represented_raw_MB")
			b.StartTimer()
		}
	})
	b.Run("first_page", func(b *testing.B) {
		if lastID == "" {
			b.Skip("no archive")
		}
		for i := 0; i < b.N; i++ {
			p, err := m.ReadArchiveRecords(lastID, 1, 50, 8192)
			if err != nil || len(p.Records) != 50 || p.Total != sessions*turns {
				b.Fatalf("page: %d records total %d err %v", len(p.Records), p.Total, err)
			}
			if p.Records[0].Inbound.Integrity != IntegrityOK {
				b.Fatalf("integrity %q", p.Records[0].Inbound.Integrity)
			}
		}
	})
	b.Run("last_single", func(b *testing.B) {
		if lastID == "" {
			b.Skip("no archive")
		}
		for i := 0; i < b.N; i++ {
			rec, err := m.ReadArchiveRecord(lastID, sessions*turns-1)
			if err != nil || rec.Outbound.Integrity != IntegrityOK {
				b.Fatalf("single: err %v integrity %q", err, rec.Outbound.Integrity)
			}
		}
	})
}

// BenchmarkBanArchiveSaveManySmallFragments saves a 4,000-record window whose
// records each reference hundreds of fragments: 40 conversations x 100 turns,
// starting from 200 items of 300-800 bytes and adding 3 per turn.
func BenchmarkBanArchiveSaveManySmallFragments(b *testing.B) {
	const (
		sessions = 40
		turns    = 100
		initial  = 200
	)
	start := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(b, cfg, &now)
	rng := rand.New(rand.NewPCG(4001, 2))
	item := func() string {
		return `{"type":"message","role":"user","content":[{"type":"input_text","text":"` + fastText(rng, 300+rng.IntN(500)) + `"}]}`
	}
	hist := make([][]string, sessions)
	for s := range hist {
		for range initial {
			hist[s] = append(hist[s], item())
		}
	}
	step := 9 * time.Minute / (sessions * turns)
	buildStart := time.Now()
	var refs int64
	for turn := 0; turn < turns; turn++ {
		for s := 0; s < sessions; s++ {
			hist[s] = append(hist[s], item(), item(), item())
			items := strings.Join(hist[s], ",")
			in := []byte(`{"model":"gpt-5-codex","instructions":"short","input":[` + items + `],"stream":true}`)
			out := []byte(`{"type":"response.create","model":"gpt-5-codex","instructions":"short","input":[` + items + `]}`)
			refs += int64(len(hist[s]))
			m.handleRecord(storeTestRecord(fmt.Sprintf("s%02d-t%03d", s, turn), now, 78, in, out))
			now = now.Add(step)
		}
	}
	buildTook := time.Since(buildStart)
	b.Logf("window: %d records, %.0f fragment refs/record, rolling segments %.0f MB, index %d entries, built in %v (%.2f ms/record)",
		sessions*turns, float64(refs)/float64(sessions*turns), float64(rollingDiskBytes(m))/(1<<20), len(m.index), buildTook,
		float64(buildTook.Microseconds())/1000/float64(sessions*turns))

	var lastID string
	b.Run("save", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			if lastID != "" {
				_ = m.DeleteArchive(lastID)
			}
			b.StartTimer()
			m.handleBanFreeze(BanEvent{TriggerAccountID: 78, BanCode: "account_deactivated"})
			b.StopTimer()
			archives, err := m.ListArchives()
			if err != nil || len(archives) != 1 || archives[0].RecordCount != sessions*turns {
				b.Fatalf("archives = %+v err %v", archives, err)
			}
			lastID = archives[0].ID
			b.ReportMetric(float64(archives[0].CompressedBytes)/(1<<20), "archive_MB")
			b.StartTimer()
		}
	})
	b.Run("first_page", func(b *testing.B) {
		if lastID == "" {
			b.Skip("no archive")
		}
		for i := 0; i < b.N; i++ {
			p, err := m.ReadArchiveRecords(lastID, 1, 50, 8192)
			if err != nil || len(p.Records) != 50 || p.Records[0].Inbound.Integrity != IntegrityOK {
				b.Fatalf("page: %d records err %v", len(p.Records), err)
			}
		}
	})
}

// BenchmarkRollingIndexMemory measures the resident bytes per rolling index
// entry, for the memory estimate.
func BenchmarkRollingIndexMemory(b *testing.B) {
	for _, n := range []int{1_000_000, 3_000_000, 5_500_000} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				idx := make(map[fingerprint]fragLoc)
				var fp fingerprint
				for j := 0; j < n; j++ {
					fp = fragmentFingerprint(fmt.Appendf(fp[:0:0], "%d", j))
					idx[fp] = fragLoc{minute: int32(j), length: 100, offset: int64(j)}
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/float64(n), "bytes/entry")
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "MB")
				runtime.KeepAlive(idx)
			}
		})
	}
}
