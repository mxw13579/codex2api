package bancapture

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func heapAfterGC() int64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.HeapAlloc)
}

// pathologicalBody builds a response.create body of about size bytes whose
// input array holds only tiny elements.
func pathologicalBody(kind string, size int) []byte {
	var b bytes.Buffer
	b.Grow(size + 64)
	b.WriteString(`{"type":"response.create","model":"m","input":[`)
	for i := 0; b.Len() < size; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		switch kind {
		case "numbers":
			b.WriteString(strconv.Itoa(i))
		case "empty_objects":
			b.WriteString("{}")
		default: // distinct small messages
			b.WriteString(`{"type":"message","role":"user","content":"a` + strconv.Itoa(i) + `"}`)
		}
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// F1: bodies made of millions of tiny array elements stay within the
// fragment, index and memory limits, are stored readable, and leave no
// oversized scratch in the builder.
func TestPathologicalTinyElementBodiesStayBounded(t *testing.T) {
	for _, kind := range []string{"numbers", "empty_objects", "small_messages"} {
		for _, size := range []int{8 << 20, 48 << 20} {
			t.Run(fmt.Sprintf("%s_%dMB", kind, size>>20), func(t *testing.T) {
				now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
				cfg := DefaultSettings()
				cfg.AutoArmOnBan = false
				m := newStoreTestManager(t, cfg, &now)
				out := pathologicalBody(kind, size)
				in := out[:min(len(out), MaxCapturedBodyBytes)] // the copied side keeps 8 MB
				want := map[string]expectedRecord{"x": {in: string(in), out: string(out), inRaw: in, outRaw: out}}

				base := heapAfterGC()
				started := time.Now()
				m.handleRecord(storeTestRecord("x", now, 1, in, out))
				took := time.Since(started)
				grown := heapAfterGC() - base
				t.Logf("worker %v, index %d entries, heap +%.1f MB, rolling %d MB", took.Round(time.Millisecond), len(m.index), float64(grown)/(1<<20), rollingDiskBytes(m)>>20)
				if len(m.index) > maxRecordNewIndexEntries {
					t.Fatalf("index holds %d entries, want at most %d", len(m.index), maxRecordNewIndexEntries)
				}
				// Index entries plus kept scratch (fragments past the
				// per-record cap are inline, so skeleton and payload buffers
				// up to scratchKeepBytes each stay for reuse); before the
				// limits this was hundreds of MB to GBs.
				if grown > 6*scratchKeepBytes+8<<20 {
					t.Fatalf("heap grew by %d MB after one record", grown>>20)
				}
				b := m.builder
				for k := range b.spans {
					if cap(b.spans[k]) > scratchKeepEntries || cap(b.pieces[k]) > scratchKeepEntries {
						t.Fatalf("builder kept %d spans / %d pieces", cap(b.spans[k]), cap(b.pieces[k]))
					}
				}
				if cap(b.table) > scratchKeepEntries || cap(b.tableFPs) > scratchKeepEntries || len(b.tableMap) != 0 {
					t.Fatalf("builder kept table %d / fps %d / map %d", cap(b.table), cap(b.tableFPs), len(b.tableMap))
				}

				m.handleBanFreeze(BanEvent{TriggerAccountID: 1, BanCode: "account_deactivated"})
				meta := onlyArchive(t, m)
				rec, err := m.ReadArchiveRecord(meta.ID, 0)
				if err != nil || rec.Inbound.Integrity != IntegrityOK || rec.Outbound.Integrity != IntegrityOK {
					t.Fatalf("read back: err %v integrity %q/%q", err, rec.Inbound.Integrity, rec.Outbound.Integrity)
				}
				if rec.Inbound.Body != want["x"].in || rec.Outbound.Body != want["x"].out {
					t.Fatalf("read back bodies differ")
				}

				// A normal request afterwards leaves the builder with bounded
				// scratch: tables within scratchKeepEntries, byte buffers
				// within scratchKeepBytes.
				normal := []byte(`{"model":"m","input":[{"type":"message","content":"hello"}]}`)
				m.handleRecord(storeTestRecord("y", now, 2, normal, normal))
				if b != m.builder {
					t.Fatalf("builder was replaced after an internal error")
				}
				if retained := builderScratchBytes(b); retained > 6*scratchKeepBytes {
					t.Fatalf("builder keeps %d MB of scratch", retained>>20)
				}
				if len(b.tableMap) != 0 || len(b.armedSeen) != 0 || cap(b.table) > scratchKeepEntries {
					t.Fatalf("builder did not fall back: table %d map %d", cap(b.table), len(b.tableMap))
				}
			})
		}
	}
}

// F1: with the rolling index full, new fragments stay inside their record:
// nothing new enters the index, the record still saves and reads back byte
// for byte, and the stats count the inlined fragments.
func TestFullIndexInlinesNewFragments(t *testing.T) {
	prev := maxIndexEntries
	maxIndexEntries = 40
	t.Cleanup(func() { maxIndexEntries = prev })
	now := time.Date(2026, 12, 6, 21, 0, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	var logBuf bytes.Buffer
	captureLog(t, &logBuf)
	rng := rand.New(rand.NewPCG(41, 42))
	s := newTestSession(rng)
	want := map[string]expectedRecord{}
	for turn := 0; turn < 12; turn++ {
		for range 5 {
			s.items = append(s.items, textItem(rng, 400+rng.IntN(600)))
		}
		in, out := s.bodies()
		id := fmt.Sprintf("full-%02d", turn)
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
		now = now.Add(5 * time.Second)
		m.handleRecord(storeTestRecord(id, now, 6, in, out))
		if len(m.index) > maxIndexEntries {
			t.Fatalf("index grew to %d past its cap %d", len(m.index), maxIndexEntries)
		}
	}
	if m.stats.inlined == 0 || m.stats.inlinedBytes == 0 {
		t.Fatalf("no fragment was inlined: %+v", m.stats)
	}
	inlined := m.stats.inlined
	m.handleBanFreeze(BanEvent{TriggerAccountID: 6, BanCode: "account_deactivated"})
	meta := onlyArchive(t, m)
	recs := checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)
	if len(recs) != 12 {
		t.Fatalf("archive holds %d records, want 12", len(recs))
	}
	checkDownloads(t, m, meta.ID, recs)

	now = now.Add(time.Minute)
	m.rollStats(now.Unix() / 60)
	if !strings.Contains(logBuf.String(), fmt.Sprintf(" inlined_fragments=%d ", inlined)) {
		t.Fatalf("stats line does not report %d inlined fragments: %q", inlined, logBuf.String())
	}
}

// F1: the index map is rebuilt once it fell far below its peak, so purged
// entries give their memory back.
func TestIndexRebuiltAfterShrinking(t *testing.T) {
	m := &Manager{index: make(map[fingerprint]fragLoc)}
	const n = indexShrinkPeak + 100_000
	for j := 0; j < n; j++ {
		fp := fragmentFingerprint(fmt.Appendf(nil, "%d", j))
		minute := int32(1)
		if j%10 == 0 {
			minute = 2
		}
		m.index[fp] = fragLoc{minute: minute, offset: int64(j)}
	}
	m.indexPeak = len(m.index)
	before := heapAfterGC()
	m.purgeIndexMinutes(map[int64]bool{1: true})
	after := heapAfterGC()
	if len(m.index) != n/10 || m.indexPeak != n/10 {
		t.Fatalf("index %d entries, peak %d after purge", len(m.index), m.indexPeak)
	}
	// 600k entries take about 40 MB; the rebuilt 60k-entry map about 4 MB.
	if before-after < 16<<20 {
		t.Fatalf("index memory not returned: heap %d MB -> %d MB", before>>20, after>>20)
	}
}

// G1: one record adds at most maxRecordNewIndexEntries index entries; its
// other new fragments stay inline, it reads back byte for byte, and the
// inlined fragments are counted. A normal first turn of 2,000 items is not
// affected.
func TestRecordNewIndexEntriesCapped(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 30, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false

	t.Run("pathological", func(t *testing.T) {
		m := newStoreTestManager(t, cfg, &now)
		out := pathologicalBody("small_messages", 8<<20)
		in := out[:len(out)/2]
		m.handleRecord(storeTestRecord("p", now, 1, in, out))
		if len(m.index) > maxRecordNewIndexEntries {
			t.Fatalf("one record added %d index entries, cap %d", len(m.index), maxRecordNewIndexEntries)
		}
		if m.stats.inlined == 0 || m.stats.inlinedBytes == 0 {
			t.Fatalf("nothing inlined: %+v", m.stats)
		}
		t.Logf("index %d entries, inlined %d fragments (%d KB)", len(m.index), m.stats.inlined, m.stats.inlinedBytes>>10)
		m.handleBanFreeze(BanEvent{TriggerAccountID: 1, BanCode: "account_deactivated"})
		meta := onlyArchive(t, m)
		want := map[string]expectedRecord{"p": {in: string(in), out: string(out), inRaw: in, outRaw: out}}
		checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)
	})

	t.Run("normal_2000_items", func(t *testing.T) {
		m := newStoreTestManager(t, cfg, &now)
		rng := rand.New(rand.NewPCG(2000, 1))
		s := newTestSession(rng)
		for range 2000 {
			s.items = append(s.items, textItem(rng, 300+rng.IntN(500)))
		}
		in, out := s.bodies()
		m.handleRecord(storeTestRecord("n", now, 2, in, out))
		if m.stats.inlined != 0 {
			t.Fatalf("a normal 2,000-item request inlined %d fragments", m.stats.inlined)
		}
		if len(m.index) < 2000 {
			t.Fatalf("index holds %d entries, want every item indexed", len(m.index))
		}
		m.handleBanFreeze(BanEvent{TriggerAccountID: 2, BanCode: "account_deactivated"})
		meta := onlyArchive(t, m)
		want := map[string]expectedRecord{"n": {in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}}
		checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)
	})
}

// builderScratchBytes estimates the memory the builder keeps between records.
func builderScratchBytes(b *recordBuilder) int {
	n := cap(b.table)*56 + cap(b.tableFPs)*fpSize + cap(b.remap)*4 + cap(b.staged)*40 +
		cap(b.payload) + cap(b.recFrame) + cap(b.frameBuf) + cap(b.armedBuf) + cap(b.slim.spans)*24
	for k := range b.spans {
		n += cap(b.spans[k])*24 + cap(b.pieces[k])*24 + cap(b.slimBuf[k]) + cap(b.skel[k])
	}
	return n
}
