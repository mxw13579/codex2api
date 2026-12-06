package bancapture

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// buildSmallArchive saves a few records of one conversation and returns the
// manager, the archive id and its path.
func buildSmallArchive(t *testing.T) (*Manager, string, string, map[string]expectedRecord) {
	t.Helper()
	now := time.Date(2026, 12, 6, 23, 0, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	rng := rand.New(rand.NewPCG(1, 2))
	s := newTestSession(rng)
	want := map[string]expectedRecord{}
	for i := 0; i < 4; i++ {
		s.items = append(s.items, textItem(rng, 400), imageItem(uint64(i), 2000), reasoningItem(uint64(i+10), 800))
		in, out := s.bodies()
		now = now.Add(5 * time.Second)
		id := fmt.Sprintf("h-%d", i)
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
		m.handleRecord(storeTestRecord(id, now, 7, in, out))
	}
	m.handleBanFreeze(BanEvent{TriggerAccountID: 7, BanCode: "account_deactivated"})
	meta := onlyArchive(t, m)
	return m, meta.ID, filepath.Join(m.archivesDir, meta.ID+archiveExtBcap), want
}

// framesOf lists the frame offsets of a .bcap file by type.
func framesOf(data []byte) map[byte][]int {
	out := map[byte][]int{}
	off := fileHeaderSize
	for off+frameHeaderSize <= len(data) {
		h, ok := parseFrameHeader(data[off:])
		if !ok {
			break
		}
		out[h.typ] = append(out[h.typ], off)
		off += frameHeaderSize + int(h.length)
	}
	return out
}

// rewriteFrameBody applies edit to the body of the frame at off and fixes
// its CRC, as a deliberate change (not corruption) would.
func rewriteFrameBody(data []byte, off int, edit func(body []byte)) {
	h, _ := parseFrameHeader(data[off:])
	body := data[off+frameHeaderSize : off+frameHeaderSize+int(h.length)]
	edit(body)
	binary.BigEndian.PutUint32(data[off+8:], crc32.Checksum(body, crc32cTable))
}

func integrityCounts(t *testing.T, m *Manager, id string) map[string]int {
	t.Helper()
	p, err := m.ReadArchiveRecords(id, 1, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, r := range p.Records {
		counts[r.Inbound.Integrity]++
		counts[r.Outbound.Integrity]++
	}
	return counts
}

// F10: a fragment whose content was changed reads back as mismatch; a
// fragment whose fingerprint was changed reads back as missing.
func TestChangedFragmentDetected(t *testing.T) {
	m, id, path, _ := buildSmallArchive(t)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	frames := framesOf(orig)
	if len(frames[frameFragment]) == 0 || len(frames[frameIndex]) != 1 || len(frames[frameEnd]) != 1 {
		t.Fatalf("unexpected frame layout: %v", frames)
	}

	t.Run("content", func(t *testing.T) {
		data := bytes.Clone(orig)
		changed := false
		for _, off := range frames[frameFragment] {
			h, _ := parseFrameHeader(data[off:])
			if h.codec != codecRaw || h.length < fpSize+8 {
				continue
			}
			rewriteFrameBody(data, off, func(body []byte) {
				for i := fpSize; i < len(body); i++ {
					if body[i] >= 'a' && body[i] < 'z' {
						body[i]++
						return
					}
				}
			})
			changed = true
			break
		}
		if !changed {
			t.Fatalf("no raw fragment to change")
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if c := integrityCounts(t, m, id); c[IntegrityMismatch] == 0 || c[IntegrityMissingFragments] != 0 {
			t.Fatalf("changed fragment content: integrity %v, want mismatch", c)
		}
	})
	t.Run("fingerprint", func(t *testing.T) {
		data := bytes.Clone(orig)
		rewriteFrameBody(data, frames[frameFragment][0], func(body []byte) { body[0] ^= 0xff })
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if c := integrityCounts(t, m, id); c[IntegrityMissingFragments] == 0 {
			t.Fatalf("changed fragment fingerprint: integrity %v, want missing_fragments", c)
		}
	})
}

// F7: a record that cannot be read keeps its place as a placeholder in pages,
// single reads and downloads.
func TestUnreadableRecordKeepsItsPosition(t *testing.T) {
	m, id, path, _ := buildSmallArchive(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openBcapReader(path)
	if err != nil {
		t.Fatal(err)
	}
	recOff := int(r.records[2])
	r.Close()
	data[recOff+frameHeaderSize+3] ^= 0x5a // CRC no longer matches
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := m.ReadArchiveRecords(id, 1, 50, 0)
	if err != nil || p.Total != 4 || len(p.Records) != 4 {
		t.Fatalf("page: total %d records %d err %v", p.Total, len(p.Records), err)
	}
	for i, rec := range p.Records {
		bad := rec.Inbound.Integrity == IntegrityReadError && rec.Outbound.Integrity == IntegrityReadError
		if bad != (i == 2) {
			t.Fatalf("record %d: integrity %q/%q", i, rec.Inbound.Integrity, rec.Outbound.Integrity)
		}
		if !bad && rec.ID != fmt.Sprintf("h-%d", i) {
			t.Fatalf("record %d is %q", i, rec.ID)
		}
	}
	if p.Records[2].ID != "unreadable-2" || p.Records[2].Inbound.Body != "" {
		t.Fatalf("placeholder = %+v", p.Records[2])
	}
	single, err := m.ReadArchiveRecord(id, 2)
	if err != nil || single.Inbound.Integrity != IntegrityReadError {
		t.Fatalf("single read of the damaged record: %+v err %v", single.Inbound, err)
	}
	if _, err := m.ReadArchiveRecord(id, 4); err != ErrArchiveNotFound {
		t.Fatalf("out of range: err %v", err)
	}
	ndjson, fromZst := downloadBoth(t, m, id)
	if !bytes.Equal(ndjson, fromZst) || bytes.Count(ndjson, []byte("\n")) != 4 {
		t.Fatalf("download lines = %d", bytes.Count(ndjson, []byte("\n")))
	}
	lines := bytes.Split(bytes.TrimSuffix(ndjson, []byte("\n")), []byte("\n"))
	var third PacketRecord
	if err := json.Unmarshal(lines[2], &third); err != nil || third.Inbound.Integrity != IntegrityReadError {
		t.Fatalf("download line 3: %v %+v", err, third.Inbound)
	}
}

// F4: an end frame pointing anywhere (near MaxInt64, past the file, negative
// as int64) is ignored and the reader falls back to scanning.
func TestCraftedEndFrameOffsets(t *testing.T) {
	_, _, path, _ := buildSmallArchive(t)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := orig[:len(orig)-endFrameSize]
	for _, off := range []int64{math.MaxInt64 - 5, math.MaxInt64, -1, math.MinInt64, 0, int64(len(body)), int64(len(body)) - 3} {
		data := appendEndFrame(bytes.Clone(body), off)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := openBcapReader(path)
		if err != nil {
			t.Fatalf("offset %d: %v", off, err)
		}
		if r.indexed || len(r.records) != 4 {
			t.Fatalf("offset %d: indexed %v records %d, want a scan finding 4", off, r.indexed, len(r.records))
		}
		r.Close()
	}
	// A bare file with only a crafted end frame.
	bare := appendEndFrame(append(appendFileHeader(nil, fileKindArchive), make([]byte, 64)...), math.MaxInt64-5)
	if err := os.WriteFile(path, bare, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := openBcapReader(path); err == nil {
		r.Close()
	}
}

// F4: a skeleton that repeats a large fragment stops at the side's recorded
// size (or the global bound when the record claims more) and reads as
// mismatch instead of building an oversized body.
func TestRebuildStopsAtRecordedSize(t *testing.T) {
	enc := newTestEncoder(t)
	frag := bytes.Repeat([]byte("f"), 1<<20)
	fp := fragmentFingerprint(frag)
	build := func(slimBytes, refs int) string {
		ops := make([]byte, 0, 2*refs)
		for range refs {
			ops = append(ops, opRef, 0)
		}
		rec := PacketRecord{ID: "crafted", Inbound: PacketSide{BodyBytes: 10, SlimBytes: slimBytes, SlimSHA256: strings.Repeat("0", 64)}}
		meta, _ := json.Marshal(rec)
		payload := encodeRecordPayload(nil, meta, [2][]byte{ops, nil})
		data := appendFileHeader(nil, fileKindArchive)
		data = appendFragmentFrame(data, fp, frag)
		data = appendRecordFrame(data, []fingerprint{fp}, payload, enc)
		path := filepath.Join(t.TempDir(), "crafted.bcap")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		slimBytes, refs, limit int
	}{
		{10, 1000, 10 + rebuildSlackBytes}, // claims 10 bytes, would build 1000 MiB
		{1 << 40, 80, maxRebuildBytes},     // claims more than any stored side
		{-5, 80, maxRebuildBytes},          // nonsense size
	} {
		r, err := openBcapReader(build(tc.slimBytes, tc.refs))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := r.readRecord(0, 0)
		r.Close()
		if err != nil || rec.Inbound.Integrity != IntegrityMismatch || len(rec.Inbound.Body) > tc.limit {
			t.Fatalf("slim_bytes %d: err %v integrity %q body %d bytes (limit %d)", tc.slimBytes, err, rec.Inbound.Integrity, len(rec.Inbound.Body), tc.limit)
		}
	}
}

// F4: declared counts in an index frame are not trusted.
func TestParseIndexBodyRejectsCraftedCounts(t *testing.T) {
	for _, body := range [][]byte{
		binary.AppendUvarint(nil, math.MaxUint64),
		binary.AppendUvarint(nil, 1<<40),
		append(binary.AppendUvarint(nil, 2), 1, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
		append(binary.AppendUvarint(nil, 0), binary.AppendUvarint(nil, 1<<50)...),
	} {
		if _, err := parseIndexBody(body); err == nil {
			t.Fatalf("crafted index %x accepted", body)
		}
	}
}

// F5: leftovers of interrupted saves are removed once older than an hour;
// newer ones may belong to the other instance and stay.
func TestArchiveLeftoversRemovedAfterAnHour(t *testing.T) {
	now := time.Date(2026, 12, 6, 23, 30, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	old, recent := now.Add(-2*time.Hour), now.Add(-10*time.Minute)
	files := map[string]time.Time{
		"ban-acct-1-20261206-210000-aaaa0001.bcap.tmp":      old,
		"ban-acct-2-20261206-232000-aaaa0002.bcap.tmp":      recent,
		"ban-acct-3-20261206-210000-aaaa0003.meta.json":     old,    // orphan
		"ban-acct-4-20261206-232000-aaaa0004.meta.json":     recent, // orphan, may be mid-save
		"ban-acct-5-20261206-210000-aaaa0005.meta.json":     old,    // has its archive
		"ban-acct-5-20261206-210000-aaaa0005.bcap":          old,
		"ban-acct-6-20261206-210000-aaaa0006.meta.json":     old, // legacy archive
		"ban-acct-6-20261206-210000-aaaa0006.jsonl.zst":     old,
		"ban-acct-7-20261206-210000-aaaa0007.meta.json.tmp": old,
		"ban-acct-8-20261206-232000-aaaa0008.meta.json.tmp": recent,
		"ban-acct-9-20261206-210000-aaaa0009.jsonl.zst.tmp": old, // older versions
		"ban-acct-9-20261206-232000-aaaa0010.jsonl.zst.tmp": recent,
		"notes.txt": old,
	}
	for name, mt := range files {
		p := filepath.Join(m.archivesDir, name)
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.PruneExpiredArchives(); err != nil {
		t.Fatal(err)
	}
	gone := map[string]bool{
		"ban-acct-1-20261206-210000-aaaa0001.bcap.tmp":      true,
		"ban-acct-3-20261206-210000-aaaa0003.meta.json":     true,
		"ban-acct-7-20261206-210000-aaaa0007.meta.json.tmp": true,
		"ban-acct-9-20261206-210000-aaaa0009.jsonl.zst.tmp": true,
	}
	for name := range files {
		_, err := os.Stat(filepath.Join(m.archivesDir, name))
		if exists := err == nil; exists == gone[name] {
			t.Fatalf("%s: exists=%v, want removed=%v", name, exists, gone[name])
		}
	}
}

// F6: when writing the conditional capture fails, its fragments are not
// marked as written.
func TestArmedWriteFailureMarksNothing(t *testing.T) {
	now := time.Date(2026, 12, 6, 23, 40, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	rng := rand.New(rand.NewPCG(61, 62))
	m.armWindow(10, "write_failure", false)
	first := []byte(`{"input":[` + textItem(rng, 800) + `]}`)
	m.handleRecord(storeTestRecord("a-0", now, 3, first, first))
	a := m.armed
	if a == nil || a.file == nil {
		t.Fatalf("capture not open")
	}
	written := len(a.written)
	ro, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	good := a.file
	a.file = ro // writes now fail
	second := []byte(`{"input":[` + textItem(rng, 800) + `,` + textItem(rng, 900) + `]}`)
	m.handleRecord(storeTestRecord("a-1", now, 3, second, second))
	_ = good.Close()
	if len(a.written) != written {
		t.Fatalf("failed write marked %d fragments as written", len(a.written)-written)
	}
	if m.armed != nil {
		t.Fatalf("capture still open after a failed write")
	}
}

// F8: "data:" must start a token to be taken as an image.
func TestSlimImageNeedsTokenBoundary(t *testing.T) {
	img := synthBase64(4000, 77)
	for _, prefix := range []string{"metadata:", "xdata:", "_data:", "-data:", "9data:"} {
		body := `{"x":"` + prefix + `image/png;base64,` + img + `"}`
		if got, st := slimForTest(t, body); got != body || st.Images != 0 {
			t.Fatalf("%q was taken as an image", prefix)
		}
	}
	for _, lead := range []string{`"`, `\"`, ` `, `(`, `=`, `,`} {
		body := `{"x":"` + lead + `data:image/png;base64,` + img + `"}`
		if _, st := slimForTest(t, body); st.Images != 1 {
			t.Fatalf("image after %q not replaced", lead)
		}
	}
	if _, st := slimForTest(t, `data:image/png;base64,`+img); st.Images != 1 {
		t.Fatalf("image at the start of the body not replaced")
	}
}

// G2: a word byte that ends a JSON escape is a boundary, at any nesting
// level; word bytes that do not end one still are not.
func TestSlimImageAfterJSONEscape(t *testing.T) {
	img := synthBase64(4000, 78)
	for _, lead := range []string{
		`\n`, `\t`, `\r`, `\b`, `\f`, // escapes in this string
		`\u00e9`, `\u003E`, `\uABCD`, `x\u0020`,
		`\\\n`,      // an escaped backslash, then \n
		`\\n`,       // \n of a JSON string inside this one
		`\\\\u00a0`, // \u00a0 two strings down
		`text\n\n`,
	} {
		body := `{"x":"` + lead + `data:image/png;base64,` + img + `"}`
		if _, st := slimForTest(t, body); st.Images != 1 {
			t.Fatalf("image after %s not replaced", lead)
		}
	}
	// Leads that end in a word byte which is not the end of an escape.
	for _, lead := range []string{
		"meta", `\nmeta`, "n", "b", "u00e9", `\x`, `\u`, `\u12g`,
		`\u00e`, // \u00ed followed by "ata:", not "data:"
	} {
		body := `{"x":"` + lead + `data:image/png;base64,` + img + `"}`
		if got, st := slimForTest(t, body); got != body || st.Images != 0 {
			t.Fatalf("image after %s was replaced", lead)
		}
	}
}

// Reading a garbage .bcap in the archive directory neither breaks listing
// nor the cleanup.
func TestGarbageArchiveFileIsSkipped(t *testing.T) {
	now := time.Date(2026, 12, 6, 23, 50, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	id := "ban-acct-9-20261206-235000-aaaa0009"
	if err := os.WriteFile(filepath.Join(m.archivesDir, id+archiveExtBcap), []byte("BCAP\x01A\x00\x00garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	archives, err := m.ListArchives()
	if err != nil || len(archives) != 1 || archives[0].RecordCount != 0 {
		t.Fatalf("archives = %+v err %v", archives, err)
	}
	if _, err := m.PruneExpiredArchives(); err != nil {
		t.Fatal(err)
	}
	p, err := m.ReadArchiveRecords(id, 1, 10, 0)
	if err != nil || p.Total != 0 {
		t.Fatalf("garbage archive page: %+v err %v", p, err)
	}
	rc, _, _, err := m.OpenArchiveDownload(id, true)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := io.ReadAll(rc); len(data) != 0 {
		t.Fatalf("garbage archive downloaded %d bytes", len(data))
	}
	_ = rc.Close()
}

func newTestEncoder(t *testing.T) *zstd.Encoder {
	t.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enc.Close() })
	return enc
}

// G3: a panic recovered while reading is logged with its value and the
// archive's file name, the stack only the first time per site, and never
// with request content.
func TestRecoveredPanicIsLogged(t *testing.T) {
	_, id, path, _ := buildSmallArchive(t)
	var logBuf bytes.Buffer
	captureLog(t, &logBuf)
	recoverStackLogged.Delete("read record")
	for round := 0; round < 2; round++ {
		r, err := openBcapReader(path)
		if err != nil {
			t.Fatal(err)
		}
		r.cache = nil // the first fragment read panics
		rec, err := r.readRecord(1, 0)
		r.Close()
		if err != nil || rec.Inbound.Integrity != IntegrityReadError {
			t.Fatalf("round %d: err %v integrity %q", round, err, rec.Inbound.Integrity)
		}
	}
	out := logBuf.String()
	if !strings.Contains(out, "read record: recovered from internal error on archive "+id+archiveExtBcap+" record 1: assignment to entry in nil map") {
		t.Fatalf("log line lacks site, archive or panic value:\n%s", out)
	}
	if n := strings.Count(out, "recovered from internal error"); n != 2 {
		t.Fatalf("%d log lines, want 2", n)
	}
	if n := strings.Count(out, "runtime/debug.Stack"); n != 1 {
		t.Fatalf("stack logged %d times, want once", n)
	}
	// Synthetic bodies of buildSmallArchive: neither text nor base64 shows up.
	if strings.Contains(out, "input_text") || strings.Contains(out, "base64") || strings.Contains(out, `"type"`) {
		t.Fatalf("log carries request content:\n%s", out)
	}

	logBuf.Reset()
	recoverStackLogged.Store("archive cleanup", true)
	logRecovered("archive cleanup", "", strings.Repeat("v", 500)+"\nsecond line")
	line := strings.TrimSuffix(logBuf.String(), "\n")
	if strings.Contains(line, "\n") || len(line) > 300 || !strings.Contains(line, "archive -: ") {
		t.Fatalf("panic value not cut to one short line: %q", line)
	}
}
