package bancapture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// newStoreTestManager returns a manager without its worker goroutine: the
// test goroutine plays the worker and calls handleRecord / pruneRolling /
// handleBanFreeze itself, so worker-owned state can be inspected directly.
func newStoreTestManager(t testing.TB, cfg Settings, now *time.Time) *Manager {
	t.Helper()
	m, err := newManager(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}
	m.nowFunc = func() time.Time { return *now }
	t.Cleanup(func() {
		m.closeArmedLocked()
		m.closeAllSegments()
		m.encoder.Close()
	})
	return m
}

var alnum = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")

// randomText returns n bytes of random JSON-safe text.
func randomText(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alnum[rng.IntN(len(alnum))]
	}
	return string(b)
}

func textItem(rng *rand.Rand, n int) string {
	return `{"type":"message","role":"user","content":[{"type":"input_text","text":"` + randomText(rng, n) + `"}]}`
}

func imageItem(seed uint64, n int) string {
	return `{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + synthBase64(n, seed) + `"}]}`
}

func reasoningItem(seed uint64, n int) string {
	return `{"type":"reasoning","summary":[],"encrypted_content":"` + synthBase64(n, seed) + `"}`
}

// testSession is a synthetic multi-turn conversation: every turn resends the
// whole history plus new items, as Responses clients do.
type testSession struct {
	instructions string
	items        []string
}

func newTestSession(rng *rand.Rand) *testSession {
	return &testSession{instructions: randomText(rng, 2048)}
}

// bodies returns the inbound (HTTP) and outbound (WebSocket response.create)
// bodies of the current turn; both carry the same history.
func (s *testSession) bodies() (in, out []byte) {
	hist := strings.Join(s.items, ",")
	in = []byte(`{"model":"gpt-5-codex","instructions":"` + s.instructions + `","input":[` + hist + `],"stream":true,"store":false}`)
	out = []byte(`{"type":"response.create","model":"gpt-5-codex","instructions":"` + s.instructions + `","input":[` + hist + `],"store":false}`)
	return in, out
}

func slimOf(b []byte) string {
	out, _ := newSlimmer().slimBody(b, nil)
	return string(out)
}

type expectedRecord struct {
	in, out       string // slimmed bodies
	inRaw, outRaw []byte
	total         int // body_bytes of each side when it differs from the raw length
}

func storeTestRecord(id string, at time.Time, account int64, in, out []byte) PacketRecord {
	return PacketRecord{
		ID: id, CapturedAt: at, AccountID: account, Endpoint: "/v1/responses", Transport: "websocket",
		Inbound:  PacketSide{Method: "POST", URL: "/v1/responses", RawBody: in, BodyBytes: len(in)},
		Outbound: PacketSide{URL: "wss://upstream.example.invalid/responses", RawBody: out, BodyBytes: len(out)},
		Response: PacketResponse{StatusCode: 200},
	}
}

func rollingDiskBytes(m *Manager) int64 {
	var n int64
	for _, seg := range m.segments {
		n += seg.size
	}
	return n
}

// onlyArchive returns the single archive of m.
func onlyArchive(t *testing.T, m *Manager) ArchiveMeta {
	t.Helper()
	archives, err := m.ListArchives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %d, err = %v; want exactly 1", len(archives), err)
	}
	return archives[0]
}

// checkArchiveRecords reads every record of an archive through the page API
// and the single-record API and compares the rebuilt bodies with want.
func checkArchiveRecords(t *testing.T, m *Manager, id string, want map[string]expectedRecord, wantIntegrity string) []PacketRecord {
	t.Helper()
	var all []PacketRecord
	for page := 1; ; page++ {
		p, err := m.ReadArchiveRecords(id, page, 200, 0)
		if err != nil {
			t.Fatalf("ReadArchiveRecords page %d: %v", page, err)
		}
		all = append(all, p.Records...)
		if len(all) >= p.Total || len(p.Records) == 0 {
			if len(all) != p.Total {
				t.Fatalf("read %d records, archive reports %d", len(all), p.Total)
			}
			break
		}
	}
	for i, rec := range all {
		exp, ok := want[rec.ID]
		if !ok {
			t.Fatalf("archive holds unexpected record %q", rec.ID)
		}
		if wantIntegrity != "" {
			if rec.Inbound.Integrity != wantIntegrity || rec.Outbound.Integrity != wantIntegrity {
				t.Fatalf("record %s integrity in=%q out=%q, want %q", rec.ID, rec.Inbound.Integrity, rec.Outbound.Integrity, wantIntegrity)
			}
		}
		if wantIntegrity == IntegrityOK {
			if rec.Inbound.Body != exp.in || rec.Outbound.Body != exp.out {
				t.Fatalf("record %s: rebuilt bodies differ from the slimmed bodies", rec.ID)
			}
			if rec.Inbound.RawSHA256 != sha256Hex(exp.inRaw) || rec.Outbound.RawSHA256 != sha256Hex(exp.outRaw) {
				t.Fatalf("record %s: raw hashes differ", rec.ID)
			}
			wantIn, wantOut := len(exp.inRaw), len(exp.outRaw)
			if exp.total > 0 {
				wantIn, wantOut = exp.total, exp.total
			}
			if rec.Inbound.BodyBytes != wantIn || rec.Outbound.BodyBytes != wantOut {
				t.Fatalf("record %s: body_bytes %d/%d, want %d/%d", rec.ID, rec.Inbound.BodyBytes, rec.Outbound.BodyBytes, wantIn, wantOut)
			}
		}
		single, err := m.ReadArchiveRecord(id, i)
		if err != nil {
			t.Fatalf("ReadArchiveRecord(%d): %v", i, err)
		}
		a, _ := json.Marshal(single)
		b, _ := json.Marshal(rec)
		if !bytes.Equal(a, b) {
			t.Fatalf("record %d differs between page and single reads", i)
		}
	}
	return all
}

// downloadBoth returns the NDJSON download and the decompressed zst download.
func downloadBoth(t *testing.T, m *Manager, id string) (ndjson, fromZst []byte) {
	t.Helper()
	rc, name, _, err := m.OpenArchiveDownload(id, true)
	if err != nil {
		t.Fatalf("download jsonl: %v", err)
	}
	ndjson, err = io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !strings.HasSuffix(name, ".jsonl") {
		t.Fatalf("download jsonl: name %q err %v", name, err)
	}
	rc, name, _, err = m.OpenArchiveDownload(id, false)
	if err != nil {
		t.Fatalf("download zst: %v", err)
	}
	zbytes, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !strings.HasSuffix(name, ".jsonl.zst") {
		t.Fatalf("download zst: name %q err %v", name, err)
	}
	zr, err := zstd.NewReader(bytes.NewReader(zbytes))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	fromZst, err = io.ReadAll(zr)
	if err != nil {
		t.Fatalf("decompress zst download: %v", err)
	}
	return ndjson, fromZst
}

// checkDownloads verifies both downloads line by line against the records.
func checkDownloads(t *testing.T, m *Manager, id string, recs []PacketRecord) {
	t.Helper()
	ndjson, fromZst := downloadBoth(t, m, id)
	if !bytes.Equal(ndjson, fromZst) {
		t.Fatalf("decompressed zst download differs from the NDJSON download")
	}
	lines := bytes.Split(bytes.TrimSuffix(ndjson, []byte("\n")), []byte("\n"))
	if len(lines) != len(recs) {
		t.Fatalf("download has %d lines, want %d", len(lines), len(recs))
	}
	for i, rec := range recs {
		want, _ := json.Marshal(rec)
		if !bytes.Equal(lines[i], want) {
			t.Fatalf("download line %d differs from the record", i)
		}
	}
}

// 3. Dedupe: later turns of one conversation only add their new items to the
// rolling segments, and a fragment both sides share is stored once.
func TestRollingDedupMultiTurnStoresOnlyNewItems(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	rng := rand.New(rand.NewPCG(3, 4))
	s := newTestSession(rng)
	const itemBytes = 3000
	for range 20 {
		s.items = append(s.items, textItem(rng, itemBytes))
	}
	in, out := s.bodies()
	m.handleRecord(storeTestRecord("turn-1", now, 11, in, out))
	// 20 items plus the instructions value, each stored once for both sides.
	if len(m.index) != 21 {
		t.Fatalf("index has %d fragments after the first turn, want 21", len(m.index))
	}
	distinct := 2048 + 20*(itemBytes+80)
	if got := rollingDiskBytes(m); got > int64(distinct)+8192 {
		t.Fatalf("first turn wrote %d bytes for %d distinct bytes: shared fragments stored twice", got, distinct)
	}
	for turn := 2; turn <= 8; turn++ {
		now = now.Add(20 * time.Second)
		before, beforeIdx := rollingDiskBytes(m), len(m.index)
		for range 3 {
			s.items = append(s.items, textItem(rng, itemBytes))
		}
		in, out := s.bodies()
		m.handleRecord(storeTestRecord(fmt.Sprintf("turn-%d", turn), now, 11, in, out))
		growth := rollingDiskBytes(m) - before
		if len(m.index)-beforeIdx != 3 {
			t.Fatalf("turn %d added %d fragments, want 3", turn, len(m.index)-beforeIdx)
		}
		if limit := int64(3*(itemBytes+100) + 4096); growth > limit {
			t.Fatalf("turn %d grew the segments by %d bytes (body %d bytes); want at most %d", turn, growth, len(in), limit)
		}
	}
}

// 4. Fragment lifetime over 25 minutes with the fake clock. One account runs
// three conversations: A for all 25 minutes, B for the first 10 and C from
// minute 5 to 17, so some records stay in the window after their
// conversation stopped refreshing its fragments. A save at any moment (right
// after a prune or after a record) rebuilds every record of the window,
// segments older than W+H+2 minutes are deleted, and no index entry outlives
// its segment.
func TestRollingFragmentLifetimeOver25Minutes(t *testing.T) {
	start := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	W := int64(cfg.RollingWindowMinutes)
	rng := rand.New(rand.NewPCG(25, 26))
	type conv struct {
		name        string
		first, last int // steps
		s           *testSession
	}
	convs := []*conv{{name: "A", first: 0, last: 99}, {name: "B", first: 0, last: 39}, {name: "C", first: 20, last: 67}}
	for _, c := range convs {
		c.s = newTestSession(rng)
		c.s.items = append(c.s.items, textItem(rng, 600), imageItem(uint64(len(c.name)), 3000), reasoningItem(2, 900))
	}

	want := map[string]expectedRecord{}
	times := map[string]time.Time{}
	save := func(step int, when string) {
		t.Helper()
		m.handleBanFreeze(BanEvent{TriggerAccountID: 7, BanCode: "account_deactivated"})
		cutoff := now.Add(-time.Duration(W) * time.Minute)
		inWindow := 0
		for _, ts := range times {
			if !ts.Before(cutoff) {
				inWindow++
			}
		}
		if inWindow == 0 {
			return
		}
		meta := onlyArchive(t, m)
		recs := checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)
		if len(recs) != inWindow || meta.RecordCount != inWindow {
			t.Fatalf("save at step %d (%s) holds %d records (meta %d), want the %d in the window", step, when, len(recs), meta.RecordCount, inWindow)
		}
		if err := m.DeleteArchive(meta.ID); err != nil {
			t.Fatal(err)
		}
	}
	const steps = 25 * 4 // one turn per conversation every 15 seconds
	for step := 0; step < steps; step++ {
		now = start.Add(time.Duration(step) * 15 * time.Second)
		nowMinute := now.Unix() / 60
		if step%2 == 0 { // the worker prunes every 30 seconds
			m.pruneRolling()
			for minute := range m.segments {
				if minute < nowMinute-2*W-2 {
					t.Fatalf("minute %d: segment of minute %d older than W+H+2 survived", nowMinute, minute)
				}
			}
			for fp, loc := range m.index {
				if m.segments[int64(loc.minute)] == nil {
					t.Fatalf("index entry %x points to deleted segment %d", fp[:4], loc.minute)
				}
			}
		}
		if step%5 == 0 || step%4 == 0 && step >= 48 {
			save(step, "after prune")
		}
		for _, c := range convs {
			if step < c.first || step > c.last {
				continue
			}
			switch step % 10 {
			case 3:
				c.s.items = append(c.s.items, imageItem(uint64(step*7+len(c.name)), 2500))
			case 7:
				c.s.items = append(c.s.items, reasoningItem(uint64(step*7+len(c.name)), 700))
			default:
				c.s.items = append(c.s.items, textItem(rng, 500))
			}
			in, out := c.s.bodies()
			id := fmt.Sprintf("%s-%03d", c.name, step)
			want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
			times[id] = now
			m.handleRecord(storeTestRecord(id, now, 7, in, out))
		}
		if step%5 == 2 {
			save(step, "after record")
		}
	}
	// After 25 minutes the first segments are gone from disk.
	for _, minute := range []int64{start.Unix() / 60, start.Unix()/60 + 1} {
		if _, err := os.Stat(filepath.Join(m.rollingDir, fmt.Sprintf("seg-%d.seg", minute))); !os.IsNotExist(err) {
			t.Fatalf("segment of minute %d still on disk: %v", minute, err)
		}
	}
}

// 5. The global cap deletes a segment early: records whose fragments lived
// there are still saved and read, with those sides marked missing; a later
// record that brings the content back makes every reference whole again.
func TestGlobalCapMarksMissingFragments(t *testing.T) {
	start := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	rng := rand.New(rand.NewPCG(5, 6))
	big := textItem(rng, 300_000)
	small := []string{textItem(rng, 500)}
	want := map[string]expectedRecord{}
	record := func(id string, inItems []string) {
		in := []byte(`{"model":"m","input":[` + strings.Join(inItems, ",") + `]}`)
		// The outbound side only carries a fresh item, so it never loses data.
		out := []byte(`{"type":"response.create","input":[` + textItem(rng, 300) + `]}`)
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
		m.handleRecord(storeTestRecord(id, now, 5, in, out))
	}
	record("a", []string{big, small[0]})
	now = start.Add(time.Minute)
	record("b", []string{big, small[0], textItem(rng, 400)})
	now = start.Add(2 * time.Minute)
	record("c", []string{big, small[0], textItem(rng, 450)})
	if len(m.segments) != 3 {
		t.Fatalf("segments = %d, want 3", len(m.segments))
	}

	m.rollingCapBytes = 100_000
	m.pruneRolling()
	if m.segments[start.Unix()/60] != nil || len(m.segments) != 2 {
		t.Fatalf("global cap did not delete the oldest segment")
	}
	for _, loc := range m.index {
		if m.segments[int64(loc.minute)] == nil {
			t.Fatalf("index still points into the deleted segment")
		}
	}

	m.handleBanFreeze(BanEvent{TriggerAccountID: 5, BanCode: "account_deactivated"})
	meta := onlyArchive(t, m)
	recs := checkArchiveRecords(t, m, meta.ID, want, "")
	if len(recs) != 2 || recs[0].ID != "b" || recs[1].ID != "c" {
		t.Fatalf("records = %d, want b and c (a lived in the deleted segment)", len(recs))
	}
	for _, rec := range recs {
		if rec.Inbound.Integrity != IntegrityMissingFragments || rec.Outbound.Integrity != IntegrityOK {
			t.Fatalf("record %s integrity in=%q out=%q", rec.ID, rec.Inbound.Integrity, rec.Outbound.Integrity)
		}
		if !strings.Contains(rec.Inbound.Body, `"[missing-fragment fp=`) || !json.Valid([]byte(rec.Inbound.Body)) {
			t.Fatalf("record %s: missing fragment not marked in a valid JSON body", rec.ID)
		}
		if strings.Contains(rec.Inbound.Body, big[60:200]) {
			t.Fatalf("record %s: deleted content reappeared", rec.ID)
		}
	}
	checkDownloads(t, m, meta.ID, recs)
	if err := m.DeleteArchive(meta.ID); err != nil {
		t.Fatal(err)
	}

	// A new turn re-stores the big item (its index entry was purged), and the
	// content-addressed copy serves the older records too.
	record("d", []string{big, small[0]})
	m.handleBanFreeze(BanEvent{TriggerAccountID: 5, BanCode: "account_deactivated"})
	meta = onlyArchive(t, m)
	if recs := checkArchiveRecords(t, m, meta.ID, want, IntegrityOK); len(recs) != 3 {
		t.Fatalf("second save holds %d records, want 3", len(recs))
	}
}

// 6 + 11. Saving copies only the banned account's and linked accounts'
// window, is not limited by bytes, is self-contained and copies frames
// byte for byte; page, single and both downloads read back verified bodies.
func TestBanArchiveSelfContainedTargetsOnlyAndCopiesFrames(t *testing.T) {
	start := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	rng := rand.New(rand.NewPCG(61, 62))
	sessions := map[int64]*testSession{1: newTestSession(rng), 2: newTestSession(rng), 3: newTestSession(rng)}
	// Account 3 shares part of the history with account 1.
	shared := []string{textItem(rng, 2000), imageItem(600, 5000), reasoningItem(601, 1200)}
	sessions[1].items = append(sessions[1].items, shared...)
	sessions[3].items = append(sessions[3].items, shared...)
	sessions[3].items = append(sessions[3].items, textItem(rng, 1800))

	want := map[string]expectedRecord{}
	const claimed = 100 << 20 // each side stands for a 100 MB original body
	var wantIDs []string
	addRecord := func(id string, account int64, at time.Time) {
		s := sessions[account]
		s.items = append(s.items, textItem(rng, 900+rng.IntN(1500)), reasoningItem(uint64(len(want)+700), 400))
		in, out := s.bodies()
		rec := storeTestRecord(id, at, account, in, out)
		rec.Inbound.BodyBytes, rec.Outbound.BodyBytes = claimed, claimed
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out, total: claimed}
		now = at
		m.handleRecord(rec)
	}
	addRecord("old-1", 1, start)
	for i := 0; i < 12; i++ {
		at := start.Add(5*time.Minute + time.Duration(i)*20*time.Second)
		account := []int64{1, 2, 3}[i%3]
		id := fmt.Sprintf("acct%d-%02d", account, i)
		addRecord(id, account, at)
		if account != 3 {
			wantIDs = append(wantIDs, id)
		}
	}
	now = start.Add(14 * time.Minute)
	m.handleBanFreeze(BanEvent{TriggerAccountID: 1, LinkedAccountIDs: []int64{2, 4}, BanCode: "account_deactivated", StatusCode: 401})
	meta := onlyArchive(t, m)
	if meta.Format != archiveFormatBcap || len(meta.LinkedAccountIDs) != 1 || meta.LinkedAccountIDs[0] != 2 {
		t.Fatalf("meta format %q linked %v", meta.Format, meta.LinkedAccountIDs)
	}
	if meta.RecordCount != len(wantIDs) || meta.RawBytes < int64(len(wantIDs))*2*claimed || meta.RawBytes < 512<<20 {
		t.Fatalf("meta records %d raw %d, want %d records standing for more than 512 MB", meta.RecordCount, meta.RawBytes, len(wantIDs))
	}
	archivePath := filepath.Join(m.archivesDir, meta.ID+archiveExtBcap)
	if fi, err := os.Stat(archivePath); err != nil || fi.Size() != meta.CompressedBytes {
		t.Fatalf("compressed_bytes %d does not match the file: %v", meta.CompressedBytes, err)
	}

	// Frames are copied verbatim: every fragment frame equals the rolling one,
	// every record frame equals the one of its rolling entry.
	r, err := openBcapReader(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if !r.indexed {
		t.Fatalf("saved archive has no index")
	}
	var abuf, rbuf []byte
	referenced := map[fingerprint]bool{}
	rollingRecords := map[string]bool{}
	for _, acc := range []int64{1, 2} {
		for _, e := range m.accounts[acc].entries {
			frame := make([]byte, e.frameLen)
			if _, err := m.segments[e.segMinute].file.ReadAt(frame, e.offset); err != nil {
				t.Fatal(err)
			}
			rollingRecords[string(frame)] = true
		}
	}
	for i, off := range r.records {
		if _, _, err := r.readFrameAt(off, frameRecord, &abuf); err != nil {
			t.Fatalf("record frame %d: %v", i, err)
		}
		if !rollingRecords[string(abuf)] {
			t.Fatalf("record frame %d is not a verbatim copy of a rolling record frame", i)
		}
		_, body, _ := checkFrame(abuf, frameRecord)
		fps, _, _ := recordFrameFingerprints(body)
		for _, fp := range fps {
			referenced[fp] = true
		}
	}
	if len(r.frags) != len(referenced) {
		t.Fatalf("archive holds %d fragments, its records reference %d", len(r.frags), len(referenced))
	}
	for fp, off := range r.frags {
		if !referenced[fp] {
			t.Fatalf("archive holds a fragment no saved record references")
		}
		if _, _, err := r.readFrameAt(off, frameFragment, &abuf); err != nil {
			t.Fatal(err)
		}
		rolling, ok := m.readRollingFragment(fp, &rbuf)
		if !ok || !bytes.Equal(abuf, rolling) {
			t.Fatalf("fragment frame was not copied byte for byte")
		}
	}
	r.Close()

	// Self-contained: move the archive to a fresh manager whose rolling
	// segments never saw these records, and drop the original rolling data.
	otherNow := now
	other := newStoreTestManager(t, cfg, &otherNow)
	for _, name := range []string{meta.ID + archiveExtBcap, meta.ID + ".meta.json"} {
		data, err := os.ReadFile(filepath.Join(m.archivesDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other.archivesDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m.closeAllSegments()
	if err := os.RemoveAll(m.rollingDir); err != nil {
		t.Fatal(err)
	}

	recs := checkArchiveRecords(t, other, meta.ID, want, IntegrityOK)
	if len(recs) != len(wantIDs) {
		t.Fatalf("read %d records, want %d", len(recs), len(wantIDs))
	}
	for i, rec := range recs {
		if rec.ID != wantIDs[i] {
			t.Fatalf("record %d is %q, want %q (oldest first, accounts 1 and 2 only)", i, rec.ID, wantIDs[i])
		}
		if rec.Inbound.BodyBytes != claimed || !rec.Inbound.BodyTruncated || rec.Inbound.OmittedEncrypted == 0 {
			t.Fatalf("record %s side fields: %+v", rec.ID, rec.Inbound)
		}
	}
	if recs[0].Inbound.OmittedImages != 1 {
		t.Fatalf("shared image not counted as omitted")
	}
	checkDownloads(t, other, meta.ID, recs)

	// Preview reads cut bodies after verification.
	p, err := other.ReadArchiveRecords(meta.ID, 1, 2, 100)
	if err != nil || len(p.Records) != 2 || p.Total != len(wantIDs) {
		t.Fatalf("preview page: %d records total %d err %v", len(p.Records), p.Total, err)
	}
	if !strings.HasSuffix(p.Records[0].Inbound.Body, "...[PREVIEW TRUNCATED]") || p.Records[0].Inbound.Integrity != IntegrityOK {
		t.Fatalf("preview body not cut or not verified")
	}
}

// 7. The conditional capture writes .bcap and is readable while it is still
// being written (no index yet); ArmedMaxMB counts the archive file size.
func TestArmedCaptureNewFormatReadableWhileWriting(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	rng := rand.New(rand.NewPCG(71, 72))
	m.armWindow(10, "manual_test", false)
	s := newTestSession(rng)
	want := map[string]expectedRecord{}
	for i := 0; i < 4; i++ {
		s.items = append(s.items, textItem(rng, 1200), imageItem(uint64(700+i), 2000))
		in, out := s.bodies()
		id := fmt.Sprintf("armed-%d", i)
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
		now = now.Add(10 * time.Second)
		m.handleRecord(storeTestRecord(id, now, 9, in, out))
	}
	if m.armed == nil || m.armed.file == nil {
		t.Fatalf("armed capture not open")
	}
	meta := onlyArchive(t, m)
	if meta.Kind != ArchiveKindConditional || meta.Format != archiveFormatBcap || meta.RecordCount != 4 {
		t.Fatalf("armed meta = %+v", meta)
	}
	path := filepath.Join(m.archivesDir, meta.ID+archiveExtBcap)
	r, err := openBcapReader(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.indexed || len(r.records) != 4 {
		t.Fatalf("open capture: indexed=%v records=%d, want a scan finding 4", r.indexed, len(r.records))
	}
	// 1 instructions value + 8 items, each written once.
	if len(r.frags) != 9 {
		t.Fatalf("open capture holds %d fragment frames, want 9", len(r.frags))
	}
	r.Close()
	during := checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)

	m.closeArmedLocked()
	r, err = openBcapReader(path)
	if err != nil {
		t.Fatal(err)
	}
	if !r.indexed || len(r.records) != 4 {
		t.Fatalf("closed capture: indexed=%v records=%d", r.indexed, len(r.records))
	}
	r.Close()
	after := checkArchiveRecords(t, m, meta.ID, want, IntegrityOK)
	a, _ := json.Marshal(during)
	b, _ := json.Marshal(after)
	if !bytes.Equal(a, b) {
		t.Fatalf("records read during and after the capture differ")
	}
	checkDownloads(t, m, meta.ID, after)
	if err := m.DeleteArchive(meta.ID); err != nil {
		t.Fatal(err)
	}

	// ArmedMaxMB is the archive file size.
	m.mu.Lock()
	m.settings.ArmedMaxMB = 1
	m.mu.Unlock()
	m.armWindow(10, "size_test", false)
	for i := 0; i < 5; i++ {
		in := []byte(`{"input":[` + textItem(rng, 400_000) + `]}`)
		now = now.Add(time.Second)
		m.handleRecord(storeTestRecord(fmt.Sprintf("big-%d", i), now, 9, in, nil))
	}
	if m.armed != nil {
		t.Fatalf("capture still open past ArmedMaxMB")
	}
	meta = onlyArchive(t, m)
	if meta.RecordCount != 3 || meta.CompressedBytes < 1<<20 {
		t.Fatalf("size-capped capture: %d records, %d bytes; want 3 records reaching 1 MiB", meta.RecordCount, meta.CompressedBytes)
	}
}

// writeLegacyArchive writes an archive the way the previous version did:
// zstd-compressed NDJSON plus its meta.
func writeLegacyArchive(t *testing.T, dir, id string, recs []PacketRecord, meta ArchiveMeta) []byte {
	t.Helper()
	var ndjson bytes.Buffer
	for _, rec := range recs {
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		ndjson.Write(line)
		ndjson.WriteByte('\n')
	}
	var z bytes.Buffer
	zw, err := zstd.NewWriter(&z)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zw.Write(ndjson.Bytes())
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, id+archiveExtJSONLZst), z.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	meta.ID = id
	meta.RecordCount = len(recs)
	meta.CompressedBytes = int64(z.Len())
	raw, _ := json.Marshal(meta)
	// The previous version had no format field.
	if bytes.Contains(raw, []byte(`"format"`)) {
		t.Fatalf("legacy meta must not carry a format field")
	}
	if err := os.WriteFile(filepath.Join(dir, id+".meta.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return ndjson.Bytes()
}

// 8. Legacy .jsonl.zst archives are still listed, paged, read, downloaded,
// deleted and pruned, next to .bcap archives.
func TestLegacyJSONLZstArchivesStillWork(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)

	var recs []PacketRecord
	for i := 0; i < 5; i++ {
		body := fmt.Sprintf(`{"input":[{"type":"message","content":"legacy %d %s"}]}`, i, strings.Repeat("x", 300))
		recs = append(recs, PacketRecord{
			ID: fmt.Sprintf("legacy-%d", i), CapturedAt: now.Add(-time.Hour + time.Duration(i)*time.Second), AccountID: 41,
			Endpoint: "/v1/responses", Transport: "http",
			Inbound:  PacketSide{Method: "POST", Body: body, BodyBytes: len(body)},
			Outbound: PacketSide{Body: body, BodyBytes: len(body)},
			Response: PacketResponse{StatusCode: 401, ErrorCode: "account_deactivated"},
		})
	}
	legacyID := "ban-acct-41-20261206-130000-aaaa0001"
	ndjson := writeLegacyArchive(t, m.archivesDir, legacyID, recs, ArchiveMeta{
		Kind: ArchiveKindBanFreeze, AccountID: 41, BanCode: "account_deactivated", CreatedAt: now.Add(-time.Hour), RawBytes: 4000,
	})
	expiredID := "ban-acct-42-20261126-130000-aaaa0002"
	writeLegacyArchive(t, m.archivesDir, expiredID, recs[:1], ArchiveMeta{
		Kind: ArchiveKindBanFreeze, AccountID: 42, BanCode: "account_deactivated", CreatedAt: now.Add(-10 * 24 * time.Hour),
	})
	// And a new-format archive beside them.
	in := []byte(`{"input":[{"type":"message","content":"new format"}]}`)
	m.handleRecord(storeTestRecord("new-0", now, 43, in, in))
	m.handleBanFreeze(BanEvent{TriggerAccountID: 43, BanCode: "account_deactivated"})

	archives, err := m.ListArchives()
	if err != nil || len(archives) != 3 {
		t.Fatalf("archives = %d err %v, want 3", len(archives), err)
	}
	formats := map[string]string{}
	for _, a := range archives {
		formats[a.ID] = a.Format
	}
	if formats[legacyID] != archiveFormatJSONLZst || formats[expiredID] != archiveFormatJSONLZst {
		t.Fatalf("legacy formats = %v", formats)
	}
	st := m.Status()
	if st.Stats.ArchiveCount != 3 || st.Stats.BanArchiveCount != 3 {
		t.Fatalf("status counts %d/%d, want 3/3", st.Stats.ArchiveCount, st.Stats.BanArchiveCount)
	}

	page, err := m.ReadArchiveRecords(legacyID, 2, 2, 0)
	if err != nil || page.Total != 5 || len(page.Records) != 2 || page.Records[0].ID != "legacy-2" || page.Records[1].ID != "legacy-3" {
		t.Fatalf("legacy page = %+v err %v", page, err)
	}
	preview, err := m.ReadArchiveRecords(legacyID, 1, 50, 64)
	if err != nil || len(preview.Records) != 5 || !strings.HasSuffix(preview.Records[0].Inbound.Body, "...[PREVIEW TRUNCATED]") {
		t.Fatalf("legacy preview err %v", err)
	}
	single, err := m.ReadArchiveRecord(legacyID, 4)
	if err != nil || single.ID != "legacy-4" || single.Inbound.Body != recs[4].Inbound.Body {
		t.Fatalf("legacy single = %+v err %v", single, err)
	}
	if _, err := m.ReadArchiveRecord(legacyID, 5); err != ErrArchiveNotFound {
		t.Fatalf("out-of-range legacy read err = %v", err)
	}
	gotNDJSON, fromZst := downloadBoth(t, m, legacyID)
	if !bytes.Equal(gotNDJSON, ndjson) || !bytes.Equal(fromZst, ndjson) {
		t.Fatalf("legacy downloads differ from the stored NDJSON")
	}

	pruned, err := m.PruneExpiredArchives()
	if err != nil || pruned != 1 {
		t.Fatalf("pruned = %d err %v, want the expired legacy archive", pruned, err)
	}
	if _, err := os.Stat(filepath.Join(m.archivesDir, expiredID+archiveExtJSONLZst)); !os.IsNotExist(err) {
		t.Fatalf("expired legacy archive still on disk")
	}
	if err := m.DeleteArchive(legacyID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{legacyID + archiveExtJSONLZst, legacyID + ".meta.json"} {
		if _, err := os.Stat(filepath.Join(m.archivesDir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s still on disk after delete", name)
		}
	}
	if left := onlyArchive(t, m); left.Format != archiveFormatBcap {
		t.Fatalf("remaining archive format %q", left.Format)
	}
}

// 10. The queue byte budget drops records once exceeded, counts them, and
// recovers after the worker handled the queue.
func TestQueueByteBudgetDropsAndRecovers(t *testing.T) {
	prev := maxQueuedBodyBytes
	maxQueuedBodyBytes = 1000
	t.Cleanup(func() { maxQueuedBodyBytes = prev })
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	body := bytes.Repeat([]byte("q"), 300)
	rec := func(in, out []byte) PacketRecord {
		return PacketRecord{CapturedAt: now, AccountID: 1, Inbound: PacketSide{RawBody: in, BodyBytes: len(in)}, Outbound: PacketSide{RawBody: out, BodyBytes: len(out)}}
	}
	m.Record(rec(body, body)) // shared slice counts once: 300
	m.Record(rec(body, bytes.Clone(body)))
	if got := m.pendingBodyBytes.Load(); got != 900 || m.droppedRecords.Load() != 0 {
		t.Fatalf("pending %d dropped %d, want 900/0", got, m.droppedRecords.Load())
	}
	m.Record(rec(body, nil)) // 1200 > 1000
	if got := m.pendingBodyBytes.Load(); got != 900 || m.droppedRecords.Load() != 1 {
		t.Fatalf("after overflow pending %d dropped %d, want 900/1", got, m.droppedRecords.Load())
	}
	if st := m.Status(); st.Stats.DroppedRecords != 1 || st.Stats.QueuedBodyBytes != 900 {
		t.Fatalf("status dropped %d queued %d", st.Stats.DroppedRecords, st.Stats.QueuedBodyBytes)
	}
	m.drainPendingRecords()
	if got := m.pendingBodyBytes.Load(); got != 0 {
		t.Fatalf("pending after the worker drained = %d, want 0", got)
	}
	m.Record(rec(body, nil))
	if got := m.pendingBodyBytes.Load(); got != 300 || m.droppedRecords.Load() != 1 {
		t.Fatalf("after recovery pending %d dropped %d", got, m.droppedRecords.Load())
	}
	m.drainPendingRecords()
	if m.totalRecorded.Load() != 3 {
		t.Fatalf("worker handled %d records, want 3", m.totalRecorded.Load())
	}
}

// The per-minute stats line carries numbers only and is skipped for minutes
// without records.
func TestStatsLogLineNumbersOnly(t *testing.T) {
	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	m := newStoreTestManager(t, DefaultSettings(), &now)
	var logBuf bytes.Buffer
	captureLog(t, &logBuf)
	secret := "SECRET-PROMPT-TEXT"
	in := []byte(`{"input":[{"type":"message","content":"` + secret + `"},` + imageItem(9, 4000) + `]}`)
	m.handleRecord(storeTestRecord("s-1", now, 1, in, in))
	m.handleRecord(storeTestRecord("s-2", now, 1, in, in))
	now = now.Add(time.Minute)
	m.rollStats(now.Unix() / 60)
	now = now.Add(time.Minute)
	m.rollStats(now.Unix() / 60) // empty minute: no line
	out := strings.TrimSpace(logBuf.String())
	lines := strings.Split(out, "\n")
	if len(lines) != 1 {
		t.Fatalf("stats lines = %q", out)
	}
	line := lines[0][strings.Index(lines[0], "[ban-capture]"):]
	fields := strings.Fields(strings.TrimPrefix(line, "[ban-capture] stats "))
	if !strings.HasPrefix(line, "[ban-capture] stats records=2 ") || len(fields) != 14 {
		t.Fatalf("stats line = %q", line)
	}
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" || strings.Trim(v, "0123456789") != "" {
			t.Fatalf("stats field %q is not a number", f)
		}
	}
	if strings.Contains(out, secret) || !strings.Contains(line, "omitted_image_bytes=16000 ") || !strings.Contains(line, " reused_fragments=1 ") || !strings.Contains(line, " inlined_fragments=0 ") {
		t.Fatalf("stats line = %q", line)
	}
	if st := m.Status(); st.Stats.IndexEntries != len(m.index) || st.Stats.OmittedBytesTotal != 16000 || st.Stats.ReusedBytesTotal == 0 {
		t.Fatalf("runtime stats = %+v", st.Stats)
	}
}

// captureLog redirects the standard logger to buf for the test.
func captureLog(t *testing.T, buf *bytes.Buffer) {
	t.Helper()
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
}

// Corrupted or cut archives never panic: reads return errors, skip records or
// mark sides as mismatched/missing.
func TestCorruptedArchiveReadsDoNotPanic(t *testing.T) {
	now := time.Date(2026, 12, 6, 19, 0, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m := newStoreTestManager(t, cfg, &now)
	rng := rand.New(rand.NewPCG(91, 92))
	s := newTestSession(rng)
	for i := 0; i < 6; i++ {
		s.items = append(s.items, textItem(rng, 300+rng.IntN(900)), imageItem(uint64(900+i), 1500))
		in, out := s.bodies()
		now = now.Add(5 * time.Second)
		m.handleRecord(storeTestRecord(fmt.Sprintf("c-%d", i), now, 3, in, out))
	}
	m.handleBanFreeze(BanEvent{TriggerAccountID: 3, BanCode: "account_deactivated"})
	meta := onlyArchive(t, m)
	path := filepath.Join(m.archivesDir, meta.ID+archiveExtBcap)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	readAll := func() {
		if p, err := m.ReadArchiveRecords(meta.ID, 1, 50, 0); err == nil {
			for i := 0; i < p.Total && i < 8; i++ {
				_, _ = m.ReadArchiveRecord(meta.ID, i)
			}
		}
		if rc, _, _, err := m.OpenArchiveDownload(meta.ID, true); err == nil {
			_, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}
	for iter := 0; iter < 300; iter++ {
		data := bytes.Clone(orig)
		switch iter % 3 {
		case 0: // flip a few bytes
			for k := 0; k < 1+rng.IntN(8); k++ {
				data[rng.IntN(len(data))] ^= byte(1 + rng.IntN(255))
			}
		case 1: // cut the file
			data = data[:rng.IntN(len(data))]
		default: // overwrite a frame header area with random bytes
			off := rng.IntN(len(data))
			for k := off; k < off+16 && k < len(data); k++ {
				data[k] = byte(rng.Uint32())
			}
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		readAll()
	}
	// Random skeleton ops and payloads are rejected without panicking.
	for iter := 0; iter < 2000; iter++ {
		ops := make([]byte, rng.IntN(40))
		for i := range ops {
			ops[i] = byte(rng.Uint32())
		}
		_ = walkSkeleton(ops, rng.IntN(5), func([]byte) bool { return true }, func(int) bool { return true })
		_, _, _ = decodeRecordPayload(ops)
		_, _, _ = recordFrameFingerprints(ops)
		_, _ = parseIndexBody(ops)
	}
}
