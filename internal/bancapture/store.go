package bancapture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/klauspost/compress/zstd"
)

// fragLoc is where a fragment frame lives in this instance's rolling segments
// (frame start offset and full frame length).
type fragLoc struct {
	minute int32
	length uint32
	offset int64
}

// tableEntry is one distinct fragment of the record being built.
type tableEntry struct {
	fp   fingerprint
	data []byte // sub-slice of one of the record's slimmed bodies
	// frameStart/frameEnd locate the entry's 'F' frame in builder.frameBuf
	// when it was written to the rolling segment for this record, else -1.
	frameStart, frameEnd int
}

type sideResult struct {
	raw       []byte
	total     int
	truncated bool
	slim      []byte
	stats     slimStats
}

type stagedLoc struct {
	fp  fingerprint
	loc fragLoc
}

// recordBuilder is the worker's scratch for turning one record into frames.
// Every slice it holds is reused across records; reset drops references to
// the previous record's bodies.
type recordBuilder struct {
	slim     *slimmer
	seed     maphash.Seed
	slimBuf  [2][]byte
	spans    [2][]bodySpan
	pieces   [2][]skeletonPiece
	skel     [2][]byte
	table    []tableEntry
	tableFPs []fingerprint
	tableMap map[uint64]int32
	payload  []byte
	recFrame []byte
	frameBuf []byte
	armedBuf []byte
	staged   []stagedLoc
	sides    [2]sideResult
	remap    []int32
	// armedSeen holds the fingerprints queued for the conditional capture
	// archive while one record is appended.
	armedSeen map[fingerprint]struct{}
	// inlined / inlinedBytes count the fragments of the last record kept in
	// its own frame because the rolling index was full.
	inlined      int
	inlinedBytes int64
}

// scratchKeepBytes: scratch buffers grown past this by one huge record are
// released instead of being kept for the next record. scratchKeepEntries is
// the same for per-fragment tables and maps.
const (
	scratchKeepBytes   = 8 << 20
	scratchKeepEntries = 2 * maxSideFragments
)

// maxIndexEntries caps the rolling index. When it is full, fragments the
// index does not hold are kept inside their record's frame instead (less
// dedupe, nothing lost). A variable only so tests can lower it.
var maxIndexEntries = 3_000_000

// maxRecordNewIndexEntries caps the index entries one record may add (both
// sides together); its other new fragments stay inline like with a full
// index. A few pathological requests (up to 2x16384 fragments each) cannot
// fill the index for every other conversation; a normal request (a couple
// of thousand input items at most) stays well below.
const maxRecordNewIndexEntries = 4096

func newRecordBuilder() *recordBuilder {
	return &recordBuilder{
		slim:      newSlimmer(),
		seed:      maphash.MakeSeed(),
		tableMap:  make(map[uint64]int32),
		armedSeen: make(map[fingerprint]struct{}),
	}
}

// trimEntries keeps a per-fragment scratch slice for the next record unless
// one record grew it past scratchKeepEntries.
func trimEntries[T any](s []T) []T {
	if cap(s) > scratchKeepEntries {
		return nil
	}
	return s[:0]
}

func trimScratch(b []byte) []byte {
	if cap(b) > scratchKeepBytes {
		return nil
	}
	return b[:0]
}

// release drops references to the last record's bodies and oversized scratch.
func (b *recordBuilder) release() {
	b.slim.reset()
	if len(b.tableMap) > scratchKeepEntries {
		b.tableMap = make(map[uint64]int32)
	} else {
		clear(b.tableMap)
	}
	if len(b.armedSeen) > scratchKeepEntries {
		b.armedSeen = make(map[fingerprint]struct{})
	} else {
		clear(b.armedSeen)
	}
	for i := range b.table {
		b.table[i].data = nil
	}
	b.table = trimEntries(b.table)
	b.tableFPs = trimEntries(b.tableFPs)
	b.remap = trimEntries(b.remap)
	b.inlined, b.inlinedBytes = 0, 0
	for k := range b.sides {
		b.sides[k] = sideResult{}
		b.slimBuf[k] = trimScratch(b.slimBuf[k])
		b.skel[k] = trimScratch(b.skel[k])
		b.spans[k] = trimEntries(b.spans[k])
		b.pieces[k] = trimEntries(b.pieces[k])
	}
	b.payload = trimScratch(b.payload)
	b.recFrame = trimScratch(b.recFrame)
	b.frameBuf = trimScratch(b.frameBuf)
	b.armedBuf = trimScratch(b.armedBuf)
	if cap(b.staged) > 1<<16 {
		b.staged = nil
	}
}

// sideBody returns the received bytes of one side (RawBody, or Body for
// callers that fill the string directly), the original length and whether the
// received bytes are only a prefix.
func sideBody(s *PacketSide) (raw []byte, total int, truncated bool) {
	if s.RawBody != nil {
		raw = s.RawBody
	} else if s.Body != "" {
		raw = []byte(s.Body)
	}
	if len(raw) > MaxRetainedBodyBytes {
		raw = raw[:MaxRetainedBodyBytes]
	}
	total = s.BodyBytes
	if total < len(raw) {
		total = len(raw)
	}
	truncated = s.BodyTruncated || total > len(raw)
	return raw, total, truncated
}

// sameBytes reports whether a and b hold the same bytes, cheaply when they
// are the same slice.
func sameBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 || &a[0] == &b[0] {
		return true
	}
	return bytes.Equal(a, b)
}

func aliases(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func (b *recordBuilder) lookupOrAdd(data []byte) int {
	h := maphash.Bytes(b.seed, data)
	if idx, ok := b.tableMap[h]; ok && bytes.Equal(b.table[idx].data, data) {
		return int(idx)
	}
	idx := len(b.table)
	fp := fragmentFingerprint(data)
	b.table = append(b.table, tableEntry{fp: fp, data: data, frameStart: -1, frameEnd: -1})
	b.tableFPs = append(b.tableFPs, fp)
	if _, taken := b.tableMap[h]; !taken {
		b.tableMap[h] = int32(idx)
	}
	return idx
}

// build slims and splits both sides of rec, fills the side metadata and
// leaves the record's 'R' frame in b.recFrame and its fragments in b.table.
// idx is the rolling index the record will be written against (nil: none);
// new fragments past what it can take, or past maxRecordNewIndexEntries,
// stay inline (see inlineBeyondIndexLimits). It returns the raw bytes the record represents and the
// number of sides that fell back to a single whole-body fragment.
func (b *recordBuilder) build(rec *PacketRecord, enc *zstd.Encoder, idx map[fingerprint]fragLoc) (rawBytes int64, fallbacks int, err error) {
	sides := [2]*PacketSide{&rec.Inbound, &rec.Outbound}
	res := &b.sides
	for k, side := range sides {
		r := &res[k]
		r.raw, r.total, r.truncated = sideBody(side)
		r.slim, r.stats = b.slim.slimBody(r.raw, b.slimBuf[k])
		if !aliases(r.slim, r.raw) {
			b.slimBuf[k] = r.slim[:0]
		}
	}

	var rawSHA, slimSHA [2][sha256.Size]byte
	for k := range res {
		r := &res[k]
		switch {
		case k == 1 && sameBytes(r.raw, res[0].raw):
			rawSHA[1] = rawSHA[0]
		default:
			rawSHA[k] = sha256.Sum256(r.raw)
		}
		switch {
		case aliases(r.slim, r.raw):
			slimSHA[k] = rawSHA[k]
		case k == 1 && sameBytes(r.slim, res[0].slim):
			slimSHA[1] = slimSHA[0]
		default:
			slimSHA[k] = sha256.Sum256(r.slim)
		}
	}

	sameSlim := sameBytes(res[1].slim, res[0].slim)
	for k := range res {
		if k == 1 && sameSlim {
			b.pieces[1] = append(b.pieces[1][:0], b.pieces[0]...)
			continue
		}
		slim := res[k].slim
		spans, fallback := splitBody(slim, b.spans[k])
		b.spans[k] = spans
		if fallback {
			fallbacks++
		}
		pieces := b.pieces[k][:0]
		for _, sp := range spans {
			ref := -1
			if sp.frag {
				ref = b.lookupOrAdd(slim[sp.start:sp.end])
			}
			pieces = append(pieces, skeletonPiece{start: sp.start, end: sp.end, ref: ref})
		}
		b.pieces[k] = pieces
	}
	// Only a record with that many fragments can pass either limit.
	if idx != nil && (len(idx)+len(b.table) > maxIndexEntries || len(b.table) > maxRecordNewIndexEntries) {
		b.inlineBeyondIndexLimits(idx)
	}
	var skeletons [2][]byte
	for k := range res {
		b.skel[k] = encodeSkeleton(b.skel[k][:0], res[k].slim, b.pieces[k])
		skeletons[k] = b.skel[k]
	}

	for k, side := range sides {
		r := &res[k]
		side.RawBody = nil
		side.Body = ""
		side.BodyBytes = r.total
		side.BodyTruncated = r.truncated
		side.Integrity = ""
		side.RawSHA256, side.RawSHA256Bytes, side.SlimBytes, side.SlimSHA256 = "", 0, 0, ""
		side.OmittedImages, side.OmittedImageBytes = r.stats.Images, r.stats.ImageBytes
		side.OmittedEncrypted, side.OmittedEncryptedBytes = r.stats.Encrypted, r.stats.EncryptedBytes
		if r.total > 0 || len(r.raw) > 0 {
			side.RawSHA256 = hex.EncodeToString(rawSHA[k][:])
			side.RawSHA256Bytes = len(r.raw)
			side.SlimBytes = len(r.slim)
			side.SlimSHA256 = hex.EncodeToString(slimSHA[k][:])
		}
	}
	meta, err := json.Marshal(rec)
	if err != nil {
		return 0, fallbacks, err
	}
	b.payload = encodeRecordPayload(b.payload[:0], meta, skeletons)
	b.recFrame = appendRecordFrame(b.recFrame[:0], b.tableFPs, b.payload, enc)
	rawBytes = int64(res[0].total) + int64(res[1].total) + int64(len(meta))
	return rawBytes, fallbacks, nil
}

// inlineBeyondIndexLimits keeps the new fragments the rolling index must not
// take inside the record: fragments already indexed stay references, new ones
// become fragments while the index has room and the record has added fewer
// than maxRecordNewIndexEntries, the rest turn into literal skeleton pieces
// and leave the table.
func (b *recordBuilder) inlineBeyondIndexLimits(idx map[fingerprint]fragLoc) {
	slots := min(maxIndexEntries-len(idx), maxRecordNewIndexEntries)
	if len(b.table) <= slots {
		return
	}
	newFrags := 0
	for j := range b.table {
		if _, ok := idx[b.table[j].fp]; !ok {
			newFrags++
		}
	}
	if newFrags <= slots {
		return // the new fragments fit: nothing to inline
	}
	remap := b.remap[:0]
	kept := 0
	for j := range b.table {
		e := b.table[j]
		if _, ok := idx[e.fp]; !ok {
			if slots <= 0 {
				remap = append(remap, -1)
				b.inlined++
				b.inlinedBytes += int64(len(e.data))
				continue
			}
			slots--
		}
		remap = append(remap, int32(kept))
		b.table[kept] = e
		b.tableFPs[kept] = e.fp
		kept++
	}
	for j := kept; j < len(b.table); j++ {
		b.table[j].data = nil
	}
	b.table = b.table[:kept]
	b.tableFPs = b.tableFPs[:kept]
	b.remap = remap
	for k := range b.pieces {
		for i := range b.pieces[k] {
			if r := b.pieces[k][i].ref; r >= 0 {
				b.pieces[k][i].ref = int(remap[r])
			}
		}
	}
}

// rollingWriteResult reports what one record added to the rolling segments.
type rollingWriteResult struct {
	entry       rollingEntry
	diskBytes   int64
	newFrags    int
	reusedFrags int
	reusedBytes int64
}

// openSegment returns this instance's segment for minute, creating it (and,
// if a sibling removed it, the instance directory) when needed.
func (m *Manager) openSegment(minute int64) (*segmentFile, error) {
	if seg := m.segments[minute]; seg != nil {
		return seg, nil
	}
	segPath := filepath.Join(m.rollingDir, fmt.Sprintf("seg-%d.seg", minute))
	f, err := os.OpenFile(segPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		// 本实例目录被别的槽误判为残留删掉了（例如固化耗时过长导致心跳过期）：
		// 重建目录和心跳后重试一次。
		if hbErr := m.touchRollingHeartbeat(); hbErr == nil {
			f, err = os.OpenFile(segPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		}
	}
	if err != nil {
		return nil, err
	}
	var size int64
	if fi, statErr := f.Stat(); statErr == nil {
		size = fi.Size()
	}
	if size == 0 {
		hdr := appendFileHeader(nil, fileKindSegment)
		n, werr := f.Write(hdr)
		size = int64(n)
		if werr != nil {
			_ = f.Close()
			_ = os.Remove(segPath)
			return nil, werr
		}
	}
	seg := &segmentFile{minute: minute, path: segPath, file: f, size: size}
	m.segments[minute] = seg
	return seg, nil
}

// appendRecordToRolling writes the fragments of the built record that the
// rolling index cannot serve (absent, or stored more than the reuse horizon
// ago) and then the record frame, in one write to the record's minute segment.
func (m *Manager) appendRecordToRolling(rec *PacketRecord, rawBytes int64, cfg Settings) (rollingWriteResult, error) {
	var res rollingWriteResult
	b := m.builder
	minute := rec.CapturedAt.UTC().Unix() / 60
	seg, err := m.openSegment(minute)
	if err != nil {
		return res, err
	}
	// Fragment reuse horizon H equals the rolling window W: a record within
	// the window only references fragments stored at most H minutes before
	// it, and segments live W+H+2 minutes (see pruneRolling).
	horizon := int64(cfg.RollingWindowMinutes)
	buf := b.frameBuf[:0]
	staged := b.staged[:0]
	base := seg.size
	for j := range b.table {
		e := &b.table[j]
		if loc, ok := m.index[e.fp]; ok && int64(loc.minute) >= minute-horizon {
			res.reusedFrags++
			res.reusedBytes += int64(len(e.data))
			continue
		}
		start := len(buf)
		buf = appendFragmentFrame(buf, e.fp, e.data)
		e.frameStart, e.frameEnd = start, len(buf)
		staged = append(staged, stagedLoc{fp: e.fp, loc: fragLoc{
			minute: int32(minute), length: uint32(len(buf) - start), offset: base + int64(start),
		}})
	}
	recStart := len(buf)
	buf = append(buf, b.recFrame...)
	b.frameBuf, b.staged = buf, staged

	n, werr := seg.file.Write(buf)
	seg.size += int64(n)
	res.diskBytes = int64(n)
	if werr != nil {
		for j := range b.table {
			b.table[j].frameStart, b.table[j].frameEnd = -1, -1
		}
		return res, werr
	}
	for _, s := range staged {
		m.index[s.fp] = s.loc
	}
	if len(m.index) > m.indexPeak {
		m.indexPeak = len(m.index)
	}
	res.newFrags = len(staged)
	res.entry = rollingEntry{
		segMinute:  minute,
		offset:     base + int64(recStart),
		frameLen:   uint32(len(b.recFrame)),
		rawBytes:   rawBytes,
		capturedAt: rec.CapturedAt.UTC(),
		accountID:  rec.AccountID,
	}
	return res, nil
}

// purgeIndexMinutes drops index entries that point into deleted segments.
// A map never returns memory by deleting, so once the index has shrunk far
// below its peak it is copied into a fresh map.
func (m *Manager) purgeIndexMinutes(deleted map[int64]bool) {
	if len(deleted) == 0 || len(m.index) == 0 {
		return
	}
	m.indexPeak = max(m.indexPeak, len(m.index))
	for fp, loc := range m.index {
		if deleted[int64(loc.minute)] {
			delete(m.index, fp)
		}
	}
	if m.indexPeak > indexShrinkPeak && len(m.index) < m.indexPeak/4 {
		fresh := make(map[fingerprint]fragLoc, len(m.index))
		for fp, loc := range m.index {
			fresh[fp] = loc
		}
		m.index = fresh
		m.indexPeak = len(fresh)
	}
}

// indexShrinkPeak: an index whose peak stayed below this is never rebuilt.
const indexShrinkPeak = 500_000

// minuteStats accumulates the worker's per-minute counters for the stats log.
type minuteStats struct {
	minute       int64
	records      int64
	rawBytes     int64
	diskBytes    int64
	omittedImage int64
	omittedEnc   int64
	newFrags     int64
	reusedFrags  int64
	fallbacks    int64
	inlined      int64
	inlinedBytes int64
	droppedMark  uint64
}

// rollStats emits the finished minute's stats line (numbers only) once the
// wall-clock minute moves on. Minutes without records are not logged; their
// dropped records are reported with the next line.
func (m *Manager) rollStats(nowMinute int64) {
	st := &m.stats
	if st.minute == nowMinute {
		return
	}
	if st.records > 0 {
		dropped := m.droppedRecords.Load()
		var rollingBytes int64
		for _, seg := range m.segments {
			rollingBytes += seg.size
		}
		log.Printf("[ban-capture] stats records=%d raw_body_bytes=%d disk_bytes=%d omitted_image_bytes=%d omitted_encrypted_bytes=%d new_fragments=%d reused_fragments=%d inlined_fragments=%d inlined_bytes=%d whole_body_fallbacks=%d dropped=%d index_entries=%d rolling_bytes=%d queued_bytes=%d",
			st.records, st.rawBytes, st.diskBytes, st.omittedImage, st.omittedEnc, st.newFrags, st.reusedFrags,
			st.inlined, st.inlinedBytes, st.fallbacks, dropped-st.droppedMark, len(m.index), rollingBytes, m.pendingBodyBytes.Load())
		*st = minuteStats{droppedMark: dropped}
	}
	st.minute = nowMinute
}
