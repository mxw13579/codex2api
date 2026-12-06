package bancapture

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"
)

// readerCacheBytes bounds the decoded fragments one archive reader keeps;
// consecutive records of a session share most of their fragments.
const readerCacheBytes = 64 << 20

func growLen(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

// archiveWriter appends frames to a new archive file. Fragment frames are
// written at most once per archive; records follow their fragments, so a
// prefix of the file is always readable by a sequential scan.
type archiveWriter struct {
	f       *os.File
	bw      *bufio.Writer
	off     int64
	written map[fingerprint]int64
	records []int64
	frags   []fragOffset
}

func newArchiveWriter(f *os.File) (*archiveWriter, error) {
	w := &archiveWriter{f: f, bw: bufio.NewWriterSize(f, 1<<20), written: make(map[fingerprint]int64)}
	hdr := appendFileHeader(nil, fileKindArchive)
	if _, err := w.bw.Write(hdr); err != nil {
		return nil, err
	}
	w.off = int64(len(hdr))
	return w, nil
}

func (w *archiveWriter) has(fp fingerprint) bool {
	_, ok := w.written[fp]
	return ok
}

func (w *archiveWriter) writeFragmentFrame(fp fingerprint, frame []byte) error {
	if _, err := w.bw.Write(frame); err != nil {
		return err
	}
	w.written[fp] = w.off
	w.frags = append(w.frags, fragOffset{fp: fp, off: w.off})
	w.off += int64(len(frame))
	return nil
}

func (w *archiveWriter) writeRecordFrame(frame []byte) error {
	if _, err := w.bw.Write(frame); err != nil {
		return err
	}
	w.records = append(w.records, w.off)
	w.off += int64(len(frame))
	return nil
}

// finish writes the index and end frames and flushes.
func (w *archiveWriter) finish() error {
	idxOff := w.off
	tail := appendIndexFrame(nil, w.records, w.frags)
	tail = appendEndFrame(tail, idxOff)
	if _, err := w.bw.Write(tail); err != nil {
		return err
	}
	w.off += int64(len(tail))
	return w.bw.Flush()
}

// readRollingFragment returns the complete 'F' frame of fp from this
// instance's rolling segments, verified, or false when it is gone.
func (m *Manager) readRollingFragment(fp fingerprint, buf *[]byte) ([]byte, bool) {
	loc, ok := m.index[fp]
	if !ok {
		return nil, false
	}
	seg := m.segments[int64(loc.minute)]
	if seg == nil || seg.file == nil {
		return nil, false
	}
	*buf = growLen(*buf, int(loc.length))
	if _, err := seg.file.ReadAt(*buf, loc.offset); err != nil {
		return nil, false
	}
	_, body, err := checkFrame(*buf, frameFragment)
	if err != nil || len(body) < fpSize || !bytes.Equal(body[:fpSize], fp[:]) {
		return nil, false
	}
	return *buf, true
}

// writeBanArchive saves entries (the banned account's window, oldest first)
// as a self-contained archive by copying frames: for every record the
// fragment frames it references and the archive does not hold yet, then the
// record frame itself. Nothing is decoded or re-compressed. Fragments no
// longer in the rolling segments are skipped; reading marks those sides.
func (m *Manager) writeBanArchive(ev BanEvent, linkedWithData []int64, entries []rollingEntry, cfg Settings, now time.Time) error {
	started := time.Now()
	id := fmt.Sprintf("ban-acct-%d-%s-%s", ev.TriggerAccountID, now.Format("20060102-150405"), randomHex(4))
	finalPath := filepath.Join(m.archivesDir, id+archiveExtBcap)
	tmpPath := finalPath + ".tmp"
	metaPath := filepath.Join(m.archivesDir, id+".meta.json")

	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	w, err := newArchiveWriter(outFile)
	if err != nil {
		return fail(err)
	}

	var recBuf, fragBuf []byte
	missing := make(map[fingerprint]struct{})
	writtenCount, skipped := 0, 0
	var totalRawBytes int64
	for _, entry := range entries {
		seg := m.segments[entry.segMinute]
		if seg == nil || seg.file == nil {
			skipped++
			continue
		}
		recBuf = growLen(recBuf, int(entry.frameLen))
		if _, err := seg.file.ReadAt(recBuf, entry.offset); err != nil {
			skipped++
			continue
		}
		_, body, err := checkFrame(recBuf, frameRecord)
		if err != nil {
			skipped++
			continue
		}
		fps, _, err := recordFrameFingerprints(body)
		if err != nil {
			skipped++
			continue
		}
		for _, fp := range fps {
			if w.has(fp) {
				continue
			}
			if _, gone := missing[fp]; gone {
				continue
			}
			frame, ok := m.readRollingFragment(fp, &fragBuf)
			if !ok {
				missing[fp] = struct{}{}
				continue
			}
			if err := w.writeFragmentFrame(fp, frame); err != nil {
				return fail(err)
			}
		}
		if err := w.writeRecordFrame(recBuf); err != nil {
			return fail(err)
		}
		writtenCount++
		totalRawBytes += entry.rawBytes
	}
	if writtenCount == 0 {
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
		return nil
	}
	if err := w.finish(); err != nil {
		return fail(err)
	}
	if err := outFile.Sync(); err != nil {
		return fail(err)
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	meta := ArchiveMeta{
		ID:               id,
		Kind:             ArchiveKindBanFreeze,
		Format:           archiveFormatBcap,
		AccountID:        ev.TriggerAccountID,
		AccountEmail:     ev.AccountEmail,
		PlanType:         ev.PlanType,
		WorkspaceID:      ev.WorkspaceID,
		LinkedAccountIDs: linkedWithData,
		BanCode:          ev.BanCode,
		BanMessage:       ev.BanMessage,
		StatusCode:       ev.StatusCode,
		Endpoint:         ev.Endpoint,
		RecordCount:      writtenCount,
		RawBytes:         totalRawBytes,
		CompressedBytes:  w.off,
		CreatedAt:        now,
		UpdatedAt:        now,
		ExpiresAt:        now.Add(time.Duration(cfg.ArchiveRetentionDays) * 24 * time.Hour),
		TriggerReason:    ev.BanCode,
	}
	// Meta first: listings key on the archive file, so the archive never
	// shows up without its meta.
	if err := writeMetaAtomic(metaPath, meta); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = os.Remove(metaPath)
		return err
	}
	log.Printf("[ban-capture] froze ban archive %s (account=%d code=%s records=%d fragments=%d missing_fragments=%d skipped_records=%d raw=%dB file=%dB linked=%v took=%dms)",
		id, ev.TriggerAccountID, ev.BanCode, writtenCount, len(w.frags), len(missing), skipped, totalRawBytes, w.off,
		linkedWithData, time.Since(started).Milliseconds())
	return nil
}

// appendToArmedArchive appends the record just built (m.builder) to the
// conditional capture archive: the fragment frames the archive lacks, then
// the record frame, in one write.
func (m *Manager) appendToArmedArchive(rec *PacketRecord, rawBytes int64, cfg Settings) int64 {
	a := m.armed
	if a == nil {
		return 0
	}
	maxBytes := int64(cfg.ArmedMaxMB) * 1024 * 1024
	if a.meta.RecordCount >= cfg.ArmedMaxRecords || a.size >= maxBytes {
		m.closeArmedLocked()
		return 0
	}
	if a.file == nil {
		f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			log.Printf("[ban-capture] open armed archive failed: %v", err)
			return 0
		}
		hdr := appendFileHeader(nil, fileKindArchive)
		if _, err := f.Write(hdr); err != nil {
			_ = f.Close()
			log.Printf("[ban-capture] write armed archive header failed: %v", err)
			return 0
		}
		a.file = f
		a.size = int64(len(hdr))
		a.written = make(map[fingerprint]int64)
	}
	b := m.builder
	buf := b.armedBuf[:0]
	newFrags := make([]fragOffset, 0, 8)
	seen := b.armedSeen
	clear(seen)
	for j := range b.table {
		e := &b.table[j]
		if _, ok := a.written[e.fp]; ok {
			continue
		}
		// Within one record a duplicate fingerprint is written once.
		if _, dup := seen[e.fp]; dup {
			continue
		}
		seen[e.fp] = struct{}{}
		start := len(buf)
		if e.frameStart >= 0 {
			buf = append(buf, b.frameBuf[e.frameStart:e.frameEnd]...)
		} else {
			buf = appendFragmentFrame(buf, e.fp, e.data)
		}
		newFrags = append(newFrags, fragOffset{fp: e.fp, off: a.size + int64(start)})
	}
	recOff := a.size + int64(len(buf))
	buf = append(buf, b.recFrame...)
	b.armedBuf = buf
	n, err := a.file.Write(buf)
	a.size += int64(n)
	if err != nil {
		// Nothing is marked as written: the next record writes these
		// fragments again.
		log.Printf("[ban-capture] write armed frames failed: %v", err)
		m.closeArmedLocked()
		return int64(n)
	}
	for _, f := range newFrags {
		a.written[f.fp] = f.off
	}
	a.frags = append(a.frags, newFrags...)
	a.records = append(a.records, recOff)

	now := m.now()
	a.meta.RecordCount++
	a.meta.RawBytes += rawBytes
	a.meta.CompressedBytes = a.size
	a.meta.UpdatedAt = now
	a.meta.ExpiresAt = a.meta.CreatedAt.Add(time.Duration(cfg.ArchiveRetentionDays) * 24 * time.Hour)
	if a.meta.AccountID == 0 && rec.AccountID > 0 {
		a.meta.AccountID = rec.AccountID
		a.meta.AccountEmail = rec.AccountEmail
		a.meta.PlanType = rec.PlanType
		a.meta.WorkspaceID = rec.WorkspaceID
	}
	_ = writeMetaAtomic(a.metaPath, a.meta)

	if a.meta.RecordCount >= cfg.ArmedMaxRecords || a.size >= maxBytes {
		m.closeArmedLocked()
	}
	return int64(n)
}

// bcapReader reads one .bcap archive: through its index when the archive was
// finished, otherwise by scanning the frames (a conditional capture still
// being written, or a process that exited midway). Not safe for concurrent use.
type bcapReader struct {
	f          *os.File
	name       string // file name, for logs
	size       int64
	records    []int64
	frags      map[fingerprint]int64
	indexed    bool
	dec        *payloadDecoder
	cache      map[fingerprint][]byte
	cacheBytes int64
	frameBuf   []byte
	fragBuf    []byte
	bodyBuf    []byte
}

func openBcapReader(path string) (_ *bcapReader, retErr error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrArchiveNotFound
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r := &bcapReader{f: f, name: filepath.Base(path), size: fi.Size(), cache: make(map[fingerprint][]byte)}
	defer func() {
		if p := recover(); p != nil {
			logRecovered("open archive", r.name, p)
			_ = f.Close()
			retErr = errBadFile
		}
	}()
	hdr := make([]byte, fileHeaderSize)
	if _, err := f.ReadAt(hdr, 0); err != nil || checkFileHeader(hdr) != nil {
		_ = f.Close()
		return nil, errBadFile
	}
	if !r.loadIndex() {
		r.scan()
	}
	if r.dec, err = newPayloadDecoder(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return r, nil
}

func (r *bcapReader) Close() {
	if r == nil {
		return
	}
	r.dec.Close()
	_ = r.f.Close()
}

func (r *bcapReader) loadIndex() bool {
	if r.size < fileHeaderSize+endFrameSize {
		return false
	}
	end := make([]byte, endFrameSize)
	if _, err := r.f.ReadAt(end, r.size-endFrameSize); err != nil {
		return false
	}
	_, body, err := checkFrame(end, frameEnd)
	if err != nil || len(body) != 8 {
		return false
	}
	// Compare as unsigned without adding to the stored offset, so a crafted
	// offset cannot overflow.
	idxOff64 := binary.BigEndian.Uint64(body)
	idxEnd := r.size - endFrameSize
	if idxEnd < fileHeaderSize+frameHeaderSize || idxOff64 < fileHeaderSize || idxOff64 > uint64(idxEnd-frameHeaderSize) {
		return false
	}
	idxOff := int64(idxOff64)
	frame := make([]byte, idxEnd-idxOff)
	if _, err := r.f.ReadAt(frame, idxOff); err != nil {
		return false
	}
	_, body, err = checkFrame(frame, frameIndex)
	if err != nil {
		return false
	}
	idx, err := parseIndexBody(body)
	if err != nil {
		return false
	}
	r.records, r.frags, r.indexed = idx.records, idx.frags, true
	return true
}

// scan walks the frames from the start and stops at the first incomplete or
// unrecognizable frame (the tail of a file still being written).
func (r *bcapReader) scan() {
	r.frags = make(map[fingerprint]int64)
	r.records = nil
	off := int64(fileHeaderSize)
	hdr := make([]byte, frameHeaderSize+fpSize)
	for off+frameHeaderSize <= r.size {
		n, _ := r.f.ReadAt(hdr, off)
		if n < frameHeaderSize {
			break
		}
		h, ok := parseFrameHeader(hdr[:n])
		if !ok {
			break
		}
		next := off + frameHeaderSize + int64(h.length)
		if next > r.size {
			break
		}
		switch h.typ {
		case frameFragment:
			if h.length >= fpSize && n >= frameHeaderSize+fpSize {
				var fp fingerprint
				copy(fp[:], hdr[frameHeaderSize:])
				if _, dup := r.frags[fp]; !dup {
					r.frags[fp] = off
				}
			}
		case frameRecord:
			r.records = append(r.records, off)
		}
		off = next
	}
}

func (r *bcapReader) readFrameAt(off int64, want byte, buf *[]byte) (frameHeader, []byte, error) {
	var hdr [frameHeaderSize]byte
	if off < fileHeaderSize || off+frameHeaderSize > r.size {
		return frameHeader{}, nil, errBadFrame
	}
	if _, err := r.f.ReadAt(hdr[:], off); err != nil {
		return frameHeader{}, nil, err
	}
	h, ok := parseFrameHeader(hdr[:])
	if !ok || h.typ != want {
		return frameHeader{}, nil, errBadFrame
	}
	total := frameHeaderSize + int64(h.length)
	if off+total > r.size {
		return frameHeader{}, nil, errBadFrame
	}
	*buf = growLen(*buf, int(total))
	if _, err := r.f.ReadAt(*buf, off); err != nil {
		return frameHeader{}, nil, err
	}
	return checkFrame(*buf, want)
}

func (r *bcapReader) fragment(fp fingerprint) ([]byte, bool) {
	if data, ok := r.cache[fp]; ok {
		return data, true
	}
	off, ok := r.frags[fp]
	if !ok {
		return nil, false
	}
	h, body, err := r.readFrameAt(off, frameFragment, &r.fragBuf)
	if err != nil || len(body) < fpSize || !bytes.Equal(body[:fpSize], fp[:]) {
		return nil, false
	}
	data, err := r.dec.decode(h.codec, body[fpSize:])
	if err != nil {
		return nil, false
	}
	if h.codec == codecRaw {
		data = bytes.Clone(data) // body aliases the reused frame buffer
	}
	if r.cacheBytes+int64(len(data)) <= readerCacheBytes {
		r.cache[fp] = data
		r.cacheBytes += int64(len(data))
	}
	return data, true
}

func appendMissingPlaceholder(dst []byte, fp fingerprint) []byte {
	dst = append(dst, `"[missing-fragment fp=`...)
	dst = hex.AppendEncode(dst, fp[:])
	return append(dst, `]"`...)
}

// maxRebuildBytes bounds a rebuilt body whatever the record claims: the
// largest stored side plus room for missing-fragment placeholders.
const maxRebuildBytes = MaxRetainedBodyBytes + rebuildSlackBytes

// rebuildSlackBytes covers placeholders longer than the fragments they stand
// for (at most maxSideFragments of them).
const rebuildSlackBytes = 1 << 20

// rebuild concatenates a skeleton's literals and fragments into r.bodyBuf.
// It stops with errRebuildTooLarge once the body would pass limit, so a
// skeleton repeating a large fragment cannot build an oversized body.
func (r *bcapReader) rebuild(ops []byte, fps []fingerprint, limit int) (body []byte, missing bool, err error) {
	out := r.bodyBuf[:0]
	tooLarge := false
	add := func(b []byte) bool {
		if len(out)+len(b) > limit {
			tooLarge = true
			return false
		}
		out = append(out, b...)
		return true
	}
	var placeholder []byte
	err = walkSkeleton(ops, len(fps),
		add,
		func(i int) bool {
			data, ok := r.fragment(fps[i])
			if !ok {
				missing = true
				placeholder = appendMissingPlaceholder(placeholder[:0], fps[i])
				return add(placeholder)
			}
			return add(data)
		})
	r.bodyBuf = out
	if tooLarge {
		err = errRebuildTooLarge
	}
	return out, missing, err
}

var errRebuildTooLarge = errors.New("rebuilt body exceeds its recorded size")

// rebuildLimit is the largest body a side may rebuild to.
func rebuildLimit(side *PacketSide) int {
	if side.SlimSHA256 != "" && side.SlimBytes >= 0 && side.SlimBytes <= MaxRetainedBodyBytes {
		return side.SlimBytes + rebuildSlackBytes
	}
	return maxRebuildBytes
}

func sideIntegrity(side *PacketSide, body []byte, missing bool, err error) string {
	switch {
	case errors.Is(err, errRebuildTooLarge):
		return IntegrityMismatch
	case missing:
		return IntegrityMissingFragments
	case err != nil:
		return IntegrityMismatch
	case side.SlimSHA256 == "":
		if len(body) == 0 {
			return IntegrityOK
		}
		return IntegrityMismatch
	}
	sum := sha256.Sum256(body)
	if len(body) == side.SlimBytes && hex.EncodeToString(sum[:]) == side.SlimSHA256 {
		return IntegrityOK
	}
	return IntegrityMismatch
}

// readRecord rebuilds record i. previewLimit > 0 cuts each body after
// verification, like the legacy preview. Only an index out of range is an
// error: a record that cannot be read comes back as a placeholder (see
// unreadableRecord) so positions keep matching the archive.
func (r *bcapReader) readRecord(i, previewLimit int) (rec PacketRecord, retErr error) {
	if i < 0 || i >= len(r.records) {
		return rec, ErrArchiveNotFound
	}
	defer func() {
		if p := recover(); p != nil {
			logRecovered("read record", fmt.Sprintf("%s record %d", r.name, i), p)
			rec, retErr = unreadableRecord(rec, i), nil
		}
	}()
	h, body, err := r.readFrameAt(r.records[i], frameRecord, &r.frameBuf)
	if err != nil {
		return unreadableRecord(rec, i), nil
	}
	fps, coded, err := recordFrameFingerprints(body)
	if err != nil {
		return unreadableRecord(rec, i), nil
	}
	payload, err := r.dec.decode(h.codec, coded)
	if err != nil {
		return unreadableRecord(rec, i), nil
	}
	meta, skeletons, err := decodeRecordPayload(payload)
	if err != nil {
		return unreadableRecord(rec, i), nil
	}
	if err := json.Unmarshal(meta, &rec); err != nil {
		return unreadableRecord(rec, i), nil
	}
	for k, side := range [2]*PacketSide{&rec.Inbound, &rec.Outbound} {
		rebuilt, missing, rerr := r.rebuild(skeletons[k], fps, rebuildLimit(side))
		side.Integrity = sideIntegrity(side, rebuilt, missing, rerr)
		if previewLimit > 0 && len(rebuilt) > previewLimit {
			side.Body = string(rebuilt[:previewLimit]) + "\n...[PREVIEW TRUNCATED]"
		} else {
			side.Body = string(rebuilt)
		}
	}
	if cap(r.bodyBuf) > scratchKeepBytes {
		r.bodyBuf = nil
	}
	return rec, nil
}

// unreadableRecord is the placeholder for record i of an archive when it
// cannot be read: the metadata decoded so far, no bodies, both sides marked
// IntegrityReadError.
func unreadableRecord(rec PacketRecord, i int) PacketRecord {
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("unreadable-%d", i)
	}
	for _, side := range [2]*PacketSide{&rec.Inbound, &rec.Outbound} {
		side.Body = ""
		side.Integrity = IntegrityReadError
	}
	return rec
}

// writeNDJSON streams every record as one JSON line (unreadable records as
// their placeholder).
func (r *bcapReader) writeNDJSON(w io.Writer) error {
	bw := bufio.NewWriterSize(w, 256<<10)
	for i := range r.records {
		rec, err := r.readRecord(i, 0)
		if err != nil {
			continue
		}
		line, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		if _, err := bw.Write(line); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// openBcapDownload streams the archive as NDJSON (optionally zstd-compressed)
// record by record through a pipe; nothing beyond one record is held.
func openBcapDownload(path string, compress bool) (io.ReadCloser, error) {
	r, err := openBcapReader(path)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		defer r.Close()
		defer func() {
			if p := recover(); p != nil {
				logRecovered("download archive", r.name, p)
				_ = pw.CloseWithError(errBadFile)
			}
		}()
		var out io.Writer = pw
		var zw *zstd.Encoder
		if compress {
			var zerr error
			zw, zerr = zstd.NewWriter(pw, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
			if zerr != nil {
				_ = pw.CloseWithError(zerr)
				return
			}
			out = zw
		}
		werr := r.writeNDJSON(out)
		if zw != nil {
			if cerr := zw.Close(); werr == nil {
				werr = cerr
			}
		}
		_ = pw.CloseWithError(werr)
	}()
	return pr, nil
}

// countBcapRecords counts the records of an archive whose meta is missing.
func countBcapRecords(path string) int {
	r, err := openBcapReader(path)
	if err != nil {
		return 0
	}
	defer r.Close()
	return len(r.records)
}
