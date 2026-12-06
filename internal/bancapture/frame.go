package bancapture

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"slices"

	"github.com/klauspost/compress/s2"
	"github.com/klauspost/compress/zstd"
)

// Rolling segments and archives share one file format (".bcap", version 1):
//
//	file   := fileHeader frame*
//	header := "BCAP" version(1) kind('S' segment | 'A' archive) 0 0
//	frame  := type(1) codec(1) 0 0 bodyLen(uint32 BE) crc32c(body)(uint32 BE) body
//
// Frame types (the type byte and length make every frame self-describing, so
// a file can be scanned sequentially or read at a known offset):
//
//	'F' fragment: fp(16) payload          payload = fragment bytes, coded per codec
//	'R' record:   uvarint(n) fp(16)*n payload
//	              the fingerprints are the record's fragment table, outside the
//	              compression so a save can read them without decoding anything;
//	              payload = recordPayload, coded per codec
//	'X' index:    archive index (record offsets, fragment offsets), raw
//	'E' end:      offset of the 'X' frame (uint64 BE), raw; always the last
//	              endFrameSize bytes of a finished archive
//
// recordPayload := version(1)=1 uvarint(len) metaJSON skeleton(inbound) skeleton(outbound)
// skeleton      := uvarint(len) op*
// op            := 0x01 uvarint(n) bytes        literal
//
//	| 0x02 uvarint(i)               fragment table entry i
//	| 0x03 uvarint(i) uvarint(c) uvarint(n) sep
//	                                entries i, i+1, ... i+c-1 joined by sep
//
// metaJSON is the PacketRecord with empty bodies; the two skeletons rebuild
// the slimmed bodies. Inbound and outbound usually carry the same input items:
// they share fragment table entries, and a run of consecutive entries costs a
// few bytes, so the reference list is not stored twice.
const (
	fileHeaderSize  = 8
	frameHeaderSize = 12
	fpSize          = 16
	endFrameSize    = frameHeaderSize + 8

	frameFragment byte = 'F'
	frameRecord   byte = 'R'
	frameIndex    byte = 'X'
	frameEnd      byte = 'E'

	codecRaw  byte = 0
	codecZstd byte = 1
	codecS2   byte = 2

	fileKindSegment byte = 'S'
	fileKindArchive byte = 'A'
	fileVersion     byte = 1

	recordPayloadVersion byte = 1

	opLiteral byte = 1
	opRef     byte = 2
	opRun     byte = 3

	// minCompressFragment: smaller fragments are stored raw.
	minCompressFragment = 64
	// maxFrameBody bounds any frame length accepted by readers.
	maxFrameBody = 256 << 20
	// maxDecodedPayload bounds the decoded size of one frame payload.
	maxDecodedPayload = 256 << 20

	archiveFormatBcap     = "bcap1"
	archiveFormatJSONLZst = "jsonl.zst"
	archiveExtBcap        = ".bcap"
	archiveExtJSONLZst    = ".jsonl.zst"
)

var (
	errBadFrame = errors.New("ban capture: malformed frame")
	errBadFile  = errors.New("ban capture: not a bcap file")
	// errSkeletonStopped: a walkSkeleton callback asked to stop.
	errSkeletonStopped = errors.New("ban capture: skeleton walk stopped")
	crc32cTable        = crc32.MakeTable(crc32.Castagnoli)
	fileMagicStr       = []byte("BCAP")
)

type fingerprint [fpSize]byte

func (fp fingerprint) String() string { return hex.EncodeToString(fp[:]) }

func fragmentFingerprint(b []byte) fingerprint {
	sum := sha256.Sum256(b)
	var fp fingerprint
	copy(fp[:], sum[:fpSize])
	return fp
}

func appendFileHeader(dst []byte, kind byte) []byte {
	return append(dst, 'B', 'C', 'A', 'P', fileVersion, kind, 0, 0)
}

func checkFileHeader(h []byte) error {
	if len(h) < fileHeaderSize || !bytes.Equal(h[:4], fileMagicStr) || h[4] != fileVersion {
		return errBadFile
	}
	return nil
}

type frameHeader struct {
	typ, codec byte
	length     uint32
	crc        uint32
}

func parseFrameHeader(b []byte) (frameHeader, bool) {
	if len(b) < frameHeaderSize {
		return frameHeader{}, false
	}
	h := frameHeader{
		typ:    b[0],
		codec:  b[1],
		length: binary.BigEndian.Uint32(b[4:8]),
		crc:    binary.BigEndian.Uint32(b[8:12]),
	}
	switch h.typ {
	case frameFragment, frameRecord, frameIndex, frameEnd:
	default:
		return frameHeader{}, false
	}
	if h.codec > codecS2 || h.length > maxFrameBody {
		return frameHeader{}, false
	}
	return h, true
}

// beginFrame appends a header placeholder and returns the frame start.
func beginFrame(dst []byte) ([]byte, int) {
	start := len(dst)
	return append(dst, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), start
}

// finishFrame fills the header of the frame starting at start, whose body runs
// to the end of dst.
func finishFrame(dst []byte, start int, typ, codec byte) {
	body := dst[start+frameHeaderSize:]
	dst[start] = typ
	dst[start+1] = codec
	dst[start+2], dst[start+3] = 0, 0
	binary.BigEndian.PutUint32(dst[start+4:], uint32(len(body)))
	binary.BigEndian.PutUint32(dst[start+8:], crc32.Checksum(body, crc32cTable))
}

// checkFrame validates a complete frame (header plus body) and returns its
// header and body.
func checkFrame(frame []byte, wantType byte) (frameHeader, []byte, error) {
	h, ok := parseFrameHeader(frame)
	if !ok || h.typ != wantType || int(h.length) != len(frame)-frameHeaderSize {
		return frameHeader{}, nil, errBadFrame
	}
	body := frame[frameHeaderSize:]
	if crc32.Checksum(body, crc32cTable) != h.crc {
		return frameHeader{}, nil, errBadFrame
	}
	return h, body, nil
}

// appendFragmentFrame appends an 'F' frame for frag, S2-compressed when that
// makes it smaller.
func appendFragmentFrame(dst []byte, fp fingerprint, frag []byte) []byte {
	dst, start := beginFrame(dst)
	dst = append(dst, fp[:]...)
	codec := codecRaw
	if len(frag) >= minCompressFragment {
		at := len(dst)
		need := s2.MaxEncodedLen(len(frag))
		if need > 0 {
			dst = slices.Grow(dst, need)
			enc := s2.EncodeBetter(dst[at:at+need], frag)
			if len(enc) < len(frag) && len(enc) <= need {
				dst = dst[:at+len(enc)]
				codec = codecS2
			} else {
				dst = append(dst[:at], frag...)
			}
		} else {
			dst = append(dst, frag...)
		}
	} else {
		dst = append(dst, frag...)
	}
	finishFrame(dst, start, frameFragment, codec)
	return dst
}

// appendRecordFrame appends an 'R' frame: the fragment table raw, payload
// zstd-compressed with enc (worker-owned).
func appendRecordFrame(dst []byte, fps []fingerprint, payload []byte, enc *zstd.Encoder) []byte {
	dst, start := beginFrame(dst)
	dst = binary.AppendUvarint(dst, uint64(len(fps)))
	for i := range fps {
		dst = append(dst, fps[i][:]...)
	}
	codec := codecRaw
	if enc != nil && len(payload) >= minCompressFragment {
		at := len(dst)
		dst = enc.EncodeAll(payload, dst)
		if len(dst)-at < len(payload) {
			codec = codecZstd
		} else {
			dst = append(dst[:at], payload...)
		}
	} else {
		dst = append(dst, payload...)
	}
	finishFrame(dst, start, frameRecord, codec)
	return dst
}

// recordFrameFingerprints parses the fragment table of an 'R' frame body and
// returns it together with the remaining (still coded) payload.
func recordFrameFingerprints(body []byte) ([]fingerprint, []byte, error) {
	n, k := binary.Uvarint(body)
	if k <= 0 || n > uint64(len(body)-k)/fpSize {
		return nil, nil, errBadFrame
	}
	fps := make([]fingerprint, n)
	off := k
	for i := range fps {
		copy(fps[i][:], body[off:off+fpSize])
		off += fpSize
	}
	return fps, body[off:], nil
}

// payloadDecoder decodes frame payloads; one per reader (not shared).
type payloadDecoder struct {
	zdec *zstd.Decoder
}

func newPayloadDecoder() (*payloadDecoder, error) {
	zdec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecodedPayload))
	if err != nil {
		return nil, err
	}
	return &payloadDecoder{zdec: zdec}, nil
}

func (d *payloadDecoder) Close() {
	if d != nil && d.zdec != nil {
		d.zdec.Close()
	}
}

func (d *payloadDecoder) decode(codec byte, payload []byte) ([]byte, error) {
	switch codec {
	case codecRaw:
		return payload, nil
	case codecS2:
		n, err := s2.DecodedLen(payload)
		if err != nil || n > maxDecodedPayload {
			return nil, errBadFrame
		}
		out, err := s2.Decode(make([]byte, n), payload)
		if err != nil {
			return nil, errBadFrame
		}
		return out, nil
	case codecZstd:
		out, err := d.zdec.DecodeAll(payload, nil)
		if err != nil {
			return nil, errBadFrame
		}
		return out, nil
	}
	return nil, errBadFrame
}

// encodeRecordPayload builds the recordPayload of an 'R' frame.
func encodeRecordPayload(dst, meta []byte, skeletons [2][]byte) []byte {
	dst = append(dst, recordPayloadVersion)
	dst = binary.AppendUvarint(dst, uint64(len(meta)))
	dst = append(dst, meta...)
	for _, s := range skeletons {
		dst = binary.AppendUvarint(dst, uint64(len(s)))
		dst = append(dst, s...)
	}
	return dst
}

func decodeRecordPayload(p []byte) (meta []byte, skeletons [2][]byte, err error) {
	if len(p) < 1 || p[0] != recordPayloadVersion {
		return nil, skeletons, errBadFrame
	}
	p = p[1:]
	next := func() ([]byte, bool) {
		n, k := binary.Uvarint(p)
		if k <= 0 || n > uint64(len(p)-k) {
			return nil, false
		}
		out := p[k : k+int(n)]
		p = p[k+int(n):]
		return out, true
	}
	var ok bool
	if meta, ok = next(); !ok {
		return nil, skeletons, errBadFrame
	}
	for i := range skeletons {
		if skeletons[i], ok = next(); !ok {
			return nil, skeletons, errBadFrame
		}
	}
	return meta, skeletons, nil
}

// skeletonPiece is a literal byte range of the body (ref < 0) or a reference
// to fragment table entry ref.
type skeletonPiece struct {
	start, end int
	ref        int
}

// encodeSkeleton writes the ops for pieces of body. Consecutive table entries
// joined by the same separator collapse into one run op.
func encodeSkeleton(dst, body []byte, pieces []skeletonPiece) []byte {
	for i := 0; i < len(pieces); i++ {
		p := pieces[i]
		if p.ref < 0 {
			if p.end > p.start {
				dst = append(dst, opLiteral)
				dst = binary.AppendUvarint(dst, uint64(p.end-p.start))
				dst = append(dst, body[p.start:p.end]...)
			}
			continue
		}
		count := 1
		last := i
		var sep []byte
		sepSet := false
		for {
			k := last + 1
			var cur []byte
			if k < len(pieces) && pieces[k].ref < 0 {
				cur = body[pieces[k].start:pieces[k].end]
				k++
			}
			if k >= len(pieces) || pieces[k].ref != p.ref+count {
				break
			}
			if sepSet && !bytes.Equal(cur, sep) {
				break
			}
			sep, sepSet = cur, true
			count++
			last = k
		}
		if count >= 2 {
			dst = append(dst, opRun)
			dst = binary.AppendUvarint(dst, uint64(p.ref))
			dst = binary.AppendUvarint(dst, uint64(count))
			dst = binary.AppendUvarint(dst, uint64(len(sep)))
			dst = append(dst, sep...)
			i = last
			continue
		}
		dst = append(dst, opRef)
		dst = binary.AppendUvarint(dst, uint64(p.ref))
	}
	return dst
}

// walkSkeleton calls lit for literal bytes and ref for table references in
// order. It stops at the first malformed op (errBadFrame) or when a callback
// returns false (errSkeletonStopped).
func walkSkeleton(ops []byte, nTable int, lit func([]byte) bool, ref func(int) bool) error {
	uv := func() (uint64, bool) {
		v, k := binary.Uvarint(ops)
		if k <= 0 {
			return 0, false
		}
		ops = ops[k:]
		return v, true
	}
	for len(ops) > 0 {
		op := ops[0]
		ops = ops[1:]
		switch op {
		case opLiteral:
			n, ok := uv()
			if !ok || n > uint64(len(ops)) {
				return errBadFrame
			}
			if !lit(ops[:n]) {
				return errSkeletonStopped
			}
			ops = ops[n:]
		case opRef:
			i, ok := uv()
			if !ok || i >= uint64(nTable) {
				return errBadFrame
			}
			if !ref(int(i)) {
				return errSkeletonStopped
			}
		case opRun:
			start, ok1 := uv()
			count, ok2 := uv()
			n, ok3 := uv()
			if !ok1 || !ok2 || !ok3 || n > uint64(len(ops)) || count == 0 ||
				start >= uint64(nTable) || count > uint64(nTable)-start {
				return errBadFrame
			}
			sep := ops[:n]
			ops = ops[n:]
			for c := uint64(0); c < count; c++ {
				if c > 0 && !lit(sep) {
					return errSkeletonStopped
				}
				if !ref(int(start + c)) {
					return errSkeletonStopped
				}
			}
		default:
			return errBadFrame
		}
	}
	return nil
}

// archiveIndex is the content of an archive's 'X' frame.
type archiveIndex struct {
	records []int64
	frags   map[fingerprint]int64
}

type fragOffset struct {
	fp  fingerprint
	off int64
}

func appendIndexFrame(dst []byte, records []int64, frags []fragOffset) []byte {
	dst, start := beginFrame(dst)
	dst = binary.AppendUvarint(dst, uint64(len(records)))
	prev := int64(0)
	for _, off := range records {
		dst = binary.AppendUvarint(dst, uint64(off-prev))
		prev = off
	}
	slices.SortFunc(frags, func(a, b fragOffset) int {
		switch {
		case a.off < b.off:
			return -1
		case a.off > b.off:
			return 1
		}
		return 0
	})
	dst = binary.AppendUvarint(dst, uint64(len(frags)))
	prev = 0
	for _, f := range frags {
		dst = append(dst, f.fp[:]...)
		dst = binary.AppendUvarint(dst, uint64(f.off-prev))
		prev = f.off
	}
	finishFrame(dst, start, frameIndex, codecRaw)
	return dst
}

func parseIndexBody(body []byte) (archiveIndex, error) {
	var idx archiveIndex
	n, k := binary.Uvarint(body)
	if k <= 0 || n > uint64(len(body)) {
		return idx, errBadFrame
	}
	body = body[k:]
	// No preallocation from the declared counts: they come from the file.
	prev := int64(0)
	for i := uint64(0); i < n; i++ {
		d, k := binary.Uvarint(body)
		if k <= 0 {
			return idx, errBadFrame
		}
		body = body[k:]
		prev += int64(d)
		idx.records = append(idx.records, prev)
	}
	nf, k := binary.Uvarint(body)
	if k <= 0 || nf > uint64(len(body))/fpSize {
		return idx, errBadFrame
	}
	body = body[k:]
	idx.frags = make(map[fingerprint]int64)
	prev = 0
	for i := uint64(0); i < nf; i++ {
		if len(body) < fpSize {
			return idx, errBadFrame
		}
		var fp fingerprint
		copy(fp[:], body[:fpSize])
		body = body[fpSize:]
		d, k := binary.Uvarint(body)
		if k <= 0 {
			return idx, errBadFrame
		}
		body = body[k:]
		prev += int64(d)
		idx.frags[fp] = prev
	}
	return idx, nil
}

func appendEndFrame(dst []byte, indexOffset int64) []byte {
	dst, start := beginFrame(dst)
	dst = binary.BigEndian.AppendUint64(dst, uint64(indexOffset))
	finishFrame(dst, start, frameEnd, codecRaw)
	return dst
}
