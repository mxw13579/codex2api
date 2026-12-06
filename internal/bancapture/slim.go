package bancapture

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"slices"
	"strconv"
)

// Request bodies are slimmed on the worker before they are stored: base64
// image payloads and encrypted_content values are replaced by placeholders
// that keep their byte count and a fingerprint. The scan works on raw bytes
// and does not require valid JSON (truncated bodies are common); when the
// input is valid JSON the output is too, byte-identical outside the replaced
// string contents.
const (
	// minOmitImagePayloadBytes: shorter base64 image payloads stay as they are.
	minOmitImagePayloadBytes = 1024
	// minOmitEncryptedBytes: shorter encrypted_content values stay as they are.
	minOmitEncryptedBytes = 256
	// maxEscapeDepth bounds the backslash prefix accepted in front of the
	// quotes of an escaped "encrypted_content" key (2^k-1 backslashes).
	maxEscapeDepth = 6
)

type omitKind uint8

const (
	omitImage omitKind = iota + 1
	omitEncrypted
)

type omitSpan struct {
	start, end int
	kind       omitKind
}

// slimStats counts what one slimBody call replaced.
type slimStats struct {
	Images         int
	ImageBytes     int64
	Encrypted      int
	EncryptedBytes int64
}

func (s slimStats) omittedBytes() int64 { return s.ImageBytes + s.EncryptedBytes }

var (
	imageMarker     = []byte("data:image")
	base64Marker    = []byte(";base64,")
	encryptedMarker = []byte("encrypted_content")
	encryptedSuffix = []byte("_content")

	base64Std [256]uint8 // 1 for A-Z a-z 0-9 + / =
	base64URL [256]uint8 // base64Std plus - _
	mimeChar  [256]bool  // characters allowed in an image subtype
)

func init() {
	for c := 'A'; c <= 'Z'; c++ {
		base64Std[c], mimeChar[c] = 1, true
	}
	for c := 'a'; c <= 'z'; c++ {
		base64Std[c], mimeChar[c] = 1, true
	}
	for c := '0'; c <= '9'; c++ {
		base64Std[c], mimeChar[c] = 1, true
	}
	base64Std['+'], base64Std['/'], base64Std['='] = 1, 1, 1
	base64URL = base64Std
	base64URL['-'], base64URL['_'] = 1, 1
	mimeChar['.'], mimeChar['+'], mimeChar['-'] = true, true, true
}

// slimmer holds the worker's scratch for slimBody. Not safe for concurrent use.
type slimmer struct {
	spans []omitSpan
	seed  maphash.Seed
	// cache maps a payload's maphash to its fingerprint so the same image or
	// ciphertext on both sides of one record is hashed with SHA-256 once.
	// Entries reference the record's bodies; reset drops them.
	cache map[uint64]slimCacheEntry
}

type slimCacheEntry struct {
	content []byte
	fp      [8]byte
}

func newSlimmer() *slimmer {
	return &slimmer{seed: maphash.MakeSeed(), cache: make(map[uint64]slimCacheEntry)}
}

func (s *slimmer) reset() {
	if len(s.cache) > scratchKeepEntries {
		s.cache = make(map[uint64]slimCacheEntry)
	} else {
		clear(s.cache)
	}
	s.spans = trimEntries(s.spans)
}

// slimBody returns body with every qualifying image payload and
// encrypted_content value replaced. When nothing qualifies it returns body
// itself (no copy); otherwise the result is appended to dst[:0].
func (s *slimmer) slimBody(body, dst []byte) ([]byte, slimStats) {
	var st slimStats
	if len(body) == 0 {
		return body, st
	}
	spans := scanImagePayloads(body, s.spans[:0])
	nImg := len(spans)
	spans = scanEncryptedValues(body, spans)
	s.spans = spans
	if len(spans) == 0 {
		return body, st
	}
	if nImg > 0 && nImg < len(spans) {
		// Both runs are sorted by start; interleave them.
		slices.SortFunc(spans, func(a, b omitSpan) int { return cmp.Compare(a.start, b.start) })
	}
	out := dst[:0]
	cur := 0
	for _, sp := range spans {
		if sp.start < cur {
			continue // never overlap; defensive
		}
		content := body[sp.start:sp.end]
		out = append(out, body[cur:sp.start]...)
		out = appendOmitPlaceholder(out, sp.kind, len(content), s.fingerprint(content))
		cur = sp.end
		switch sp.kind {
		case omitImage:
			st.Images++
			st.ImageBytes += int64(len(content))
		case omitEncrypted:
			st.Encrypted++
			st.EncryptedBytes += int64(len(content))
		}
	}
	out = append(out, body[cur:]...)
	return out, st
}

// fingerprint returns the first 8 bytes of the SHA-256 of content with escape
// backslashes removed, so the same payload gets the same fingerprint whatever
// string nesting level it was found at.
func (s *slimmer) fingerprint(content []byte) [8]byte {
	if s.cache != nil {
		h := maphash.Bytes(s.seed, content)
		if e, ok := s.cache[h]; ok && bytes.Equal(e.content, content) {
			return e.fp
		}
		fp := omitFingerprint(content)
		s.cache[h] = slimCacheEntry{content: content, fp: fp}
		return fp
	}
	return omitFingerprint(content)
}

func omitFingerprint(content []byte) [8]byte {
	var fp [8]byte
	if bytes.IndexByte(content, '\\') < 0 {
		sum := sha256.Sum256(content)
		copy(fp[:], sum[:8])
		return fp
	}
	h := sha256.New()
	for len(content) > 0 {
		i := bytes.IndexByte(content, '\\')
		if i < 0 {
			h.Write(content)
			break
		}
		h.Write(content[:i])
		content = content[i+1:]
	}
	var sum [sha256.Size]byte
	copy(fp[:], h.Sum(sum[:0])[:8])
	return fp
}

// appendOmitPlaceholder writes e.g. "[omitted-image bytes=123456 fp=0123456789abcdef]".
// Only characters that never need escaping in a JSON string at any nesting
// level are used.
func appendOmitPlaceholder(dst []byte, kind omitKind, n int, fp [8]byte) []byte {
	if kind == omitImage {
		dst = append(dst, "[omitted-image bytes="...)
	} else {
		dst = append(dst, "[omitted-encrypted bytes="...)
	}
	dst = strconv.AppendInt(dst, int64(n), 10)
	dst = append(dst, " fp="...)
	dst = hex.AppendEncode(dst, fp[:])
	return append(dst, ']')
}

// scanBase64Run returns the end of the run starting at i made of characters in
// alphabet and of escaped slashes (a backslash run followed by '/', which is a
// sequence of complete escapes at every string nesting level).
func scanBase64Run(b []byte, i int, alphabet *[256]uint8) int {
	n := len(b)
	for i < n {
		// Eight bytes per step while all of them are in the alphabet.
		for i+8 <= n {
			w := b[i : i+8 : i+8]
			if alphabet[w[0]]&alphabet[w[1]]&alphabet[w[2]]&alphabet[w[3]]&
				alphabet[w[4]]&alphabet[w[5]]&alphabet[w[6]]&alphabet[w[7]] == 0 {
				break
			}
			i += 8
		}
		if i < n && alphabet[b[i]] != 0 {
			i++
			continue
		}
		if i >= n {
			break
		}
		if b[i] != '\\' {
			break
		}
		r := i + 1
		for r < n && b[r] == '\\' {
			r++
		}
		if r < n && b[r] == '/' {
			i = r + 1
			continue
		}
		break
	}
	return i
}

// scanImagePayloads appends the payload spans of every
// data:image/<subtype>;base64,<payload> whose payload is at least
// minOmitImagePayloadBytes. The slash after "image" may be escaped. The scan
// anchors on ";base64," (';' is rare in request bodies) and checks the prefix
// backwards.
func scanImagePayloads(b []byte, spans []omitSpan) []omitSpan {
	pos := 0
	for pos < len(b) {
		j := bytes.Index(b[pos:], base64Marker)
		if j < 0 {
			break
		}
		semi := pos + j
		ps := semi + len(base64Marker)
		pos = ps
		q := semi
		for q > 0 && semi-q < 64 && mimeChar[b[q-1]] {
			q--
		}
		if q == semi || q < 1 || b[q-1] != '/' {
			continue
		}
		r := q - 1
		for r > 0 && b[r-1] == '\\' {
			r--
		}
		if r < len(imageMarker) || !bytes.Equal(b[r-len(imageMarker):r], imageMarker) {
			continue
		}
		// "data:" must start a token: not "metadata:image/...". A word byte
		// that ends a JSON escape (\n, \u00a0, ...) is a boundary.
		if m := r - len(imageMarker); m > 0 && isWordByte(b[m-1]) && !escapeEndsAt(b, m-1) {
			continue
		}
		pe := scanBase64Run(b, ps, &base64Std)
		if pe-ps >= minOmitImagePayloadBytes {
			spans = append(spans, omitSpan{start: ps, end: pe, kind: omitImage})
		}
		pos = pe
	}
	return spans
}

// escapeEndsAt reports whether b[i] is the last byte of a JSON escape
// \n, \r, \t, \b, \f or \uXXXX. Like the escaped slashes scanBase64Run
// accepts, any backslash run in front counts: k = 2^a*odd backslashes are an
// escape of the string nested a levels inside this one (odd: this level;
// 2: \\n is the \n of a JSON string inside a string; ...).
func escapeEndsAt(b []byte, i int) bool {
	switch b[i] {
	case 'n', 'r', 't', 'b', 'f':
		if i >= 1 && b[i-1] == '\\' {
			return true
		}
	}
	return i >= 5 && b[i-5] == '\\' && b[i-4] == 'u' &&
		isHexByte(b[i-3]) && isHexByte(b[i-2]) && isHexByte(b[i-1]) && isHexByte(b[i])
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isWordByte reports letters, digits, '_' and '-'.
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// quoteTokenAt reports whether b[i:] starts with k backslashes followed by a
// double quote (the quote token of a string nested k levels deep).
func quoteTokenAt(b []byte, i, k int) bool {
	if i+k >= len(b) {
		return false
	}
	for r := 0; r < k; r++ {
		if b[i+r] != '\\' {
			return false
		}
	}
	return b[i+k] == '"'
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func validEscapePrefix(k int) bool {
	for d := 0; d <= maxEscapeDepth; d++ {
		if k == 1<<d-1 {
			return true
		}
	}
	return false
}

// scanEncryptedValues appends the value spans of every
// "encrypted_content":"<value>" whose value is at least minOmitEncryptedBytes,
// including escaped forms such as \"encrypted_content\":\"<value>\". Values
// containing anything but (URL-safe) base64 characters, or without a matching
// closing quote, are left alone.
func scanEncryptedValues(b []byte, spans []omitSpan) []omitSpan {
	pos := 0
	for pos < len(b) {
		// Anchor on "_content" ('_' is rarer than 'e') and check the rest.
		j := bytes.Index(b[pos:], encryptedSuffix)
		if j < 0 {
			break
		}
		u := pos + j
		pos = u + len(encryptedSuffix)
		p := u - (len(encryptedMarker) - len(encryptedSuffix))
		if p < 1 || !bytes.Equal(b[p:pos], encryptedMarker) || b[p-1] != '"' {
			continue
		}
		k := 0
		for r := p - 2; r >= 0 && b[r] == '\\'; r-- {
			k++
		}
		if !validEscapePrefix(k) {
			continue
		}
		q := pos
		if !quoteTokenAt(b, q, k) {
			continue
		}
		q = skipJSONSpace(b, q+k+1)
		if q >= len(b) || b[q] != ':' {
			continue
		}
		q = skipJSONSpace(b, q+1)
		if !quoteTokenAt(b, q, k) {
			continue
		}
		vs := q + k + 1
		ve := scanBase64Run(b, vs, &base64URL)
		if !quoteTokenAt(b, ve, k) {
			continue // foreign character or no closing quote: keep as is
		}
		if ve-vs >= minOmitEncryptedBytes {
			spans = append(spans, omitSpan{start: vs, end: ve, kind: omitEncrypted})
		}
		pos = ve
	}
	return spans
}
