package bancapture

import "bytes"

// A slimmed body is stored as a skeleton (literal bytes plus references) and a
// set of fragments, each stored once per content fingerprint. splitBody picks
// the fragments:
//
//   - body is a JSON object: the elements of the top-level "input" and
//     "messages" arrays become fragments, and every other top-level value
//     whose text is at least minFragmentValueBytes long; keys, punctuation and
//     small values stay literal;
//   - array elements shorter than smallGroupBytes are grouped: from the start
//     of the array, adjacent small elements (with the separators between them)
//     form one fragment that is closed once it reaches smallGroupBytes, or
//     when an element of at least smallGroupBytes arrives (that element is a
//     fragment of its own). The grouping only depends on the array prefix, so
//     the turns of one conversation split their shared history identically;
//   - anything else (not an object, empty object prefix only) is one fragment;
//   - a truncated object keeps its complete elements as fragments and the
//     incomplete tail as literal bytes;
//   - a side never has more than maxSideFragments fragments: the fragment
//     that reaches the limit runs to the end of the body.
//
// The spans always cover the body contiguously, so concatenating them gives
// the body back byte for byte. A structure error that is not explained by the
// body ending early makes the whole body one fragment (fallback=true).
const (
	minFragmentValueBytes = 1024
	smallGroupBytes       = 256
	maxSideFragments      = 16384
)

type bodySpan struct {
	start, end int
	frag       bool
}

type bodySplitter struct {
	b      []byte
	spans  []bodySpan
	last   int // end of the last emitted span
	nfrags int
}

// splitErr is the scanner's internal outcome: the body ended inside a value
// (splitTruncated) or is not valid JSON (splitMalformed).
type splitErr uint8

const (
	splitOK splitErr = iota
	splitTruncated
	splitMalformed
	// splitCapped: maxSideFragments was reached and the last fragment runs to
	// the end of the body; scanning stops.
	splitCapped
)

// splitBody appends the spans of b to out[:0]. fallback reports that b looked
// like an object but could not be split.
func splitBody(b []byte, out []bodySpan) (spans []bodySpan, fallback bool) {
	out = out[:0]
	if len(b) == 0 {
		return out, false
	}
	s := bodySplitter{b: b, spans: out}
	i := skipJSONSpace(b, 0)
	if i >= len(b) || b[i] != '{' {
		return append(out, bodySpan{start: 0, end: len(b), frag: true}), false
	}
	switch s.object(i + 1) {
	case splitMalformed:
		return append(out[:0], bodySpan{start: 0, end: len(b), frag: true}), true
	case splitCapped:
		if !spansCover(s.spans, len(b)) {
			return append(out[:0], bodySpan{start: 0, end: len(b), frag: true}), true
		}
		return s.spans, false
	}
	s.literalTo(len(b))
	if !spansCover(s.spans, len(b)) {
		return append(out[:0], bodySpan{start: 0, end: len(b), frag: true}), true
	}
	return s.spans, false
}

func spansCover(spans []bodySpan, n int) bool {
	cur := 0
	for _, sp := range spans {
		if sp.start != cur || sp.end < sp.start {
			return false
		}
		cur = sp.end
	}
	return cur == n
}

func (s *bodySplitter) literalTo(end int) {
	if end > s.last {
		s.spans = append(s.spans, bodySpan{start: s.last, end: end})
		s.last = end
	}
}

// fragment emits b[start:end] as a fragment. It reports false when the
// fragment limit was reached: the fragment then covers the rest of the body.
func (s *bodySplitter) fragment(start, end int) bool {
	s.literalTo(start)
	s.nfrags++
	if s.nfrags >= maxSideFragments {
		end = len(s.b)
	}
	s.spans = append(s.spans, bodySpan{start: start, end: end, frag: true})
	s.last = end
	return s.nfrags < maxSideFragments
}

// object scans the members of the top-level object whose '{' precedes i.
func (s *bodySplitter) object(i int) splitErr {
	b := s.b
	for {
		i = skipJSONSpace(b, i)
		if i >= len(b) {
			return splitTruncated
		}
		if b[i] == '}' {
			return splitOK
		}
		if b[i] != '"' {
			return splitMalformed
		}
		keyEnd := jsonStringEnd(b, i+1)
		if keyEnd < 0 {
			return splitTruncated
		}
		key := b[i+1 : keyEnd]
		i = skipJSONSpace(b, keyEnd+1)
		if i >= len(b) {
			return splitTruncated
		}
		if b[i] != ':' {
			return splitMalformed
		}
		i = skipJSONSpace(b, i+1)
		if i >= len(b) {
			return splitTruncated
		}
		var end int
		if b[i] == '[' && (bytes.Equal(key, []byte("input")) || bytes.Equal(key, []byte("messages"))) {
			var err splitErr
			end, err = s.array(i + 1)
			if err != splitOK {
				return err
			}
		} else {
			var err splitErr
			end, err = skipJSONValue(b, i)
			if err != splitOK {
				return err
			}
			if end-i >= minFragmentValueBytes && !s.fragment(i, end) {
				return splitCapped
			}
		}
		i = skipJSONSpace(b, end)
		if i >= len(b) {
			return splitTruncated
		}
		switch b[i] {
		case ',':
			i++
		case '}':
			return splitOK
		default:
			return splitMalformed
		}
	}
}

// array emits the elements of the array whose '[' precedes i as fragments
// (small adjacent elements grouped, see splitBody) and returns the offset just
// past its ']'.
func (s *bodySplitter) array(i int) (int, splitErr) {
	b := s.b
	i = skipJSONSpace(b, i)
	if i >= len(b) {
		return 0, splitTruncated
	}
	if b[i] == ']' {
		return i + 1, splitOK
	}
	groupStart, groupEnd := -1, -1
	// flush closes the pending group of small elements; false: limit reached.
	flush := func() bool {
		if groupStart < 0 {
			return true
		}
		start := groupStart
		groupStart = -1
		return s.fragment(start, groupEnd)
	}
	// stop ends the scan at a truncation or structure error, keeping the
	// complete elements already seen.
	stop := func(err splitErr) (int, splitErr) {
		if !flush() {
			return 0, splitCapped
		}
		return 0, err
	}
	for {
		end, err := skipJSONValue(b, i)
		if err != splitOK {
			return stop(err)
		}
		if end-i >= smallGroupBytes {
			if !flush() || !s.fragment(i, end) {
				return 0, splitCapped
			}
		} else {
			if groupStart < 0 {
				groupStart = i
			}
			groupEnd = end
			if groupEnd-groupStart >= smallGroupBytes && !flush() {
				return 0, splitCapped
			}
		}
		i = skipJSONSpace(b, end)
		if i >= len(b) {
			return stop(splitTruncated)
		}
		switch b[i] {
		case ',':
			i = skipJSONSpace(b, i+1)
			if i >= len(b) {
				return stop(splitTruncated)
			}
		case ']':
			if !flush() {
				return 0, splitCapped
			}
			return i + 1, splitOK
		default:
			return stop(splitMalformed)
		}
	}
}

// jsonStringEnd returns the index of the closing quote of the string whose
// content starts at s, or -1 when the body ends first.
func jsonStringEnd(b []byte, s int) int {
	i := s
	for i < len(b) {
		k := bytes.IndexByte(b[i:], '"')
		if k < 0 {
			return -1
		}
		q := i + k
		n := 0
		for r := q - 1; r >= s && b[r] == '\\'; r-- {
			n++
		}
		if n%2 == 0 {
			return q
		}
		i = q + 1
	}
	return -1
}

// skipJSONValue returns the offset just past the value starting at i. It
// tracks nesting and strings only; it does not validate the value.
func skipJSONValue(b []byte, i int) (int, splitErr) {
	if i >= len(b) {
		return 0, splitTruncated
	}
	switch b[i] {
	case '"':
		e := jsonStringEnd(b, i+1)
		if e < 0 {
			return 0, splitTruncated
		}
		return e + 1, splitOK
	case '{', '[':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				e := jsonStringEnd(b, i+1)
				if e < 0 {
					return 0, splitTruncated
				}
				i = e + 1
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, splitOK
				}
			}
			i++
		}
		return 0, splitTruncated
	case '}', ']', ',', ':':
		return 0, splitMalformed
	default:
		start := i
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				if i == start {
					return 0, splitMalformed
				}
				return i, splitOK
			}
			i++
		}
		return 0, splitTruncated
	}
}
