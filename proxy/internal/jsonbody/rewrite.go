package jsonbody

import (
	"strings"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The *With rewrites below return byte for byte what the matching sjson call
// returns. The difference is cost: sjson walks the document from the start to
// find the member, and the new slice then needs a fresh validity scan and
// member scan. When the snapshot already knows where the member is, the edit is
// a splice, and the snapshot of the new body follows from the old one because
// every other member keeps its bytes and only moves.
//
// Anything out of the ordinary (nil Fields, complex paths, bodies that are not
// valid objects, duplicate names) goes through sjson on the whole document and
// is scanned again on the next lookup, as before.

// SetWith is sjson.SetBytes(body, path, value).
func SetWith(fields *Fields, body []byte, path string, value any) ([]byte, error) {
	return fields.rewrite(body, path, rewriteSet, func(doc []byte, path string) ([]byte, error) {
		return sjson.SetBytes(doc, path, value)
	})
}

// SetRawWith is sjson.SetRawBytes(body, path, raw).
func SetRawWith(fields *Fields, body []byte, path string, raw []byte) ([]byte, error) {
	return fields.rewrite(body, path, rewriteSet, func(doc []byte, path string) ([]byte, error) {
		return sjson.SetRawBytes(doc, path, raw)
	})
}

// DeleteWith is sjson.DeleteBytes(body, path), except that a body without path
// is returned as is instead of being copied first.
func DeleteWith(fields *Fields, body []byte, path string) ([]byte, error) {
	return fields.rewrite(body, path, rewriteDelete, func(doc []byte, path string) ([]byte, error) {
		return sjson.DeleteBytes(doc, path)
	})
}

type rewriteKind int

const (
	rewriteSet rewriteKind = iota
	rewriteDelete
)

type rewriteFunc func(doc []byte, path string) ([]byte, error)

// rewrite applies edit to body. edit must be one sjson call; it also runs on
// small stand-in documents, so the encoding of new values is always sjson's own.
func (f *Fields) rewrite(body []byte, path string, kind rewriteKind, edit rewriteFunc) ([]byte, error) {
	if f == nil || len(body) == 0 {
		return edit(body, path)
	}
	top, rest, ok := splitFieldsPath(path)
	// "-1" and "#" address array positions in sjson and gjson.
	if !ok || top == "-1" || strings.HasSuffix(path, "#") {
		return edit(body, path)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := f.snapshotLocked(body)
	start := leadingSpace(body)
	if !snap.object || body[start] != '{' {
		return edit(body, path)
	}
	at, found := snap.lookup(top)
	if found && snap.members[at].dup {
		return edit(body, path)
	}

	var s splice
	switch {
	case !found && kind == rewriteDelete:
		return body, nil
	case !found:
		built, err := edit([]byte(`{}`), path)
		if err != nil || len(built) < 2 || built[0] != '{' || built[len(built)-1] != '}' {
			return edit(body, path)
		}
		s = appendSplice(body, start, top, built, len(snap.members) > 0)
		at = len(snap.members)
	case kind == rewriteDelete && rest == "":
		s, ok = deleteSplice(body, snap.members[at].value)
		if !ok {
			return edit(body, path)
		}
	default:
		value := snap.members[at].value
		var raw []byte
		var err error
		if rest == "" {
			prefix := `{"` + top + `":`
			raw, err = edit([]byte(prefix+`null}`), top)
			if err != nil || len(raw) < len(prefix)+1 {
				return edit(body, path)
			}
			raw = raw[len(prefix) : len(raw)-1]
		} else {
			// sjson descends into the member and applies the remaining path to
			// its raw value alone.
			nested := []byte(value.Raw)
			raw, err = edit(nested, rest)
			if err != nil {
				return edit(body, path)
			}
			if sameSlice(raw, nested) {
				return body, nil
			}
		}
		s = splice{from: value.Index, to: value.Index + len(value.Raw), insert: raw, valueAt: 0, valueLen: len(raw)}
	}

	out := s.apply(body)
	f.carryLocked(snap, out, at, s)
	return out, nil
}

// splice replaces body[from:to] with insert. drop is the number of leading bytes
// removed from body besides that. valueAt and valueLen locate the member's new
// value within insert; removed means the member is gone instead.
type splice struct {
	from, to          int
	insert            []byte
	valueAt, valueLen int
	drop              int
	removed           bool
}

func (s splice) apply(body []byte) []byte {
	out := make([]byte, 0, len(body)-s.drop-(s.to-s.from)+len(s.insert))
	out = append(out, body[s.drop:s.from]...)
	out = append(out, s.insert...)
	return append(out, body[s.to:]...)
}

// appendSplice adds the members of built ({"top":value}) before body's closing
// brace. sjson rebuilds the object there, which drops the space around it.
func appendSplice(body []byte, start int, top string, built []byte, comma bool) splice {
	end := len(body) - 1
	for body[end] != '}' {
		end--
	}
	insert := make([]byte, 0, len(built))
	if comma {
		insert = append(insert, ',')
	}
	insert = append(insert, built[1:]...)
	valueAt := len(insert) - len(built) + 1 + len(top) + len(`"":`)
	return splice{from: end, to: len(body), insert: insert, valueAt: valueAt, valueLen: len(insert) - 1 - valueAt, drop: start}
}

// deleteSplice removes the member holding value the way sjson does: with the
// comma before it, or for the first member with the comma after it. The member's
// name contains no quote, since it equals a plain path.
func deleteSplice(body []byte, value gjson.Result) (splice, bool) {
	i := value.Index - 1
	for i >= 0 && body[i] != ':' {
		i--
	}
	for quotes := 0; quotes < 2; i-- {
		if i < 0 {
			return splice{}, false
		}
		if body[i] == '"' {
			quotes++
		}
	}
	for i >= 0 && body[i] != ',' && body[i] != '{' {
		i--
	}
	if i < 0 {
		return splice{}, false
	}
	s := splice{from: i, to: value.Index + len(value.Raw), removed: true}
	if body[i] == '{' {
		s.from++
		next := s.to
		for next < len(body) && body[next] <= ' ' {
			next++
		}
		if next < len(body) && body[next] == ',' {
			s.to = next + 1
		}
	}
	return s, true
}

// carryLocked records the snapshot of out, which is parent's body with s applied
// to member at (len(parent.members) when s added it). Without a certain result
// it records nothing and the next lookup scans out.
func (f *Fields) carryLocked(parent *fieldsSnapshot, out []byte, at int, s splice) {
	var changed gjson.Result
	if !s.removed {
		raw := s.insert[s.valueAt : s.valueAt+s.valueLen]
		// Everything outside the new value was valid and still is.
		if len(raw) == 0 || raw[0] <= ' ' || raw[len(raw)-1] <= ' ' || !jsondepth.ValidNestedBytes(raw, 1) {
			return
		}
		index := s.from - s.drop + s.valueAt
		changed = gjson.Parse(viewString(out)[index : index+s.valueLen])
		changed.Index = index
	}

	shift := len(s.insert) - (s.to - s.from) - s.drop
	text := viewString(out)
	var members []fieldsMember
	if parent.derived {
		// The result takes over parent's slot, so parent's array can go with it:
		// no entry is written before it is read, and lookups return copies.
		members = parent.members[:0]
	} else {
		members = make([]fieldsMember, 0, len(parent.members)+1)
	}
	for i, member := range parent.members {
		if i == at {
			if s.removed {
				continue
			}
			member.value = changed
			members = append(members, member)
			continue
		}
		if member.value.Index >= s.to {
			member.value = rebase(member.value, text, member.value.Index+shift)
		} else {
			member.value = rebase(member.value, text, member.value.Index-s.drop)
		}
		members = append(members, member)
	}
	if at == len(parent.members) {
		members = append(members, fieldsMember{name: nameBefore(s), value: changed})
	}

	if parent.derived && len(members) < len(parent.members) {
		// Do not keep parent's body alive through the entry left over at the end.
		clear(parent.members[len(members):])
	}
	slot := f.successorLocked(parent)
	*slot = fieldsSnapshot{body: out, valid: true, object: true, derived: true, members: members}
	slot.buildIndex()
}

// successorLocked returns the slot for a rewrite of parent's body.
//
// An intermediate version is dead once it is rewritten: callers continue with
// the result. Reusing its slot keeps the versions that are still needed and does
// not hold on to one body per edit. A dropped version that is asked for again is
// simply scanned.
func (f *Fields) successorLocked(parent *fieldsSnapshot) *fieldsSnapshot {
	if parent.derived {
		return parent
	}
	return f.spareLocked(parent)
}

// spareLocked returns the next slot to fill other than parent's.
func (f *Fields) spareLocked(parent *fieldsSnapshot) *fieldsSnapshot {
	slot := &f.slots[f.next]
	if slot == parent {
		f.next = (f.next + 1) % fieldsSlots
		slot = &f.slots[f.next]
	}
	f.next = (f.next + 1) % fieldsSlots
	return slot
}

// nameBefore returns the member name appendSplice wrote before the new value.
func nameBefore(s splice) string {
	name := string(s.insert[:s.valueAt-len(`":`)])
	return name[strings.IndexByte(name, '"')+1:]
}

// rebase moves a member value whose bytes are unchanged to offset index of text.
func rebase(value gjson.Result, text string, index int) gjson.Result {
	value.Raw = text[index : index+len(value.Raw)]
	// An unescaped string aliases the old body; an escaped one is always shorter
	// than its source and was allocated separately.
	if value.Type == gjson.String && len(value.Str) == len(value.Raw)-2 {
		value.Str = value.Raw[1 : len(value.Raw)-1]
	}
	value.Index = index
	return value
}
