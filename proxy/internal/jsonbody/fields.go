package jsonbody

import (
	"strings"
	"sync"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/gjson"
)

// fieldsSlots bounds how many body versions one Fields remembers. A request
// path usually alternates between at most a downstream body and the upstream
// body derived from it; a few spare slots absorb short-lived rewrites without
// evicting those two.
const fieldsSlots = 4

// fieldsIndexThreshold switches member lookup from a linear scan to a map, so a
// body with an unusual number of top-level members cannot make the snapshot
// quadratic.
const fieldsIndexThreshold = 16

// Fields remembers one top-level scan per request-body version. Long Codex
// histories put a huge input array first; every gjson.GetBytes for a later or
// absent top-level member skips that array again. Fields skips it once per body
// version and answers later lookups from the recorded members.
//
// A version is identified by the slice itself (same first byte address and
// length). Every rewrite on the request path returns a new slice, so a lookup
// on a rewritten body scans again, unless the rewrite went through one of the
// *With helpers or the helpers in around.go, which carry the snapshot over.
// Bodies are never modified in place.
//
// Lookups return exactly what gjson.GetBytes(body, path) returns, including for
// missing members, null, non-string values, duplicate names (the first member
// wins) and bodies that are not objects or not valid JSON (those keep the
// per-path gjson lookup). Results alias body: read them only while that body is
// in use and copy (String or strings.Clone) anything that must outlive it.
//
// Each snapshot also remembers jsondepth.ValidBytes(body), which it needs
// anyway; Valid answers from it, so other validity checks on the same body
// version do not scan it again. Seed hands over a validity result that was
// already computed for one exact body slice.
//
// The zero value is ready to use; a nil *Fields performs plain gjson lookups.
// Fields is safe for concurrent use.
type Fields struct {
	mu    sync.Mutex
	slots [fieldsSlots]fieldsSnapshot
	next  int
	// seedBody/seedValid hold one pending Seed: the next snapshot built for
	// exactly this slice takes seedValid instead of scanning, which also
	// consumes the seed. Release drops it.
	seedBody  []byte
	seedValid bool
}

type fieldsSnapshot struct {
	body []byte
	// valid is jsondepth.ValidBytes(body).
	valid bool
	// object reports a valid JSON object. Only then are member results known to
	// equal per-path gjson lookups; otherwise every lookup falls back.
	object bool
	// derived marks a snapshot carried over from a rewrite (see rewrite.go).
	derived bool
	members []fieldsMember
	index   map[string]int
}

type fieldsMember struct {
	name  string
	value gjson.Result
	// dup marks a name that occurs more than once. Nested gjson paths may
	// continue to a later duplicate when the first one does not match, so those
	// keep the per-path lookup.
	dup bool
}

// Get returns gjson.GetBytes(body, path). Plain top-level names, and dotted
// paths of plain names (optionally ending in "#") below a unique top-level
// object or array, are answered from the snapshot; all other paths use gjson.
func (f *Fields) Get(body []byte, path string) gjson.Result {
	if f == nil || len(body) == 0 {
		return gjson.GetBytes(body, path)
	}
	top, rest, ok := splitFieldsPath(path)
	if !ok {
		return gjson.GetBytes(body, path)
	}
	f.mu.Lock()
	snap := f.snapshotLocked(body)
	if !snap.object {
		f.mu.Unlock()
		return gjson.GetBytes(body, path)
	}
	member, found := snap.find(top)
	f.mu.Unlock()
	if !found {
		// No member carries this name, so neither the name nor any path below
		// it can match.
		return gjson.Result{}
	}
	if rest == "" {
		return member.value
	}
	if member.dup {
		return gjson.GetBytes(body, path)
	}
	if member.value.Type != gjson.JSON {
		// gjson only descends into objects and arrays. With no later member of
		// the same name, a scalar ends the lookup without a match.
		return gjson.Result{}
	}
	// The unique member is the one gjson descends into for this path, and the
	// descent runs the same parser over the same bytes. Indexes are relative to
	// the nested value; rebase them onto body as gjson.GetBytes reports them.
	result := gjson.Get(member.value.Raw, rest)
	if result.Index > 0 {
		result.Index += member.value.Index
	}
	return result
}

// ValidObject reports whether body is a valid JSON object. Only then are
// snapshot results used; they then also equal TopLevel's results for the same
// plain names, since both read the same members of the same valid document.
func (f *Fields) ValidObject(body []byte) bool {
	if f == nil || len(body) == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshotLocked(body).object
}

// Valid reports jsondepth.ValidBytes(body), answered from the snapshot of this
// body version (built, and so scanned, on first use like lookups). A nil Fields
// calls jsondepth.ValidBytes. Unlike ValidObject, any valid JSON value counts,
// not only objects.
func (f *Fields) Valid(body []byte) bool {
	if f == nil || len(body) == 0 {
		return jsondepth.ValidBytes(body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshotLocked(body).valid
}

// Seed records that valid == jsondepth.ValidBytes(body) was already computed for
// this exact slice (for example by the request entry's single depth-and-validity
// scan). The next snapshot built for the same slice (same first byte address and
// length) uses it instead of scanning again. A body with equal content in any
// other slice is not covered and is scanned as usual. A slice that already has
// a snapshot is not seeded. The seed is used at most once; Release drops an
// unused one, and a later Seed of another slice replaces it.
//
// Taking identity for content relies on bodies never being modified in place,
// the same rule every snapshot depends on (see Fields). The caller must pass
// the result for these very bytes under the current depth limit.
func (f *Fields) Seed(body []byte, valid bool) {
	if f == nil || len(body) == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.slots {
		if snap := &f.slots[i]; snap.body != nil && sameSlice(snap.body, body) {
			// Already scanned; nothing left for the seed to save.
			return
		}
	}
	f.seedBody = body
	f.seedValid = valid
}

// String returns gjson.GetBytes(body, path).String() as a copy that never
// aliases body, so it may be retained after body changes.
func (f *Fields) String(body []byte, path string) string {
	return strings.Clone(f.Get(body, path).String())
}

// Exists reports gjson.GetBytes(body, path).Exists().
func (f *Fields) Exists(body []byte, path string) bool {
	return f.Get(body, path).Exists()
}

// Release forgets every remembered body version so the cache no longer keeps
// those bodies alive. Later lookups scan again. Call it once a stage is done
// with its bodies while the request itself stays alive (streaming, queueing).
func (f *Fields) Release() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.slots {
		f.slots[i].clear()
	}
	f.next = 0
	f.seedBody = nil
	f.seedValid = false
}

func (f *Fields) snapshotLocked(body []byte) *fieldsSnapshot {
	for i := range f.slots {
		if snap := &f.slots[i]; snap.body != nil && sameSlice(snap.body, body) {
			return snap
		}
	}
	snap := &f.slots[f.next]
	f.next = (f.next + 1) % fieldsSlots
	valid, seeded := f.takeSeedLocked(body)
	snap.reset(body, valid, seeded)
	return snap
}

// takeSeedLocked returns and consumes the pending seed when it was made for
// exactly this slice.
func (f *Fields) takeSeedLocked(body []byte) (valid, ok bool) {
	if f.seedBody == nil || !sameSlice(f.seedBody, body) {
		return false, false
	}
	valid = f.seedValid
	f.seedBody = nil
	f.seedValid = false
	return valid, true
}

// clear drops the remembered body and every result aliasing it, keeping the
// member array for reuse. Callers hold value copies of earlier results.
func (s *fieldsSnapshot) clear() {
	clear(s.members)
	*s = fieldsSnapshot{members: s.members[:0]}
}

// reset builds the snapshot of body. When seeded, valid already holds
// jsondepth.ValidBytes(body) (see Seed); otherwise reset computes it.
func (s *fieldsSnapshot) reset(body []byte, valid, seeded bool) {
	s.clear()
	s.body = body
	if !seeded {
		valid = jsondepth.ValidBytes(body)
	}
	s.valid = valid
	// ForEach uses gjson's permissive parser. Only for valid JSON is every
	// member it reports the member gjson.Get would find for the same name.
	if !valid {
		return
	}
	root := View(body)
	if !root.IsObject() {
		return
	}
	// Parse starts Raw at the opening brace; ForEach reports member offsets
	// relative to Raw. Rebase them onto body like gjson.GetBytes does.
	root.Index = leadingSpace(body)
	s.object = true
	root.ForEach(func(key, value gjson.Result) bool {
		name := key.String()
		if i, ok := s.lookup(name); ok {
			s.members[i].dup = true
			return true
		}
		s.members = append(s.members, fieldsMember{name: name, value: value})
		if s.index != nil {
			s.index[name] = len(s.members) - 1
		} else {
			s.buildIndex()
		}
		return true
	})
}

func (s *fieldsSnapshot) buildIndex() {
	if len(s.members) <= fieldsIndexThreshold {
		return
	}
	s.index = make(map[string]int, len(s.members)*2)
	for i := range s.members {
		s.index[s.members[i].name] = i
	}
}

func (s *fieldsSnapshot) lookup(name string) (int, bool) {
	if s.index != nil {
		i, ok := s.index[name]
		return i, ok
	}
	for i := range s.members {
		if s.members[i].name == name {
			return i, true
		}
	}
	return 0, false
}

func (s *fieldsSnapshot) find(name string) (fieldsMember, bool) {
	i, ok := s.lookup(name)
	if !ok {
		return fieldsMember{}, false
	}
	return s.members[i], true
}

// splitFieldsPath accepts a plain top-level name, optionally followed by dotted
// plain names with an optional final "#". Anything else (escapes, wildcards,
// queries, modifiers, pipes, interior "#") keeps the per-path lookup.
func splitFieldsPath(path string) (top, rest string, ok bool) {
	top, rest, nested := strings.Cut(path, ".")
	if !plainTopLevelPath(top) {
		return "", "", false
	}
	if !nested {
		return top, "", true
	}
	for remaining := rest; ; {
		part, tail, more := strings.Cut(remaining, ".")
		if !plainTopLevelPath(part) && !(part == "#" && !more) {
			return "", "", false
		}
		if !more {
			break
		}
		remaining = tail
	}
	return top, rest, true
}

func leadingSpace(body []byte) int {
	for i, c := range body {
		if c > ' ' {
			return i
		}
	}
	return 0
}

func sameSlice(a, b []byte) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

// Unique reports that body is a valid object in which exactly one member is
// called name and no other member's name differs from it only by case. False
// also covers bodies the snapshot cannot vouch for.
func (f *Fields) Unique(body []byte, name string) bool {
	if f == nil || len(body) == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := f.snapshotLocked(body)
	if !snap.object {
		return false
	}
	found := false
	for i := range snap.members {
		member := &snap.members[i]
		if !strings.EqualFold(member.name, name) {
			continue
		}
		if member.name != name || member.dup {
			return false
		}
		found = true
	}
	return found
}

// DeletePathWith is DeletePath with the presence check answered by fields.
func DeletePathWith(fields *Fields, body []byte, path string) []byte {
	if !fields.Get(body, path).Exists() {
		return body
	}
	body, _ = DeleteWith(fields, body, path)
	return body
}

// SetStringWith is SetString with the current value read through fields.
func SetStringWith(fields *Fields, body []byte, path, value string) []byte {
	if !needsJSONEscape(value) && holdsRawWith(fields, body, path, `"`+value+`"`) {
		return body
	}
	body, _ = SetWith(fields, body, path, value)
	return body
}

// SetBoolWith is SetBool with the current value read through fields.
func SetBoolWith(fields *Fields, body []byte, path string, value bool) []byte {
	literal := "false"
	if value {
		literal = "true"
	}
	if holdsRawWith(fields, body, path, literal) {
		return body
	}
	body, _ = SetWith(fields, body, path, value)
	return body
}

func holdsRawWith(fields *Fields, body []byte, path, raw string) bool {
	current := fields.Get(body, path)
	return current.Index > 0 && current.Raw == raw
}
