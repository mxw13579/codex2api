package jsonbody

import (
	"bytes"

	"github.com/tidwall/gjson"
)

// Edits of a few small top-level members would otherwise copy a long history
// once per edit. TakeOut leaves a small envelope to edit, PutBack writes the
// final body once. Both know where every member goes, so neither the envelope
// nor the final body needs a scan.

// Held is a top-level value for PutBack to write.
type Held struct {
	name string
	// value came out of a valid body at the same depth, so it needs no check.
	value gjson.Result
	// write is set for Rewritten values only.
	write func(dst []byte) []byte
	size  int
}

// Rewritten returns a new value for the member called name. write appends it to
// dst and must not use the Fields it is passed to; size is its expected length.
//
// PutBack trusts the value instead of scanning it: write must append exactly one
// valid JSON value without surrounding space, nested no deeper than the value it
// replaces.
func Rewritten(name string, size int, write func(dst []byte) []byte) Held {
	return Held{name: name, write: write, size: size}
}

// EditAround returns edit(body), but runs edit on an envelope in which the values
// of the named members are 0 when they make up most of body. edit may only test
// these members for existence, must leave them alone, and must otherwise depend
// on nothing but the bytes it is given. body itself is returned when edit
// returns its argument.
func EditAround(fields *Fields, body []byte, edit func(body []byte) []byte, names ...string) []byte {
	if !fields.ValidObject(body) {
		return edit(body)
	}
	total := 0
	for _, name := range names {
		total += len(fields.Get(body, name).Raw)
	}
	if total <= len(body)/2 {
		return edit(body)
	}
	env, held := fields.TakeOut(body, names...)
	edited := edit(env)
	if sameSlice(edited, env) {
		fields.Forget(env)
		return body
	}
	if out, ok := fields.PutBack(edited, held); ok {
		return out
	}
	return edit(body)
}

// TakeOut returns a copy of body with 0 as the value of each named member, and
// the values it took out, which alias body. names must not repeat. Where body
// repeats a name only the first member counts, as in every lookup. It returns
// nothing for a body that is not a valid object. The snapshot of body stays.
func (f *Fields) TakeOut(body []byte, names ...string) ([]byte, []Held) {
	if f == nil || len(body) == 0 {
		return nil, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := f.snapshotLocked(body)
	if !snap.object {
		return nil, nil
	}
	var held, zeros []Held
	for _, name := range names {
		if at, ok := snap.lookup(name); ok {
			held = append(held, Held{name: name, value: snap.members[at].value})
			zeros = append(zeros, Held{name: name, value: gjson.Result{Type: gjson.Number, Raw: "0"}})
		}
	}
	return f.replaceLocked(snap, f.spareLocked(snap), zeros), held
}

// PutBack returns env with the held values written to their members. It reports
// false, without a result, if env is no longer a valid object or a member from
// TakeOut is no longer the 0 left there. Like the rewrites in rewrite.go, it
// drops the snapshot of a derived env.
func (f *Fields) PutBack(env []byte, held []Held) ([]byte, bool) {
	if f == nil || len(env) == 0 {
		return nil, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := f.snapshotLocked(env)
	if !snap.object {
		return nil, false
	}
	for i := range held {
		at, ok := snap.lookup(held[i].name)
		if !ok || held[i].write == nil && snap.members[at].value.Raw != "0" {
			return nil, false
		}
	}
	return f.replaceLocked(snap, f.successorLocked(snap), held), true
}

// Clone is bytes.Clone(body) with the snapshot carried over to the copy.
func (f *Fields) Clone(body []byte) []byte {
	if f == nil || len(body) == 0 {
		return bytes.Clone(body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	snap := f.snapshotLocked(body)
	if !snap.object {
		return bytes.Clone(body)
	}
	return f.replaceLocked(snap, f.spareLocked(snap), nil)
}

// Forget drops what is remembered about body, and about no other version. Use it
// instead of Release when other versions are still being read.
func (f *Fields) Forget(body []byte) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.slots {
		if sameSlice(f.slots[i].body, body) {
			f.slots[i].clear()
		}
	}
	if sameSlice(f.seedBody, body) {
		f.seedBody, f.seedValid = nil, false
	}
}

// replaceLocked returns a copy of parent's body with new values for some of its
// members and records its snapshot in slot, which may be parent. Every name in
// values must be one of parent's members, at most once.
func (f *Fields) replaceLocked(parent, slot *fieldsSnapshot, values []Held) []byte {
	body := parent.body
	size := len(body)
	for i := range values {
		if values[i].write == nil {
			values[i].size = len(values[i].value.Raw)
		}
		at, _ := parent.lookup(values[i].name)
		size += values[i].size - len(parent.members[at].value.Raw)
	}

	// Members are in body order. Until out is complete, only their new Index and
	// the length of Raw are meaningful.
	members := parent.members
	if slot != parent {
		members = append(make([]fieldsMember, 0, len(members)+1), members...)
	}
	out := make([]byte, 0, size)
	copied := 0
	for i := range members {
		old := members[i].value
		held := heldValue(values, members[i].name)
		if held == nil {
			members[i].value.Index = len(out) + old.Index - copied
			continue
		}
		out = append(out, body[copied:old.Index]...)
		copied = old.Index + len(old.Raw)
		index := len(out)
		if held.write == nil {
			out = append(out, held.value.Raw...)
			members[i].value = held.value
		} else {
			out = held.write(out)
			members[i].value.Raw = viewString(out[index:])
		}
		members[i].value.Index = index
	}
	out = append(out, body[copied:]...)

	text := viewString(out)
	for i := range members {
		value := &members[i].value
		if held := heldValue(values, members[i].name); held != nil && held.write != nil {
			index := value.Index
			*value = gjson.Parse(text[index : index+len(value.Raw)])
			value.Index = index
		} else {
			*value = rebase(*value, text, value.Index)
		}
	}
	*slot = fieldsSnapshot{body: out, valid: true, object: true, derived: true, members: members}
	slot.buildIndex()
	return out
}

func heldValue(values []Held, name string) *Held {
	for i := range values {
		if values[i].name == name {
			return &values[i]
		}
	}
	return nil
}
