// Package jsonitems lists the elements of a JSON array held in a gjson.Result.
package jsonitems

import (
	"strings"

	"github.com/tidwall/gjson"
)

// Of returns what r.Array() returns. gjson's Array skips nested values with a
// byte-by-byte loop, about half as fast as the one behind ForEach; on a long
// conversation history that difference is a full extra scan of the request.
//
// The two parsers may disagree on malformed input. Of therefore only trusts
// ForEach when the array consists of strings, objects and arrays separated by
// single commas up to its closing bracket, and otherwise asks Array.
func Of(r gjson.Result) []gjson.Result {
	if len(r.Indexes) > 0 || len(r.Raw) < 2 || r.Raw[0] != '[' || r.Type != gjson.JSON {
		return r.Array()
	}
	raw := r.Raw
	items := make([]gjson.Result, 0, 16)
	next, regular := 1, true
	r.ForEach(func(_, item gjson.Result) bool {
		start := item.Index - r.Index
		if item.Type != gjson.JSON && item.Type != gjson.String || !separated(raw, next, start, len(items) > 0) ||
			!strings.HasPrefix(raw[start:], item.Raw) {
			// ForEach steps over stray bytes before an element without counting
			// them in its position; the prefix check catches that.
			regular = false
			return false
		}
		next = start + len(item.Raw)
		items = append(items, item)
		return true
	})
	if !regular {
		return r.Array()
	}
	for next < len(raw) && space(raw[next]) {
		next++
	}
	if next >= len(raw) || raw[next] != ']' {
		return r.Array()
	}
	return items
}

// separated reports whether raw[from:to] is only space around one comma, or
// around none before the first element.
func separated(raw string, from, to int, comma bool) bool {
	if from > to || to > len(raw) {
		return false
	}
	for ; from < to; from++ {
		switch {
		case space(raw[from]):
		case raw[from] == ',' && comma:
			comma = false
		default:
			return false
		}
	}
	return !comma
}

func space(c byte) bool { return c <= ' ' }
