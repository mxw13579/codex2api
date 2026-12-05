package jsonbody

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/gjson"
)

func fieldsValidTestBodies() [][]byte {
	var out [][]byte
	for _, body := range fieldsTestBodies {
		out = append(out, []byte(body))
	}
	out = append(out,
		nil, []byte{}, []byte(" "),
		[]byte(`[1,2,{"a":3}]`), []byte(` [ ] `), []byte(`[1,]`),
		[]byte(`"top-level string"`), []byte(`"unterminated`), []byte(`1.5e3`), []byte(`true`),
		[]byte("\xef\xbb\xbf{}"),
		[]byte(strings.Repeat("[", jsondepth.DefaultMaxDepth+1)+strings.Repeat("]", jsondepth.DefaultMaxDepth+1)),
	)
	// Random truncations and byte edits, as in TestFieldsMatchesGJSONOnMutatedBodies.
	rng := rand.New(rand.NewSource(1205))
	alphabet := []byte(`{}[]",: abn01\-.tue`)
	for _, base := range fieldsTestBodies {
		for n := 0; n < 60 && len(base) > 0; n++ {
			body := []byte(base)
			switch n % 3 {
			case 0:
				body = body[:rng.Intn(len(body))]
			case 1:
				body = bytes.Clone(body)
				body[rng.Intn(len(body))] = alphabet[rng.Intn(len(alphabet))]
			default:
				i := rng.Intn(len(body) + 1)
				body = append(append(append([]byte{}, body[:i]...), alphabet[rng.Intn(len(alphabet))]), body[i:]...)
			}
			out = append(out, body)
		}
	}
	return out
}

func TestFieldsValidMatchesValidBytes(t *testing.T) {
	var none *Fields
	for _, body := range fieldsValidTestBodies() {
		want := jsondepth.ValidBytes(body)
		if got := none.Valid(body); got != want {
			t.Fatalf("nil Fields: Valid(%.80q)=%v want %v", body, got, want)
		}
		var fields Fields
		// Before and after the snapshot exists, and after lookups populated it.
		for round := 0; round < 2; round++ {
			if got := fields.Valid(body); got != want {
				t.Fatalf("round %d: Valid(%.80q)=%v want %v", round, body, got, want)
			}
		}
		fields.Get(body, "model")
		if got := fields.Valid(body); got != want {
			t.Fatalf("after Get: Valid(%.80q)=%v want %v", body, got, want)
		}
		// ValidObject keeps its meaning: valid and a top-level object.
		wantObject := len(body) > 0 && want && View(body).IsObject()
		if got := fields.ValidObject(body); got != wantObject {
			t.Fatalf("ValidObject(%.80q)=%v want %v", body, got, wantObject)
		}
		// A snapshot built by Valid answers lookups exactly like gjson.
		var fresh Fields
		fresh.Valid(body)
		for _, path := range fieldsTestPaths {
			assertSameResult(t, fmt.Sprintf("after Valid: body %q path %q", body, path), gjson.GetBytes(body, path), fresh.Get(body, path))
		}
	}
}

// The background counterexample: the snapshot must not trust ForEach on it.
func TestFieldsInvalidBodyDoesNotUseForEach(t *testing.T) {
	body := []byte(`{"model":"gpt-5.5","input":"hi"} "service_tier":"priority"`)
	if gjson.GetBytes(body, "service_tier").Exists() {
		t.Fatal("gjson behaviour changed: service_tier found by GetBytes")
	}
	reported := false
	View(body).ForEach(func(key, value gjson.Result) bool {
		if key.String() == "service_tier" && value.String() == "priority" {
			reported = true
		}
		return true
	})
	if !reported {
		t.Fatal("gjson behaviour changed: ForEach no longer reports service_tier")
	}
	if jsondepth.ValidBytes(body) {
		t.Fatal("counterexample must be invalid JSON")
	}
	var fields Fields
	fields.Seed(body, jsondepth.ValidBytes(body))
	if fields.Exists(body, "service_tier") || fields.Valid(body) || fields.ValidObject(body) {
		t.Fatal("snapshot trusted ForEach on invalid JSON")
	}
}

// A correct seed changes nothing: results still equal gjson for every body.
func TestFieldsSeededMatchesGJSON(t *testing.T) {
	for _, body := range fieldsValidTestBodies() {
		var fields Fields
		fields.Seed(body, jsondepth.ValidBytes(body))
		checkSeededFieldsAgainstGJSON(t, &fields, body)
	}
}

func checkSeededFieldsAgainstGJSON(t *testing.T, fields *Fields, body []byte) {
	t.Helper()
	for _, path := range fieldsTestPaths {
		assertSameResult(t, fmt.Sprintf("seeded body %q path %q", body, path), gjson.GetBytes(body, path), fields.Get(body, path))
	}
	if got, want := fields.Valid(body), jsondepth.ValidBytes(body); got != want {
		t.Fatalf("seeded Valid(%.80q)=%v want %v", body, got, want)
	}
}

// Seeds below deliberately lie (claim a valid body is invalid) so that taking
// a seed is observable.
func TestFieldsSeedOnlySameSlice(t *testing.T) {
	body := []byte(`{"input":[{"type":"message"}],"model":"m","service_tier":"priority"}`)
	if !jsondepth.ValidBytes(body) {
		t.Fatal("test body must be valid")
	}

	t.Run("equal content in another slice is scanned", func(t *testing.T) {
		var fields Fields
		fields.Seed(body, false)
		other := bytes.Clone(body)
		if !fields.Valid(other) || fields.Get(other, "model").String() != "m" {
			t.Fatal("seed was applied to a different slice with equal content")
		}
		// The seed is still pending for its own slice.
		if fields.Valid(body) {
			t.Fatal("seed not applied to its own slice")
		}
	})

	t.Run("other views of the same array are scanned", func(t *testing.T) {
		var fields Fields
		// " body  ": every view below is itself valid JSON.
		padded := append(append([]byte(" "), body...), ' ', ' ')
		fields.Seed(padded, false)
		if !fields.Valid(padded[:len(padded)-1]) {
			t.Fatal("seed was applied to a view with the same start but another length")
		}
		if !fields.Valid(padded[1:]) {
			t.Fatal("seed was applied to a view at another address")
		}
		if fields.Valid(padded) {
			t.Fatal("seed not applied to its own slice")
		}
	})

	t.Run("used once", func(t *testing.T) {
		var fields Fields
		fields.Seed(body, false)
		// An invalid snapshot keeps per-path lookups, which still find model.
		if fields.Valid(body) || fields.ValidObject(body) || fields.Get(body, "model").String() != "m" {
			t.Fatal("seed not used by the snapshot of its slice")
		}
		if fields.seedBody != nil {
			t.Fatal("seed not consumed")
		}
		// Evict the snapshot; the rebuilt one must scan.
		for i := 0; i < fieldsSlots; i++ {
			fields.Valid([]byte(fmt.Sprintf(`{"v":%d}`, i)))
		}
		if !fields.Valid(body) || fields.Get(body, "model").String() != "m" {
			t.Fatal("rebuilt snapshot reused a consumed seed")
		}
	})

	t.Run("not taken for an existing snapshot", func(t *testing.T) {
		var fields Fields
		fields.Get(body, "model")
		fields.Seed(body, false)
		if fields.seedBody != nil {
			t.Fatal("seed stored for an already scanned slice")
		}
		if !fields.Valid(body) {
			t.Fatal("existing snapshot changed by Seed")
		}
	})

	t.Run("dropped by Release", func(t *testing.T) {
		var fields Fields
		fields.Get([]byte(`{"model":"x"}`), "model")
		fields.Seed(body, false)
		fields.Release()
		if fields.seedBody != nil || fields.seedValid {
			t.Fatal("Release kept the seed")
		}
		for i := range fields.slots {
			if snap := &fields.slots[i]; snap.body != nil || snap.valid || snap.object {
				t.Fatalf("slot %d still remembers a body", i)
			}
		}
		if !fields.Valid(body) || fields.Get(body, "model").String() != "m" {
			t.Fatal("seed survived Release")
		}
	})

	t.Run("later seed replaces an unused one", func(t *testing.T) {
		var fields Fields
		first := bytes.Clone(body)
		fields.Seed(first, false)
		fields.Seed(body, false)
		if !fields.Valid(first) {
			t.Fatal("replaced seed still applied")
		}
		if fields.Valid(body) {
			t.Fatal("latest seed not applied")
		}
	})

	t.Run("nil and empty", func(t *testing.T) {
		var none *Fields
		none.Seed(body, false)
		var fields Fields
		fields.Seed(nil, true)
		fields.Seed([]byte{}, true)
		if fields.seedBody != nil || fields.Valid(nil) || fields.Valid([]byte{}) {
			t.Fatal("empty body seeded or reported valid")
		}
	})
}
