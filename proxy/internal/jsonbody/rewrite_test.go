package jsonbody

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type rewriteStep struct {
	op    string // set, raw, delete
	path  string
	value any
}

func (s rewriteStep) plain(body []byte) ([]byte, error) {
	switch s.op {
	case "set":
		return sjson.SetBytes(body, s.path, s.value)
	case "raw":
		return sjson.SetRawBytes(body, s.path, []byte(s.value.(string)))
	default:
		return sjson.DeleteBytes(body, s.path)
	}
}

func (s rewriteStep) with(fields *Fields, body []byte) ([]byte, error) {
	switch s.op {
	case "set":
		return SetWith(fields, body, s.path, s.value)
	case "raw":
		return SetRawWith(fields, body, s.path, []byte(s.value.(string)))
	default:
		return DeleteWith(fields, body, s.path)
	}
}

// remembered returns the snapshot fields already holds for body, if any.
func (f *Fields) remembered(body []byte) *fieldsSnapshot {
	if f == nil {
		return nil
	}
	for i := range f.slots {
		if snap := &f.slots[i]; snap.body != nil && sameSlice(snap.body, body) {
			return snap
		}
	}
	return nil
}

// checkSnapshotMatchesScan compares a remembered snapshot with a fresh scan of
// an independent copy, and checks its values point into body itself.
func checkSnapshotMatchesScan(t *testing.T, label string, fields *Fields, body []byte) {
	t.Helper()
	got := fields.remembered(body)
	if got == nil {
		return
	}
	var want fieldsSnapshot
	want.reset(bytes.Clone(body), false, false)
	if got.valid != want.valid || got.object != want.object || len(got.members) != len(want.members) {
		t.Fatalf("%s: body %q: snapshot valid=%v object=%v members=%d, scan valid=%v object=%v members=%d", label, body,
			got.valid, got.object, len(got.members), want.valid, want.object, len(want.members))
	}
	for i := range want.members {
		w, g := want.members[i], got.members[i]
		if w.name != g.name || w.dup != g.dup {
			t.Fatalf("%s: body %q: member %d is %q dup=%v, scan %q dup=%v", label, body, i, g.name, g.dup, w.name, w.dup)
		}
		assertSameResult(t, fmt.Sprintf("%s: body %q member %q", label, body, w.name), w.value, g.value)
		if at, ok := got.lookup(w.name); !ok || at != i {
			t.Fatalf("%s: lookup(%q)=%d,%v want %d", label, w.name, at, ok, i)
		}
	}
	// A value still pointing into the previous body would pin it in memory.
	for i := range body {
		body[i] ^= 0xff
	}
	for i := range got.members {
		g := got.members[i].value
		w := want.members[i].value
		if g.Raw == w.Raw || w.Type == gjson.String && w.Str != "" && len(w.Str) == len(w.Raw)-2 && g.Str == w.Str {
			t.Fatalf("%s: member %q does not alias the new body", label, got.members[i].name)
		}
	}
	for i := range body {
		body[i] ^= 0xff
	}
}

func checkRewrite(t *testing.T, fields *Fields, body []byte, step rewriteStep) []byte {
	t.Helper()
	label := fmt.Sprintf("%s %q=%v on %q", step.op, step.path, step.value, body)
	before := bytes.Clone(body)
	want, wantErr := step.plain(bytes.Clone(body))
	got, gotErr := step.with(fields, body)
	if (wantErr == nil) != (gotErr == nil) || !bytes.Equal(want, got) {
		t.Fatalf("%s:\n got %q (%v)\nwant %q (%v)", label, got, gotErr, want, wantErr)
	}
	if !bytes.Equal(before, body) {
		t.Fatalf("%s: input was modified", label)
	}
	checkSnapshotMatchesScan(t, label, fields, body)
	checkSnapshotMatchesScan(t, label, fields, got)
	return got
}

var rewriteTestPaths = []string{
	"model", "service_tier", "serviceTier", "stream", "input", "tools", "tool_choice", "instructions",
	"prompt_cache_key", "absent", "a", "b", "c", "f", "g", "h", "0", "-1", "reasoning", "reasoning.effort",
	"reasoning.new.deep", "client_metadata.turn_id", "client_metadata.x-codex-turn-metadata", "client_metadata.absent",
	"access_programs.cyber", "a.b", "a.b.c", "input.0", "input.-1", "input.7", "tools.-1", "tools.0.type", "model.x",
	"new.0", "new.-1", "input.#", "mod*", "model\\.x", "model|@this", "",
}

var rewriteTestValues = []any{
	"", "plain", "quote\" back\\ line\n", "中文 é \x01", "bad\xffutf8", "<html>&", true, false, 7, int64(-3), 1.5, nil,
	[]any{map[string]any{"type": "function", "name": "x"}, "s", 1}, map[string]any{}, []any{}, map[string]any{"b": map[string]any{"c": "z"}},
}

var rewriteTestRaws = []string{
	`"s"`, `{"a":[1,{"b":null}]}`, `[]`, ` {"a":1} `, `1,2`, `1,"injected":2`, `}`, ``, `nul`, "\xef\xbb\xbf{}", `"open`, `[1`,
}

func rewriteTestSteps() []rewriteStep {
	var steps []rewriteStep
	for _, path := range rewriteTestPaths {
		steps = append(steps, rewriteStep{op: "delete", path: path})
		for _, value := range rewriteTestValues {
			steps = append(steps, rewriteStep{op: "set", path: path, value: value})
		}
		for _, raw := range rewriteTestRaws {
			steps = append(steps, rewriteStep{op: "raw", path: path, value: raw})
		}
	}
	return steps
}

func TestRewriteMatchesSJSON(t *testing.T) {
	steps := rewriteTestSteps()
	bodies := append([]string{}, fieldsTestBodies...)
	bodies = append(bodies,
		`{"input":[],"model":"m"}`, `{ "model" : "m" , "input" : [ ] , "stream" : true }`, "\n {\"model\":\"m\"} \n",
		`{"mod\u0065l":"escaped name","stream":true}`, `{"x":1,"mod\u0065l":"escaped name"}`, `{"q\"uote":1,"model":"m","z":2}`,
		`{"model":"m","MODEL":"n","a":{},"instructions":"tab\tnew\nline","prompt_cache_key":"k"}`, `{"":1,"model":"m"}`,
		`{"client_metadata":{"turn_id":"t","absent2":1},"input":[{"type":"message"}],"model":"m"}`,
	)
	for _, body := range bodies {
		for _, step := range steps {
			checkRewrite(t, new(Fields), []byte(body), step)
			checkRewrite(t, nil, []byte(body), step)
		}
	}
}

func TestRewriteChainsMatchSJSON(t *testing.T) {
	steps := rewriteTestSteps()
	rng := rand.New(rand.NewSource(62))
	for round := 0; round < 3000; round++ {
		body := []byte(fieldsTestBodies[rng.Intn(len(fieldsTestBodies))])
		fields := new(Fields)
		for n := 0; n < 12; n++ {
			body = checkRewrite(t, fields, body, steps[rng.Intn(len(steps))])
			if len(body) > 1<<12 {
				break
			}
			for _, path := range []string{"model", "client_metadata.turn_id", "absent", "a.b.c"} {
				assertSameResult(t, path, gjson.GetBytes(body, path), fields.Get(body, path))
			}
			if fields.Valid(body) != jsondepth.ValidBytes(body) {
				t.Fatalf("Valid(%q) wrong", body)
			}
		}
	}
}

func TestRewriteManyMembers(t *testing.T) {
	object := map[string]any{}
	for i := 0; i < 40; i++ {
		object[fmt.Sprintf("k%02d", i)] = i
	}
	body, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	fields := new(Fields)
	for i := 0; i < 40; i += 3 {
		body = checkRewrite(t, fields, body, rewriteStep{op: "delete", path: fmt.Sprintf("k%02d", i)})
		body = checkRewrite(t, fields, body, rewriteStep{op: "set", path: fmt.Sprintf("k%02d", i+1), value: "v"})
		body = checkRewrite(t, fields, body, rewriteStep{op: "set", path: fmt.Sprintf("n%02d", i), value: "v"})
	}
}

func TestRewriteCarriesSnapshot(t *testing.T) {
	fields := new(Fields)
	original := []byte(`{"model":"m","input":[{"type":"message"}],"client_metadata":{"session_id":"s","turn_id":"t"},"stream":true}`)
	fields.Get(original, "model")
	body := original
	for _, step := range []rewriteStep{
		{op: "set", path: "client_metadata.session_id", value: "other"},
		{op: "set", path: "client_metadata.new", value: "x"},
		{op: "set", path: "prompt_cache_key", value: "key"},
		{op: "delete", path: "stream"},
		{op: "delete", path: "client_metadata.turn_id"},
		{op: "set", path: "tools", value: []any{map[string]any{"type": "function"}}},
		{op: "raw", path: "input", value: `[{"type":"message","role":"user"}]`},
		{op: "set", path: "type", value: "response.create"},
	} {
		previous := body
		body = checkRewrite(t, fields, body, step)
		if snap := fields.remembered(body); snap == nil || !snap.derived {
			t.Fatalf("%s %s: snapshot was not carried over", step.op, step.path)
		}
		// The original stays available; intermediate versions are not retained.
		if fields.remembered(original) == nil {
			t.Fatalf("%s %s: original snapshot was evicted", step.op, step.path)
		}
		if !sameSlice(previous, original) && fields.remembered(previous) != nil {
			t.Fatalf("%s %s: intermediate body is still retained", step.op, step.path)
		}
	}
}

func TestRewriteRespectsDepthLimit(t *testing.T) {
	restore := jsondepth.SetMaxDepthForTesting(4)
	defer restore()
	for depth := 0; depth < 7; depth++ {
		raw := strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth)
		for _, path := range []string{"a", "a.b", "new", "new.x"} {
			fields := new(Fields)
			body := checkRewrite(t, fields, []byte(`{"a":{"b":1},"c":2}`), rewriteStep{op: "raw", path: path, value: raw})
			if got, want := fields.Valid(body), jsondepth.ValidBytes(body); got != want {
				t.Fatalf("depth %d path %s: Valid=%v want %v", depth, path, got, want)
			}
		}
	}
}

func TestFieldsUnique(t *testing.T) {
	for body, want := range map[string]bool{
		`{"model":"m","input":[]}`:           true,
		`{"input":[],"input":[]}`:            false,
		`{"input":[],"Input":[]}`:            false,
		`{"INPUT":[]}`:                       false,
		`{"model":"m"}`:                      false,
		`{"in\u0070ut":[]}`:                  true,
		`{"in\u0070ut":[],"input":[]}`:       false,
		`{"input":[]`:                        false,
		`[{"input":[]}]`:                     false,
		`{"nested":{"input":1},"input":"x"}`: true,
	} {
		if got := new(Fields).Unique([]byte(body), "input"); got != want {
			t.Errorf("Unique(%s)=%v want %v", body, got, want)
		}
	}
	if (*Fields)(nil).Unique([]byte(`{"input":[]}`), "input") {
		t.Error("nil Fields cannot vouch for a body")
	}
}

func FuzzRewriteMatchesSJSON(f *testing.F) {
	for i, body := range fieldsTestBodies {
		f.Add([]byte(body), uint16(i*37), uint16(i*101+5))
	}
	steps := rewriteTestSteps()
	f.Fuzz(func(t *testing.T, body []byte, a, b uint16) {
		if len(body) > 1<<12 {
			return
		}
		fields := new(Fields)
		out := checkRewrite(t, fields, bytes.Clone(body), steps[int(a)%len(steps)])
		checkRewrite(t, fields, out, steps[int(b)%len(steps)])
	})
}
