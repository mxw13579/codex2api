package jsonbody

import (
	"bytes"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/sjson"
)

var aroundInputs = []string{
	``, // no input at all
	`""`, `"hi"`, `"esc \" \\ \u0041 \n 中"`, `"` + strings.Repeat("s", 400) + `"`,
	`[]`, `[ ]`, `{}`, `null`, `0`, `-1.5e3`, `true`,
	`[ {"type":"message","input":1,"tools":[0]} , [[["deep"]]] ]`,
	`[{"type":"message","content":"` + strings.Repeat("x", 600) + `"}]`,
}

// aroundBody builds a random valid object around input. Names repeat and carry
// escapes, and spaces turn up wherever JSON allows them.
func aroundBody(rng *rand.Rand, input string) []byte {
	space := func() string { return []string{"", "", " ", "\n\t", "  "}[rng.Intn(5)] }
	inputName := []string{`"input"`, `"input"`, `"in\u0070ut"`}
	others := []string{
		`"model":"m"`, `"mod\u0065l":"escaped"`, `"stream":false`, `"stream":true`, `"type":"x"`,
		`"instructions":"be \"nice\""`, `"instructions":null`, `"tools":[{"type":"function","input":2}]`, `"to\u006fls":[]`,
		`"prompt_cache_key":"  k "`, `"client_metadata":{"turn_id":"t","a":{"b":1}}`, `"INPUT":"other case"`, `"":0`,
		`"tool_choice":"\u0061uto"`, `"a":0`, `"reasoning":{"effort":"high"}`,
	}
	var members []string
	for n := rng.Intn(9); n > 0; n-- {
		members = append(members, others[rng.Intn(len(others))])
	}
	if rng.Intn(12) == 0 { // enough distinct names for the index
		for i := 0; i < fieldsIndexThreshold+3; i++ {
			members = append(members, fmt.Sprintf(`"k%d":%d`, i, i))
		}
	}
	rng.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
	if input != "" {
		copies := []string{input}
		if rng.Intn(4) == 0 {
			copies = append(copies, aroundInputs[1+rng.Intn(len(aroundInputs)-1)])
		}
		for _, value := range copies {
			at := []int{0, len(members), rng.Intn(len(members) + 1)}[rng.Intn(3)] // first, last, anywhere
			member := inputName[rng.Intn(len(inputName))] + space() + ":" + space() + value
			members = append(members[:at], append([]string{member}, members[at:]...)...)
		}
	}
	var sb strings.Builder
	sb.WriteString(space() + "{" + space())
	for i, member := range members {
		if i > 0 {
			sb.WriteString(space() + "," + space())
		}
		sb.WriteString(member)
	}
	sb.WriteString(space() + "}" + space())
	return []byte(sb.String())
}

// aroundSteps never touch input or tools.
var aroundSteps = []rewriteStep{
	{op: "set", path: "instructions", value: ""}, {op: "set", path: "type", value: "response.create"},
	{op: "set", path: "stream", value: true}, {op: "set", path: "prompt_cache_key", value: "<k>&\"中"},
	{op: "set", path: "client_metadata.turn_id", value: "other"}, {op: "raw", path: "added", value: `{"input":[1,2]}`},
	{op: "delete", path: "stream"}, {op: "delete", path: "model"}, {op: "delete", path: "client_metadata.a.b"},
	{op: "delete", path: "type"}, {op: "delete", path: "tool_choice"}, {op: "delete", path: "absent"},
}

// requireCarried checks that fields holds body's snapshot without having to scan
// it, and that it equals a fresh scan.
func requireCarried(t *testing.T, label string, fields *Fields, body []byte) {
	t.Helper()
	if snap := fields.remembered(body); snap == nil || !snap.derived {
		t.Fatalf("%s: no snapshot carried over to %q", label, body)
	}
	checkSnapshotMatchesScan(t, label, fields, body)
}

func TestTakeOutPutBackMatchesFullEdits(t *testing.T) {
	rng := rand.New(rand.NewSource(1231))
	for round := 0; round < 6000; round++ {
		input := aroundInputs[round%len(aroundInputs)]
		body := aroundBody(rng, input)
		if !jsondepth.ValidBytes(body) {
			t.Fatalf("test body is invalid: %q", body)
		}
		original, before := body, bytes.Clone(body)
		label := fmt.Sprintf("round %d body %q", round, body)

		fields := new(Fields)
		env, held := fields.TakeOut(body, "input", "tools")
		requireCarried(t, label+" envelope", fields, env)
		for _, name := range []string{"input", "tools"} {
			if fields.Exists(body, name) != fields.Exists(env, name) || fields.Exists(env, name) && fields.Get(env, name).Raw != "0" {
				t.Fatalf("%s: envelope %q", label, env)
			}
		}
		if input != "" && rng.Intn(3) == 0 {
			// input itself is rewritten as well.
			value := []string{`[]`, `"s\u0041"`, `[{"n":1}, 2]`, `"` + strings.Repeat("y", 300) + `"`}[rng.Intn(4)]
			body, _ = sjson.SetRawBytes(body, "input", []byte(value))
			size := []int{0, len(value), len(value) + 50}[rng.Intn(3)] // only a hint
			held[0] = Rewritten("input", size, func(dst []byte) []byte { return append(dst, value...) })
		}

		want := body
		for n := rng.Intn(5); n > 0; n-- {
			step := aroundSteps[rng.Intn(len(aroundSteps))]
			var err error
			if want, err = step.plain(want); err != nil {
				t.Fatal(err)
			}
			if env, err = step.with(fields, env); err != nil {
				t.Fatal(err)
			}
		}
		got, ok := fields.PutBack(env, held)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s:\n got %q %v\nwant %q", label, got, ok, want)
		}
		requireCarried(t, label+" result", fields, got)
		// The result is as good a parent for more edits as a scanned body.
		for _, step := range []rewriteStep{{op: "set", path: "prompt_cache_key", value: "scoped"}, {op: "delete", path: "input"}} {
			got = checkRewrite(t, fields, got, step)
		}
		if !bytes.Equal(original, before) {
			t.Fatalf("%s: input was modified", label)
		}
	}
}

func TestTakeOutKeepsOriginal(t *testing.T) {
	// A derived body gives up its slot to With rewrites, but not to TakeOut:
	// callers go on reading it.
	fields := new(Fields)
	original := []byte(`{"input":[1,2,3],"model":"m"}`)
	body := SetStringWith(fields, original, "type", "x")
	for _, body := range [][]byte{original, body} {
		before := bytes.Clone(body)
		env, held := fields.TakeOut(body, "input")
		env = DeletePathWith(fields, env, "model")
		if _, ok := fields.PutBack(env, held); !ok {
			t.Fatal("PutBack failed")
		}
		clone := fields.Clone(body)
		requireCarried(t, "clone", fields, clone)
		if sameSlice(clone, body) || !bytes.Equal(clone, body) || !bytes.Equal(body, before) {
			t.Fatal("bad clone, or the input was modified")
		}
		if fields.remembered(body) == nil {
			t.Fatalf("snapshot of %s was dropped", body)
		}
	}
}

func TestPutBackRejectsChangedMembers(t *testing.T) {
	body := []byte(`{"input":[1,2,3],"model":"m"}`)
	for name, edit := range map[string]func(*Fields, []byte) []byte{
		"removed":     func(f *Fields, b []byte) []byte { return DeletePathWith(f, b, "input") },
		"overwritten": func(f *Fields, b []byte) []byte { return SetStringWith(f, b, "input", "mine") },
		"invalid":     func(f *Fields, b []byte) []byte { b, _ = SetRawWith(f, b, "model", []byte(`}`)); return b },
		"nil":         func(*Fields, []byte) []byte { return nil },
		"array":       func(*Fields, []byte) []byte { return []byte(`[0]`) },
	} {
		fields := new(Fields)
		env, held := fields.TakeOut(body, "input")
		if out, ok := fields.PutBack(edit(fields, env), held); ok || out != nil {
			t.Errorf("%s: PutBack returned %q", name, out)
		}
		// EditAround then runs the edit on the whole body.
		want := edit(nil, body)
		got := EditAround(fields, body, func(b []byte) []byte { return edit(fields, b) }, "input")
		if !bytes.Equal(got, want) {
			t.Errorf("%s: EditAround got %q want %q", name, got, want)
		}
	}
	for _, fields := range []*Fields{nil, {}} {
		for _, body := range []string{``, `[1]`, `{"input":[1}`, `"s"`, "\xef\xbb\xbf{}"} {
			if env, held := fields.TakeOut([]byte(body), "input"); env != nil || held != nil {
				t.Errorf("TakeOut(%q) = %q, %v", body, env, held)
			}
		}
	}
	if _, ok := (*Fields)(nil).PutBack([]byte(`{}`), nil); ok {
		t.Error("nil Fields cannot vouch for a body")
	}
}

func TestEditAroundMatchesDirectEdit(t *testing.T) {
	rng := rand.New(rand.NewSource(77))
	split := 0
	for round := 0; round < 4000; round++ {
		body := aroundBody(rng, aroundInputs[round%len(aroundInputs)])
		if round%5 == 0 { // broken JSON keeps the edits on the whole body
			body = body[:rng.Intn(len(body))]
		}
		steps := make([]rewriteStep, rng.Intn(4))
		for i := range steps {
			steps[i] = aroundSteps[rng.Intn(len(aroundSteps))]
		}
		run := func(fields *Fields, b []byte) []byte {
			for _, step := range steps {
				b, _ = step.with(fields, b)
			}
			return b
		}
		want := run(nil, bytes.Clone(body))
		for _, fields := range []*Fields{nil, {}} {
			before := bytes.Clone(body)
			smallest := len(body)
			got := EditAround(fields, body, func(b []byte) []byte {
				smallest = min(smallest, len(b))
				return run(fields, b)
			}, "input", "tools")
			if !bytes.Equal(got, want) || !bytes.Equal(body, before) {
				t.Fatalf("body %q steps %v:\n got %q\nwant %q", body, steps, got, want)
			}
			if smallest < len(body) {
				split++
				if smallest > len(body)/2+2 {
					t.Fatalf("envelope of %d bytes for %q", smallest, body)
				}
				requireCarriedOrOriginal(t, fields, body, got)
			}
		}
	}
	if split < 500 {
		t.Fatalf("only %d rounds used an envelope", split)
	}
}

func requireCarriedOrOriginal(t *testing.T, fields *Fields, body, got []byte) {
	t.Helper()
	if fields.remembered(body) == nil {
		t.Fatalf("snapshot of the original %q was dropped", body)
	}
	if !sameSlice(got, body) {
		requireCarried(t, "EditAround", fields, got)
	}
}

func TestEditAroundUnchanged(t *testing.T) {
	fields := new(Fields)
	body := []byte(`{"input":[1,2,3],"model":"m"}`)
	if got := EditAround(fields, body, func(b []byte) []byte { return b }, "input"); !sameSlice(got, body) {
		t.Fatal("unchanged body was copied")
	}
	for i := range fields.slots {
		if held := fields.slots[i].body; held != nil && !sameSlice(held, body) {
			t.Fatalf("unused envelope %q is still remembered", held)
		}
	}
}

func TestForgetDropsOneVersion(t *testing.T) {
	body := []byte(`{"input":[1],"model":"m"}`)
	fields := new(Fields)
	fields.Get(body, "model")
	other := SetStringWith(fields, body, "model", "n")
	fields.Forget(bytes.Clone(body)) // equal content is another version
	if fields.remembered(body) == nil {
		t.Fatal("Forget dropped another slice with equal content")
	}
	fields.Forget(body)
	if fields.remembered(body) != nil || fields.remembered(other) == nil {
		t.Fatal("Forget must drop exactly the given version")
	}
	if got := fields.Get(body, "model").String(); got != "m" {
		t.Fatalf("lookup after Forget = %q", got)
	}
	seeded := bytes.Clone(body)
	fields.Seed(seeded, false)
	fields.Forget(body)
	if fields.seedBody == nil {
		t.Fatal("Forget dropped another version's seed")
	}
	fields.Forget(seeded)
	if fields.seedBody != nil || !fields.Valid(seeded) {
		t.Fatal("Forget kept the seed")
	}
	fields.Forget(nil)
	(*Fields)(nil).Forget(body)
}

// A derived snapshot hands its member array on to the next version. What is left
// in it must not keep an earlier body alive.
func TestDerivedSnapshotsShareMembers(t *testing.T) {
	fields := new(Fields)
	original := []byte(`{"input":[1,2,3],"model":"m","stream":true,"type":"x"}`)
	body := SetStringWith(fields, original, "model", "n")
	model := fields.Get(body, "model")
	for _, step := range []rewriteStep{
		{op: "delete", path: "input"}, {op: "delete", path: "type"}, {op: "set", path: "added", value: 1}, {op: "delete", path: "added"},
	} {
		body = checkRewrite(t, fields, body, step)
		requireCarried(t, step.op+" "+step.path, fields, body)
		members := fields.remembered(body).members
		for _, stale := range members[len(members):cap(members)] {
			if stale.name != "" || stale.value.Raw != "" || stale.value.Str != "" {
				t.Fatalf("after %s %s: stale member %#v", step.op, step.path, stale)
			}
		}
	}
	if model.String() != "n" || model.Raw != `"n"` {
		t.Fatalf("an earlier lookup result changed to %#v", model)
	}
	fresh := new(Fields)
	for _, name := range []string{"input", "model", "stream", "type"} {
		assertSameResult(t, name, fresh.Get(original, name), fields.Get(original, name))
	}
}

// Editing around a long history must cost one copy of it, however many edits.
func TestEditAroundAllocatesOneBody(t *testing.T) {
	body := []byte(`{"input":["` + strings.Repeat("x", 1<<20) + `"],"model":"m"}`)
	fields := new(Fields)
	fields.Get(body, "model")
	const runs = 20
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for n := 0; n < runs; n++ {
		EditAround(fields, body, func(b []byte) []byte {
			for i := 0; i < 8; i++ {
				b, _ = SetWith(fields, b, "model", i)
			}
			return b
		}, "input")
	}
	runtime.ReadMemStats(&after)
	if got := (after.TotalAlloc - before.TotalAlloc) / runs; got > uint64(len(body)+len(body)/8) {
		t.Fatalf("allocated %d bytes per run for a %d byte body", got, len(body))
	}
}

func TestEditAroundConcurrent(t *testing.T) {
	fields := new(Fields)
	original := []byte(`{"input":["` + strings.Repeat("x", 200) + `"],"model":"m","stream":false}`)
	shared := SetStringWith(fields, original, "type", "shared") // a derived version
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				model := fmt.Sprintf("m%d-%d", worker, i)
				out := EditAround(fields, shared, func(b []byte) []byte {
					return SetBoolWith(fields, SetStringWith(fields, b, "model", model), "stream", true)
				}, "input")
				if want := strings.Replace(strings.Replace(string(shared), `"m"`, `"`+model+`"`, 1), "false", "true", 1); string(out) != want {
					t.Errorf("got %s want %s", out, want)
					return
				}
				if fields.String(out, "model") != model || fields.Get(shared, "model").String() != "m" || !fields.Valid(fields.Clone(out)) {
					t.Error("lookup mixed up two versions")
					return
				}
				if i%50 == 0 {
					fields.Forget(shared)
				}
			}
		}()
	}
	wg.Wait()
}
