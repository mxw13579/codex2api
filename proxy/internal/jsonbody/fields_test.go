package jsonbody

import (
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
	"testing"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var fieldsTestBodies = []string{
	`{"model":"gpt-5","service_tier":"priority","input":[{"type":"message"}]}`,
	`{"input":[{"type":"message","content":[{"type":"input_text","text":"{\"service_tier\":\"x\"}"}]}],"service_tier":"flex","serviceTier":"ultrafast"}`,
	`{"service_tier":null,"serviceTier":7,"stream":true,"store":false,"generate":false}`,
	`{"service_tier":{"a":1},"serviceTier":[1,2],"tools":[],"tool_choice":"auto"}`,
	`{"service_tier":"first","service_tier":"second","reasoning":{"effort":"low"},"reasoning":{"effort":"high"}}`,
	`{"reasoning":"none","reasoning":{"effort":"high"}}`,
	`{"reasoning":{"summary":"auto"},"reasoning":{"effort":"high"}}`,
	`{"reasoning":{"effort":"medium","effort":"low"},"client_metadata":{"turn_id":"t1","x-codex-turn-metadata":"{\"turn_id\":\"t2\"}"}}`,
	`{"text":{"format":{"type":"json_schema","schema":{"type":"object"}}},"metadata":{"a":"b"}}`,
	`{"access_programs":{"cyber":"daybreak"},"access_programs":{"cyber":"other"}}`,
	`{"input":[1,2,3],"input":[4],"tools":[{"type":"web_search"}]}`,
	`{"input":{"0":"x","#":"hash"},"tools":"str"}`,
	`  {"model" : "m" , "stream" : false }  `,
	"\n\t{\"model\":\"m\",\"prompt_cache_key\":\"k\"}\n",
	`{"model":"escaped","model":"plain"}`,
	`{"model":"esc\"aped\\name","instructions":"line\nbreak é"}`,
	`{"a":-1.5e3,"b":0,"c":true,"d":false,"e":null,"f":"","g":{},"h":[]}`,
	`{}`,
	`[]`,
	`[{"model":"x"}]`,
	`"string"`,
	`123`,
	`null`,
	``,
	`   `,
	`{"model":"gpt-5"`,
	`{"model":"gpt-5",}`,
	`{"model":"gpt-5" "x":1}`,
	`{"input":[{"a":1},"model":"inner"],"model":"outer"}`,
	`{"input":[{"a":1}],"model":"m"} trailing`,
	`garbage{"model":"m"}`,
	`{"model":"m"}{"model":"n"}`,
	`{"a":{"b":{"c":"deep"}},"a":{"b":{"d":"later"}}}`,
	`{"a":{"b":{"c":"deep"}}}`,
	`{'model':'single'}`,
	`{"model":nul}`,
	`{"model":NaN,"x":1}`,
	`{"model":"m","input":[` + strings.Repeat(`{"type":"message","content":"x"},`, 50) + `{"type":"message"}],"service_tier":"priority"}`,
	// Passes the HTTP entry's depth check, yet gjson.GetBytes finds no
	// service_tier while ForEach would report service_tier=priority.
	`{"model":"gpt-5.5","input":"hi"} "service_tier":"priority"`,
	`{"model":"gpt-5.5","input":[{"type":"message"}]}, "service_tier":"priority","model":"other"`,
}

var fieldsTestPaths = []string{
	"model", "service_tier", "serviceTier", "stream", "store", "generate",
	"input", "input.#", "tools", "tools.#", "tool_choice", "instructions",
	"prompt_cache_key", "absent", "a", "b", "c", "d", "e", "f", "g", "h",
	"reasoning", "reasoning.effort", "reasoning.summary", "reasoning.effort.x",
	"client_metadata.turn_id", "client_metadata.x-codex-turn-metadata",
	"text.format", "text.format.type", "metadata.a", "access_programs.cyber",
	"a.b", "a.b.c", "a.b.d", "input.0", "input.1", "input.#.type", "input.#(type==\"message\")",
	"model|@this", "@this", "mod*", "mode?", "model\\.x", "service_tier.#", "",
	"0", "#", "x",
}

func assertSameResult(t *testing.T, label string, want, got gjson.Result) {
	t.Helper()
	sameNum := want.Num == got.Num || (math.IsNaN(want.Num) && math.IsNaN(got.Num))
	if want.Type != got.Type || want.Raw != got.Raw || want.Str != got.Str ||
		!sameNum || want.Index != got.Index || len(want.Indexes) != len(got.Indexes) {
		t.Fatalf("%s: gjson=%#v fields=%#v", label, want, got)
	}
	for i := range want.Indexes {
		if want.Indexes[i] != got.Indexes[i] {
			t.Fatalf("%s: indexes gjson=%v fields=%v", label, want.Indexes, got.Indexes)
		}
	}
	if want.Exists() != got.Exists() || want.String() != got.String() {
		t.Fatalf("%s: derived values differ", label)
	}
}

func checkFieldsAgainstGJSON(t *testing.T, body []byte, paths []string) {
	t.Helper()
	var fields Fields
	// Twice: the first round builds the snapshot, the second only reads it.
	for round := 0; round < 2; round++ {
		for _, path := range paths {
			label := fmt.Sprintf("round %d body %q path %q", round, body, path)
			want := gjson.GetBytes(body, path)
			assertSameResult(t, label, want, fields.Get(body, path))
			if got := fields.String(body, path); got != want.String() {
				t.Fatalf("%s: String=%q want %q", label, got, want.String())
			}
			if got := fields.Exists(body, path); got != want.Exists() {
				t.Fatalf("%s: Exists=%v", label, got)
			}
		}
	}
}

func TestFieldsMatchesGJSON(t *testing.T) {
	for _, body := range fieldsTestBodies {
		checkFieldsAgainstGJSON(t, []byte(body), fieldsTestPaths)
	}
}

func TestFieldsNilReceiverMatchesGJSON(t *testing.T) {
	var fields *Fields
	for _, body := range fieldsTestBodies {
		for _, path := range fieldsTestPaths {
			assertSameResult(t, fmt.Sprintf("body %q path %q", body, path), gjson.GetBytes([]byte(body), path), fields.Get([]byte(body), path))
		}
	}
}

// Random truncations and byte edits produce malformed documents that gjson's
// permissive per-path parser and ForEach would read differently.
func TestFieldsMatchesGJSONOnMutatedBodies(t *testing.T) {
	rng := rand.New(rand.NewSource(1205))
	alphabet := []byte(`{}[]",: abn01\-.tue`)
	for _, base := range fieldsTestBodies {
		for n := 0; n < 60; n++ {
			body := []byte(base)
			switch {
			case len(body) == 0:
			case n%3 == 0:
				body = body[:rng.Intn(len(body))]
			case n%3 == 1:
				body = bytes.Clone(body)
				body[rng.Intn(len(body))] = alphabet[rng.Intn(len(alphabet))]
			default:
				i := rng.Intn(len(body) + 1)
				body = append(append(append([]byte{}, body[:i]...), alphabet[rng.Intn(len(alphabet))]), body[i:]...)
			}
			checkFieldsAgainstGJSON(t, body, fieldsTestPaths)
		}
	}
}

func TestFieldsLargeInputFirst(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"input":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"message","content":[{"type":"input_text","text":"service_tier \"model\" %d"}]}`, i)
	}
	b.WriteString(`],"model":"gpt-5","stream":true,"service_tier":"priority","reasoning":{"effort":"high"}}`)
	checkFieldsAgainstGJSON(t, []byte(b.String()), fieldsTestPaths)
}

func TestFieldsManyTopLevelMembersUseIndex(t *testing.T) {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, `"k%d":%d,`, i, i)
	}
	b.WriteString(`"k7":"dup","model":"m"}`)
	paths := append([]string{"k0", "k7", "k16", "k17", "k199", "k200", "model"}, fieldsTestPaths...)
	checkFieldsAgainstGJSON(t, []byte(b.String()), paths)
}

func TestFieldsRescansReplacedBody(t *testing.T) {
	var fields Fields
	body := []byte(`{"input":[],"service_tier":"flex"}`)
	if got := fields.Get(body, "service_tier").String(); got != "flex" {
		t.Fatalf("got %q", got)
	}
	rewritten, _ := sjson.SetBytes(body, "service_tier", "priority")
	if got := fields.Get(rewritten, "service_tier").String(); got != "priority" {
		t.Fatalf("rewritten body: got %q", got)
	}
	// A shorter view of the same array is a different (here malformed) body.
	truncated := body[:len(body)-2]
	assertSameResult(t, "truncated", gjson.GetBytes(truncated, "service_tier"), fields.Get(truncated, "service_tier"))
	// The original version is still answered correctly.
	if got := fields.Get(body, "service_tier").String(); got != "flex" {
		t.Fatalf("original body: got %q", got)
	}
	// Exceeding the slot count evicts the oldest version, which then rescans.
	for i := 0; i < fieldsSlots+2; i++ {
		other := []byte(fmt.Sprintf(`{"service_tier":"v%d"}`, i))
		if got := fields.Get(other, "service_tier").String(); got != fmt.Sprintf("v%d", i) {
			t.Fatalf("version %d: got %q", i, got)
		}
	}
	if got := fields.Get(body, "service_tier").String(); got != "flex" {
		t.Fatalf("evicted body: got %q", got)
	}
}

func TestFieldsReleaseForgetsBodies(t *testing.T) {
	var fields Fields
	bodies := [][]byte{[]byte(`{"model":"a"}`), []byte(`{"model":"b"}`)}
	for _, body := range bodies {
		fields.Get(body, "model")
	}
	fields.Release()
	for i := range fields.slots {
		snap := &fields.slots[i]
		if snap.body != nil || snap.object || snap.index != nil {
			t.Fatalf("slot %d still remembers a body", i)
		}
		for _, member := range snap.members[:cap(snap.members)] {
			if member.name != "" || member.value.Raw != "" {
				t.Fatalf("slot %d still holds results aliasing a body", i)
			}
		}
	}
	if got := fields.Get(bodies[1], "model").String(); got != "b" {
		t.Fatalf("lookup after Release: got %q", got)
	}
	var none *Fields
	none.Release()
}

func TestFieldsStringDoesNotAliasBody(t *testing.T) {
	var fields Fields
	body := []byte(`{"input":[],"prompt_cache_key":"key-1"}`)
	key := fields.String(body, "prompt_cache_key")
	copy(body[bytes.Index(body, []byte("key-1")):], "XXXXX")
	if key != "key-1" {
		t.Fatalf("String aliases body: %q", key)
	}
}

func TestFieldsConcurrentUse(t *testing.T) {
	var fields Fields
	bodies := make([][]byte, 8)
	for i := range bodies {
		bodies[i] = []byte(fmt.Sprintf(`{"input":[1,2,3],"model":"m%d"}`, i))
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for n := 0; n < 500; n++ {
				i := (g + n) % len(bodies)
				if got := fields.Get(bodies[i], "model").String(); got != fmt.Sprintf("m%d", i) {
					t.Errorf("body %d: got %q", i, got)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestFieldsWriteHelpersMatchPlainHelpers(t *testing.T) {
	bodies := append([]string{
		`{"input":[],"prompt_cache_key":"k","type":"response.create","stream":true}`,
		`{"input":[],"prompt_cache_key":"other","stream":false,"serviceTier":"x"}`,
		`{"prompt_cache_key":"k","prompt_cache_key":"k2","stream":true,"stream":false}`,
		`{"client_metadata":{"x-codex-turn-state":"s"}}`,
	}, fieldsTestBodies...)
	paths := []string{"prompt_cache_key", "type", "stream", "serviceTier", "service_tier", "model", "client_metadata.x-codex-turn-state", "absent"}
	for _, raw := range bodies {
		for _, path := range paths {
			for _, value := range []string{"k", "response.create", "", "needs\"escape"} {
				var fields Fields
				body := []byte(raw)
				fields.Get(body, "model") // populate the snapshot first
				plainInput := []byte(raw)
				want := SetString(plainInput, path, value)
				got := SetStringWith(&fields, body, path, value)
				if !bytes.Equal(want, got) || sameSlice(want, plainInput) != sameSlice(got, body) {
					t.Fatalf("SetStringWith(%q, %q, %q) = %q want %q", raw, path, value, got, want)
				}
			}
			for _, value := range []bool{true, false} {
				var fields Fields
				body := []byte(raw)
				plainInput := []byte(raw)
				want := SetBool(plainInput, path, value)
				got := SetBoolWith(&fields, body, path, value)
				if !bytes.Equal(want, got) || sameSlice(want, plainInput) != sameSlice(got, body) {
					t.Fatalf("SetBoolWith(%q, %q, %v) = %q want %q", raw, path, value, got, want)
				}
			}
			var fields Fields
			body := []byte(raw)
			plainInput := []byte(raw)
			want := DeletePath(plainInput, path)
			got := DeletePathWith(&fields, body, path)
			if !bytes.Equal(want, got) || sameSlice(want, plainInput) != sameSlice(got, body) {
				t.Fatalf("DeletePathWith(%q, %q) = %q want %q", raw, path, got, want)
			}
		}
	}
}

func BenchmarkFieldsVersusGetBytes(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"input":[`)
	for i := 0; sb.Len() < 1<<20; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"type":"message","role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("hello world ", 30) + `"}]}`)
	}
	sb.WriteString(`],"model":"gpt-5","stream":true,"service_tier":"priority"}`)
	body := []byte(sb.String())
	keys := []string{"model", "stream", "service_tier", "serviceTier", "tools", "instructions", "prompt_cache_key", "previous_response_id"}
	b.Run("GetBytes", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			for _, key := range keys {
				gjson.GetBytes(body, key)
			}
		}
	})
	b.Run("Fields", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			var fields Fields
			for _, key := range keys {
				fields.Get(body, key)
			}
		}
	})
}

func FuzzFieldsMatchesGJSON(f *testing.F) {
	for _, body := range fieldsTestBodies {
		f.Add(body, "model")
		f.Add(body, "reasoning.effort")
		f.Add(body, "input.#")
	}
	f.Fuzz(func(t *testing.T, body, path string) {
		checkFieldsAgainstGJSON(t, []byte(body), append([]string{path}, fieldsTestPaths...))
	})
}
