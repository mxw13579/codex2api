package proxy

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/codex2api/proxy/internal/jsonbody"
)

func TestImageStripMemoryEquivalent(t *testing.T) {
	bridge := fmt.Sprintf("%q", codexImageGenerationBridgeText)
	const history = `"input" : [ {"type":"message", "content":"<hi>", "n":9007199254740993} , {"type":" additional\u005ftools ","tools":[{"type":"image_generation"}]} , {"type":"additional_tools","tools":[{"type":"namespace","name":"image_gen"},{"type":"function","name":"f"}]} ]`
	const tools = `"to\u006fls" : [{"type":"image_generation"}]`
	const choice = `"tool_choice" : " IMAGE_GEN "`
	longInput := `"in\u0070ut":"` + strings.Repeat("x", 2048) + `"`
	for _, raw := range []string{
		`  { ` + tools + ` , ` + choice + ` , "instructions" : ` + bridge + ` , ` + history + ` } `,
		`{ ` + history + ` , "instructions" : ` + bridge + ` , ` + choice + ` , ` + tools + ` }`,
		`{ "instructions" : ` + bridge + ` , ` + tools + ` , ` + choice + ` }`,
		`{"instructions":` + fmt.Sprintf("%q", "  user <&>\n\n"+codexImageGenerationBridgeText) + `,"tools":[{"type":"image_generation"},{"type":"function","name":"<&>"}],` + history + `}`,
		`{` + longInput + `,` + tools + `,"tools":[],` + history + `,` + choice + `,"instructions":` + bridge + `}`,
		`{` + longInput + `,"tools":[{"type":"image_generation"},{"type":"function","n":1e999}],` + choice + `}`,
		`{` + longInput + `,"instructions":` + bridge + `}`,
		`{` + history + `}`,
		`{` + history + `,` + tools + `,"instructions":` + bridge + `,"instructions":"second","input":[]}`,
		`{"tools":[{"type":"function","description":"image_generation"}],"input":[{"type":"additional_tools","tools":[{"type":"function"}]}]}`,
	} {
		raw = strings.Replace(raw, "<hi>", strings.Repeat("<hi>", 512), 1)
		want := legacyStripResponsesImageGenerationCapabilities([]byte(raw))
		for _, fields := range []*jsonbody.Fields{nil, new(jsonbody.Fields)} {
			body := []byte(raw)
			got := stripResponsesImageGenerationToolWith(fields, body)
			if !bytes.Equal(got, want) || string(body) != raw {
				t.Fatalf("got %q, want %q; input modified: %v", got, want, string(body) != raw)
			}
			if bytes.Equal(want, body) && &got[0] != &body[0] {
				t.Fatal("no-op copied the request")
			}
		}
	}
}

// assertBodySnapshotCarried 要求 fields 已有 body 的快照（不必重扫），且读数与重新扫描相同。
// 已有快照的切片会忽略 Seed；没有快照时，这个故意写错的结论会被采用。
func assertBodySnapshotCarried(t *testing.T, fields *jsonbody.Fields, body []byte) {
	t.Helper()
	if bodySnapshotMissing(fields, body) {
		t.Fatalf("reading the rewritten body scans all of it again: %.200q", body)
	}
	var fresh jsonbody.Fields
	if !fresh.ValidObject(body) {
		t.Fatalf("carried a snapshot for an invalid body: %.200q", body)
	}
	for _, name := range []string{"input", "Input", "tools", "tool_choice", "instructions", "model", "stream", "absent"} {
		if got, want := fields.Get(body, name), fresh.Get(body, name); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: carried %#v, scanned %#v", name, got, want)
		}
	}
}

func bodySnapshotMissing(fields *jsonbody.Fields, body []byte) bool {
	fields.Seed(body, false)
	return !fields.Valid(body)
}

func TestImageStripKeepsSnapshot(t *testing.T) {
	const tools = `"tools":[{"type":"image_generation"},{"type":"function","name":"f"}]`
	const carrier = `{"type":"additional_tools","tools":[{"type":"image_generation"},{"type":"function","name":"g"}]}`
	message := `{"type":"message","content":"` + strings.Repeat("x", 4096) + `"}`
	for name, raw := range map[string]string{
		"envelope":           `{"model":"m","input":[` + message + `],` + tools + `,"tool_choice":"image_generation"}`,
		"string input":       `{"input":"` + strings.Repeat("x", 4096) + `",` + tools + `}`,
		"input":              `{"model":"m","input":[` + carrier + `,` + message + `],"stream":true}`,
		"input and envelope": `{` + tools + `,"input":[` + message + `,` + carrier + `],"tool_choice":"image_gen","stream":true}`,
		"small input":        `{"input":[` + carrier + `],` + tools + `,"instructions":"` + strings.Repeat("y", 4096) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			fields := new(jsonbody.Fields)
			body := []byte(raw)
			got := stripResponsesImageGenerationCapabilitiesWith(fields, body)
			if want := legacyStripResponsesImageGenerationCapabilities([]byte(raw)); !bytes.Equal(got, want) || bytes.Equal(got, body) {
				t.Fatalf("got %q, want %q", got, want)
			}
			if bodySnapshotMissing(fields, body) {
				t.Fatal("stripping dropped the original body's snapshot")
			}
			assertBodySnapshotCarried(t, fields, got)
		})
	}
}

func TestImageStripLongHistoryMatchesLegacyRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1166))
	pick := func(options ...string) string { return options[rng.Intn(len(options))] }
	pad := func() string { return pick("", "", "", " ", "\n\t") }
	tool := func() string {
		return pick(`{"type":"image_generation"}`, `{"type":"namespace","name":"image_gen"}`, `{"type":"function","name":"<&>","n":1.50}`,
			`{"type":"image\u005fgeneration"}`, `{"type":"web_search"}`)
	}
	tools := func() string { return "[" + tool() + pad() + "," + tool() + "]" }
	message := func() string { return `{"type":"message", "content":"` + strings.Repeat("x", rng.Intn(1200)) + `"}` }
	input := func() string {
		if rng.Intn(5) == 0 {
			return pick(`""`, `null`, `[]`, `{}`, `"`+strings.Repeat("s", 900)+`"`, `"\u0061dditional_tools image_gen`+strings.Repeat("s", 900)+`"`)
		}
		items := []string{message()}
		for n := rng.Intn(3); n > 0; n-- {
			items = append(items, `{"type":`+pick(`"additional_tools"`, `" additional\u005ftools "`)+`,`+pad()+pick(`"tools"`, `"to\u006fls"`)+`:`+tools()+`}`, message())
		}
		rng.Shuffle(len(items), func(a, b int) { items[a], items[b] = items[b], items[a] })
		return "[" + pad() + strings.Join(items, pad()+","+pad()) + pad() + "]"
	}
	rewrittenInput := 0
	for n := 0; n < 4000; n++ {
		var members []string
		for _, member := range []func() string{
			func() string { return pick(`"tools"`, `"to\u006fls"`) + pad() + ":" + pad() + tools() },
			func() string {
				return `"tool_choice":` + pick(`"auto"`, `" IMAGE_GEN "`, `{"type":"image_generation"}`)
			},
			func() string {
				return `"instructions":` + fmt.Sprintf("%q", pick("x", codexImageGenerationBridgeText, "a <&>\n\n"+codexImageGenerationBridgeText))
			},
			func() string { return `"model":"m"` },
			func() string { return pick(`"stream":true`, `"Input":[1]`, `"tools":[]`, `"input":[2]`) },
		} {
			if rng.Intn(2) == 0 {
				members = append(members, member())
			}
		}
		if rng.Intn(12) != 0 {
			members = append(members, pick(`"input"`, `"input"`, `"in\u0070ut"`)+pad()+":"+pad()+input())
		}
		rng.Shuffle(len(members), func(a, b int) { members[a], members[b] = members[b], members[a] })
		raw := pad() + "{" + pad() + strings.Join(members, pad()+","+pad()) + pad() + "}" + pad()
		assertImageStripEquivalent(t, raw)
		assertImageStripEquivalent(t, raw[:rng.Intn(len(raw))])

		fields := new(jsonbody.Fields)
		body := []byte(raw)
		got := stripResponsesImageGenerationCapabilitiesWith(fields, body)
		if string(body) != raw {
			t.Fatalf("input was modified: %q", raw)
		}
		history := fields.Get(body, "input")
		if len(history.Raw) > len(body)/2 && !sameRequestBodySlice(got, body) {
			assertBodySnapshotCarried(t, fields, got)
			if fields.Get(got, "input").Raw != history.Raw {
				rewrittenInput++
			}
		}
	}
	if rewrittenInput < 200 {
		t.Fatalf("only %d rounds rewrote a long input", rewrittenInput)
	}
}

func TestImageStripDoesNotRetainRemovedCarrier(t *testing.T) {
	body := []byte(`{"input":[{"type":"additional_tools","tools":[{"type":"image_generation","description":"` + strings.Repeat("x", 1<<16) + `"}]}]}`)
	got := stripResponsesImageGenerationCapabilities(body)
	if string(got) != `{"input":[]}` || cap(got) >= len(body)/2 {
		t.Fatalf("expected small empty input, got len=%d cap=%d", len(got), cap(got))
	}
}

func BenchmarkImageStripMemory(b *testing.B) {
	history := `{"type":"message","content":"` + strings.Repeat("x", 2<<20) + `"}`
	bridge := fmt.Sprintf(`"instructions":%q`, codexImageGenerationBridgeText)
	const mixed = `"tools":[{"type":"image_generation"},{"type":"function","name":"keep"}]`
	for _, tc := range []struct{ name, raw string }{
		{"injected", `{"input":[` + history + `],` + bridge + `,` + mixed + `}`},
		{"lite", `{"input":[{"type":"additional_tools",` + mixed + `},` + history + `],` + bridge + `,"tool_choice":"image_generation",` + mixed + `}`},
		{"noChange", `{"input":[` + history + `],"instructions":"image_generation","tools":[` + strings.Repeat(`{"type":"function","parameters":{"type":"object"}},`, 63) + `{"type":"web_search"}]}`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := []byte(tc.raw)
			var fields jsonbody.Fields
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// 剥离后紧接着就有顶层字段读取：没有快照的结果在这里要整份重扫。
				fields.Get(stripResponsesImageGenerationCapabilitiesWith(&fields, body), "tools")
				fields.Release()
			}
		})
	}
}
