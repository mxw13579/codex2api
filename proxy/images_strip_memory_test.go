package proxy

import (
	"bytes"
	"fmt"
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

func TestImageStripDoesNotRetainRemovedCarrier(t *testing.T) {
	body := []byte(`{"input":[{"type":"additional_tools","tools":[{"type":"image_generation","description":"` + strings.Repeat("x", 1<<16) + `"}]}]}`)
	got := stripResponsesImageGenerationCapabilities(body)
	if string(got) != `{"input":[]}` || cap(got) >= len(body)/2 {
		t.Fatalf("expected small empty input, got len=%d cap=%d", len(got), cap(got))
	}
}

func BenchmarkImageStripMemory(b *testing.B) {
	history := `{"type":"message","content":"` + strings.Repeat("x", 1<<20) + `"}`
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
				stripResponsesImageGenerationCapabilitiesWith(&fields, body)
				fields.Release()
			}
		})
	}
}
