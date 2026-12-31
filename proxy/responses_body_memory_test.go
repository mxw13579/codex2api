package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unsafe"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestHTTPBodyMemoryKeepsOnlyReplayInput(t *testing.T) {
	for _, tc := range []struct {
		name, policy, carrier string
		prepare               func(rawBody []byte, owner string) responsesBodyPreparation
	}{
		{"allow", "allow", "", prepareResponsesBodyForOwnerDetailed},
		{"strip envelope", "strip", "", prepareResponsesBodyForOwnerDetailed},
		{"strip carrier", "strip", `,{"type":"additional_tools","tools":[{"type":"image_generation"}]}`, prepareResponsesBodyForOwnerDetailed},
		{"compact allow", "allow", "", prepareCompactResponsesBodyForOwnerDetailed},
		{"compact strip envelope", "strip", "", prepareCompactResponsesBodyForOwnerDetailed},
		{"compact strip carrier", "strip", `,{"type":"additional_tools","tools":[{"type":"image_generation"}]}`, prepareCompactResponsesBodyForOwnerDetailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"` + strings.Repeat("a", 65536) + `"}` + tc.carrier + `],"tools":[{"type":"image_generation"}]}`)
			c := newImageLimitCtx(t, "/v1/responses", "", database.APIKeyLimits{ImageGenerationPolicy: tc.policy})
			fields := installRequestBodyFields(c)
			fields.Get(raw, "model")
			p := tc.prepare(raw, "key:1")
			prepared := p.Body
			p.CacheLookup.Items = []json.RawMessage{json.RawMessage(`{}`)}
			wantInput := gjson.GetBytes(p.Body, "input").Raw
			wantBody := p.Body
			if tc.policy == "strip" {
				wantBody = legacyStripResponsesImageGenerationCapabilities(p.Body)
			}
			body := p.takeHTTPBody(c)
			if p.Body != nil || p.CacheLookup.Items != nil || p.ExpandedInputRaw != wantInput || !bytes.Equal(body, wantBody) {
				t.Fatal("retained stale preparation or changed replay/transport bytes")
			}
			input := gjson.GetBytes(body, "input")
			if (unsafe.StringData(p.ExpandedInputRaw) == &body[input.Index]) != (tc.carrier == "") {
				t.Fatal("unchanged history should borrow the outbound body; edited history must remain independent")
			}
			if tc.policy == "strip" {
				// 只忘掉剥离前的那份，原始请求体和出站正文的快照都还要用。
				if !bodySnapshotMissing(fields, prepared) {
					t.Fatal("the replaced body is still remembered")
				}
				if bodySnapshotMissing(fields, raw) {
					t.Fatal("dropped the raw request's snapshot")
				}
				assertBodySnapshotCarried(t, fields, body)
			}
		})
	}
}

func TestResponsesBodyMemoryPublicResultIsDetached(t *testing.T) {
	for _, prepare := range []func([]byte) ([]byte, string){PrepareResponsesBody, PrepareResponsesWebSocketBody, PrepareCompactResponsesBody} {
		body, input := prepare([]byte(`{"input":"unchanged"}`))
		want := gjson.GetBytes(body, "input").Raw
		clear(body)
		if input != want || input == "" {
			t.Fatal("public replay input aliased a mutable result")
		}
	}
}

// Measure preparation and strip together, not just the isolated JSON edit.
func BenchmarkHTTPBodyMemory(b *testing.B) {
	raw := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":"` + strings.Repeat("a", 2<<20) + `"}],"tools":[{"type":"image_generation"},{"type":"function","name":"read"}]}`)
	c, _ := gin.CreateTestContext(nil)
	c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 1, Limits: database.APIKeyLimits{ImageGenerationPolicy: "strip"}})
	for _, mode := range []string{"Before", "After"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p := prepareResponsesBodyForOwnerDetailed(raw, "key:1")
				var body []byte
				if mode == "Before" {
					p.ExpandedInputRaw = strings.Clone(p.ExpandedInputRaw) // Previously detached by gjson.GetBytes.
					body = legacyStripResponsesImageGenerationCapabilities(p.Body)
				} else {
					body = p.takeHTTPBody(c)
				}
				if len(body) < 1<<20 || len(p.ExpandedInputRaw) < 1<<20 {
					b.Fatal("lost history")
				}
			}
		})
	}
}

func TestResponsesWebSocketTurnPreparationPreservesBodyAndIntent(t *testing.T) {
	for _, raw := range []string{
		`{"model":"gpt-5.5","input":"explain this error","store":false}`,
		`{"model":"gpt-5.5","prompt":"draw a cat","input":"explain this error"}`,
		`{"model":"gpt-5.5","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"draw a cat"}]}]}`,
		`{"model":"gpt-5.5","previous_response_id":"resp_previous","input":[{"type":"function_call_output","call_id":"call_one","output":"ok"}]}`,
		`{"model":"gpt-5.5","input":[{"type":"compaction_trigger"},{"role":"user","content":"continue"}]}`,
		`{"model":"gpt-5.5","input":"hello","tools":[{"type":"namespace","name":"image_gen","tools":[]}]}`,
	} {
		body := []byte(raw)
		public, input := PrepareResponsesWebSocketBody(body)
		turn, intent := prepareResponsesWebSocketTurnBody(body)
		if !bytes.Equal(public, turn) {
			t.Fatalf("native turn changed prepared body for %s", raw)
		}
		if input != gjson.GetBytes(public, "input").Raw {
			t.Fatal("public preparation lost its replay input result")
		}
		if intent != responsesBodyHasNaturalImageGenerationIntent(body) {
			t.Fatalf("image intent changed before transport selection for %s", raw)
		}
	}
}

func TestNormalizeImageIntentTextPreservesWhitespaceAndPunctuation(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"  Draw,\tA\nCAT!!! ", "draw a cat"},
		{"，画一张。猫；", "画一张 猫"},
		{"draw\u00a0\u2003a  cat", "draw a cat"},
		{"draw 'a' `cat`", "draw a cat"},
		{"...", ""},
		{"HELLO ÉCOLE Σ", "hello école σ"},
		{"a\xff,b", "a� b"},
		{"already normalized", "already normalized"},
	} {
		if got := normalizeImageIntentText(tc.input); got != tc.want {
			t.Fatalf("normalize(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestStripResponsesInputImageToolsKeepsUnchangedHistoryOpaque(t *testing.T) {
	for _, carrier := range []string{
		"",
		`,{"type":"additional_tools","tools":[{"type":"function","name":"read"}]}`,
		`,{"type":"other_additional_tools_type","tools":[{"type":"image_generation"}]}`,
	} {
		body := []byte(`{"input":[{"type":"message","content":"` + strings.Repeat("a", 1<<20) + `","large":9007199254740993}` + carrier + `]}`)
		out := stripResponsesImageGenerationCapabilities(body)
		if !sameRequestBodyBuffer(body, out) {
			t.Fatal("unchanged history was rebuilt")
		}
	}

	original := `{"type":"message","large":9007199254740993,"content":"keep\\raw"}`
	body := []byte(`{"input":[` + original + `,{"type":" \u0061dditional_tools ","tools":[{"type":"image_generation"}]},{"type":"additional_tools","tools":[{"type":"function","name":"read"},{"type":"image_generation"}]}]}`)
	out := stripResponsesImageGenerationCapabilities(body)
	var decoded struct {
		Input []json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Input) != 2 || string(decoded.Input[0]) != original {
		t.Fatalf("ordinary history was changed when stripping another item: %s", out)
	}
	if got := gjson.GetBytes(decoded.Input[1], "tools.#").Int(); got != 1 {
		t.Fatalf("remaining carrier has %d tools, want 1", got)
	}
}
