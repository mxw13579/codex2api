package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// legacyStripResponseItemID is the implementation before the gjson fast path,
// copied verbatim. stripResponseItemID must return exactly what it returns.
func legacyStripResponseItemID(raw json.RawMessage) (json.RawMessage, bool) {
	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil || item == nil {
		return raw, true
	}
	if _, exists := item["id"]; !exists {
		return raw, true
	}
	delete(item, "id")
	stripped, err := json.Marshal(item)
	if err != nil {
		return nil, false
	}
	return stripped, true
}

var stripResponseItemIDCases = []string{
	// No top-level id.
	`{"type":"message","role":"user","content":"hi"}`,
	`{}`,
	` { } `,
	// Plain, repeated and null ids.
	`{"type":"function_call","id":"fc_1","call_id":"call_1","arguments":"{}"}`,
	`{"id":"fc_1"}`,
	`{"id":1,"id":2}`,
	`{"id":null}`,
	`{"type":"message","id":null,"id":"msg_2"}`,
	`{"id":{"nested":true},"type":"x"}`,
	`{"id":[1,2,3]}`,
	`{"id":""}`,
	// Escaped spellings of the key.
	`{"\u0069d":"fc_1","type":"function_call"}`,
	`{"i\u0064":"fc_1"}`,
	`{"\u0069\u0064":"fc_1"}`,
	`{"\u0049D":"fc_1"}`,
	`{"\u0069d ":"fc_1"}`,
	`{"\ud800id":"fc_1"}`,
	// Similar but different keys.
	`{"ID":"fc_1"}`,
	`{"Id":"fc_1"}`,
	`{"id ":"fc_1"}`,
	`{" id":"fc_1"}`,
	`{"idx":"fc_1"}`,
	`{"i\"d":"fc_1"}`,
	`{"i\\d":"fc_1"}`,
	`{"call_id":"call_1","item_id":"x"}`,
	// "id" only inside string contents.
	`{"type":"message","content":"\"id\":\"msg_1\""}`,
	`{"x":"{\"id\":1}","type":"t"}`,
	`{"x":"{\"id\":1}","id":2}`,
	`{"x":"\\","id":3}`,
	`{"x":"\\\"","id":3}`,
	// Only nested ids.
	`{"type":"message","content":[{"type":"output_text","id":"part_1"}]}`,
	`{"a":{"id":1}}`,
	`{"a":[{"id":1}],"b":{"c":{"id":2}}}`,
	// Non-object JSON.
	`[{"id":1}]`,
	`["id"]`,
	`[]`,
	`"id"`,
	`"{\"id\":1}"`,
	`1`,
	`-1.5e3`,
	`true`,
	`false`,
	`null`,
	// Empty and invalid input.
	``,
	`   `,
	`{"id":`,
	`{"id"}`,
	`{id:1}`,
	`{"id":1`,
	`{"id":1}}`,
	`{"id":1} {"id":2}`,
	`{"id":1,}`,
	`{"a":1 "id":2}`,
	`{"id":01}`,
	`{"id":"unterminated}`,
	`{"id":"bad escape \x"}`,
	"{\"id\":\"ctrl \x01\"}",
	"{\"id\":\"\xff\"}",
	"{\"\xff\":1,\"id\":2}",
	// Values that need re-encoding when the id is removed.
	`{"id":"x","text":"<>&` + "\u2028\u2029" + `","n":1.0,"big":12345678901234567890}`,
	`{"id":"x","text":"\u003c\/script\u003e","esc":"\ud83d\ude00 \ud800"}`,
	`{"id":"x","text":"\u2028\u2029\u0026 \u0001"}`,
	`{"type":"reasoning","id":"rs_1","encrypted_content":"gAAAAB","summary":[]}`,
	`{"type":"custom_tool_call","id":"ctc_1","call_id":"c","name":"apply_patch","input":"*** Begin Patch\n"}`,
}

func assertStripResponseItemIDMatchesLegacy(t *testing.T, raw []byte) {
	t.Helper()
	wantRaw, wantOK := legacyStripResponseItemID(json.RawMessage(raw))
	gotRaw, gotOK := stripResponseItemID(json.RawMessage(raw))
	if gotOK != wantOK || !bytes.Equal(gotRaw, wantRaw) || (gotRaw == nil) != (wantRaw == nil) {
		t.Fatalf("stripResponseItemID(%q) = (%q, %v), legacy = (%q, %v)", raw, gotRaw, gotOK, wantRaw, wantOK)
	}
	// An unchanged item must stay the caller's own slice, as before.
	if wantOK && len(raw) > 0 && len(wantRaw) == len(raw) && &wantRaw[0] == &raw[0] && &gotRaw[0] != &raw[0] {
		t.Fatalf("stripResponseItemID(%q) copied an unchanged item", raw)
	}
}

func TestStripResponseItemIDMatchesLegacy(t *testing.T) {
	for _, raw := range stripResponseItemIDCases {
		assertStripResponseItemIDMatchesLegacy(t, []byte(raw))
	}
	// A long value ahead of the key must not hide it.
	long := `{"content":"` + strings.Repeat(`a\"{\"id\":0}\\`, 4096) + `","id":"late"}`
	assertStripResponseItemIDMatchesLegacy(t, []byte(long))
	if got, _ := stripResponseItemID(json.RawMessage(long)); bytes.Contains(got, []byte(`"late"`)) {
		t.Fatal("late top-level id was not stripped")
	}
}

func TestStripResponseItemIDFastPathDoesNotAllocate(t *testing.T) {
	raw := json.RawMessage(`{"type":"function_call_output","call_id":"call_1","output":"` + strings.Repeat("x", 1<<16) + `"}`)
	allocs := testing.AllocsPerRun(100, func() {
		if got, ok := stripResponseItemID(raw); !ok || &got[0] != &raw[0] {
			t.Fatal("item without id changed")
		}
	})
	if allocs != 0 {
		t.Fatalf("item without id allocated %.1f times per call, want 0", allocs)
	}
}

func FuzzStripResponseItemID(f *testing.F) {
	for _, raw := range stripResponseItemIDCases {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		assertStripResponseItemIDMatchesLegacy(t, raw)
	})
}
