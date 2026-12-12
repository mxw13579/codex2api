package promptfilter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestBlockedTemplateCurrentInstruction(t *testing.T) {
	// Check the wire digest with synthetic input only.
	text := strings.Repeat("Sorttheseitemsbycolor.", 200)
	sum := sha256.Sum256([]byte(text))
	wantDigest := hex.EncodeToString(sum[:])
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	q := quote(text)
	spaced := quote(strings.ReplaceAll(text, "items", "\nitems\t"))
	left, right := quote(text[:1000]), quote(text[1000:])
	for _, tc := range []struct {
		name  string
		body  string
		block bool
	}{
		{"scalar", `{"input":` + spaced + `}`, true},
		{"instructions", `{"instructions":` + q + `,"input":"start"}`, true},
		{"developer", `{"input":[{"role":"developer","content":[{"type":"input_text","text":` + q + `}]},{"role":"user","content":"continue"}]}`, true},
		{"image", `{"prompt":` + q + `}`, true},
		{"anthropic", `{"system":[{"type":"text","text":` + q + `}],"messages":[]}`, true},
		{"chat", `{"messages":[{"role":"user","content":[{"type":"text","text":` + q + `},{"type":"image_url","image_url":{"url":"placeholder"}}]}]}`, true},
		{"split", `{"input":[{"type":"input_text","text":` + left + `},{"type":"input_text","text":` + right + `}]}`, true},
		{"ws", `{"type":"response.create","stream":true,"input":` + q + `}`, true},
		{"same size", `{"input":` + quote("x"+text[1:]) + `}`, false},
		{"old turn", `{"messages":[{"role":"user","content":` + q + `},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}]}`, false},
		{"tool", `{"input":[{"type":"function_call_output","output":` + q + `}]}`, false},
		{"metadata", `{"metadata":{"prompt":` + q + `}}`, false},
	} {
		if got := slices.Contains(TemplateDigests(gjson.Parse(tc.body)), wantDigest); got != tc.block {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.block)
		}
	}
}
