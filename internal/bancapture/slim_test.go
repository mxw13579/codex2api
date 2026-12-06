package bancapture

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

func synthBase64(n int, seed uint64) string {
	rng := rand.New(rand.NewPCG(seed, seed+1))
	raw := make([]byte, n)
	for i := range raw {
		raw[i] = byte(rng.Uint32())
	}
	return base64.StdEncoding.EncodeToString(raw)[:n]
}

func synthBase64URL(n int, seed uint64) string {
	rng := rand.New(rand.NewPCG(seed, seed+7))
	raw := make([]byte, n)
	for i := range raw {
		raw[i] = byte(rng.Uint32())
	}
	return base64.RawURLEncoding.EncodeToString(raw)[:n]
}

func slimForTest(t *testing.T, body string) (string, slimStats) {
	t.Helper()
	out, st := newSlimmer().slimBody([]byte(body), nil)
	return string(out), st
}

func placeholderFor(kind, content string) string {
	stripped := strings.ReplaceAll(content, `\`, "")
	sum := sha256.Sum256([]byte(stripped))
	return fmt.Sprintf("[omitted-%s bytes=%d fp=%s]", kind, len(content), hex.EncodeToString(sum[:8]))
}

var placeholderPattern = regexp.MustCompile(`\[omitted-(image|encrypted) bytes=[0-9]+ fp=[0-9a-f]{16}\]`)

func TestSlimReplacesImagePayloadInPlainString(t *testing.T) {
	img := synthBase64(4096, 1)
	body := `{"input":[{"type":"message","content":[{"type":"input_image","image_url":"data:image/png;base64,` + img + `"}]}]}`
	got, st := slimForTest(t, body)
	want := strings.Replace(body, img, placeholderFor("image", img), 1)
	if got != want {
		t.Fatalf("slim body = %q\nwant %q", got, want)
	}
	if st.Images != 1 || st.ImageBytes != int64(len(img)) || st.Encrypted != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("slim output is not valid JSON")
	}
}

func TestSlimReplacesImageInNestedEscapedStrings(t *testing.T) {
	img := synthBase64(3000, 2)
	// Level 1: tool output is a JSON string that itself contains JSON.
	inner := `{"type":"image","source":"data:image/jpeg;base64,` + img + `"}`
	level1, _ := json.Marshal(inner)
	// Level 2: that string wrapped once more.
	level2, _ := json.Marshal(`{"output":` + string(level1) + `}`)
	body := `{"input":[{"type":"function_call_output","call_id":"c1","output":` + string(level2) + `}]}`
	if !json.Valid([]byte(body)) {
		t.Fatalf("test body invalid")
	}
	got, st := slimForTest(t, body)
	if st.Images != 1 || st.ImageBytes != int64(len(img)) {
		t.Fatalf("stats = %+v", st)
	}
	if strings.Contains(got, img[:64]) || !placeholderPattern.MatchString(got) {
		t.Fatalf("payload not replaced: %q", got[:200])
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("slim output is not valid JSON")
	}
	// Decoding both levels still yields valid JSON with the placeholder.
	var s1 string
	var outer map[string]any
	if err := json.Unmarshal([]byte(got), &outer); err != nil {
		t.Fatal(err)
	}
	s1 = outer["input"].([]any)[0].(map[string]any)["output"].(string)
	var mid map[string]any
	if err := json.Unmarshal([]byte(s1), &mid); err != nil {
		t.Fatalf("level-1 string no longer JSON: %v", err)
	}
	var in map[string]any
	if err := json.Unmarshal([]byte(mid["output"].(string)), &in); err != nil {
		t.Fatalf("level-2 string no longer JSON: %v", err)
	}
	if !strings.HasPrefix(in["source"].(string), "data:image/jpeg;base64,[omitted-image bytes=") {
		t.Fatalf("innermost value = %q", in["source"])
	}
}

func TestSlimHandlesEscapedSlashes(t *testing.T) {
	img := synthBase64(2400, 3)
	if !strings.Contains(img, "/") {
		t.Fatalf("synthetic payload needs a slash")
	}
	escaped := strings.ReplaceAll(img, "/", `\/`)
	body := `{"image_url":"data:image\/webp;base64,` + escaped + `","next":1}`
	got, st := slimForTest(t, body)
	if st.Images != 1 || st.ImageBytes != int64(len(escaped)) {
		t.Fatalf("stats = %+v, want one image of %d bytes", st, len(escaped))
	}
	want := `{"image_url":"data:image\/webp;base64,` + placeholderFor("image", escaped) + `","next":1}`
	if got != want {
		t.Fatalf("slim body = %q\nwant %q", got, want)
	}
	// The fingerprint ignores escaping: same payload unescaped gets the same fp.
	plain, _ := slimForTest(t, `{"image_url":"data:image/webp;base64,`+img+`"}`)
	fp := regexp.MustCompile(`fp=([0-9a-f]{16})`)
	if fp.FindStringSubmatch(plain)[1] != fp.FindStringSubmatch(got)[1] {
		t.Fatalf("escaped and plain payloads got different fingerprints")
	}
}

func TestSlimKeepsSmallImagesAndUnrelatedData(t *testing.T) {
	small := synthBase64(minOmitImagePayloadBytes-1, 4)
	body := `{"a":"data:image/png;base64,` + small + `","b":"data:application/pdf;base64,` + synthBase64(5000, 5) +
		`","c":"data:audio/wav;base64,` + synthBase64(5000, 6) + `"}`
	got, st := slimForTest(t, body)
	if got != body || st != (slimStats{}) {
		t.Fatalf("small image or non-image payload changed: stats %+v", st)
	}
	exact := synthBase64(minOmitImagePayloadBytes, 7)
	_, st = slimForTest(t, `"data:image/gif;base64,`+exact+`"`)
	if st.Images != 1 {
		t.Fatalf("payload of exactly %d bytes must be replaced", minOmitImagePayloadBytes)
	}
}

func TestSlimReplacesEncryptedContentPlainAndEscaped(t *testing.T) {
	enc := synthBase64(1200, 8)
	encURL := synthBase64URL(600, 9)
	reasoning := `{"type":"reasoning","summary":[],"encrypted_content":"` + enc + `"}`
	nested, _ := json.Marshal(`{"encrypted_content": "` + encURL + `", "id":"rs_1"}`)
	body := `{"input":[` + reasoning + `,{"type":"function_call_output","output":` + string(nested) + `}]}`
	got, st := slimForTest(t, body)
	if st.Encrypted != 2 || st.EncryptedBytes != int64(len(enc)+len(encURL)) {
		t.Fatalf("stats = %+v", st)
	}
	want := strings.Replace(body, enc, placeholderFor("encrypted", enc), 1)
	want = strings.Replace(want, encURL, placeholderFor("encrypted", encURL), 1)
	if got != want {
		t.Fatalf("slim body = %q\nwant %q", got, want)
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("slim output is not valid JSON")
	}
}

func TestSlimKeepsInvalidOrShortEncryptedValues(t *testing.T) {
	cases := []string{
		`{"encrypted_content":"` + synthBase64(minOmitEncryptedBytes-1, 10) + `"}`,                   // too short
		`{"encrypted_content":"` + synthBase64(600, 11) + ` with spaces"}`,                           // foreign characters
		`{"encrypted_content":"` + synthBase64(600, 12) + `\"quoted\"tail"}`,                         // escaped quote inside
		`{"encrypted_content":null,"x":"` + synthBase64(600, 13) + `"}`,                              // not a string
		`{"encrypted_contents":"` + synthBase64(600, 14) + `"}`,                                      // other key
		`{"text":"encrypted_content","y":"` + synthBase64(600, 15) + `"}`,                            // not a key
		`{"input":[{"encrypted_content":"` + synthBase64(600, 16),                                    // truncated: no closing quote
		`{"o":"{\"encrypted_content\":\"` + synthBase64(600, 17) + `\\\\\"}"}`,                       // closing quote at the wrong depth
		`{"o":"{\"encrypted_content\":\"` + synthBase64(600, 18) + `"}"}`,                            // unicode-escaped quote
		`{"x":"encrypted_content` + synthBase64(600, 19) + `"}`,                                      // no quote before the key
		`{"encrypted_content":"` + strings.Repeat("A", 300) + "\n" + strings.Repeat("B", 300) + `"}`, // raw newline
	}
	for i, body := range cases {
		got, st := slimForTest(t, body)
		if got != body || st.Encrypted != 0 {
			t.Fatalf("case %d changed (stats %+v):\n%q\n->\n%q", i, st, body, got)
		}
	}
}

func TestSlimSameContentSamePlaceholderAndIdempotent(t *testing.T) {
	img := synthBase64(5000, 20)
	enc := synthBase64(900, 21)
	body := `{"input":[{"image_url":"data:image/png;base64,` + img + `"},{"encrypted_content":"` + enc +
		`"},{"image_url":"data:image/png;base64,` + img + `"},{"encrypted_content":"` + enc + `"}]}`
	s := newSlimmer()
	first, st := s.slimBody([]byte(body), nil)
	if st.Images != 2 || st.Encrypted != 2 {
		t.Fatalf("stats = %+v", st)
	}
	matches := placeholderPattern.FindAllString(string(first), -1)
	if len(matches) != 4 || matches[0] != matches[2] || matches[1] != matches[3] {
		t.Fatalf("placeholders = %q", matches)
	}
	// A fresh slimmer (no cache) produces the same bytes.
	again, _ := newSlimmer().slimBody([]byte(body), nil)
	if !bytes.Equal(first, again) {
		t.Fatalf("slimming is not deterministic")
	}
	twice, st2 := newSlimmer().slimBody(first, nil)
	if !bytes.Equal(twice, first) || st2 != (slimStats{}) {
		t.Fatalf("slimming a slimmed body changed it (stats %+v)", st2)
	}
}

func TestSlimOutputStaysValidJSONOnRandomBodies(t *testing.T) {
	rng := rand.New(rand.NewPCG(99, 100))
	for iter := 0; iter < 200; iter++ {
		body := randomRequestBody(rng, iter)
		if !json.Valid(body) {
			t.Fatalf("iteration %d: generator produced invalid JSON", iter)
		}
		out, _ := newSlimmer().slimBody(body, nil)
		if !json.Valid(out) {
			t.Fatalf("iteration %d: slim output is not valid JSON", iter)
		}
		// Outside the replaced values the bytes are unchanged: removing every
		// placeholder and every replaced payload leaves identical text.
		if placeholderPattern.ReplaceAllString(string(out), "") != stripOmitted(t, body) {
			t.Fatalf("iteration %d: bytes outside replaced values changed", iter)
		}
	}
}

// stripOmitted removes the spans slimBody would replace, for comparison.
func stripOmitted(t *testing.T, body []byte) string {
	t.Helper()
	spans := scanEncryptedValues(body, scanImagePayloads(body, nil))
	sortSpans(spans)
	var b strings.Builder
	cur := 0
	for _, sp := range spans {
		b.Write(body[cur:sp.start])
		cur = sp.end
	}
	b.Write(body[cur:])
	return b.String()
}

func sortSpans(spans []omitSpan) {
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && spans[j].start < spans[j-1].start; j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}
}

// randomRequestBody builds a valid Responses-style body mixing text, images
// (plain and nested in escaped tool output), ciphertext and odd whitespace.
func randomRequestBody(rng *rand.Rand, seed int) []byte {
	words := []string{"alpha", "bravo", `quote"d`, `back\slash`, "tab\t", "unié", "data:image/png;base64,", "encrypted_content"}
	text := func(n int) string {
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(words[rng.IntN(len(words))])
			b.WriteByte(' ')
		}
		return b.String()
	}
	var items []any
	n := 1 + rng.IntN(12)
	for i := 0; i < n; i++ {
		switch rng.IntN(5) {
		case 0:
			items = append(items, map[string]any{"type": "message", "role": "user", "content": []any{
				map[string]any{"type": "input_text", "text": text(50 + rng.IntN(400))}}})
		case 1:
			items = append(items, map[string]any{"type": "message", "content": []any{
				map[string]any{"type": "input_image", "image_url": "data:image/png;base64," + synthBase64(500+rng.IntN(4000), uint64(seed*100+i))}}})
		case 2:
			items = append(items, map[string]any{"type": "reasoning", "summary": []any{}, "encrypted_content": synthBase64(100+rng.IntN(2000), uint64(seed*100+i))})
		case 3:
			inner, _ := json.Marshal(map[string]any{"img": "data:image/jpeg;base64," + synthBase64(1500+rng.IntN(2000), uint64(seed*100+i)),
				"encrypted_content": synthBase64(300+rng.IntN(600), uint64(seed*100+i+50)), "note": text(80)})
			items = append(items, map[string]any{"type": "function_call_output", "call_id": fmt.Sprintf("call_%d", i), "output": string(inner)})
		default:
			items = append(items, map[string]any{"type": "function_call", "name": "shell", "arguments": text(120)})
		}
	}
	body := map[string]any{"model": "gpt-5-codex", "instructions": text(rng.IntN(3000)), "input": items, "stream": true}
	out, _ := json.Marshal(body)
	if rng.IntN(3) == 0 {
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, out, "", "  ")
		out = pretty.Bytes()
	}
	return out
}
