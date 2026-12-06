package bancapture

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// roundTrip splits body into fragments and a skeleton, encodes the skeleton,
// and rebuilds the body from it; it returns the rebuilt bytes and the
// fragment table.
func roundTrip(t *testing.T, body []byte) ([]byte, [][]byte, bool) {
	t.Helper()
	spans, fallback := splitBody(body, nil)
	if !spansCover(spans, len(body)) {
		t.Fatalf("spans do not cover the body")
	}
	var table [][]byte
	index := map[string]int{}
	pieces := make([]skeletonPiece, 0, len(spans))
	for _, sp := range spans {
		ref := -1
		if sp.frag {
			key := string(body[sp.start:sp.end])
			i, ok := index[key]
			if !ok {
				i = len(table)
				index[key] = i
				table = append(table, body[sp.start:sp.end])
			}
			ref = i
		}
		pieces = append(pieces, skeletonPiece{start: sp.start, end: sp.end, ref: ref})
	}
	ops := encodeSkeleton(nil, body, pieces)
	var out []byte
	if err := walkSkeleton(ops, len(table), func(l []byte) { out = append(out, l...) }, func(i int) { out = append(out, table[i]...) }); err != nil {
		t.Fatalf("walkSkeleton: %v", err)
	}
	return out, table, fallback
}

func fragmentsOf(body []byte) []string {
	spans, _ := splitBody(body, nil)
	var out []string
	for _, sp := range spans {
		if sp.frag {
			out = append(out, string(body[sp.start:sp.end]))
		}
	}
	return out
}

func TestSplitResponsesBodyRoundTrip(t *testing.T) {
	long := strings.Repeat("x", minFragmentValueBytes)
	body := []byte(`{"model":"gpt-5-codex","instructions":"` + long + `","input":[{"type":"message","content":"hi"}, {"type":"reasoning","encrypted_content":"[omitted-encrypted bytes=1 fp=0000000000000000]"},` +
		"\n" + `  {"type":"function_call","arguments":"{\"a\":[1,2,{\"b\":\"]\"}]}"}],"stream":true,"tools":[]}`)
	got, table, fallback := roundTrip(t, body)
	if !bytes.Equal(got, body) || fallback {
		t.Fatalf("round trip differs (fallback=%v)", fallback)
	}
	frags := fragmentsOf(body)
	if len(frags) != 4 || frags[0] != `"`+long+`"` || frags[1] != `{"type":"message","content":"hi"}` ||
		!strings.HasPrefix(frags[3], `{"type":"function_call"`) || len(table) != 4 {
		t.Fatalf("fragments = %q", frags)
	}
}

func TestSplitWebsocketResponseCreateRoundTrip(t *testing.T) {
	body := []byte(`{"type":"response.create","model":"gpt-5-codex","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"one"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"two"}]}],"previous_response_id":null,"client_metadata":{"x":"y"}}`)
	got, _, fallback := roundTrip(t, body)
	if !bytes.Equal(got, body) || fallback {
		t.Fatalf("round trip differs")
	}
	if frags := fragmentsOf(body); len(frags) != 2 {
		t.Fatalf("want the two input items as fragments, got %q", frags)
	}
}

func TestSplitChatMessagesRoundTrip(t *testing.T) {
	body := []byte(`{ "model" : "gpt-4o" , "messages" : [ {"role":"system","content":"s"} , {"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,[omitted-image bytes=9 fp=0000000000000000]"}}]} ] }` + "\n")
	got, _, fallback := roundTrip(t, body)
	if !bytes.Equal(got, body) || fallback {
		t.Fatalf("round trip differs")
	}
	if frags := fragmentsOf(body); len(frags) != 2 || frags[0] != `{"role":"system","content":"s"}` {
		t.Fatalf("fragments = %q", frags)
	}
}

func TestSplitNonJSONAndEmptyBodies(t *testing.T) {
	for _, body := range [][]byte{
		[]byte("plain text body"),
		[]byte(`[{"a":1},{"b":2}]`),
		[]byte(`"just a string"`),
		{0xff, 0x00, '{', '"'},
	} {
		got, table, fallback := roundTrip(t, body)
		if !bytes.Equal(got, body) || len(table) != 1 || fallback {
			t.Fatalf("%q: round trip %v, %d fragments, fallback=%v", body, bytes.Equal(got, body), len(table), fallback)
		}
	}
	got, table, _ := roundTrip(t, nil)
	if len(got) != 0 || len(table) != 0 {
		t.Fatalf("empty body produced %d bytes / %d fragments", len(got), len(table))
	}
	// Malformed object: whole body is one fragment and flagged.
	bad := []byte(`{"input":[{"a":1} {"b":2}]}`)
	got, table, fallback := roundTrip(t, bad)
	if !bytes.Equal(got, bad) || len(table) != 1 || !fallback {
		t.Fatalf("malformed body: fallback=%v fragments=%d", fallback, len(table))
	}
}

func TestSplitTruncatedBodyKeepsCompleteItems(t *testing.T) {
	full := []byte(`{"model":"m","input":[{"type":"message","content":"first"},{"type":"message","content":"second"},{"type":"message","content":"third and last"}],"stream":true}`)
	for cut := 1; cut < len(full); cut++ {
		body := full[:cut]
		got, _, fallback := roundTrip(t, body)
		if !bytes.Equal(got, body) || fallback {
			t.Fatalf("cut %d: round trip differs (fallback=%v)", cut, fallback)
		}
	}
	cut := bytes.Index(full, []byte(`{"type":"message","content":"third`)) + 10
	frags := fragmentsOf(full[:cut])
	if len(frags) != 2 || frags[1] != `{"type":"message","content":"second"}` {
		t.Fatalf("truncated body fragments = %q", frags)
	}
}

func TestSplitRandomBodiesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	for iter := 0; iter < 300; iter++ {
		body := randomRequestBody(rng, iter)
		slim, _ := newSlimmer().slimBody(body, nil)
		for _, b := range [][]byte{body, slim, slim[:rng.IntN(len(slim)+1)]} {
			got, _, fallback := roundTrip(t, b)
			if !bytes.Equal(got, b) {
				t.Fatalf("iteration %d: round trip differs", iter)
			}
			if fallback && json.Valid(b) {
				t.Fatalf("iteration %d: valid JSON fell back to a whole-body fragment", iter)
			}
		}
	}
	// Random bytes (mostly structural characters) never break the round trip.
	alphabet := []byte(`{}[]",:\ ab01`)
	for iter := 0; iter < 2000; iter++ {
		b := make([]byte, rng.IntN(80))
		for i := range b {
			b[i] = alphabet[rng.IntN(len(alphabet))]
		}
		if rng.IntN(2) == 0 && len(b) > 0 {
			b[0] = '{'
		}
		if got, _, _ := roundTrip(t, b); !bytes.Equal(got, b) {
			t.Fatalf("random bytes %q: round trip differs", b)
		}
	}
}

func TestSkeletonSharesReferenceRunsAcrossSides(t *testing.T) {
	items := make([]string, 200)
	for i := range items {
		items[i] = `{"type":"message","content":"item ` + strings.Repeat("z", i%7) + string(rune('a'+i%26)) + `"}`
	}
	in := []byte(`{"model":"m","input":[` + strings.Join(items, ",") + `],"stream":true}`)
	out := []byte(`{"type":"response.create","model":"m","input":[` + strings.Join(items, ",") + `],"store":false}`)
	b := newRecordBuilder()
	rec := PacketRecord{Inbound: PacketSide{RawBody: in, BodyBytes: len(in)}, Outbound: PacketSide{RawBody: out, BodyBytes: len(out)}}
	if _, _, err := b.build(&rec, nil); err != nil {
		t.Fatal(err)
	}
	distinct := map[string]bool{}
	for _, it := range items {
		distinct[it] = true
	}
	if len(b.table) != len(distinct) {
		t.Fatalf("fragment table has %d entries, want %d distinct items stored once for both sides", len(b.table), len(distinct))
	}
	// Both skeletons stay small: the 200 references collapse into runs.
	for k := range b.skel {
		if len(b.skel[k]) > 600 {
			t.Fatalf("side %d skeleton is %d bytes; the reference list was not compressed", k, len(b.skel[k]))
		}
	}
}
