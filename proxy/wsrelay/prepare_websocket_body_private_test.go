package wsrelay

import (
	"bytes"
	"strings"
	"testing"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// prepareWebsocketBodyWith must never hand back the caller's slice: the frame
// body is retained by reference by the ban capture (see
// proxy.RecordCodexWebsocketOutboundCapture), and the caller's request body
// is shared with retries and the gin context.
func TestPrepareWebsocketBodyNeverReturnsCallerSlice(t *testing.T) {
	// Already in final shape: no step changes a byte.
	unchanged := `{"type":"response.create","model":"gpt-5.5","instructions":"x","input":[{"type":"message","role":"user","content":"hi"}],"prompt_cache_key":"pck","stream":true}`
	cases := []struct {
		name, body, session string
		rewritten           bool
	}{
		{"no rewrite, no session", unchanged, "", false},
		{"no rewrite, stateless session", unchanged, "stateless-abc123", false},
		{"no rewrite, session equals cache key", unchanged, "pck", false},
		{"rewrite: missing envelope", `{"model":"gpt-5.5","input":[]}`, "session-1", true},
		{"rewrite: delete only", strings.Replace(unchanged, `"stream":true`, `"stream":true,"stream_id":"lane"`, 1), "", true},
		// The result has exactly the input's length but lives elsewhere.
		{"rewrite: same length", unchanged, "abc", true},
	}
	for _, tc := range cases {
		for _, withFields := range []bool{false, true} {
			name := tc.name
			if withFields {
				name += " (fields)"
			}
			t.Run(name, func(t *testing.T) {
				input := []byte(tc.body)
				original := bytes.Clone(input)
				var fields *jsonbody.Fields
				if withFields {
					// As in production: the caller's snapshot of the input exists.
					fields = &jsonbody.Fields{}
					fields.Get(input, "model")
				}
				got := (&Executor{}).prepareWebsocketBodyWith(fields, input, tc.session)

				if len(got) == 0 || &got[0] == &input[0] {
					t.Fatal("returned the caller's slice")
				}
				// (b) the input is never written.
				if !bytes.Equal(input, original) {
					t.Fatalf("input modified: %s", input)
				}
				if tc.rewritten {
					if bytes.Equal(got, input) {
						t.Fatalf("expected a rewrite, got the input unchanged: %s", got)
					}
					if tc.name == "rewrite: same length" && len(got) != len(input) {
						t.Fatalf("same-length case produced %d bytes, input %d", len(got), len(input))
					}
				} else if !bytes.Equal(got, input) {
					// (a) nothing to rewrite: a private copy with equal content.
					t.Fatalf("content changed without a rewrite: %s", got)
				}

				// (c) later steps rewrite the result (sjson/jsonbody) and could
				// even write it in place; neither may reach the input.
				later := jsonbody.SetStringWith(fields, got, "prompt_cache_key", "scoped-by-account")
				later = jsonbody.SetStringWith(fields, later, "client_metadata.x-codex-turn-state", "state")
				if gjson.GetBytes(later, "prompt_cache_key").String() != "scoped-by-account" {
					t.Fatalf("later rewrite lost: %s", later)
				}
				for i := range got {
					got[i] = 'X'
				}
				if !bytes.Equal(input, original) {
					t.Fatalf("writing the result changed the input: %s", input)
				}
				if fields != nil {
					for _, path := range []string{"model", "prompt_cache_key", "type", "stream", "stream_id"} {
						if want, have := gjson.GetBytes(input, path), fields.Get(input, path); want.Raw != have.Raw || want.Index != have.Index {
							t.Fatalf("snapshot of the input changed for %s: %q want %q", path, have.Raw, want.Raw)
						}
					}
				}
			})
		}
	}
}

// Two preparations of the same request body (parent/child lanes, retries) are
// independent of each other and of the input.
func TestPrepareWebsocketBodyResultsAreIndependent(t *testing.T) {
	input := []byte(`{"type":"response.create","model":"gpt-5.5","instructions":"x","input":[],"prompt_cache_key":"pck","stream":true}`)
	original := bytes.Clone(input)
	exec := &Executor{}
	first := exec.prepareWebsocketBody(input, "")
	second := exec.prepareWebsocketBody(input, "")
	if &first[0] == &second[0] {
		t.Fatal("two preparations share one slice")
	}
	copy(first, bytes.Repeat([]byte("Y"), len(first)))
	if !bytes.Equal(second, original) || !bytes.Equal(input, original) {
		t.Fatal("writing one prepared body changed another or the input")
	}
}

func TestPrepareWebsocketBodyEmpty(t *testing.T) {
	for _, body := range [][]byte{nil, {}, make([]byte, 0, 8)} {
		if got := (&Executor{}).prepareWebsocketBody(body, "s"); got != nil {
			t.Fatalf("empty input returned %q", got)
		}
	}
	if sameWebsocketBodySlice(nil, nil) || sameWebsocketBodySlice([]byte{}, []byte{}) {
		t.Fatal("empty slices must not count as the same body")
	}
	buf := []byte(`{"a":1}`)
	if !sameWebsocketBodySlice(buf, buf) || sameWebsocketBodySlice(buf, buf[:len(buf)-1]) || sameWebsocketBodySlice(buf, bytes.Clone(buf)) {
		t.Fatal("slice identity check is wrong")
	}
}
