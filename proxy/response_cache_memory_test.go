package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/codex2api/cache"
)

func TestResponseCacheMemoryTransferAndIsolation(t *testing.T) {
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)
	const owner = "fixture"
	input := codexHTTPCacheInput(1 << 20)
	items, ok := replayablePreparedInputItems(input)
	if !ok || len(items) != 1 {
		t.Fatal("invalid prepared fixture")
	}
	body := items[0]
	setResponseCacheAs(owner, "owned", items, responseCacheAdmitPreparedInputWrite, true)
	items[0] = nil // Ownership applies only to bodies, not the sequence.
	got := getResponseCacheForReplay(owner, "owned").Items
	if len(got) != 1 || len(got[0]) == 0 || &got[0][0] != &body[0] {
		t.Fatal("compact prepared body was not transferred")
	}

	// A tight capacity is not evidence of ownership. This caller still
	// owns and can overwrite the entire large buffer after admission.
	const msg = `{"type":"message","content":"small"}`
	buffer := make([]byte, 2<<20)
	copy(buffer, msg)
	setResponseCache(owner, "borrowed", []json.RawMessage{buffer[:len(msg):len(msg)]})
	clear(buffer)
	if got := getResponseCacheForReplay(owner, "borrowed").Items; len(got) != 1 || string(got[0]) != msg {
		t.Fatal("retained caller-owned subslice")
	}
}

func TestResponseCacheMemorySnapshotDetachesViews(t *testing.T) {
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)
	const tool = `{"type":"custom_tool_call","call_id":"c","input":"test"}`
	// Uppercase escapes take the slow path, whose buffer is sized for the
	// escaped input; don't pin it when it is several times the logical size.
	input := []byte(`[{"type":"message","content":"\\` + strings.Repeat(`\u003C`, 1<<16) + `"}]`)
	completed := []byte(`{"response":{"id":"child","output":[` + tool + `]}}`)
	cacheCompletedResponse("fixture", input, completed)
	clear(input)
	clear(completed)
	items := getResponseCacheForReplay("fixture", "child").Items
	want := `{"type":"message","content":"\\` + strings.Repeat("<", 1<<16) + `"}`
	if len(items) != 2 || string(items[0]) != want || string(items[1]) != tool {
		t.Fatal("snapshot aliased request or response bytes")
	}
	if cap(items[0]) > len(items[0])*2 {
		t.Fatalf("retained escaped backing buffer: len=%d cap=%d", len(items[0]), cap(items[0]))
	}
}

func TestResponseCacheMemoryNormalizationParity(t *testing.T) {
	var state responseCacheState
	for _, raw := range []string{
		` {"\u003ck\u003e" : "\u0026\u2028\u2029", "n":1.20e-3, "n":0} `,
		`["\\u003c", "\\\u003c", "\\\\u2029", "\b\f\n\r\t\"\u003e"]`,
		`"\\u2028"`, `"\u003c\/"`, `"\u003C\u0026"`, `"\u003e\ud800"`,
		`"\u003c\u0061"`, `"\u003c` + string([]byte{0xff}) + `"`, `"\u003c\`,
	} {
		items := []json.RawMessage{json.RawMessage(`"\u003c"`), json.RawMessage(raw)}
		want, err := cache.NormalizeResponseContextItems(items)
		if err != nil {
			want = items // A later invalid item rolls back earlier conversions.
		}
		got, _, normalized := state.normalizeResponseContextItemsLocked(items)
		if normalized != (err == nil) || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) {
			t.Fatalf("normalization mismatch for %q", raw)
		}
		if string(items[0]) != `"\u003c"` || string(items[1]) != raw {
			t.Fatal("normalization modified its input")
		}
	}
}

// Replacement loses the last L1 reference before retention; a second live
// response ID keeps the history interned. Measure both with identical input.
func BenchmarkResponseCacheMemory(b *testing.B) {
	completed := []byte(`{"response":{"output":[` + codexHTTPCacheTool + `]}}`)
	for _, tc := range []struct{ name, input string }{
		{"plain", codexHTTPCacheInput(1 << 20)},
		{"escaped", `[{"type":"message","content":"` + strings.Repeat(`text \u003cok\u003e \u0026 `, 40000) + `"}]`},
	} {
		for _, mode := range []string{"replace", "shared"} {
			b.Run(tc.name+"/"+mode, func(b *testing.B) {
				resetResponseCacheStateForTest(defaultResponseCacheConfig())
				b.Cleanup(resetResponseCacheForTest)
				write := func(id string) {
					cacheCompletedResponseWithPreparedInput("fixture", tc.input, id, completed, nil)
				}
				if mode == "shared" {
					write("parent")
				}
				write("child")
				if got := getResponseCacheForReplay("fixture", "child"); len(got.Items) != 2 || !json.Valid(got.Items[0]) {
					b.Fatal("snapshot not admitted")
				}
				b.ReportAllocs()
				b.SetBytes(int64(len(tc.input)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					write("child")
				}
				b.StopTimer()
				b.ReportMetric(float64(GetResponseCacheStats().SharedPayloadBytes), "shared-B")
			})
		}
	}
}
