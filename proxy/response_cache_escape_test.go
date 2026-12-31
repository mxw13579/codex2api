package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/cache"
)

// checkResponseCacheEscapeParity runs the fast path and the canonical encoder
// on the same bytes and reports whether the fast path handled them itself.
func checkResponseCacheEscapeParity(t *testing.T, raw string) bool {
	t.Helper()
	input := json.RawMessage(raw)
	fast := normalizeResponseCacheEscapes(input)
	if string(input) != raw {
		t.Fatalf("fast path modified its input %q", raw)
	}
	if fast == nil {
		return false
	}
	want, err := cache.NormalizeResponseContextItems([]json.RawMessage{input})
	if err != nil {
		t.Fatalf("fast path accepted %q: %v", raw, err)
	}
	if !bytes.Equal(fast, want[0]) {
		t.Fatalf("fast path mismatch for %q:\n got %q\nwant %q", raw, fast, want[0])
	}
	return true
}

func TestResponseCacheEscapeControlCharacterParity(t *testing.T) {
	for r := 0; r < 0x20; r++ {
		for _, format := range []string{"%04x", "%04X"} {
			digits := fmt.Sprintf(format, r)
			alone := `"\u` + digits + `"`
			want, err := cache.NormalizeResponseContextItems([]json.RawMessage{json.RawMessage(alone)})
			if err != nil {
				t.Fatal(err)
			}
			// The canonical encoder itself decides which spellings are kept.
			kept := string(want[0]) == alone
			if got := isCanonicalControlEscape([]byte(digits)); got != kept {
				t.Fatalf(`\u%s: fast path keeps=%v, canonical encoder keeps=%v`, digits, got, kept)
			}
			esc := `\u` + digits
			for _, raw := range []string{
				alone,
				`{"k":"a` + esc + `b"}`,
				`{"k` + esc + `":"v","n":1.20e-3}`,
				`["` + esc + `\u003cb\u003e` + esc + `\u0026\u2028\u2029"]`,
				`["\u003c` + esc + `\n\t\"\\` + esc + `"]`,
				`["\\u` + digits + `","\\\u` + digits + `","\\\\u` + digits + `"]`,
			} {
				if fast := checkResponseCacheEscapeParity(t, raw); fast != kept && !strings.HasPrefix(raw, `["\\u`) {
					t.Fatalf("fast path taken=%v, want %v for %q", fast, kept, raw)
				}
			}
		}
	}
}

func TestResponseCacheEscapeMixedParity(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		fast bool
	}{
		{`{"a":"\u001b[0m","a":"\u001b[1m","a":"\u003c"}`, true},
		{`{"\u001b\u003ck":1,"\u001b\u003ck":2}`, true},
		{` { "a" : "\u001b" , "n" : -0.0E+1 } `, true},
		{"\"\\u001b\u2028\u2029\x7f<>&é😀\\u2028\"", true},
		{`"\u001b\ud83d\ude00"`, false},
		{`"\u001b\ud800"`, false},
		{`"\u001b\udc00\ud800"`, false},
		{`"\u001b\u007f"`, false},
		{`"\u001b\u001B"`, false},
		{`"\u001b\u003C"`, false},
		{`"\u001b\u0020"`, false},
		{`"\u001b\/"`, false},
		{`"\u001b` + "\xff" + `"`, false},
		{`"\u001b` + "\xed\xa0\x80" + `"`, false},
		{`"\u001b` + "\x1b" + `"`, false},
		{`"\u001`, false},
		{`"\u001b`, false},
		{`"\u001g"`, false},
	} {
		if got := checkResponseCacheEscapeParity(t, tc.raw); got != tc.fast {
			t.Errorf("fast path taken=%v, want %v for %q", got, tc.fast, tc.raw)
		}
	}
}

func TestResponseCacheEscapeRandomParity(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	safe := []string{
		"a", "u001b", "0", " ", "<", "é", "😀", "\u2028", "\x7f", `\n`, `\t`, `\"`, `\\`,
		`\u001b`, `\u0000`, `\u000b`, `\u001f`, `\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`,
	}
	unsafe := []string{
		`\u0008`, `\u000a`, `\u001B`, `\u003C`, `\u007f`, `\u0061`, `\/`,
		`\ud83d\ude00`, `\ud800`, `\udc00`, "\xff", `\u00`, `\x`, "\x1b", `"`,
	}
	fast := 0
	for i := 0; i < 50000; i++ {
		text := func() string {
			var sb strings.Builder
			for n := rng.Intn(12); n > 0; n-- {
				if rng.Intn(40) == 0 {
					sb.WriteString(unsafe[rng.Intn(len(unsafe))])
				} else {
					sb.WriteString(safe[rng.Intn(len(safe))])
				}
			}
			return sb.String()
		}
		raw := `{"` + text() + `":"` + text() + `", "x":["` + text() + `",1e2,{"` + text() + `":null}]}`
		if checkResponseCacheEscapeParity(t, raw) {
			fast++
		}
	}
	if fast < 10000 {
		t.Fatalf("only %d inputs took the fast path", fast)
	}
}

func responseCacheTerminalItem(color string, repeat int) json.RawMessage {
	return json.RawMessage(`{"type":"function_call_output","call_id":"c","output":"` +
		strings.Repeat(color+`[32mok`+color+`[0m  pkg/file.go:12 passed\n`, repeat) + `"}`)
}

// Terminal color codes are ordinary in tool output. Falling back to the full
// decode and re-encode for them was the slow write this guards against.
func TestResponseCacheEscapeTerminalHistoryUsesFastPath(t *testing.T) {
	item := responseCacheTerminalItem(`\u001b`, 100)
	got := normalizeResponseCacheEscapes(item)
	if got == nil {
		t.Fatal("terminal color history fell back to the slow path")
	}
	if &got[0] != &item[0] || len(got) != len(item) {
		t.Fatal("already canonical history was copied")
	}

	for _, text := range []string{`\u003cpassed\u003e`, `\\u001b \\\u0026 \u003cpassed\u003e`} {
		mixed := json.RawMessage(strings.ReplaceAll(string(item), "passed", text))
		if !checkResponseCacheEscapeParity(t, string(mixed)) {
			t.Fatal("mixed terminal history fell back to the slow path")
		}
		// Underestimating the size would grow, and so reallocate, the output.
		if allocs := testing.AllocsPerRun(20, func() { normalizeResponseCacheEscapes(mixed) }); allocs != 1 {
			t.Fatalf("mixed terminal history allocated %.0f times, want 1", allocs)
		}
	}
}

func BenchmarkResponseCacheEscapeNormalize(b *testing.B) {
	color := string(responseCacheTerminalItem(`\u001b`, 20000))
	for _, tc := range []struct{ name, item string }{
		{"no-escape", string(responseCacheTerminalItem("     ", 20000))},
		{"html-only", strings.ReplaceAll(string(responseCacheTerminalItem("     ", 20000)), "passed", `\u003cpassed\u003e`)},
		{"color", color},
		{"color+html", strings.ReplaceAll(color, "passed", `\u003cpassed\u003e`)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var state responseCacheState
			items := []json.RawMessage{json.RawMessage(tc.item)}
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.item)))
			for i := 0; i < b.N; i++ {
				if _, _, ok := state.normalizeResponseContextItemsLocked(items); !ok {
					b.Fatal("not normalized")
				}
			}
		})
	}
}

// Every write admits a history not interned before, as the newest turn does, so
// the parallel figure also reflects how much of a write holds the global lock.
func BenchmarkResponseCacheEscapeAdmit(b *testing.B) {
	for _, tc := range []struct{ name, color string }{{"no-escape", "     "}, {"color", `\u001b`}} {
		body := string(responseCacheTerminalItem(tc.color, 20000))
		var serial atomic.Int64
		write := func() {
			item := fmt.Sprintf(`{"n":%d,%s`, serial.Add(1), body[1:])
			setResponseCache("fixture", "r", []json.RawMessage{json.RawMessage(item)})
		}
		for _, parallel := range []bool{false, true} {
			name := tc.name + "/serial"
			if parallel {
				name = tc.name + "/parallel"
			}
			b.Run(name, func(b *testing.B) {
				resetResponseCacheStateForTest(defaultResponseCacheConfig())
				b.Cleanup(resetResponseCacheForTest)
				b.ReportAllocs()
				b.SetBytes(int64(len(body)))
				if !parallel {
					for i := 0; i < b.N; i++ {
						write()
					}
					return
				}
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						write()
					}
				})
			})
		}
	}
}
