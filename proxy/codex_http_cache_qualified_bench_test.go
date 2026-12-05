package proxy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/auth"
)

// codexHTTPCacheEscapedHistory returns the prepared input of a request with
// turns of tool history whose text needs HTML escaping (<, >, &), as
// json.Marshal writes it during request preparation.
func codexHTTPCacheEscapedHistory(tb testing.TB, turns int) string {
	tb.Helper()
	input := make([]any, 0, turns*4)
	for i := 0; i < turns; i++ {
		callID := fmt.Sprintf("call_%d", i)
		input = append(input,
			map[string]any{"type": "message", "role": "user", "content": fmt.Sprintf("turn %d: if a < b && b > c {} ", i) + strings.Repeat("<tag> & text ", 64)},
			map[string]any{"type": "function_call", "call_id": callID, "name": "exec", "arguments": `{"cmd":"grep -n \"<T>\" a.go && echo ok > out.txt"}`},
			map[string]any{"type": "function_call_output", "call_id": callID, "output": strings.Repeat("line <a href=\"x?y=1&z=2\"> & more\n", 64)},
			map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "done <ok> & next"}}},
		)
	}
	raw, err := json.Marshal(map[string]any{"model": "gpt-5.5", "input": input})
	if err != nil {
		tb.Fatal(err)
	}
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	return prepareResponsesBodyForOwnerDetailed(raw, "key:http-cache-fixture").ExpandedInputRaw
}

// BenchmarkCodexHTTPCacheQualified measures a completed-response write that
// passes every gate, through the legacy entry and the prepared-input entry.
func BenchmarkCodexHTTPCacheQualified(b *testing.B) {
	const owner = "key:http-cache-fixture"
	account := &auth.Account{DBID: 101, CredentialGeneration: 1}
	completed := []byte(`{"response":{"id":"resp_fixture","output":[` + codexHTTPCacheTool + `]}}`)
	fixtures := []struct {
		name  string
		input string
	}{
		{"1MiB", codexHTTPCacheInput(1 << 20)},
		{"8MiB", codexHTTPCacheInput(8 << 20)},
		{"50turns_escaped", codexHTTPCacheEscapedHistory(b, 50)},
	}
	entries := []struct {
		name  string
		write func(input string)
	}{
		{"legacy", func(input string) {
			cacheCommittedCodexHTTPResponse(nil, owner, input, completed, nil, account)
		}},
		{"prepared", func(input string) {
			cacheCommittedCodexHTTPResponseWithPreparedInput(nil, owner, input, true, completed, nil, account)
		}},
	}
	for _, fixture := range fixtures {
		for _, entry := range entries {
			b.Run(fixture.name+"/"+entry.name, func(b *testing.B) {
				resetResponseCacheStateForTest(defaultResponseCacheConfig())
				b.Cleanup(resetResponseCacheForTest)
				entry.write(fixture.input)
				if lookupResponseCacheResult(owner, "resp_fixture").Kind != responseCacheLookupHit && GetResponseCacheStats().OversizeSkips == 0 {
					b.Fatal("qualified write was not admitted")
				}
				b.ReportAllocs()
				b.SetBytes(int64(len(fixture.input)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					entry.write(fixture.input)
				}
			})
		}
	}
}
