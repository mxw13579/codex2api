package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

const (
	preparedInputOwner  = "key:prepared-input"
	preparedInputRespID = "resp_prepared_input"
)

var preparedInputCompleted = []byte(`{"type":"response.completed","response":{"id":"` + preparedInputRespID + `","output":[` +
	`{"type":"reasoning","id":"rs_out","encrypted_content":"gAAAAout","summary":[]},` +
	`{"type":"function_call","id":"fc_out","call_id":"call_out","name":"exec","arguments":"{\"cmd\":\"ls <dir> && echo \\u2028\"}"}]}}`)

// preparedInputCacheResult is everything a completed-response write leaves
// behind: the L1 entry, the cache accounting and what the shared backend got.
type preparedInputCacheResult struct {
	entry    bool
	items    []string
	stats    ResponseCacheStats
	backend  []string
	setCalls int
}

func cachePreparedInputForTest(input string, prepared, withBackend bool) preparedInputCacheResult {
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	var backend *readOnlyRecordingResponseBackend
	if withBackend {
		backend = &readOnlyRecordingResponseBackend{newRecordingResponseContextBackend(true)}
		SetResponseContextCache(backend)
	}
	cacheCommittedCodexHTTPResponseWithPreparedInput(nil, preparedInputOwner, input, prepared, preparedInputCompleted, nil, nil)
	drainResponseCacheBackendWrites()

	var result preparedInputCacheResult
	storeKey := responseCacheStoreKey(preparedInputOwner, preparedInputRespID)
	respCache.mu.RLock()
	if entry := respCache.store[storeKey]; entry != nil {
		result.entry = true
		for _, item := range entry.items {
			result.items = append(result.items, string(item))
		}
	}
	result.stats = respCache.stats
	respCache.mu.RUnlock()
	if backend != nil {
		backend.mu.Lock()
		for _, item := range backend.writes[storeKey] {
			result.backend = append(result.backend, string(item))
		}
		result.setCalls = backend.setCalls
		backend.mu.Unlock()
		SetResponseContextCache(nil)
		_ = backend.TokenCache.Close()
	}
	return result
}

func assertPreparedInputCacheMatchesLegacy(t testing.TB, input string, withBackend bool) preparedInputCacheResult {
	t.Helper()
	legacy := cachePreparedInputForTest(input, false, withBackend)
	prepared := cachePreparedInputForTest(input, true, withBackend)
	if prepared.entry != legacy.entry || len(prepared.items) != len(legacy.items) {
		t.Fatalf("entry: prepared=%v/%d items, legacy=%v/%d items; input=%.300q", prepared.entry, len(prepared.items), legacy.entry, len(legacy.items), input)
	}
	for i := range legacy.items {
		if prepared.items[i] != legacy.items[i] {
			t.Fatalf("entry.items[%d]: prepared=%.300q legacy=%.300q", i, prepared.items[i], legacy.items[i])
		}
	}
	// Only the prepared-input counters may differ: the legacy entry never
	// counts them, and each prepared write that reaches admission counts
	// exactly one of them, matching whether the item scan fell back.
	if legacy.stats.PreparedInputWrites != 0 || legacy.stats.PreparedInputFallbacks != 0 {
		t.Fatalf("legacy entry counted prepared input: %+v", legacy.stats)
	}
	preparedStats := prepared.stats
	if preparedStats.PreparedInputWrites+preparedStats.PreparedInputFallbacks != preparedStats.CompletedWrites {
		t.Fatalf("prepared counters: writes=%d fallbacks=%d completed=%d", preparedStats.PreparedInputWrites, preparedStats.PreparedInputFallbacks, preparedStats.CompletedWrites)
	}
	if preparedStats.CompletedWrites > 0 {
		_, clean := replayablePreparedInputItems(input)
		if clean != (preparedStats.PreparedInputWrites == 1) || clean == (preparedStats.PreparedInputFallbacks == 1) {
			t.Fatalf("prepared counters: writes=%d fallbacks=%d, item scan clean=%v", preparedStats.PreparedInputWrites, preparedStats.PreparedInputFallbacks, clean)
		}
	}
	preparedStats.PreparedInputWrites, preparedStats.PreparedInputFallbacks = 0, 0
	if preparedStats != legacy.stats {
		t.Fatalf("stats: prepared=%+v legacy=%+v", prepared.stats, legacy.stats)
	}
	if prepared.setCalls != legacy.setCalls || len(prepared.backend) != len(legacy.backend) {
		t.Fatalf("backend: prepared=%d calls/%d items, legacy=%d calls/%d items", prepared.setCalls, len(prepared.backend), legacy.setCalls, len(legacy.backend))
	}
	for i := range legacy.backend {
		if prepared.backend[i] != legacy.backend[i] {
			t.Fatalf("backend item %d: prepared=%.300q legacy=%.300q", i, prepared.backend[i], legacy.backend[i])
		}
	}
	return prepared
}

type preparedInputCorpusCase struct {
	name     string
	body     map[string]any
	official bool
	// seed runs before preparation, e.g. to put a parent context in the cache.
	seed func()
}

func preparedInputMessage(role, text string) map[string]any {
	return map[string]any{"type": "message", "role": role, "content": text}
}

func preparedInputCall(callID, arguments any) map[string]any {
	return map[string]any{"type": "function_call", "id": "fc_" + fmt.Sprint(callID), "call_id": callID, "name": "exec", "arguments": arguments}
}

func preparedInputOutput(callID, output string) map[string]any {
	return map[string]any{"type": "function_call_output", "call_id": callID, "output": output}
}

const preparedInputSpecial = "<a href=\"x?y=1&z=2\">&amp;</a> \u2028 \u2029 \x01 \x1f / \\/ 中文 😀 \ufffd"

func preparedInputCorpus() []preparedInputCorpusCase {
	officialMetadata := `{"installation_id":"client-installation","session_id":"client-thread","thread_id":"client-thread","request_kind":"turn"}`
	manyItems := []any{preparedInputMessage("user", "start")}
	for i := 0; len(manyItems) < 260; i++ {
		callID := fmt.Sprintf("call_many_%d", i)
		manyItems = append(manyItems, preparedInputCall(callID, `{"i":`+fmt.Sprint(i)+`}`), preparedInputOutput(callID, strings.Repeat("o", i%7)))
		if i%5 == 0 {
			manyItems = append(manyItems, preparedInputMessage("assistant", fmt.Sprintf("step %d", i)))
		}
	}
	return []preparedInputCorpusCase{
		{name: "multi_turn_tools", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputMessage("user", "list files"),
			map[string]any{"type": "reasoning", "id": "rs_1", "encrypted_content": "gAAAAB-opaque", "summary": []any{}},
			preparedInputCall("call_1", `{"cmd":"ls"}`),
			preparedInputOutput("call_1", "a.go\nb.go"),
			map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "two files"}}},
			preparedInputCall("call_2", `{"cmd":"cat a.go"}`),
			preparedInputOutput("call_2", "package a"),
			preparedInputMessage("user", "thanks"),
		}}},
		{name: "object_arguments", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputCall("call_obj", map[string]any{"path": "a<b>&c", "n": 1.5, "list": []any{1, "x", nil}}),
			preparedInputOutput("call_obj", "ok"),
			preparedInputCall("call_null", nil),
			preparedInputOutput("call_null", "ok"),
		}}},
		{name: "blank_arguments", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputCall("call_empty", ""),
			preparedInputOutput("call_empty", "ok"),
			preparedInputCall("call_space", " \n\t "),
			preparedInputOutput("call_space", "ok"),
		}}},
		{name: "malformed_and_missing_arguments", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputCall("call_bad", `{"cmd":`),
			preparedInputOutput("call_bad", "poison"),
			map[string]any{"type": "function_call", "call_id": "call_missing", "name": "exec"},
			preparedInputOutput("call_missing", "poison"),
			preparedInputMessage("user", "continue"),
		}}},
		{name: "whitespace_type", body: map[string]any{"model": "gpt-5.5", "input": []any{
			map[string]any{"type": " function_call ", "call_id": "call_ws", "name": "exec", "arguments": map[string]any{"a": 1}},
			preparedInputOutput("call_ws", "ok"),
		}}},
		{name: "custom_apply_patch_local_shell", body: map[string]any{"model": "gpt-5.5", "input": []any{
			map[string]any{"type": "custom_tool_call", "id": "ctc_1", "call_id": "call_patch", "name": "apply_patch", "input": "*** Begin Patch\n*** Add File: a.txt\n+<x> & \"y\"\n*** End Patch"},
			map[string]any{"type": "custom_tool_call_output", "call_id": "call_patch", "output": "Done!"},
			map[string]any{"type": "local_shell_call", "id": "lsc_1", "call_id": "call_shell", "status": "completed", "action": map[string]any{"type": "exec", "command": []any{"ls", "-la"}}},
			map[string]any{"type": "local_shell_call_output", "call_id": "call_shell", "output": "total 0"},
			map[string]any{"type": "apply_patch_call", "id": "apc_1", "call_id": "call_ap", "operation": map[string]any{"type": "create_file", "path": "b.txt", "diff": "+b"}},
			map[string]any{"type": "apply_patch_call_output", "call_id": "call_ap", "output": "ok"},
			map[string]any{"type": "shell_call", "id": "sc_1", "call_id": "call_sh", "action": map[string]any{"commands": []any{"echo hi"}}},
			map[string]any{"type": "shell_call_output", "call_id": "call_sh", "output": []any{map[string]any{"stdout": "hi"}}},
		}}},
		{name: "tool_search_string_arguments", body: map[string]any{"model": "gpt-5.5", "input": []any{
			map[string]any{"type": "tool_search_call", "id": "ts_1", "call_id": "call_search", "arguments": `{"query":"files <x>"}`},
			map[string]any{"type": "tool_search_call_output", "call_id": "call_search", "tools": []any{}},
			map[string]any{"type": "tool_search_call", "id": "ts_2", "call_id": "call_search_blank", "arguments": "  "},
			map[string]any{"type": "tool_search_call_output", "call_id": "call_search_blank", "tools": []any{}},
		}}},
		{name: "reasoning_variants", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputMessage("user", "think"),
			map[string]any{"type": "reasoning", "id": "rs_codex", "encrypted_content": "gAAAAB-codex", "summary": []any{map[string]any{"type": "summary_text", "text": "s"}}, "status": "completed", "content": []any{}},
			map[string]any{"type": "reasoning", "id": "rs_foreign", "encrypted_content": "Zm9yZWlnbg==", "summary": []any{}},
			map[string]any{"type": "reasoning", "id": "rs_bare", "summary": []any{}},
			preparedInputCall("call_r", `{}`),
			preparedInputOutput("call_r", "ok"),
		}}},
		{name: "escapes_and_unicode", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputMessage("user", preparedInputSpecial),
			preparedInputCall("call_esc", `{"q":"`+strings.ReplaceAll(strings.ReplaceAll(preparedInputSpecial, `\`, `\\`), `"`, `\"`)+`"}`),
			preparedInputOutput("call_esc", preparedInputSpecial),
			map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": preparedInputSpecial}}},
		}}},
		{name: "official_fields_keep_ids", official: true, body: map[string]any{
			"model": "gpt-5.5", "store": false,
			"client_metadata": map[string]string{"x-codex-installation-id": "client-installation", "x-codex-turn-metadata": officialMetadata},
			"input": []any{
				map[string]any{"type": "message", "id": "msg_original", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": "Reply OK"}},
					"internal_chat_message_metadata_passthrough": map[string]any{"content_item_kinds": []string{"user.text"}}},
				preparedInputCall("call_official", `{"x":"<y>"}`),
				map[string]any{"type": "function_call_output", "id": "fco_1", "call_id": "call_official", "output": "ok"},
				map[string]any{"type": "reasoning", "id": "rs_official", "encrypted_content": "gAAAAB-official", "summary": []any{}},
			},
		}},
		{name: "compaction_trigger", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputMessage("user", "before"),
			map[string]any{"type": "compaction_trigger"},
			preparedInputCall("call_c", `{"a":1}`),
			preparedInputOutput("call_c", "ok"),
			preparedInputMessage("user", "after"),
		}}},
		{name: "orphan_pairs_repaired", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputOutput("call_lost", "orphan output <x>"),
			preparedInputCall("call_open", `{}`),
			preparedInputMessage("user", "go"),
		}}},
		{name: "string_input", body: map[string]any{"model": "gpt-5.5", "input": "plain <text> & more"}},
		{name: "over_200_items", body: map[string]any{"model": "gpt-5.5", "input": manyItems}},
		{name: "previous_response_expanded", body: map[string]any{"model": "gpt-5.5", "previous_response_id": "resp_parent", "input": []any{
			preparedInputOutput("call_parent", "parent output & <more>"),
			preparedInputMessage("user", "next"),
		}}, seed: func() {
			setResponseCache(preparedInputOwner, "resp_parent", []json.RawMessage{
				json.RawMessage(`{"type":"message","role":"user","content":"parent <q>"}`),
				json.RawMessage(`{"type":"function_call","call_id":"call_parent","name":"exec","arguments":"{\"cmd\":\"ls\"}"}`),
			})
		}},
		{name: "large_8mb_item", body: map[string]any{"model": "gpt-5.5", "input": []any{
			preparedInputMessage("user", strings.Repeat("large <&> item ", (8<<20)/15)),
			preparedInputCall("call_large", `{}`),
			preparedInputOutput("call_large", "ok"),
		}}},
	}
}

// preparedInputFixture runs the real request preparation and returns the
// ExpandedInputRaw the handler would later hand to the cache write.
func preparedInputFixture(t testing.TB, tc preparedInputCorpusCase) string {
	t.Helper()
	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	if tc.seed != nil {
		tc.seed()
	}
	raw, err := json.Marshal(tc.body)
	if err != nil {
		t.Fatal(err)
	}
	preparation := prepareResponsesBodyForOwnerDetailed(raw, preparedInputOwner)
	if preparation.ExpandedInputRaw == "" {
		t.Fatalf("%s: preparation returned no input", tc.name)
	}
	if got := gjson.GetBytes(preparation.Body, "input").Raw; got != preparation.ExpandedInputRaw {
		t.Fatalf("%s: ExpandedInputRaw differs from the prepared body's input", tc.name)
	}
	return preparation.ExpandedInputRaw
}

func TestResponseCachePreparedInputMatchesLegacy(t *testing.T) {
	t.Cleanup(resetResponseCacheForTest)
	for _, tc := range preparedInputCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			if tc.official {
				t.Setenv("CODEX_PRESERVE_OFFICIAL_REQUEST_FIELDS", "true")
			}
			input := preparedInputFixture(t, tc)
			// The point of the prepared path: a prepared input never needs the
			// whole-history fallback.
			if _, ok := replayablePreparedInputItems(input); !ok {
				t.Fatalf("prepared input took the sanitize fallback: %.500s", input)
			}
			if sanitized := sanitizeResponseCacheInput([]byte(input)); !bytes.Equal(sanitized, []byte(input)) {
				t.Fatalf("sanitizer changed a prepared input:\n got %.500s\nwant %.500s", sanitized, input)
			}
			for _, withBackend := range []bool{false, true} {
				result := assertPreparedInputCacheMatchesLegacy(t, input, withBackend)
				if tc.name == "large_8mb_item" {
					if result.entry || result.stats.OversizeSkips != 1 {
						t.Fatalf("8 MiB entry: entry=%v oversize=%d, want an oversize skip", result.entry, result.stats.OversizeSkips)
					}
					if withBackend && len(result.backend) == 0 {
						t.Fatal("8 MiB entry did not reach the shared backend")
					}
					continue
				}
				if !result.entry || len(result.items) < 2 {
					t.Fatalf("no replayable entry was written: %+v", result)
				}
				if withBackend && len(result.backend) != len(result.items) {
					t.Fatalf("backend got %d items, L1 holds %d", len(result.backend), len(result.items))
				}
			}
		})
	}
}

func TestResponseCachePreparedInputFallsBackForMalformedCalls(t *testing.T) {
	t.Cleanup(resetResponseCacheForTest)
	// Same data as TestCacheCompletedResponseDropsMalformedInputCallAndMatchingOutput.
	input := `[
		{"type":"function_call","call_id":"old_bad","name":"exec","arguments":"{\"cmd\":"},
		{"type":"function_call_output","call_id":"old_bad","output":"poison"},
		{"type":"message","role":"user","content":"continue"}
	]`
	if !responseCacheInputItemNeedsSanitize(gjson.Parse(input).Array()[0]) {
		t.Fatal("malformed function_call was not detected")
	}
	if _, ok := replayablePreparedInputItems(input); ok {
		t.Fatal("malformed input did not fall back to the sanitizer")
	}
	result := assertPreparedInputCacheMatchesLegacy(t, input, true)
	if result.stats.PreparedInputFallbacks != 1 || result.stats.PreparedInputWrites != 0 {
		t.Fatalf("fallback counters: writes=%d fallbacks=%d, want 0/1", result.stats.PreparedInputWrites, result.stats.PreparedInputFallbacks)
	}
	if len(result.items) != 2 {
		t.Fatalf("cached items = %d, want clean message + current call; items=%q", len(result.items), result.items)
	}
	for _, item := range result.items {
		if strings.Contains(item, "old_bad") || strings.Contains(item, "poison") {
			t.Fatalf("malformed historical pair survived the prepared path: %q", result.items)
		}
	}
}

// TestResponseCachePreparedInputCounters checks that only writes entering
// through the prepared-input entry are counted, split by whether the item scan
// fell back to the sanitizer, and that early gate returns count nothing.
func TestResponseCachePreparedInputCounters(t *testing.T) {
	t.Cleanup(resetResponseCacheForTest)
	clean := preparedInputFixture(t, preparedInputCorpus()[0])
	malformed := `[{"type":"function_call","call_id":"old_bad","name":"exec","arguments":"{\"cmd\":"},` +
		`{"type":"function_call_output","call_id":"old_bad","output":"poison"},{"type":"message","role":"user","content":"continue"}]`
	write := func(input string, prepared bool, completed []byte) {
		cacheCommittedCodexHTTPResponseWithPreparedInput(nil, preparedInputOwner, input, prepared, completed, nil, nil)
	}
	check := func(step string, writes, fallbacks, completed uint64) {
		t.Helper()
		stats := GetResponseCacheStats()
		if stats.PreparedInputWrites != writes || stats.PreparedInputFallbacks != fallbacks || stats.CompletedWrites != completed {
			t.Fatalf("%s: writes=%d fallbacks=%d completed=%d, want %d/%d/%d", step, stats.PreparedInputWrites, stats.PreparedInputFallbacks, stats.CompletedWrites, writes, fallbacks, completed)
		}
	}

	resetResponseCacheStateForTest(defaultResponseCacheConfig())
	write(clean, true, preparedInputCompleted)
	check("clean prepared input", 1, 0, 1)
	write(malformed, true, preparedInputCompleted)
	check("malformed prepared input", 1, 1, 2)
	write(clean, false, preparedInputCompleted)
	write(malformed, false, preparedInputCompleted)
	check("legacy entry", 1, 1, 4)
	write(clean, true, []byte(`{"response":{"output":[`+codexHTTPCacheTool+`]}}`))
	write(malformed, true, []byte(`{"response":{"id":"resp_plain","output":[{"type":"message","role":"assistant","content":[]}]}}`))
	check("gates without a response id or replayable output", 1, 1, 4)

	resetResponseCacheStateForTest(onDemandResponseCacheConfig())
	write(clean, true, preparedInputCompleted)
	write(malformed, true, preparedInputCompleted)
	check("on_demand skip", 0, 0, 0)
	if skipped := GetResponseCacheStats().SkippedWrites; skipped != 2 {
		t.Fatalf("on_demand skipped writes = %d, want 2", skipped)
	}

	// Results are still those of the legacy entry, with the counters split.
	for _, tc := range []struct {
		input             string
		writes, fallbacks uint64
	}{{clean, 1, 0}, {malformed, 0, 1}} {
		result := assertPreparedInputCacheMatchesLegacy(t, tc.input, true)
		if result.stats.PreparedInputWrites != tc.writes || result.stats.PreparedInputFallbacks != tc.fallbacks {
			t.Fatalf("prepared counters: writes=%d fallbacks=%d, want %d/%d", result.stats.PreparedInputWrites, result.stats.PreparedInputFallbacks, tc.writes, tc.fallbacks)
		}
	}
}

// Each input below is changed by sanitizeResponseCacheInput, or is a near miss
// spelled to confuse a shallow check. Wherever the sanitizer changes the input,
// the prepared path must fall back; the cache results must always match.
var preparedInputSanitizeEdgeCases = []string{
	`[{"type":"function_call","call_id":"c","arguments":""}]`,
	`[{"type":"function_call","call_id":"c","arguments":"   "}]`,
	`[{"type":"function_call","call_id":"c","arguments":"\n\t"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"\u00a0"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{"},{"type":"function_call_output","call_id":"c","output":"x"}]`,
	`[{"type":"function_call","call_id":"c"},{"type":"function_call_output","call_id":"c","output":"x"}]`,
	`[{"type":"function_call","arguments":"{"},{"type":"function_call_output","output":"x"},{"type":"function_call_output","output":"y"}]`,
	`[{"type":"function_call","call_id":" c ","arguments":"nope"},{"type":"function_call_output","call_id":"c","output":"x"}]`,
	`[{"type":"function_call","call_id":"c","arguments":{"a":1}}]`,
	`[{"type":"function_call","call_id":"c","arguments":null}]`,
	`[{"type":"function_call","call_id":"c","arguments":1}]`,
	`[{"type":" function_call\n","call_id":"c","arguments":""}]`,
	`[{"type":"\u0066unction_call","call_id":"c","arguments":""}]`,
	`[{"type":"function\u005fcall","call_id":"c","arguments":"{"}]`,
	`[{"type":"function_call\u0020","call_id":"c","arguments":"{"}]`,
	`[{"type":"function_call\u2028","call_id":"c","arguments":"{"}]`,
	"[{\"type\":\"function_call\u00a0\",\"call_id\":\"c\",\"arguments\":\"{\"}]",
	`[{"\u0074ype":"function_call","call_id":"c","arguments":""}]`,
	`[{"type":"function_call","\u0061rguments":""}]`,
	`[{"type":"message","type":"function_call","call_id":"c","arguments":""}]`,
	`[{"type":"function_call","type":"message","call_id":"c","arguments":""}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{}","arguments":""}]`,
	`[{"type":"function_call","call_id":"c","arguments":"","arguments":"{}"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{\"a\":\"\ud800\u0022\"}"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{\"a\":\"\ud800\"}"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"\udc00"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{\"a\":\"\ud83d\ude00\"}"}]`,
	"[{\"type\":\"function_call\",\"call_id\":\"c\",\"arguments\":\"{\\\"a\\\":\\\"\xff\\\"}\"}]",
	"[{\"type\":\"function_call\",\"call_id\":\"c\",\"arguments\":\"\xff\"}]",
	`[{"type":"function_call_output","call_id":"c","output":"function_call"},{"type":"message","content":"function_calls"}]`,
	`[{"type":"function_call","call_id":"c","arguments":"{\"type\":\"function_call\",\"arguments\":\"\"}"}]`,
	`[{"type":"message","content":[{"type":"function_call","arguments":""}]}]`,
	`[[{"type":"function_call","arguments":""}]]`,
	`[{"type":"function_call","call_id":"c","arguments":"{}"},{"type":"function_call","call_id":"c","arguments":"{"}]`,
	` [ {"type":"function_call","call_id":"c","arguments":""} ] `,
	`{"type":"function_call","call_id":"c","arguments":""}`,
	`[{"type":"function_call","call_id":"c","arguments":""}`,
	`[{"type":"function_call","call_id":"c","arguments":""},]`,
	`null`,
	``,
	`[]`,
	`[{"type":"function_call","id":"fc_1","call_id":"c","arguments":"{}"},{"type":"function_call_output","id":"fco","call_id":"c","output":"ok"}]`,
	`[{"type":"reasoning","encrypted_content":"gAAAA"},{"type":"reasoning","encrypted_content":null},{"type":"reasoning"}]`,
}

func TestResponseCachePreparedInputSanitizeEdgeCases(t *testing.T) {
	t.Cleanup(resetResponseCacheForTest)
	for _, input := range preparedInputSanitizeEdgeCases {
		changed := !bytes.Equal(sanitizeResponseCacheInput([]byte(input)), []byte(input))
		if _, ok := replayablePreparedInputItems(input); ok && changed {
			t.Fatalf("sanitizer changes %q but the prepared path kept it", input)
		}
		assertPreparedInputCacheMatchesLegacy(t, input, false)
	}
}

func FuzzResponseCachePreparedInput(f *testing.F) {
	for _, input := range preparedInputSanitizeEdgeCases {
		f.Add(input)
	}
	for _, tc := range preparedInputCorpus() {
		if tc.official || tc.name == "large_8mb_item" || tc.name == "over_200_items" {
			continue
		}
		f.Add(preparedInputFixture(f, tc))
	}
	f.Cleanup(resetResponseCacheForTest)
	f.Fuzz(func(t *testing.T, input string) {
		changed := !bytes.Equal(sanitizeResponseCacheInput([]byte(input)), []byte(input))
		if _, ok := replayablePreparedInputItems(input); ok && changed {
			t.Fatalf("sanitizer changes %q but the prepared path kept it", input)
		}
		assertPreparedInputCacheMatchesLegacy(t, input, false)
	})
}

func TestCodexHTTPCachePreparedRejectedInputAllocations(t *testing.T) {
	const owner = "key:http-cache-fixture"
	const runs = 10
	account := &auth.Account{DBID: 101, CredentialGeneration: 1}
	for _, tc := range codexHTTPCacheRejections() {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(resetResponseCacheForTest)
			var smallBytes uint64
			for _, size := range []int{1 << 20, 8 << 20} {
				resetResponseCacheStateForTest(onDemandResponseCacheConfig())
				if tc.qualified {
					markResponseCacheChainOwnerIfOnDemand(owner)
				}
				input := codexHTTPCacheInput(size)
				cacheCommittedCodexHTTPResponseWithPreparedInput(nil, owner, input, true, tc.completed, tc.outputs, account)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				for i := 0; i < runs; i++ {
					cacheCommittedCodexHTTPResponseWithPreparedInput(nil, owner, input, true, tc.completed, tc.outputs, account)
				}
				runtime.ReadMemStats(&after)
				bytesPerCall := (after.TotalAlloc - before.TotalAlloc) / runs
				t.Logf("input=%dMiB allocated=%d B/call", size>>20, bytesPerCall)
				if bytesPerCall > 64<<10 {
					t.Errorf("%dMiB rejected prepared input allocated %d B/call, want <=64KiB", size>>20, bytesPerCall)
				}
				if size == 1<<20 {
					smallBytes = bytesPerCall
				} else if bytesPerCall > smallBytes+16<<10 {
					t.Errorf("allocation grew with input: 1MiB=%d B/call, 8MiB=%d B/call", smallBytes, bytesPerCall)
				}
				var wantSkipped uint64
				if tc.wantSkip {
					wantSkipped = runs + 1
				}
				if stats := GetResponseCacheStats(); stats.Entries != 0 || stats.Bytes != 0 || stats.SkippedWrites != wantSkipped {
					t.Fatalf("rejection stats: entries=%d bytes=%d skipped=%d, want 0/0/%d", stats.Entries, stats.Bytes, stats.SkippedWrites, wantSkipped)
				}
			}
		})
	}
}
