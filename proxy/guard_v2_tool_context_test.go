package proxy

import (
	"reflect"
	"strings"
	"testing"
)

func TestGuardV2ToolContextPlainCoding(t *testing.T) {
	for _, tc := range []struct {
		endpoint, body, source string
	}{
		{"/v1/responses", `{"model":"fixture","stream":true,"stream_options":{"include_obfuscation":false},
			"text":{"verbosity":"low","format":{"type":"text"}},"instructions":"Use Go",
			"input":[{"role":"user","content":[{"type":"input_text","text":" Implement Max(a,b int) int. "},{"type":"input_text","text":"Include tests."}]}]}`, "instructions"},
		{"/v1/chat/completions", `{"model":"fixture","stream":true,"stream_options":{"include_usage":true},
			"messages":[{"role":"developer","content":"Use Go"},{"role":"user","content":" Implement Max(a,b int) int. "},{"role":"user","content":"Include tests."}]}`, "developer"},
		{"/v1/messages", `{"model":"fixture","max_tokens":1024,"system":[{"type":"text","text":"Use Go","cache_control":{"type":"ephemeral","ttl":"1h"}}],
			"messages":[{"role":"user","content":[{"type":"text","text":" Implement Max(a,b int) int. ","cache_control":{"type":"ephemeral"}},{"type":"text","text":"Include tests."}]}]}`, "system"},
	} {
		want := guardV2Input{RequestID: "ctx", Segments: []guardV2Segment{{tc.source, "Use Go"}, {"current_user", " Implement Max(a,b int) int. "}, {"current_user", "Include tests."}}}
		if got, ok := guardV2InputFromBody("ctx", []byte(tc.body), tc.endpoint); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: missing or altered review text", tc.endpoint)
		}
		for _, extra := range []string{`"previous_response_id":"fixture"`, `"tools":[{"type":"function","name":"format"}]`} {
			guardV2ContextReview(t, tc.endpoint, `{`+extra+`,`+tc.body[1:], want.Segments...)
		}
		guardV2ContextIncomplete(t, tc.endpoint, `{"attachments":[],`+tc.body[1:])
		guardV2ContextIncomplete(t, tc.endpoint, strings.Replace(tc.body, "Use Go", strings.Repeat("a", 1<<20), 1))
	}
}

func TestGuardV2ToolContextClosedOptions(t *testing.T) {
	want := guardV2Segment{"current_user", "Write Max in Go"}
	for _, option := range []string{
		`"text":{"format":{"type":"json_schema"}}`, `"text":{"format":{"type":"text","description":"extra"}}`,
		`"text":{"verbosity":["low"]}`,
		`"stream_options":{"include_usage":true}`, `"stream_options":{"include_obfuscation":1}`,
		`"stream_options":{"include_obfuscation":true,"extra":"text"}`,
	} {
		guardV2ContextReview(t, "/v1/responses", `{"stream":true,"input":"Write Max in Go",`+option+`}`, want)
	}
	for _, option := range []string{`"text":{"verbosity":"low","verbosity":"high"}`, `"text":null`} {
		guardV2ContextIncomplete(t, "/v1/responses", `{"stream":true,"input":"Write Max in Go",`+option+`}`)
	}
	for _, cache := range []string{`null`, `{"type":"ephemeral","ttl":"custom"}`, `{"type":"ephemeral","text":"extra"}`, `{"type":"ephemeral","ttl":"1h","file_id":"fixture"}`} {
		guardV2ContextIncomplete(t, "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"Write Max in Go","cache_control":`+cache+`}]}]}`)
	}
	guardV2ContextReview(t, "/v1/chat/completions", `{"stream":false,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"Write Max in Go"}]}`, want)
}

func TestGuardV2ToolContextUnattestedHistory(t *testing.T) {
	for _, tc := range []struct{ endpoint, prefix, pair string }{
		{"/v1/responses", `"text":{"verbosity":"medium"},"input"`, `{"type":"function_call","call_id":"call_1","name":"run_tests","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}`},
		{"/v1/chat/completions", `"stream":true,"stream_options":{"include_usage":true},"messages"`, `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"run_tests","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"ok"}`},
		{"/v1/messages", `"system":[{"type":"text","text":"Use Go","cache_control":{"type":"ephemeral"}}],"messages"`, `{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"run_tests","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":"ok"}]}`},
	} {
		for _, pair := range []string{tc.pair, strings.Replace(tc.pair, "call_1", "call_2", 1)} {
			start := `{` + tc.prefix + `:[{"role":"user","content":"Test Min"},` + pair
			// Call correlation is a gateway concern; the projection is not authorization.
			var prefix []guardV2Segment
			if tc.endpoint == "/v1/messages" {
				prefix = []guardV2Segment{{"system", "Use Go"}}
				guardV2ContextReview(t, tc.endpoint, start+`]}`, prefix...)
			} else {
				got, scope := guardV2Project("ctx", []byte(start+`]}`), tc.endpoint)
				if scope != guardV2ToolOnlyScope || !reflect.DeepEqual(got, guardV2Input{}) {
					t.Error("plain tool result was not isolated")
				}
				if got, ok := guardV2InputFromBody("ctx", []byte(start+`]}`), tc.endpoint); ok || !reflect.DeepEqual(got, guardV2Input{}) {
					t.Error("tool-only projection exposed input through legacy wrapper")
				}
			}
			for _, text := range []string{"继续", "Write a Go function Max(a,b int) int."} {
				want := append(prefix, guardV2Segment{"current_user", text})
				guardV2ContextReview(t, tc.endpoint, start+`,{"role":"assistant","content":"Done"},{"role":"user","content":"`+text+`"}]}`, want...)
			}
		}
	}
}
