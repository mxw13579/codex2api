package proxy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestGuardV2ProjectionRootOptions(t *testing.T) {
	var fields []string
	for i := 0; i < 32; i++ {
		fields = append(fields, fmt.Sprintf(`"field%d":{"type":"array","items":{"type":"object","properties":{"prompt":{"type":"string"}}}}`, i))
	}
	options := `"tools":[{"type":"function","name":"fixture","description":"ignored","parameters":{"properties":{` + strings.Join(fields, ",") + `}}}],
		"tool_choice":{"type":"function","name":"fixture"},"previous_response_id":"ref",
		"metadata":{"messages":[{"content":"ignored"}],"instructions":"ignored"},"vendor_options":{"input":"ignored"}`
	want := guardV2Input{RequestID: "id", Segments: []guardV2Segment{{"current_user", "new"}}}
	for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact", "/v1/chat/completions", "/v1/messages"} {
		input := `"messages":[{"role":"user","content":"new"}]`
		if strings.HasPrefix(endpoint, "/v1/responses") {
			input = `"input":"new"`
		}
		for _, extra := range []string{options, `"tools":[],"tool_choice":"auto"`} {
			got, scope := guardV2Project("id", []byte(`{`+extra+`,`+input+`}`), endpoint)
			if scope != guardV2ReviewScope || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: options changed projection (scope %d)", endpoint, scope)
			}
		}
	}
}

func TestGuardV2ProjectionRootIncomplete(t *testing.T) {
	for i, extra := range []string{
		`"in\u0070ut":"other"`, `"Input":"other"`, `"messages":[]`, `"system":"other"`,
		`"prompt":{"id":"ref"}`, `"attachments":[]`, `"files":[]`, `"input_file":{}`, `"text":"other"`,
		`"metadata":{"\ud800":1}`, `"tools":[{"parameters":{"x":0,"\u0078":1}}]`,
		`"metadata":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65),
		`"metadata":[` + strings.Repeat(`0,`, 4096) + `0]`,
		`"metadata":[` + strings.Repeat(`[`+strings.Repeat(`0,`, 4095)+`0],`, 8) + `0]`,
		`"text":{"content":"other"}`, `"audio":{"data":"other"}`, `"response":{"input":"other"}`,
	} {
		got, scope := guardV2Project("id", []byte(`{"input":"new",`+extra+`}`), "/v1/responses")
		if scope != guardV2IncompleteScope || !reflect.DeepEqual(got, guardV2Input{}) {
			t.Errorf("case %d: expected incomplete without partial input", i)
		}
	}
}

func TestGuardV2ProjectionLegacyWrapper(t *testing.T) {
	for _, tc := range []struct {
		body  string
		scope guardV2Scope
	}{
		{`{"previous_response_id":"ref"}`, guardV2IncompleteScope},
		{`{"input":[{"type":"function_call_output","call_id":"call_fixture","output":"result"}]}`, guardV2ToolOnlyScope},
	} {
		body := []byte(tc.body)
		if _, scope := guardV2Project("id", body, "/v1/responses"); scope != tc.scope {
			t.Errorf("scope %d, want %d", scope, tc.scope)
		}
		if got, ok := guardV2InputFromBody("id", body, "/v1/responses"); ok || !reflect.DeepEqual(got, guardV2Input{}) {
			t.Error("legacy wrapper returned non-review input")
		}
	}
}
