package proxy

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestGuardV2SplitToolItem(t *testing.T) {
	const (
		responses = "/v1/responses"
		chat      = "/v1/chat/completions"
		messages  = "/v1/messages"
		call      = `{"type":"function_call","id":"f","call_id":"c","name":"f","arguments":"{}","status":"completed"}`
		output    = `{"type":"function_call_output","call_id":"c","output":"ok"}`
		fn        = `{"type":"function","id":"c","function":{"name":"f","arguments":"{}"}}`
		tool      = `{"role":"tool","tool_call_id":"c","content":"ok"}`
		use       = `{"type":"tool_use","id":"c","name":"f","input":{"arg":"fixture"}}`
		result    = `{"type":"tool_result","tool_use_id":"c","content":"ok"}`
		text      = `{"type":"text","text":"new"}`
		image     = `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"YQ=="}}`
		user      = `{"role":"user","content":[`
		assistant = `{"role":"assistant","content":[`
	)
	decode := func(raw string) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		name, endpoint, raw string
		want                guardV2ToolKind
		rest                string
	}{
		{"responses_call", responses, call, guardV2ToolCall, ""},
		{"responses_output", responses, output, guardV2ToolResult, ""},
		{"compact_blocks", responses + "/compact", `{"type":"function_call_output","call_id":"c","output":[{"type":"input_text","text":"ok"}]}`, guardV2ToolResult, ""},
		{"chat_call", chat, `{"role":"assistant","content":null,"tool_calls":[` + fn + `]}`, guardV2ToolCall, ""},
		{"chat_result", chat, tool, guardV2ToolResult, ""},
		{"chat_blocks", chat, `{"role":"tool","tool_call_id":"c","content":[` + text + `]}`, guardV2ToolResult, ""},
		{"messages_call", messages, assistant + text + `,` + use + `]}`, guardV2ToolCall, ""},
		{"messages_result", messages, user + result + `]}`, guardV2ToolResult, ""},
		{"messages_blocks", messages, user + `{"type":"tool_result","tool_use_id":"c","is_error":true,"content":[` + text + `],"cache_control":{"type":"ephemeral"}}]}`, guardV2ToolResult, ""},
		{"messages_mixed", messages, user + text + `,` + result + `,` + image + `,` + text + `]}`, guardV2ToolResult, user + text + `,` + image + `,` + text + `]}`},
		{"messages_image", messages, user + result + `,` + image + `]}`, guardV2ToolResult, user + image + `]}`},
		{"ordinary", messages, user + text + `]}`, guardV2NotTool, user + text + `]}`},
		{"wrong_endpoint_output", chat, output, guardV2BadTool, ""},
		{"wrong_endpoint_chat", messages, tool, guardV2BadTool, ""},
		{"wrong_endpoint_result", responses, user + result + `]}`, guardV2BadTool, ""},
		{"missing_id", responses, `{"type":"function_call_output","output":"ok"}`, guardV2BadTool, ""},
		{"blank_id", responses, `{"type":"function_call_output","call_id":" ","output":"ok"}`, guardV2BadTool, ""},
		{"empty_output", responses, `{"type":"function_call_output","call_id":"c","output":[]}`, guardV2BadTool, ""},
		{"ambiguous", responses, `{"type":"function_call_output","call_id":"c","output":"ok","role":"user","content":"new"}`, guardV2BadTool, ""},
		{"nested_user", responses, `{"type":"function_call_output","call_id":"c","output":[{"role":"user","content":"new"}]}`, guardV2BadTool, ""},
		{"file", responses, `{"type":"function_call_output","call_id":"c","output":[{"type":"input_file"}]}`, guardV2BadTool, ""},
		{"call_arguments", responses, `{"type":"function_call","call_id":"c","name":"f","arguments":{}}`, guardV2BadTool, ""},
		{"user_call", chat, `{"role":"user","content":"new","tool_calls":[` + fn + `]}`, guardV2BadTool, ""},
		{"bad_second_call", chat, `{"role":"assistant","tool_calls":[` + fn + `,{}]}`, guardV2BadTool, ""},
		{"chat_image", chat, `{"role":"tool","tool_call_id":"c","content":[{"type":"image_url"}]}`, guardV2BadTool, ""},
		{"inline_image", chat, `{"role":"tool","tool_call_id":"c","content":"data:image/png;base64,YQ=="}`, guardV2BadTool, ""},
		{"assistant_result", messages, assistant + result + `]}`, guardV2BadTool, ""},
		{"user_use", messages, user + use + `]}`, guardV2BadTool, ""},
		{"assistant_image", messages, assistant + use + `,` + image + `]}`, guardV2BadTool, ""},
		{"messages_unknown", messages, user + result + `,{"type":"other"}]}`, guardV2BadTool, ""},
		{"nested_image", messages, user + `{"type":"tool_result","tool_use_id":"c","content":[` + image + `]}]}`, guardV2BadTool, ""},
		{"nested_role", messages, user + `{"type":"tool_result","tool_use_id":"c","content":[{"type":"text","role":"user","text":"new"}]}]}`, guardV2BadTool, ""},
		{"bad_flag", messages, user + `{"type":"tool_result","tool_use_id":"c","content":"ok","is_error":1}]}`, guardV2BadTool, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := decode(tc.raw)
			rest, kind := guardV2SplitToolItem(item, tc.endpoint)
			if kind != tc.want {
				t.Fatalf("kind = %d, want %d", kind, tc.want)
			}
			var want map[string]any
			if tc.rest != "" {
				want = decode(tc.rest)
			}
			if !reflect.DeepEqual(rest, want) {
				t.Fatal("unexpected remaining content")
			}
			if !reflect.DeepEqual(item, decode(tc.raw)) {
				t.Fatal("input was mutated")
			}
		})
	}
}
