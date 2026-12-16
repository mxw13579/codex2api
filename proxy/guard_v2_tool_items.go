package proxy

import "strings"

type guardV2ToolKind uint8

const (
	guardV2NotTool guardV2ToolKind = iota
	guardV2ToolCall
	guardV2ToolResult
	guardV2BadTool
)

// Classify wire shapes only. A call ID is not evidence of a prior call or
// authority. Only a fully recognized item may disappear from the projection.
func guardV2SplitToolItem(m map[string]any, endpoint string) (map[string]any, guardV2ToolKind) {
	switch m["type"] {
	case "function_call", "function_call_output":
		if endpoint != "/v1/responses" && endpoint != "/v1/responses/compact" {
			return nil, guardV2BadTool
		}
		return nil, guardV2ResponsesTool(m)
	case "tool_use", "tool_result":
		return nil, guardV2BadTool
	}
	_, calls := m["tool_calls"]
	_, resultID := m["tool_call_id"]
	if calls || resultID || m["role"] == "tool" {
		if endpoint != "/v1/chat/completions" {
			return nil, guardV2BadTool
		}
		return nil, guardV2ChatTool(m)
	}
	blocks, _ := m["content"].([]any)
	for _, raw := range blocks {
		block, _ := raw.(map[string]any)
		switch block["type"] {
		case "tool_use", "tool_result":
			if endpoint != "/v1/messages" {
				return nil, guardV2BadTool
			}
			return guardV2MessagesTool(m, blocks)
		}
	}
	return m, guardV2NotTool
}

func guardV2ToolFields(m map[string]any, keys ...string) bool {
next:
	for k := range m {
		for _, key := range keys {
			if k == key {
				continue next
			}
		}
		return false
	}
	return true
}

func guardV2ToolString(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != "" && !promptInlineImageURL.MatchString(s)
}

func guardV2ToolCache(m map[string]any) bool {
	cache, present := m["cache_control"]
	return !present || guardV2EphemeralCache(cache)
}

func guardV2ToolTextBlock(b map[string]any, kind string, messages bool) bool {
	return b["type"] == kind && guardV2ToolString(b["text"]) &&
		(len(b) == 2 || messages && len(b) == 3 && guardV2EphemeralCache(b["cache_control"]))
}

func guardV2ToolText(v any, kind string, messages bool) bool {
	blocks, array := v.([]any)
	if !array {
		return guardV2ToolString(v)
	}
	for _, raw := range blocks {
		b, _ := raw.(map[string]any)
		if !guardV2ToolTextBlock(b, kind, messages) {
			return false
		}
	}
	return len(blocks) > 0
}

func guardV2ResponsesTool(m map[string]any) guardV2ToolKind {
	if !guardV2ToolString(m["call_id"]) {
		return guardV2BadTool
	}
	if id, present := m["id"]; present && !guardV2ToolString(id) {
		return guardV2BadTool
	}
	if status, present := m["status"]; present && status != "completed" {
		return guardV2BadTool
	}
	if m["type"] == "function_call" {
		if guardV2ToolFields(m, "type", "id", "call_id", "status", "name", "arguments") &&
			guardV2ToolString(m["name"]) && guardV2ToolString(m["arguments"]) {
			return guardV2ToolCall
		}
	} else if guardV2ToolFields(m, "type", "id", "call_id", "status", "output") &&
		guardV2ToolText(m["output"], "input_text", false) {
		return guardV2ToolResult
	}
	return guardV2BadTool
}

func guardV2ChatTool(m map[string]any) guardV2ToolKind {
	if m["role"] == "tool" && guardV2ToolFields(m, "role", "tool_call_id", "content") &&
		guardV2ToolString(m["tool_call_id"]) && guardV2ToolText(m["content"], "text", false) {
		return guardV2ToolResult
	}
	calls, _ := m["tool_calls"].([]any)
	if m["role"] != "assistant" || len(calls) == 0 || !guardV2ToolFields(m, "role", "content", "tool_calls") {
		return guardV2BadTool
	}
	if c := m["content"]; c != nil && c != "" && !guardV2ToolText(c, "text", false) {
		return guardV2BadTool
	}
	for _, raw := range calls {
		call, _ := raw.(map[string]any)
		fn, _ := call["function"].(map[string]any)
		if len(call) != 3 || call["type"] != "function" || !guardV2ToolString(call["id"]) ||
			len(fn) != 2 || !guardV2ToolString(fn["name"]) || !guardV2ToolString(fn["arguments"]) {
			return guardV2BadTool
		}
	}
	return guardV2ToolCall
}

// Called only after finding a tool_use or tool_result. Keep every other user
// block in wire order for the normal content validator and image budgets.
func guardV2MessagesTool(m map[string]any, blocks []any) (map[string]any, guardV2ToolKind) {
	if !guardV2ToolFields(m, "role", "content") {
		return nil, guardV2BadTool
	}
	var rest []any
	for _, raw := range blocks {
		b, _ := raw.(map[string]any)
		switch b["type"] {
		case "tool_use":
			_, input := b["input"].(map[string]any)
			if m["role"] != "assistant" || !input || !guardV2ToolString(b["id"]) || !guardV2ToolString(b["name"]) ||
				!guardV2ToolFields(b, "type", "id", "name", "input", "cache_control") || !guardV2ToolCache(b) {
				return nil, guardV2BadTool
			}
		case "tool_result":
			if m["role"] != "user" || !guardV2ToolString(b["tool_use_id"]) || !guardV2ToolText(b["content"], "text", true) ||
				!guardV2ToolFields(b, "type", "tool_use_id", "content", "is_error", "cache_control") || !guardV2ToolCache(b) {
				return nil, guardV2BadTool
			}
			if flag, present := b["is_error"]; present {
				if _, ok := flag.(bool); !ok {
					return nil, guardV2BadTool
				}
			}
		case "text", "image":
			if m["role"] == "user" {
				rest = append(rest, raw)
			} else if !guardV2ToolTextBlock(b, "text", true) {
				return nil, guardV2BadTool
			}
		default:
			return nil, guardV2BadTool
		}
	}
	if m["role"] == "assistant" {
		return nil, guardV2ToolCall
	}
	if len(rest) == 0 {
		return nil, guardV2ToolResult
	}
	return map[string]any{"role": "user", "content": rest}, guardV2ToolResult
}
