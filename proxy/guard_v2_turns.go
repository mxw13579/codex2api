package proxy

import "strings"

// Resolve the last assistant boundary before charging the review budgets. A
// result is not a boundary: it can share a turn (or message) with user input.
func guardV2ProjectTurns(requestID string, root map[string]any, endpoint string) (guardV2Input, guardV2Scope) {
	var empty guardV2Input
	responses := endpoint == "/v1/responses" || endpoint == "/v1/responses/compact"
	key, prefix := "messages", "system"
	if responses {
		key, prefix = "input", "instructions"
	}
	in := guardV2Input{RequestID: requestID}
	remainingText := 1 << 20
	if v, present := root[prefix]; present {
		if endpoint == "/v1/chat/completions" || !guardV2AppendReviewContent(&in, &remainingText, prefix, v, endpoint, false) {
			return empty, guardV2IncompleteScope
		}
	}
	if text, scalar := root[key].(string); responses && scalar {
		if !guardV2AppendReviewContent(&in, &remainingText, "current_user", text, endpoint, false) {
			return empty, guardV2IncompleteScope
		}
		return in, guardV2ReviewScope
	}
	items, ok := root[key].([]any)
	if !ok || len(items) == 0 {
		return empty, guardV2IncompleteScope
	}
	type message struct {
		role     string
		content  any
		explicit bool
	}
	messages := make([]message, 0, len(items))
	start, result := 0, false
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return empty, guardV2IncompleteScope
		}
		m, kind := guardV2SplitToolItem(obj, endpoint)
		switch kind {
		case guardV2ToolCall:
			start, result = len(messages), false
			continue
		case guardV2ToolResult:
			result = true
			if m == nil {
				continue
			}
		case guardV2NotTool:
		default:
			return empty, guardV2IncompleteScope
		}
		role, explicit := m["role"]
		content, present := m["content"]
		if responses && !explicit {
			role, content = "user", []any{m}
		} else if !present || (len(m) != 2 && !(responses && len(m) == 3 && m["type"] == "message")) {
			return empty, guardV2IncompleteScope
		}
		switch role {
		case "user":
		case "assistant":
			start, result = len(messages)+1, false
		case "system", "developer":
			if endpoint == "/v1/messages" {
				return empty, guardV2IncompleteScope
			}
		default:
			return empty, guardV2IncompleteScope
		}
		messages = append(messages, message{role.(string), content, explicit})
	}
	current := false
	for i, msg := range messages {
		source := msg.role
		if source == "user" {
			source = ""
			if i >= start {
				source, current = "current_user", true
			}
		}
		images := source == "current_user" && msg.explicit && endpoint != "/v1/responses/compact"
		if !guardV2AppendReviewContent(&in, &remainingText, source, msg.content, endpoint, images) {
			return empty, guardV2IncompleteScope
		}
	}
	if !current && !result {
		return empty, guardV2IncompleteScope
	}
	if !current && len(in.Segments) == 0 {
		return empty, guardV2ToolOnlyScope
	}
	return in, guardV2ReviewScope
}

// Validate history and assistant text without sending it or charging it to
// the review budget. Preserve user whitespace, segment boundaries and order.
func guardV2AppendReviewContent(in *guardV2Input, remainingText *int, source string, content any, endpoint string, allowImages bool) bool {
	responses := endpoint == "/v1/responses" || endpoint == "/v1/responses/compact"
	add := func(v any) bool {
		text, ok := v.(string)
		if !ok || strings.TrimSpace(text) == "" || (strings.Contains(text, ":") && promptInlineImageURL.MatchString(text)) {
			return false
		}
		if source != "" && source != "assistant" {
			if len(text) > *remainingText || len(in.Segments) >= 256 {
				return false
			}
			*remainingText -= len(text)
			in.Segments = append(in.Segments, guardV2Segment{source, text})
		}
		return true
	}
	blocks, array := content.([]any)
	if !array {
		return add(content)
	}
	remaining := 4 << 20
	for _, image := range in.Images {
		remaining -= len(image)
	}
	for _, block := range blocks {
		m, _ := block.(map[string]any)
		kind := m["type"]
		plain := kind == "text" || responses && kind == "input_text"
		output := responses && source == "assistant" && kind == "output_text"
		if plain || output {
			for key, value := range m {
				if key == "type" || key == "text" {
					continue
				}
				if endpoint == "/v1/messages" && key == "cache_control" && guardV2EphemeralCache(value) {
					continue
				}
				if !output || (key != "annotations" && key != "logprobs") || !guardV2EmptyArray(value) {
					return false
				}
			}
			if !add(m["text"]) {
				return false
			}
			continue
		}
		if !allowImages || len(in.Images) >= 8 || remaining <= 0 {
			return false
		}
		raw, ok := guardV2DecodeImageBlock(m, endpoint, remaining)
		if !ok || len(raw) == 0 || len(raw) > remaining {
			return false
		}
		remaining -= len(raw)
		in.Images = append(in.Images, raw)
	}
	return len(blocks) != 0
}
