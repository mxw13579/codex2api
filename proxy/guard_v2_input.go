package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

type guardV2Scope uint8

const (
	guardV2IncompleteScope guardV2Scope = iota
	guardV2ReviewScope
	guardV2ToolOnlyScope
)

// Callers that cannot distinguish a tool continuation from missing material
// must never treat either as a successfully extracted review input.
func guardV2InputFromBody(requestID string, body []byte, endpoint string) (guardV2Input, bool) {
	in, scope := guardV2Project(requestID, body, endpoint)
	if scope != guardV2ReviewScope {
		return guardV2Input{}, false
	}
	return in, true
}

func guardV2Project(requestID string, body []byte, endpoint string) (guardV2Input, guardV2Scope) {
	var empty guardV2Input
	if len(body) > 8<<20 || len(requestID) == 0 || len(requestID) > 128 {
		return empty, guardV2IncompleteScope
	}
	for _, c := range requestID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return empty, guardV2IncompleteScope
		}
	}
	responses := endpoint == "/v1/responses" || endpoint == "/v1/responses/compact"
	messages := endpoint == "/v1/messages"
	search := endpoint == "/v1/alpha/search"
	if !responses && !messages && !search && endpoint != "/v1/chat/completions" {
		return empty, guardV2IncompleteScope
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	budget := 32768
	value, ok := guardV2ReadValue(dec, 0, &budget)
	root, object := value.(map[string]any)
	if !ok || !object {
		return empty, guardV2IncompleteScope
	}
	if _, err := dec.Token(); err != io.EOF {
		return empty, guardV2IncompleteScope
	}

	if search {
		return guardV2ProjectAlphaSearch(requestID, root)
	}

	// Inspect only potential input sources. Do not walk arbitrary metadata or
	// tool schemas looking for text; protocol options belong to the gateway.
	for key, v := range root {
		name := strings.ToLower(strings.TrimSpace(key))
		switch name {
		case "input", "instructions":
			if !responses || key != name {
				return empty, guardV2IncompleteScope
			}
		case "messages":
			if responses || key != name {
				return empty, guardV2IncompleteScope
			}
		case "system":
			if !messages || key != name {
				return empty, guardV2IncompleteScope
			}
		case "text":
			// Responses uses an object for output formatting, not input text.
			options, ok := v.(map[string]any)
			if !responses || key != name || !ok {
				return empty, guardV2IncompleteScope
			}
			for k := range options {
				if k != "format" && k != "verbosity" {
					return empty, guardV2IncompleteScope
				}
			}
		case "audio":
			// Chat audio output settings cannot carry an input recording.
			options, ok := v.(map[string]any)
			if endpoint != "/v1/chat/completions" || key != name || !ok {
				return empty, guardV2IncompleteScope
			}
			for k := range options {
				if k != "voice" && k != "format" {
					return empty, guardV2IncompleteScope
				}
			}
		case "previous_response_id":
			// A reference is neither review text nor proof of a continuation.
			if _, ref := v.(string); key != name || v != nil && !ref {
				return empty, guardV2IncompleteScope
			}
		case "type", "response", "prompt", "prompts", "system_prompt", "developer", "conversation", "history",
			"message", "content", "contents", "input_text", "input_items", "items", "parts",
			"attachment", "attachments", "file", "files", "file_id", "file_ids", "file_data", "file_url", "input_file",
			"image", "images", "image_url", "image_urls", "input_image", "input_images", "input_audio", "input_video", "input_files",
			"document", "documents", "media", "video", "videos", "tool_result", "tool_outputs", "function_call_output":
			return empty, guardV2IncompleteScope
		}
	}
	return guardV2ProjectTurns(requestID, root, endpoint)
}

// Only the standalone search protocol defines these queries as user input.
// Unknown commands or query shapes could carry additional unreviewed material.
func guardV2ProjectAlphaSearch(requestID string, root map[string]any) (guardV2Input, guardV2Scope) {
	var empty guardV2Input
	for key := range root {
		switch key {
		case "commands", "id", "model", "prompt_cache_key", "metadata":
		default:
			return empty, guardV2IncompleteScope
		}
	}
	commands, _ := root["commands"].(map[string]any)
	for key := range commands {
		if key != "search_query" && key != "response_length" {
			return empty, guardV2IncompleteScope
		}
	}
	queries, _ := commands["search_query"].([]any)
	if len(queries) == 0 {
		return empty, guardV2IncompleteScope
	}
	in := guardV2Input{RequestID: requestID}
	remaining := 1 << 20
	for _, item := range queries {
		query, _ := item.(map[string]any)
		for key := range query {
			if key != "q" && key != "domains" && key != "recency" {
				return empty, guardV2IncompleteScope
			}
		}
		q, ok := query["q"].(string)
		if !ok || !guardV2AppendReviewContent(&in, &remaining, "current_user", q, "/v1/alpha/search", false) {
			return empty, guardV2IncompleteScope
		}
	}
	return in, guardV2ReviewScope
}

func guardV2EmptyArray(v any) bool {
	a, ok := v.([]any)
	return ok && len(a) == 0
}

func guardV2Effort(v any) bool {
	switch v {
	case "none", "minimal", "low", "medium", "high", "xhigh":
		return true
	}
	return false
}

func guardV2Reasoning(v any) bool {
	params, ok := v.(map[string]any)
	for key, value := range params {
		switch key {
		case "effort":
			if !guardV2Effort(value) {
				return false
			}
		case "summary":
			if value != "auto" && value != "concise" && value != "detailed" {
				return false
			}
		default:
			return false
		}
	}
	return ok
}

// Decode once, bounding the entire tree including ignored options. Allow nested
// function schemas while rejecting duplicate names and replacement runes (also
// produced by encoding/json for malformed UTF-8 or unpaired UTF-16 escapes).
func guardV2ReadValue(d *json.Decoder, depth int, budget *int) (any, bool) {
	*budget--
	if depth > 64 || *budget < 0 {
		return nil, false
	}
	t, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch t {
	case json.Delim('{'):
		obj := make(map[string]any)
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok || len(obj) >= 4096 || strings.ContainsRune(key, utf8.RuneError) {
				return nil, false
			}
			if _, exists := obj[key]; exists {
				return nil, false
			}
			v, ok := guardV2ReadValue(d, depth+1, budget)
			if !ok {
				return nil, false
			}
			obj[key] = v
		}
		end, err := d.Token()
		return obj, err == nil && end == json.Delim('}')
	case json.Delim('['):
		var a []any
		for d.More() {
			if len(a) >= 4096 {
				return nil, false
			}
			v, ok := guardV2ReadValue(d, depth+1, budget)
			if !ok {
				return nil, false
			}
			a = append(a, v)
		}
		end, err := d.Token()
		return a, err == nil && end == json.Delim(']')
	default:
		s, _ := t.(string)
		return t, !strings.ContainsRune(s, utf8.RuneError)
	}
}
