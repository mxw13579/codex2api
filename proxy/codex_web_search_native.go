package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codex2api/internal/jsonitems"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	codexWebSearchCallItemType      = "web_search_call"
	codexAdditionalToolsItemType    = "additional_tools"
	codexCompactionTriggerItemType  = "compaction_trigger"
	codexAdditionalToolsDefaultRole = "developer"
)

func codexWebSearchHistoryTool() map[string]any {
	return map[string]any{
		"type":                "web_search",
		"external_web_access": false,
	}
}

func shouldPinCodexWebSearchHistoryToolChoice(choice gjson.Result) bool {
	if !choice.Exists() || choice.Type == gjson.Null {
		return true
	}
	if choice.Type != gjson.String {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(choice.String()))
	return normalized == "" || normalized == "auto" || normalized == "none"
}

func codexAdditionalToolsInsertIndex(items []gjson.Result) int {
	if n := len(items); n > 0 && strings.TrimSpace(items[n-1].Get("type").String()) == codexCompactionTriggerItemType {
		return n - 1
	}
	return len(items)
}

func appendToolsToCodexAdditionalTools(body []byte, items []gjson.Result, newTools []json.RawMessage) ([]byte, bool) {
	if len(newTools) == 0 {
		return body, false
	}
	additionalToolsIndex := -1
	for i, item := range items {
		if strings.TrimSpace(item.Get("type").String()) == codexAdditionalToolsItemType {
			additionalToolsIndex = i
			break
		}
	}
	if additionalToolsIndex >= 0 {
		target := items[additionalToolsIndex].Get("tools")
		if target.IsArray() {
			updated := body
			for _, rawTool := range newTools {
				next, err := sjson.SetRawBytes(updated, fmt.Sprintf("input.%d.tools.-1", additionalToolsIndex), rawTool)
				if err != nil {
					return body, false
				}
				updated = next
			}
			return updated, true
		}
		rawArr, err := json.Marshal(newTools)
		if err != nil {
			return body, false
		}
		updated, err := sjson.SetRawBytes(body, fmt.Sprintf("input.%d.tools", additionalToolsIndex), rawArr)
		if err != nil {
			return body, false
		}
		return updated, true
	}

	additionalRaw, err := json.Marshal(map[string]any{
		"type":  codexAdditionalToolsItemType,
		"role":  codexAdditionalToolsDefaultRole,
		"tools": newTools,
	})
	if err != nil {
		return body, false
	}
	at := codexAdditionalToolsInsertIndex(items)
	rawItems := make([][]byte, 0, len(items)+1)
	for i, item := range items {
		if i == at {
			rawItems = append(rawItems, additionalRaw)
		}
		rawItems = append(rawItems, []byte(item.Raw))
	}
	if at >= len(items) {
		rawItems = append(rawItems, additionalRaw)
	}
	joined := append([]byte{'['}, bytes.Join(rawItems, []byte{','})...)
	joined = append(joined, ']')
	updated, err := sjson.SetRawBytes(body, "input", joined)
	if err != nil {
		return body, false
	}
	return updated, true
}

// relocateCodexResponsesLiteWebSearchTools moves top-level hosted web_search*
// declarations into an input[] additional_tools carrier item on HTTP Responses Lite,
// because Codex HTTP Lite rejects hosted tools at top-level tools[].
func relocateCodexResponsesLiteWebSearchTools(requestBody []byte) []byte {
	if len(requestBody) == 0 || !bytes.Contains(requestBody, []byte("web_search")) {
		return requestBody
	}
	tools := gjson.GetBytes(requestBody, "tools")
	if !tools.IsArray() {
		return requestBody
	}
	input := gjson.GetBytes(requestBody, "input")
	if !input.IsArray() {
		return requestBody
	}
	var kept []json.RawMessage
	var relocated []json.RawMessage
	for _, tool := range tools.Array() {
		if strings.HasPrefix(strings.TrimSpace(tool.Get("type").String()), "web_search") {
			relocated = append(relocated, json.RawMessage(tool.Raw))
		} else {
			kept = append(kept, json.RawMessage(tool.Raw))
		}
	}
	if len(relocated) == 0 {
		return requestBody
	}
	updated, ok := appendToolsToCodexAdditionalTools(requestBody, input.Array(), relocated)
	if !ok {
		return requestBody
	}
	if len(kept) == 0 {
		if next, err := sjson.DeleteBytes(updated, "tools"); err == nil {
			updated = next
		}
	} else if rawKept, err := json.Marshal(kept); err == nil {
		if next, err := sjson.SetRawBytes(updated, "tools", rawKept); err == nil {
			updated = next
		}
	}
	return updated
}

// ensureCodexWebSearchToolForHistory injects a cached-only web_search tool when
// input[] replays a hosted web_search_call item without declaring web_search;
// Codex's backend otherwise fails with "response protection is unavailable".
func ensureCodexWebSearchToolForHistory(requestBody []byte, useAdditionalTools bool) []byte {
	return ensureCodexWebSearchToolForHistoryWith(nil, requestBody, useAdditionalTools)
}

// ensureCodexWebSearchToolForHistoryWith 同 ensureCodexWebSearchToolForHistory；input、tools 经 fields 读取。
func ensureCodexWebSearchToolForHistoryWith(fields *jsonbody.Fields, requestBody []byte, useAdditionalTools bool) []byte {
	if len(requestBody) == 0 || !bytes.Contains(requestBody, []byte(codexWebSearchCallItemType)) {
		return requestBody
	}
	input := fields.Get(requestBody, "input")
	if !input.IsArray() {
		return requestBody
	}
	items := jsonitems.Of(input)
	hasWebSearchCall := false
	callerDeclaredTools := false
	for _, item := range items {
		switch strings.TrimSpace(item.Get("type").String()) {
		case codexWebSearchCallItemType:
			hasWebSearchCall = true
		case codexAdditionalToolsItemType:
			itemTools := item.Get("tools")
			if codexResponsesToolsContainHostedWebSearch(itemTools) {
				return requestBody
			}
			if itemTools.IsArray() && len(itemTools.Array()) > 0 {
				callerDeclaredTools = true
			}
		}
	}
	if !hasWebSearchCall {
		return requestBody
	}
	tools := fields.Get(requestBody, "tools")
	if codexResponsesToolsContainHostedWebSearch(tools) {
		return requestBody
	}
	topLevelTools := tools.IsArray() && len(tools.Array()) > 0
	callerDeclaredTools = callerDeclaredTools || topLevelTools

	historyToolRaw, err := json.Marshal(codexWebSearchHistoryTool())
	if err != nil {
		return requestBody
	}
	var updated []byte
	if !useAdditionalTools {
		if tools.IsArray() {
			next, setErr := sjson.SetRawBytes(requestBody, "tools.-1", historyToolRaw)
			if setErr != nil {
				return requestBody
			}
			updated = next
		} else {
			next, setErr := sjson.SetBytes(requestBody, "tools", []any{codexWebSearchHistoryTool()})
			if setErr != nil {
				return requestBody
			}
			updated = next
		}
	} else {
		next, ok := appendToolsToCodexAdditionalTools(requestBody, items, []json.RawMessage{historyToolRaw})
		if !ok {
			return requestBody
		}
		updated = next
	}
	if !callerDeclaredTools && shouldPinCodexWebSearchHistoryToolChoice(gjson.GetBytes(updated, "tool_choice")) {
		if next, setErr := sjson.SetBytes(updated, "tool_choice", "none"); setErr == nil {
			updated = next
		}
	}
	return updated
}
