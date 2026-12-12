package proxy

import (
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// hasCodexAgentStructure 只识别请求结构，不能作为鉴权或放行依据。
func hasCodexAgentStructure(fields *jsonbody.Fields, body []byte) bool {
	metadata := fields.Get(body, "client_metadata")
	installationID := metadata.Get("x-codex-installation-id").Str
	turnMetadata := metadata.Get("x-codex-turn-metadata").Str
	if !hasCodexOfficialRequestMetadata(installationID, turnMetadata) {
		return false
	}

	tools := fields.Get(body, "tools")
	if tools.IsArray() {
		found := false
		tools.ForEach(func(index, tool gjson.Result) bool {
			if index.Int() >= maxTools {
				return false
			}
			switch tool.Get("name").Str {
			case "exec_command", "write_stdin", "shell_command", "update_plan":
				found = tool.Get("type").Str == "function"
			case "apply_patch":
				kind := tool.Get("type").Str
				found = kind == "custom" || kind == "function"
			}
			return !found
		})
		if found {
			return true
		}
	}

	// 只取首项的结构字段，避免遍历历史消息或读取提示词。
	first := fields.Get(body, "input.0")
	switch first.Get("type").Str {
	case codexAdditionalToolsItemType:
		return true
	case "message":
		return first.Get("id").Str != "" &&
			first.Get("internal_chat_message_metadata_passthrough.content_item_kinds.0").Str != ""
	}
	return false
}
