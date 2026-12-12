package proxy

import (
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// Compare only declared property names and required sets. Descriptions, tool
// arguments, user text and the order of declarations vary between sessions.
type agentToolShape struct {
	kind       AgentKind
	properties []string
	required   []string
}

// Reference shapes from Pi 1.9.1, OpenCode 1.19.6, Claude Code 2.1.346,
// OMP 19.5.1 and DSH 0.2.2-rc.5. Keep keys sorted. Shared shapes (e.g.
// write(path, content) in Pi and OMP) cannot distinguish the clients.
var agentToolShapes = map[string][]agentToolShape{
	"read": {
		{AgentPi, []string{"limit", "offset", "path"}, []string{"path"}},
		{AgentOpenCode, []string{"filePath", "limit", "offset"}, []string{"filePath"}},
		{AgentClaudeCode, []string{"allow_large", "file_path", "limit", "offset", "pages"}, []string{"file_path"}},
		{AgentOMP, []string{"path", "rev"}, []string{"path"}},
		{AgentDSH, []string{"file_path", "limit", "offset"}, []string{"file_path"}},
	},
	"edit": {
		{AgentPi, []string{"edits", "path"}, []string{"edits", "path"}},
		{AgentOpenCode, []string{"filePath", "newString", "oldString", "replaceAll"}, []string{"filePath", "newString", "oldString"}},
		{AgentClaudeCode, []string{"file_path", "new_string", "old_string", "replace_all"}, []string{"file_path", "new_string", "old_string"}},
		{AgentOMP, []string{"input"}, []string{"input"}},
		{AgentDSH, []string{"file_path", "justification", "new_string", "old_string", "replace_all", "sandbox_permissions"}, []string{"file_path", "new_string", "old_string"}},
	},
	"bash": {
		{AgentPi, []string{"command", "timeout"}, []string{"command"}},
		{AgentOpenCode, []string{"command", "timeout", "workdir"}, []string{"command"}},
		{AgentClaudeCode, []string{"command", "dangerouslyDisableSandbox", "description", "run_in_background", "timeout"}, []string{"command"}},
		{AgentOMP, []string{"command", "name", "notify", "pty", "ready", "timeout"}, []string{"command"}},
	},
	"write": {
		{AgentOpenCode, []string{"content", "filePath"}, []string{"content", "filePath"}},
		{AgentDSH, []string{"content", "file_path", "justification", "sandbox_permissions"}, []string{"content", "file_path"}},
	},
	"apply_patch": {
		{AgentOpenCode, []string{"patchText"}, []string{"patchText"}},
	},
}

func agentToolDeclaration(protocol AgentProtocol, tool gjson.Result) (string, gjson.Result) {
	switch protocol {
	case AgentChat:
		if tool.Get("type").Str == "function" {
			tool = tool.Get("function")
			return tool.Get("name").Str, tool.Get("parameters")
		}
	case AgentResponses:
		if tool.Get("type").Str == "function" {
			return tool.Get("name").Str, tool.Get("parameters")
		}
	case AgentMessages:
		return tool.Get("name").Str, tool.Get("input_schema")
	}
	return "", gjson.Result{}
}

func matchAgentTool(schema gjson.Result, shapes []agentToolShape) AgentKind {
	properties := schema.Get("properties")
	required := schema.Get("required")
	if !properties.IsObject() || !required.IsArray() || schema.Get("type").Str != "object" {
		return AgentUnknown
	}
	// Limit scratch space even for a large unrelated tool with the same name.
	var propertyBuf, requiredBuf [8]string
	keys, mandatory := propertyBuf[:0], requiredBuf[:0]
	properties.ForEach(func(key, value gjson.Result) bool {
		if len(keys) == cap(keys) || !value.IsObject() {
			keys = nil
			return false
		}
		keys = append(keys, key.Str)
		return true
	})
	required.ForEach(func(_, value gjson.Result) bool {
		if len(mandatory) == cap(mandatory) || value.Type != gjson.String {
			mandatory = nil
			return false
		}
		mandatory = append(mandatory, value.Str)
		return true
	})
	slices.Sort(keys)
	slices.Sort(mandatory)
	for _, shape := range shapes {
		if slices.Equal(keys, shape.properties) && slices.Equal(mandatory, shape.required) {
			return shape.kind
		}
	}
	return AgentUnknown
}

// Two distinct matching declarations establish a candidate. Multiple viable
// candidates are a conflict, independent of tool order and the declared UA.
func recognizeAgentTools(protocol AgentProtocol, tools gjson.Result) (AgentKind, int, bool) {
	if !tools.IsArray() {
		return AgentUnknown, 0, false
	}
	counts := make(map[AgentKind]int)
	seen := make(map[string]AgentKind)
	duplicateConflict := false
	tools.ForEach(func(index, tool gjson.Result) bool {
		if index.Int() >= maxTools {
			return false
		}
		name, schema := agentToolDeclaration(protocol, tool)
		if len(name) > 32 {
			return true
		}
		// Only OMP's Messages adapter uses prefixed tool names.
		prefixed := protocol == AgentMessages && strings.HasPrefix(name, "_")
		if prefixed {
			name = name[1:]
		}
		name = strings.ToLower(name)
		shapes := agentToolShapes[name]
		if len(shapes) == 0 {
			return true
		}
		kind := matchAgentTool(schema, shapes)
		if kind == AgentUnknown || (prefixed && kind != AgentOMP) {
			return true
		}
		if previous, duplicate := seen[name]; duplicate {
			duplicateConflict = duplicateConflict || previous != kind
			return true
		}
		seen[name] = kind
		counts[kind]++
		return true
	})
	if duplicateConflict {
		return AgentUnknown, 0, true
	}
	candidate, best := AgentUnknown, 0
	for kind, count := range counts {
		best = max(best, count)
		if count >= 2 {
			if candidate != AgentUnknown {
				return AgentUnknown, best, true
			}
			candidate = kind
		}
	}
	return candidate, best, false
}
