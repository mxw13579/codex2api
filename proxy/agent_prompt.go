package proxy

import (
	"strings"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type clientInstructionSource uint8

const (
	noClientInstructions clientInstructionSource = iota
	messageInstructions
	topLevelInstructions
)

// Inspect the inbound instruction slots, not translated messages (which can
// already contain gateway-generated formatting and tool instructions).
func inboundAgentInstructions(fields *jsonbody.Fields, protocol AgentProtocol, body []byte) clientInstructionSource {
	var items gjson.Result
	switch protocol {
	case AgentMessages:
		if agentInstructionText(fields.Get(body, "system")) {
			return messageInstructions
		}
	case AgentResponses:
		if v := fields.Get(body, "instructions"); v.Type == gjson.String && strings.TrimSpace(v.Str) != "" {
			return topLevelInstructions
		}
		items = fields.Get(body, "input")
	case AgentChat:
		items = fields.Get(body, "messages")
	}
	if !items.IsArray() {
		return noClientInstructions
	}
	source := noClientInstructions
	items.ForEach(func(_, item gjson.Result) bool {
		if developerPromptIsSystemMessage(item) && agentInstructionText(item.Get("content")) {
			source = messageInstructions
			return false
		}
		return true
	})
	return source
}

func agentInstructionText(content gjson.Result) bool {
	if content.Type == gjson.String {
		return strings.TrimSpace(content.Str) != ""
	}
	if !content.IsArray() {
		return false
	}
	found := false
	content.ForEach(func(_, part gjson.Result) bool {
		switch part.Get("type").Str {
		case "text", "input_text":
			found = strings.TrimSpace(part.Get("text").Str) != ""
		}
		return !found
	})
	return found
}

// The policy applies only to Codex defaults. Business-specific prompts,
// overrides, appends and filters remain under the administrator's control.
func isCodexDefaultPrompt(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), "You are Codex,")
}

const (
	promptAgentPreserved = "agent_preserved"
	promptClientPrefixed = "client_prefixed"
	promptDeveloperAdded = "developer_added"
	promptDefaultAdded   = "default_added"
	promptNotAdded       = "not_added"
)

type promptDecision struct {
	preserve bool
	client   clientInstructionSource
	prefix   string // First matching top-level template, never the client text.
	action   string
}

func (opts payloadRuleApplyOptions) promptDecision() promptDecision {
	var d promptDecision
	if !opts.developerPrompt || opts.ctx == nil || opts.headersAbsent || payloadDeveloperPromptSkipped(opts.ctx) {
		return d
	}
	d.action = promptNotAdded
	if p, ok := RequestAgentProfile(opts.ctx); ok && p.smart {
		d.preserve = p.Status == AgentConsistent
		d.client = p.clientInstructions
	}
	return d
}

// A marker or a template at a later position is not a trusted prefix.
func hasCodexTemplatePrefix(text, template string) bool {
	rest, ok := strings.CutPrefix(text, template)
	return ok && (rest == "" || strings.HasPrefix(rest, "\n\n"))
}

// An upstream continuation retains historical messages, but this turn's
// explicit instructions are new. Keep any administrator appendix at the end.
func (d *promptDecision) prefixInstructions(fields *jsonbody.Fields, body []byte) []byte {
	if d.client != topLevelInstructions && strings.TrimSpace(fields.Get(body, "previous_response_id").Str) != "" {
		return body
	}
	template := d.prefix
	current := fields.Get(body, "instructions")
	if (current.Exists() && current.Type != gjson.String && current.Type != gjson.Null) || hasCodexTemplatePrefix(current.Str, template) {
		return body
	}
	if d.client == messageInstructions {
		// A client may already supply the exact default as its first message.
		if input := fields.Get(body, "input"); input.IsArray() {
			if scan, ok := scanDeveloperPromptLeadingItems(input.Raw, nil, template); ok && scan.hasPrompt {
				return body
			}
		}
	}
	value := template
	if current.Str != "" {
		value += "\n\n" + current.Str
	}
	out, err := sjson.SetBytes(body, "instructions", value)
	if err != nil {
		return body
	}
	d.action = promptClientPrefixed
	return out
}
