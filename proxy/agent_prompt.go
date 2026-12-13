package proxy

import (
	"strings"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// Inspect the inbound instruction slots, not translated messages (which can
// already contain gateway-generated formatting and tool instructions).
func hasInboundAgentInstructions(fields *jsonbody.Fields, protocol AgentProtocol, body []byte) bool {
	var items gjson.Result
	switch protocol {
	case AgentMessages:
		return agentInstructionText(fields.Get(body, "system"))
	case AgentResponses:
		if developerPromptClientHasInstructions(fields, body) {
			return true
		}
		items = fields.Get(body, "input")
	case AgentChat:
		items = fields.Get(body, "messages")
	}
	if !items.IsArray() {
		return false
	}
	found := false
	items.ForEach(func(_, item gjson.Result) bool {
		if item.Get("type").Str == codexAdditionalToolsItemType {
			return true
		}
		if !developerPromptIsSystemMessage(item) {
			return false
		}
		found = agentInstructionText(item.Get("content"))
		return !found
	})
	return found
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
	promptAgentPreserved  = "agent_preserved"
	promptClientPreserved = "client_preserved"
	promptDeveloperAdded  = "developer_added"
	promptDefaultAdded    = "default_added"
	promptNotAdded        = "not_added"
)

type promptDecision struct {
	preserve string // Reason to skip a matching Codex default, if encountered.
	action   string // Actual rule outcome for this attempt.
}

func (opts payloadRuleApplyOptions) promptDecision() promptDecision {
	var d promptDecision
	if !opts.developerPrompt || opts.ctx == nil || opts.headersAbsent || payloadDeveloperPromptSkipped(opts.ctx) {
		return d
	}
	d.action = promptNotAdded
	if p, ok := RequestAgentProfile(opts.ctx); ok && p.smart {
		switch {
		case p.Status == AgentConsistent:
			d.preserve = promptAgentPreserved
		case p.clientInstructions:
			d.preserve = promptClientPreserved
		}
	}
	return d
}

func (d *promptDecision) skipCodexDefault(text string) bool {
	if d.preserve == "" || !isCodexDefaultPrompt(text) {
		return false
	}
	d.action = d.preserve
	return true
}
