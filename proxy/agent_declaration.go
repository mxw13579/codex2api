package proxy

import (
	"regexp"
	"strings"
)

// parseAgentDeclaration 仅解析客户端自报的声明，不能用于身份认证。
// UA 优先，Originator 补充未知声明或指出冲突。
func parseAgentDeclaration(userAgent, originator string) (declared AgentKind, version string, conflict bool) {
	userAgent = strings.TrimSpace(userAgent)
	product, raw, _ := strings.Cut(userAgent, "/")
	declared = agentDeclarationKind(product)
	if declared != AgentUnknown {
		version = agentDeclarationVersion(declared, raw)
	} else if matchCodexSpacedUserAgentStrict(product) {
		// 旧式 "codex 0.136.0" 只接受版本，避免把任意 Codex 后缀当作产品名。
		_, raw, _ = strings.Cut(product, " ")
		version = agentDeclarationVersion(AgentCodex, strings.TrimSpace(raw))
		if version != "" {
			declared = AgentCodex
		}
	}

	other := agentDeclarationKind(strings.TrimSpace(originator))
	if declared == AgentUnknown {
		return other, "", false
	}
	return declared, version, other != AgentUnknown && other != declared
}

func agentDeclarationKind(product string) AgentKind {
	switch strings.ToLower(product) {
	case "pi", "pi-coding-agent":
		return AgentPi
	case "opencode":
		return AgentOpenCode
	case "deepseek-harness", "dsh":
		return AgentDSH
	case "omp", "oh-my-pi":
		return AgentOMP
	case "claude-cli":
		return AgentClaudeCode
	case "codex cli", "codex desktop", "codex vs code":
		return AgentCodex
	case "openai", "openai-python", "openai-node", "openai-go",
		"anthropic", "anthropic-python", "anthropic-node", "anthropic-go":
		return AgentSDK
	}
	// 已分离出完整产品名，复用严格 Originator 白名单做精确匹配。
	if IsCodexStrictOfficialClientByHeaders("", product) {
		return AgentCodex
	}
	return AgentUnknown
}

var agentVersionPattern = regexp.MustCompile(`^[vV]?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.-]+)*$`)

func agentDeclarationVersion(kind AgentKind, raw string) string {
	// OpenCode 在版本前可带渠道，SDK 可带语言名，如 OpenAI/Python 1.2.3。
	if i := strings.IndexAny(raw, "/ \t"); i >= 0 {
		first := raw[:i]
		switch {
		case kind == AgentOpenCode && raw[i] == '/' && strings.EqualFold(first, "latest"):
			raw = raw[i+1:]
		case kind == AgentSDK && len(first) <= 32 && !agentVersionPattern.MatchString(first):
			raw = strings.TrimLeft(raw[i+1:], " \t")
		default:
			raw = first
		}
	}
	if i := strings.IndexAny(raw, "/ \t"); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) > 32 || !agentVersionPattern.MatchString(raw) {
		return ""
	}
	return strings.Clone(raw)
}
