package proxy

import (
	"strings"
	"testing"
)

func TestParseAgentDeclaration(t *testing.T) {
	tests := []struct {
		ua, originator string
		kind           AgentKind
		version        string
		conflict       bool
	}{
		{"  Pi/0.57.1 (Linux)  ", "PI", AgentPi, "0.57.1", false},
		{"OpenCode/latest/1.2.3/cli", "opencode", AgentOpenCode, "1.2.3", false},
		{"opencode/latest/unknown/cli", "", AgentOpenCode, "", false},
		{"opencode/1.2.4 (Linux)", "", AgentOpenCode, "1.2.4", false},
		{"DeepSeek-Harness/0.4.1", "dsh", AgentDSH, "0.4.1", false},
		{"DSH/0.4.2", "", AgentDSH, "0.4.2", false},
		{"omp/2.1.0", "OH-MY-PI", AgentOMP, "2.1.0", false},
		{"oh-my-pi/2.1.1", "", AgentOMP, "2.1.1", false},
		{"claude-cli/2.0.1 (external, cli)", "", AgentClaudeCode, "2.0.1", false},
		{"codex_cli_rs/0.128.0", "", AgentCodex, "0.128.0", false},
		{"codex-tui/0.144.0-alpha.10", "codex_cli_rs", AgentCodex, "0.144.0-alpha.10", false},
		{"Codex Desktop/0.153.3 (Windows) (Codex Desktop; 26.901.41123)", "", AgentCodex, "0.153.3", false},
		{"CODEX_VSCODE/1.2.3", "", AgentCodex, "1.2.3", false},
		{"codex 0.136.0 (Linux) vscode/1.1.0", "", AgentCodex, "0.136.0", false},
		{"OpenAI/Python 1.65.0", "", AgentSDK, "1.65.0", false},
		{"OpenAI/JS 4.85.0", "", AgentSDK, "4.85.0", false},
		{"Anthropic/JS 0.40.1", "", AgentSDK, "0.40.1", false},
		{"anthropic-python/0.50.1", "", AgentSDK, "0.50.1", false},

		{"", " Codex Desktop ", AgentCodex, "", false},
		{"curl/8.0", "codex_exec", AgentCodex, "", false},
		{"curl/8.0", "OpEnCoDe", AgentOpenCode, "", false},
		{"pi/1.0", "other", AgentPi, "1.0", false},
		{"opencode/1.2.3", "codex-tui", AgentOpenCode, "1.2.3", true},
		{"codex_app/0.153.3", "opencode", AgentCodex, "0.153.3", true},
		{"omp/1.0", "pi", AgentOMP, "1.0", true},
		{"OpenAI/Python 1.2.3", "pi", AgentSDK, "1.2.3", true},

		{"", "", AgentUnknown, "", false},
		{"api/1.0", "pi-extra", AgentUnknown, "", false},
		{"my-opencode/1.2", "opencode-fork", AgentUnknown, "", false},
		{"Mozilla/5.0 codex_cli_rs/1.2.3", "codex_random", AgentUnknown, "", false},
		{"Codex DesktopExtra/1.0", "", AgentUnknown, "", false},
		{"custom/1.0 (claude-cli/2.0)", "", AgentUnknown, "", false},
		{"openai-proxy/1.2", "", AgentUnknown, "", false},
		{"pi", "", AgentPi, "", false},
		{"pi/1.2.3?extra", "", AgentPi, "", false},
		{"pi/1.2\x00", "", AgentPi, "", false},
		{"pi/" + strings.Repeat("1", 33), "", AgentPi, "", false},
		{"pi/1.2.3 " + strings.Repeat("x", 8192), "", AgentPi, "1.2.3", false},
	}
	for _, tc := range tests {
		kind, version, conflict := parseAgentDeclaration(tc.ua, tc.originator)
		if kind != tc.kind || version != tc.version || conflict != tc.conflict {
			t.Errorf("parseAgentDeclaration(%.48q, %q) = (%q, %q, %t), want (%q, %q, %t)",
				tc.ua, tc.originator, kind, version, conflict, tc.kind, tc.version, tc.conflict)
		}
	}
}
