package proxy

import (
	"strconv"
	"testing"

	"github.com/codex2api/proxy/internal/jsonbody"
)

func TestHasCodexAgentStructure(t *testing.T) {
	const turn = `{"installation_id":"install","session_id":"session","thread_id":"thread","request_kind":"turn"}`
	const prefix = `"client_metadata":{"x-codex-installation-id":"install","x-codex-turn-metadata":`
	metadata := prefix + strconv.Quote(turn) + `}`
	mismatch := `"client_metadata":{"x-codex-installation-id":"other","x-codex-turn-metadata":` + strconv.Quote(turn) + `}`
	const tools = `"tools":[{"type":"function","name":"exec_command"},{"type":"function","name":"write_stdin"}]`

	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"empty", "", false},
		{"tools only", `{` + tools + `}`, false},
		{"metadata only", `{` + metadata + `}`, false},
		{"installation only", `{"client_metadata":{"x-codex-installation-id":"install"},` + tools + `}`, false},
		{"different installation", `{` + mismatch + `,` + tools + `}`, false},
		{"object instead of encoded turn", `{` + prefix + turn + `},` + tools + `}`, false},
		{"prompt text", `{` + metadata + `,"instructions":"You are Codex","input":[{"type":"message","role":"user","content":"exec_command apply_patch additional_tools"}]}`, false},
		{"unrelated function", `{` + metadata + `,"tools":[{"type":"function","name":"weather","description":"apply_patch"}]}`, false},
		{"wrong tool type", `{` + metadata + `,"tools":[{"type":"custom","name":"exec_command"}]}`, false},
		{"history only", `{` + metadata + `,"input":[{"type":"message","id":"msg_first"},{"type":"additional_tools"}]}`, false},
		{"command tools", `{` + metadata + `,` + tools + `}`, true},
		{"custom patch", `{` + metadata + `,"tools":[{"type":"function","name":"weather"},{"type":"custom","name":"apply_patch"}]}`, true},
		{"leading additional tools", `{` + metadata + `,"input":[{"type":"additional_tools"}]}`, true},
		{"message passthrough", string(officialFieldsFixture("compaction")), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			for _, fields := range []*jsonbody.Fields{nil, new(jsonbody.Fields)} {
				if got := hasCodexAgentStructure(fields, body); got != tc.want {
					t.Fatalf("snapshot=%t: got %t, want %t", fields != nil, got, tc.want)
				}
			}
		})
	}
}
