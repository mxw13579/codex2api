package wsrelay

import (
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/tidwall/gjson"
)

func TestPersistentWireWebSocket(t *testing.T) {
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	wire := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	account := &auth.Account{DBID: 9615, AccessToken: "fixture", PlanType: "pro", Status: auth.StatusReady}
	for _, effort := range []string{"persistent", "disabled"} {
		t.Run(effort, func(t *testing.T) {
			raw := `{"model":"gpt-6.3-astra","instructions":"Keep this.","text":{"format":{"type":"json_object"}},"reasoning":{"effort":"` + effort + `","summary":"auto"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"Return JSON."}]}`
			body, _ := proxy.PrepareResponsesWebSocketBody([]byte(raw))
			frame := wire.run(t, account, body, "fixture-"+effort, nil, true).body
			for path, want := range map[string]string{
				"type":                     "response.create",
				"model":                    "gpt-6.3-astra",
				"reasoning.effort":         "disabled",
				"reasoning.summary":        "auto",
				"instructions":             "Keep this.",
				"input.0.type":             "configuration_update",
				"input.0.reasoning.effort": "persistent",
			} {
				if got := gjson.GetBytes(frame, path).Str; got != want {
					t.Errorf("%s = %q, want %q", path, got, want)
				}
			}
		})
	}
}
