package proxy

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func persistentWireRequest(model, effort string) string {
	return `{"model":"` + model + `","stream":true,"instructions":"Keep this.","text":{"format":{"type":"json_object"}},"reasoning":{"effort":"` + effort + `","summary":"auto"},"input":[{"type":"configuration_update","reasoning":{"effort":"persistent"}},{"role":"user","content":"Return JSON."}]}`
}

func TestPersistentWireHTTP(t *testing.T) {
	chain := newDevPromptChain(t, "", 9611, 0, false)
	strict := http.Header{strictResponsesCompatibilityHeader: {"true"}}
	for _, tc := range []struct {
		model, effort, want string
		headers             http.Header
	}{
		{"gpt-6.3-astra", "persistent", "disabled", strict},
		{"gpt-6.3-astra", "disabled", "disabled", strict},
		{"gpt-6.3-astra", "max", "max", strict},
		{"gpt-6.3-astra", "ultra", "ultra", strict},
		{"gpt-6.3-astra", "none", "none", strict},
		{"gpt-6.3-astra", "future", "high", nil},
		{"gpt-6.2-astra", "persistent", "high", nil},
		{"gpt-6.2-astra", "disabled", "high", nil},
		{"gpt-5.5", "max", "xhigh", nil},
	} {
		t.Run(tc.model+"/"+tc.effort, func(t *testing.T) {
			body := persistentWireRequest(tc.model, tc.effort)
			if status, _ := chain.post(t, "/v1/responses", body, tc.headers); status != http.StatusOK {
				t.Fatalf("status = %d", status)
			}
			out := gjson.ParseBytes(chain.takeHTTP(t, 1)[0])
			if got := out.Get("reasoning.effort").Str; got != tc.want {
				t.Errorf("reasoning.effort = %q, want %q", got, tc.want)
			}
			for _, path := range []string{"model", "instructions", "reasoning.summary", "input"} {
				assertRelayNativeJSONEqual(t, gjson.Get(body, path).Raw, out.Get(path).Raw)
			}
		})
	}
	for _, body := range []string{
		persistentWireRequest("gpt-6.2-astra", "persistent"),
		persistentWireRequest("gpt-6.2-astra", "disabled"),
		persistentWireRequest("gpt-6.3-astra", "future"),
		`{"model":"gpt-6.3-astra","reasoning":{"effort":"disabled"},"input":"hello","temperature":0.5}`,
	} {
		if status, _ := chain.post(t, "/v1/responses", body, strict); status != http.StatusBadRequest {
			t.Errorf("strict lossy request status = %d, want 400", status)
		}
		chain.takeHTTP(t, 0)
	}
}

func TestPersistentWireSmartWSContinuation(t *testing.T) {
	chain := newDevPromptChain(t, `{"developer_prompt":[{"params":{"text":"You are Codex, a local template."}}]}`, 9618, 0, true)
	settings := CurrentRuntimeSettings()
	settings.ClientCompatMode = ClientCompatModeSmart
	ApplyRuntimeSettings(settings)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(chain.server.URL, "http")+"/v1/responses", http.Header{
		"User-Agent": {"codex_cli_rs/0.177.4"}, strictResponsesCompatibilityHeader: {"true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	previous := ""
	for _, effort := range []string{"disabled", "persistent"} {
		body := officialFieldsFixture("turn")
		body, _ = sjson.SetBytes(body, "type", "response.create")
		body, _ = sjson.SetBytes(body, "model", "gpt-6.3-astra")
		body, _ = sjson.SetBytes(body, "reasoning.effort", effort)
		body, _ = sjson.SetBytes(body, "instructions", "Continue the local task.")
		if previous != "" {
			body, _ = sjson.SetBytes(body, "previous_response_id", previous)
		}
		if err := conn.WriteMessage(websocket.TextMessage, body); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		event := gjson.ParseBytes(readResponsesWSTerminalEvent(t, conn))
		if event.Get("type").Str != "response.completed" || event.Get("response.id").Str == "" {
			t.Fatalf("unexpected terminal event %q", event.Get("type"))
		}
		out := gjson.ParseBytes(chain.takeWS(t, 1)[0])
		if out.Get("reasoning.effort").Str != "disabled" || out.Get("previous_response_id").Str != previous {
			t.Fatalf("%s: wrong effort or broken WS continuation", effort)
		}
		if removeCodexImageGenerationBridgeText(out.Get("instructions").Str) != "Continue the local task." {
			t.Fatal("confirmed Codex instructions changed")
		}
		previous = event.Get("response.id").Str
	}
}

func TestPersistentWireOpenAIRelay(t *testing.T) {
	chain := newDevPromptChain(t, "", 9612, 0, false)
	chain.store.RemoveAccount(9612)
	chain.store.AddAccount(&auth.Account{
		DBID: 9613, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: GetResinConfig().BaseURL,
		APIKey: "fixture", PlanType: "api", Models: []string{"gpt-6.3-astra"},
	})
	for _, effort := range []string{"persistent", "disabled"} {
		body := persistentWireRequest("gpt-6.3-astra", effort)
		if status, _ := chain.post(t, "/v1/responses", body, nil); status != http.StatusOK {
			t.Fatalf("%s status = %d", effort, status)
		}
		out := chain.takeHTTP(t, 1)[0]
		assertRelayNativeJSONEqual(t, gjson.Get(body, "reasoning").Raw, gjson.GetBytes(out, "reasoning").Raw)
	}
	// Chat / Messages conversions on this account keep their old fallback.
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"gpt-6.3-astra","stream":true,"reasoning_effort":"persistent","messages":[{"role":"user","content":"hello"}]}`,
		"/v1/messages":         `{"model":"gpt-6.3-astra","stream":true,"max_tokens":64,"output_config":{"effort":"disabled"},"messages":[{"role":"user","content":"hello"}]}`,
	} {
		if status, _ := chain.post(t, path, body, nil); status != http.StatusOK {
			t.Fatalf("relay %s status = %d", path, status)
		}
		if got := gjson.GetBytes(chain.takeHTTP(t, 1)[0], "reasoning.effort").Str; got != "high" {
			t.Errorf("relay %s effort = %q, want high", path, got)
		}
	}
}

func TestPersistentWireMappings(t *testing.T) {
	chain := newDevPromptChain(t, "", 9616, 0, false)
	chain.store.SetReasoningEffortModels(`[{"model":"gpt-6.3-astra","effort":"persistent"}]`)
	const target = "gpt-6.3-astra"
	const alias = target + "(persistent)"
	for _, tc := range []struct{ path, model, mapping, wantModel, wantEffort string }{
		{"/v1/responses", alias, `{}`, target, "disabled"},
		{"/v1/chat/completions", alias, `{}`, target, "disabled"},
		{"/v1/responses/compact", alias, `{}`, target, "disabled"},
		{"/v1/responses", "gpt-5.5", `{"gpt-5.5":"gpt-6.3-astra(persistent)"}`, target, "disabled"},
		{"/v1/messages", "gpt-5.5", `{"gpt-5.5":"gpt-6.3-astra(persistent)"}`, target, "disabled"},
		{"/v1/messages", target, `{"gpt-*":"gpt-6.3-astra(persistent)"}`, target, "disabled"},
		{"/v1/responses", alias, `{"gpt-6.3-astra":"gpt-5.5"}`, "gpt-5.5", "high"},
		{"/v1/messages", target, `{"gpt-6.3-astra":"gpt-5.5"}`, "gpt-5.5", "high"},
		{"/v1/messages", "gpt-5.5", `{"gpt-5.5":"gpt-6.3-astra"}`, target, "disabled"},
	} {
		t.Run(tc.path+"/"+tc.model, func(t *testing.T) {
			chain.store.SetCodexModelMapping(tc.mapping)
			body := `{"model":"` + tc.model + `","input":"hello","reasoning":{"effort":"low"}}`
			if tc.path == "/v1/messages" || tc.path == "/v1/chat/completions" {
				body = `{"model":"` + tc.model + `","max_tokens":64,"output_config":{"effort":"persistent"},"messages":[{"role":"user","content":"hello"}]}`
			}
			if status, _ := chain.post(t, tc.path, body, nil); status != http.StatusOK {
				t.Fatalf("status = %d", status)
			}
			out := gjson.ParseBytes(chain.takeHTTP(t, 1)[0])
			if out.Get("model").Str != tc.wantModel || out.Get("reasoning.effort").Str != tc.wantEffort || out.Get("reasoning_effort").Exists() {
				t.Errorf("sent %s/%s, top-level effort %q; want %s/%s", out.Get("model"), out.Get("reasoning.effort"), out.Get("reasoning_effort"), tc.wantModel, tc.wantEffort)
			}
		})
	}
}

func TestPersistentWirePayloadRule(t *testing.T) {
	chain := newDevPromptChain(t, `{"override":[{"models":["gpt-6.3-astra"],"match":{"reasoning.effort":"disabled"},"params":{"reasoning.effort":"low"}}]}`, 9617, 0, false)
	for _, effort := range []string{"persistent", "disabled"} {
		if status, _ := chain.post(t, "/v1/responses", persistentWireRequest("gpt-6.3-astra", effort), nil); status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
		if got := gjson.GetBytes(chain.takeHTTP(t, 1)[0], "reasoning.effort").Str; got != "low" {
			t.Errorf("rule did not match %s, got %q", effort, got)
		}
	}
}

func TestPersistentWireOtherEndpoints(t *testing.T) {
	chain := newDevPromptChain(t, "", 9614, 0, false)
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"gpt-6.3-astra","stream":true,"reasoning_effort":"persistent","messages":[{"role":"user","content":"hello"}]}`,
		"/v1/messages":         `{"model":"gpt-6.3-astra","stream":true,"max_tokens":64,"output_config":{"effort":"persistent"},"messages":[{"role":"user","content":"hello"}]}`,
	} {
		if status, _ := chain.post(t, path, body, nil); status != http.StatusOK {
			t.Fatalf("%s status = %d", path, status)
		}
		if got := gjson.GetBytes(chain.takeHTTP(t, 1)[0], "reasoning.effort").Str; got != "disabled" {
			t.Errorf("%s effort = %q, want disabled", path, got)
		}
	}
	compact, _ := PrepareCompactResponsesBody([]byte(persistentWireRequest("gpt-6.3-astra", "persistent")))
	if got := gjson.GetBytes(compact, "reasoning.effort").Str; got != "disabled" {
		t.Errorf("compact effort = %q, want disabled", got)
	}
}
