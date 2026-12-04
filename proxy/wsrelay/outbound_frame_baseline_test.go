package wsrelay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
)

// This test pins the exact upstream WebSocket handshake headers and
// response.create frame bytes produced by proxy.ExecuteRequest through the real
// WebSocket executor. Expected digests were recorded by running this same file
// on the baseline commit cbfb6076, before request paths started sharing one
// top-level scan per body version; only reads changed, so the upstream
// fingerprint must stay identical.
//
// Regenerate (only when an intended outbound change lands) with
// OUTBOUND_BASELINE_PRINT=1 go test ./proxy/wsrelay -run TestOutboundWebsocketFrameMatchesBaseline -v

func outboundFrameLargeInput(items int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < items; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d: prompt_cache_key \"model\" tools %s"}]}`, i, strings.Repeat("y", 96))
	}
	b.WriteByte(']')
	return b.String()
}

func TestOutboundWebsocketFrameMatchesBaseline(t *testing.T) {
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	previousResin := proxy.GetResinConfig()
	previousWS := proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		proxy.SetResinConfig(previousResin)
		proxy.WebsocketExecuteFunc = previousWS
	})

	type observation struct {
		headers http.Header
		frame   []byte
	}
	frames := make(chan observation, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			frames <- observation{r.Header.Clone(), frame}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_fixture","status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "outbound-frame-fixture"})

	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, sessionID, proxyOverride, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, requestBody, sessionID, proxyOverride, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}

	large := outboundFrameLargeInput(1500)
	cases := []struct{ name, body string }{
		{"plain", `{"model":"gpt-5.5","input":"hello","stream":true}`},
		{"large-input-fields-after", `{"model":"gpt-5.5","input":` + large + `,"stream":false,"service_tier":"auto","prompt_cache_key":"client-cache","prompt_cache_retention":"24h","safety_identifier":"u","disable_response_storage":true,"stream_id":"lane-1"}`},
		{"fields-before-input", `{"serviceTier":"default","prompt_cache_key":"client-cache","model":"gpt-5.5","instructions":"Be Codex.","input":` + large + `}`},
		{"tools", `{"model":"gpt-5.5","input":` + large + `,"tools":[{"type":"web_search"},{"type":"image_generation"}],"tool_choice":"auto","generate":true}`},
		{"metadata", `{"model":"gpt-5.5","input":` + large + `,"client_metadata":{"x-codex-installation-id":"caller-device","session_id":"sess-a","thread_id":"thread-b","x-codex-turn-state":"frame-state","turn_id":"0192f0a0-0000-7000-8000-000000000001","x-codex-turn-metadata":"{\"turn_id\":\"0192f0a0-0000-7000-8000-000000000001\",\"request_kind\":\"memory\"}"},"metadata":{"k":"v"}}`},
		{"type-and-stream-present", `{"type":"response.create","model":"gpt-5.5","input":"hi","stream":true,"reasoning":{"effort":"high"}}`},
		{"lite-and-schema", `{"model":"gpt-5.5","input":"hi","client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"},"text":{"format":{"type":"json_schema","name":"r","schema":{"type":"object","properties":{"s":{"type":"string","minLength":1}}}}}}`},
		{"duplicates", `{"model":"gpt-5.5","model":"other","prompt_cache_key":"a","prompt_cache_key":"b","input":"hi","stream":false,"stream":true}`},
	}
	accounts := []*auth.Account{
		{DBID: 42, AccountID: "acct-frame-42", AccessToken: "fixture-token", PlanType: "pro"},
		{DBID: 43, AccountID: "acct-frame-43", AccessToken: "fixture-token", PlanType: "pro", CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow},
	}
	downstream := http.Header{
		"User-Agent": {"codex_cli_rs/0.160.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"},
		"Originator": {"codex_cli_rs"},
	}

	got := map[string]string{}
	var order []string
	for _, account := range accounts {
		for _, tc := range cases {
			key := fmt.Sprintf("%d/%s", account.DBID, tc.name)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			sessionID := fmt.Sprintf("0192f0a0-0000-7000-8000-%012d", len(order)+1)
			resp, err := proxy.ExecuteRequest(ctx, account, []byte(tc.body), sessionID, "", "fixture-key", nil, downstream.Clone(), true)
			if err != nil {
				cancel()
				t.Fatalf("%s: %v", key, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			var seen observation
			select {
			case seen = <-frames:
			case <-ctx.Done():
				cancel()
				t.Fatalf("%s: no upstream frame", key)
			}
			cancel()
			names := make([]string, 0, len(seen.headers))
			for name := range seen.headers {
				// The WebSocket handshake key is random per connection (RFC 6455).
				if http.CanonicalHeaderKey(name) == "Sec-Websocket-Key" {
					continue
				}
				names = append(names, name)
			}
			sort.Strings(names)
			h := sha256.New()
			for _, name := range names {
				fmt.Fprintf(h, "%s=%q\n", name, seen.headers[name])
			}
			fmt.Fprintf(h, "\nframe=%d\n", len(seen.frame))
			h.Write(seen.frame)
			got[key] = hex.EncodeToString(h.Sum(nil))[:24]
			order = append(order, key)
		}
	}

	if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
		var b strings.Builder
		for _, key := range order {
			fmt.Fprintf(&b, "\t%q: %q,\n", key, got[key])
		}
		t.Logf("digests:\n%s", b.String())
		return
	}
	for _, key := range order {
		want, ok := outboundFrameBaselineDigests[key]
		if !ok {
			t.Errorf("%s: no baseline digest recorded", key)
			continue
		}
		if got[key] != want {
			t.Errorf("%s: outbound frame changed: digest %s, baseline %s", key, got[key], want)
		}
	}
}

// Recorded on cbfb6076 (see the comment at the top of this file).
var outboundFrameBaselineDigests = map[string]string{
	"42/plain":                    "a61398353b16dc9547ff95d9",
	"42/large-input-fields-after": "131f69e11896e9f0471a1ba5",
	"42/fields-before-input":      "e75a29c7eafea973e3062b67",
	"42/tools":                    "cb3f3c956e67d50b2920f696",
	"42/metadata":                 "c76dc05aa95f6569a90dffbb",
	"42/type-and-stream-present":  "0d908a7803a661bd43f27224",
	"42/lite-and-schema":          "6663c4ab04cd55dbcd8f1cba",
	"42/duplicates":               "7a795a43d97e35fc76f674d7",
	"43/plain":                    "3311b29b63c77d4c6499b8ed",
	"43/large-input-fields-after": "e3671af8afd7aecb3293d855",
	"43/fields-before-input":      "70a72059d70feb56e6a50f32",
	"43/tools":                    "e0db4ba2292293526b2be58e",
	"43/metadata":                 "d7dd68534844e81a9ea88f25",
	"43/type-and-stream-present":  "cd55004d1986d7e2704fff65",
	"43/lite-and-schema":          "45dae4f327c9cb40e9dad4b3",
	"43/duplicates":               "d5313e0f9f25596363b4c5f5",
}
