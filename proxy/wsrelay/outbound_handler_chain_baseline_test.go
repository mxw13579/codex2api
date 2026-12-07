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
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
)

// This test pins every upstream request produced by the full downstream HTTP
// chain: gin handler (/v1/responses, /v1/chat/completions) -> proxy.ExecuteRequest
// -> the real WebSocket executor (or the HTTP upstream when the request is
// HTTP-only, e.g. accelerated tiers). All three stages share one per-request
// top-level field snapshot, so this is the path most traffic takes in
// production. Recorded per upstream request: transport, the HTTP request
// headers or WebSocket handshake headers (minus the random Sec-WebSocket-Key),
// and the body or response.create frame bytes.
//
// The expected digests were recorded by running this same file on the
// baseline commit cbfb6076, before request paths started sharing one
// top-level scan per body version; reads were changed, writes were not, so
// the upstream fingerprint must stay identical.
//
// Regenerate (only when an intended outbound change lands) with
// OUTBOUND_BASELINE_PRINT=1 go test ./proxy/wsrelay -run TestHandlerOutboundChainMatchesBaseline -v

type chainCapture struct {
	transport string
	headers   http.Header
	payload   []byte
}

type chainStep struct {
	path string // downstream path
	body string
}

type chainCase struct {
	name  string
	steps []chainStep
	// promaxOnly cases need a ProMax / Daybreak-capable account; other
	// accounts reject them before any upstream request.
	promaxOnly bool
}

func chainLargeInput(items int, extra string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < items; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d: service_tier serviceTier metadata tools previous_response_id %s"}]}`, i, strings.Repeat("z", 96))
	}
	if extra != "" {
		b.WriteByte(',')
		b.WriteString(extra)
	}
	b.WriteByte(']')
	return b.String()
}

func chainCases() []chainCase {
	large := chainLargeInput(1500, "")
	largeWithAdditionalTools := chainLargeInput(800, `{"type":"additional_tools","tools":[{"type":"image_generation"},{"type":"function","name":"keep_me","parameters":{"type":"object","properties":{}}}]}`)
	const responses = "/v1/responses"
	const chat = "/v1/chat/completions"
	one := func(path, body string) []chainStep { return []chainStep{{path, body}} }
	return []chainCase{
		{name: "responses-plain", steps: one(responses, `{"model":"gpt-5.5","input":"hello","stream":true}`)},
		{name: "responses-large-nonstream", steps: one(responses, `{"model":"gpt-5.5","input":`+large+`,"stream":false,"prompt_cache_key":"client-cache"}`)},
		{name: "responses-image-tools", steps: one(responses, `{"model":"gpt-5.5","stream":true,"input":`+large+`,"tools":[{"type":"image_generation"},{"type":"namespace","name":"image_gen","tools":[]},{"type":"web_search"},{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}],"tool_choice":"auto"}`)},
		{name: "responses-input-image-tools", steps: one(responses, `{"model":"gpt-5.5","stream":true,"input":`+largeWithAdditionalTools+`,"tools":[{"type":"image_generation"}],"tool_choice":{"type":"image_generation"}}`)},
		{name: "responses-input-image-tools-only", steps: one(responses, `{"model":"gpt-5.5","stream":true,"input":`+largeWithAdditionalTools+`}`)},
		{name: "responses-snake-tier-after-input", steps: one(responses, `{"model":"gpt-5.5","input":`+large+`,"stream":true,"service_tier":"flex"}`)},
		{name: "responses-camel-tier-before-input", steps: one(responses, `{"serviceTier":"default","model":"gpt-5.5","stream":true,"input":`+large+`}`)},
		{name: "responses-both-tiers", steps: one(responses, `{"model":"gpt-5.5","service_tier":"auto","serviceTier":"flex","input":"hi","stream":true}`)},
		{name: "responses-priority-tier", steps: one(responses, `{"model":"gpt-5.5","input":"hi","stream":true,"service_tier":"priority"}`)},
		{name: "responses-metadata", steps: one(responses, `{"model":"gpt-5.5","instructions":"You are Codex.","input":`+large+`,"stream":true,"reasoning":{"effort":"high"},"metadata":{"tenant":"t1","drop":"yes"},"client_metadata":{"x-codex-installation-id":"caller-device","session_id":"sess-a","thread_id":"thread-a","x-codex-window-id":"win-a","turn_id":"0192f0a0-0000-7000-8000-000000000001","root_turn_id":"0192f0a0-0000-7000-8000-000000000001","x-codex-turn-metadata":"{\"turn_id\":\"0192f0a0-0000-7000-8000-000000000001\",\"root_turn_id\":\"0192f0a0-0000-7000-8000-000000000001\",\"request_kind\":\"turn\"}"}}`)},
		{name: "responses-metadata-session-b", steps: one(responses, `{"model":"gpt-5.5","input":"hi","stream":true,"reasoning":{"effort":"low"},"metadata":{"tenant":"t2","skip":"1"},"client_metadata":{"session_id":"sess-b"},"text":{"format":{"type":"json_schema","name":"r","schema":{"type":"object","properties":{"s":{"type":"string"}}}}}}`)},
		{name: "responses-continuation", steps: []chainStep{
			// The mock upstream answers with a function_call, which is what the
			// owner-scoped response cache keeps for previous_response_id replay.
			{responses, `{"model":"gpt-5.5","input":"first turn","stream":true,"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}]}`},
			{responses, `{"model":"gpt-5.5","previous_response_id":"resp_chain_fixture","input":[{"type":"function_call_output","call_id":"call_chain","output":"42"}],"stream":true,"service_tier":"flex","metadata":{"tenant":"t1"},"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}]}`},
		}},
		{name: "chat-plain", steps: one(chat, `{"model":"gpt-5.5","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hello"}],"stream":true}`)},
		{name: "chat-nonstream-tools-tier", steps: one(chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"weather?"}],"stream":false,"service_tier":"flex","reasoning_effort":"high","metadata":{"tenant":"t1"},"tools":[{"type":"function","function":{"name":"weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}],"tool_choice":"auto","user":"someone"}`)},
		{name: "chat-response-format", steps: one(chat, `{"model":"gpt-5.5","messages":[{"role":"user","content":"json"}],"stream":true,"response_format":{"type":"json_schema","json_schema":{"name":"r","strict":true,"schema":{"type":"object","properties":{"s":{"type":"string","minLength":2}},"required":["s"],"additionalProperties":false}}}}`)},
		{name: "responses-ultrafast-snake", promaxOnly: true, steps: one(responses, `{"model":"gpt-5.5","input":`+large+`,"stream":true,"service_tier":"ultrafast"}`)},
		{name: "responses-ultrafast-camel", promaxOnly: true, steps: one(responses, `{"serviceTier":"ultrafast","model":"gpt-5.5","input":"hi","stream":true}`)},
		{name: "responses-daybreak-alias", promaxOnly: true, steps: one(responses, `{"model":"gpt-5.5-daybreak-blue","input":"hi","stream":true}`)},
		{name: "responses-daybreak-explicit", promaxOnly: true, steps: one(responses, `{"model":"gpt-5.5","input":`+large+`,"stream":true,"access_programs":{"cyber":"daybreak_blue"}}`)},
	}
}

// One param path per rule: params is a Go map, so several paths in one rule
// are applied in random order. Conditions within a rule are ANDed, so several
// condition paths are fine.
const chainPayloadRules = `{
	"default":[
		{"models":["*"],"match":{"reasoning.effort":"high"},"params":{"metadata.chain_match":"m1"}},
		{"models":["*"],"not_exist":["text.format.schema"],"params":{"text.verbosity":"low"}}
	],
	"override":[
		{"models":["*"],"not_match":{"client_metadata.session_id":"sess-a"},"params":{"reasoning.summary":"concise"}},
		{"models":["gpt-5.5"],"match":{"client_metadata.thread_id":"thread-a"},"not_exist":["text.format.name"],"params":{"metadata.thread_hit":true}},
		{"models":["*"],"match":{"stream":true},"not_match":{"reasoning.effort":"low"},"params":{"parallel_tool_calls":false}}
	],
	"filter":[
		{"models":["*"],"match":{"reasoning.effort":"low"},"params":["reasoning.summary"]},
		{"models":["*"],"not_exist":["tools.0.name"],"params":["parallel_tool_calls"]}
	]
}`

func chainDigest(captures []chainCapture) string {
	h := sha256.New()
	for i, capture := range captures {
		names := make([]string, 0, len(capture.headers))
		for name := range capture.headers {
			// The WebSocket handshake key is random per connection (RFC 6455).
			if http.CanonicalHeaderKey(name) == "Sec-Websocket-Key" {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		fmt.Fprintf(h, "#%d %s\n", i, capture.transport)
		for _, name := range names {
			fmt.Fprintf(h, "%s=%q\n", name, capture.headers[name])
		}
		fmt.Fprintf(h, "\npayload=%d\n", len(capture.payload))
		h.Write(capture.payload)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

const chainCompletedEvent = `{"type":"response.completed","response":{"id":"resp_chain_fixture","object":"response","status":"completed","model":"gpt-5.5","output":[{"type":"message","id":"msg_chain","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok","annotations":[]}]},{"type":"function_call","id":"fc_chain","call_id":"call_chain","name":"lookup","arguments":"{\"q\":\"x\"}","status":"completed"}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}`
const chainCreatedEvent = `{"type":"response.created","response":{"id":"resp_chain_fixture","object":"response","status":"in_progress","model":"gpt-5.5","output":[]}}`

func TestHandlerOutboundChainMatchesBaseline(t *testing.T) {
	got, order := runHandlerOutboundChain(t, handlerOutboundChainRun{})
	if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
		var b strings.Builder
		for _, key := range order {
			fmt.Fprintf(&b, "\t%q: %q,\n", key, got[key])
		}
		t.Logf("digests:\n%s", b.String())
		return
	}
	checkHandlerOutboundChainDigests(t, got, order)
}

// handlerOutboundChainRun adapts one run of the chain cases; the zero value
// serves them straight from the handlers.
type handlerOutboundChainRun struct {
	// middleware, if set, is installed on each router ahead of the handlers.
	middleware func(router *gin.Engine)
	// afterCases, if set, runs against each variant's server once its cases
	// are done; drain returns and forgets the upstream requests seen since
	// the last drain.
	afterCases func(t *testing.T, server *httptest.Server, drain func() []chainCapture)
	// payloadRules, if set, replaces chainPayloadRules in the "rules"
	// variants ("no-rules" variants are unchanged).
	payloadRules string
	// onCase, if set, sees every case's upstream requests right after its
	// digest is taken.
	onCase func(t *testing.T, key string, captures []chainCapture)
}

// runHandlerOutboundChain sends every chain case for every variant and
// returns the digest of the upstream requests each one caused, keyed and in
// order.
func runHandlerOutboundChain(t *testing.T, run handlerOutboundChainRun) (map[string]string, []string) {
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	oldRuntime := proxy.CurrentRuntimeSettings()
	oldResin := proxy.GetResinConfig()
	oldWS := proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		proxy.ApplyRuntimeSettings(oldRuntime)
		proxy.SetResinConfig(oldResin)
		proxy.WebsocketExecuteFunc = oldWS
		_ = proxy.SetPayloadRulesJSON("")
	})

	var mu sync.Mutex
	var captures []chainCapture
	record := func(capture chainCapture) {
		mu.Lock()
		captures = append(captures, capture)
		mu.Unlock()
	}
	drain := func() []chainCapture {
		mu.Lock()
		defer mu.Unlock()
		drained := captures
		captures = nil
		return drained
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			handshake := r.Header.Clone()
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
				record(chainCapture{transport: "ws " + r.URL.Path, headers: handshake, payload: frame})
				if conn.WriteMessage(websocket.TextMessage, []byte(chainCreatedEvent)) != nil ||
					conn.WriteMessage(websocket.TextMessage, []byte(chainCompletedEvent)) != nil {
					return
				}
			}
		}
		raw, _ := io.ReadAll(r.Body)
		record(chainCapture{transport: "http " + r.Method + " " + r.URL.Path, headers: r.Header.Clone(), payload: raw})
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+chainCreatedEvent+"\n\n")
		_, _ = io.WriteString(w, "data: "+chainCompletedEvent+"\n\n")
	}))
	t.Cleanup(upstream.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: upstream.URL, PlatformName: "outbound-chain-fixture"})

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

	accounts := map[string]func() *auth.Account{
		"plain": func() *auth.Account {
			return &auth.Account{DBID: 71, AccountID: "acct-chain-71", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady}
		},
		"single-machine": func() *auth.Account {
			return &auth.Account{DBID: 72, AccountID: "acct-chain-72", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady,
				CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow}
		},
		"promax": func() *auth.Account {
			account := &auth.Account{DBID: 73, AccountID: "acct-chain-73", AccessToken: "fixture-token", PlanType: "promax", Status: auth.StatusReady}
			snapshot := account.BeginDaybreakObservation()
			snapshot.Models = map[string][]string{"gpt-5.5": {auth.DaybreakBlue}}
			account.ApplyDaybreakSnapshot(snapshot)
			return account
		},
	}
	downstreamHeaders := http.Header{
		"User-Agent": {"codex_cli_rs/0.160.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"},
		"Originator": {"codex_cli_rs"},
		"Session_id": {"0192f0a0-0000-7000-8000-00000000c4a1"},
		"Version":    {"0.160.0"},
	}

	type variant struct {
		transport, account, rules, turnMode string
	}
	var variants []variant
	for _, transport := range []string{"ws", "http"} {
		for _, account := range []string{"plain", "single-machine", "promax"} {
			for _, rules := range []string{"no-rules", "rules"} {
				variants = append(variants, variant{transport, account, rules, database.CodexTurnIDScopeModeOff})
			}
		}
	}
	// Turn derivation only applies to session-converged accounts.
	variants = append(variants,
		variant{"ws", "single-machine", "no-rules", database.CodexTurnIDScopeModeTurnOnly},
		variant{"ws", "single-machine", "rules", database.CodexTurnIDScopeModeConsistent},
		variant{"http", "single-machine", "no-rules", database.CodexTurnIDScopeModeTurnOnly},
	)

	got := map[string]string{}
	var order []string
	for _, v := range variants {
		runtime := oldRuntime
		runtime.CodexForceWebsocket = v.transport == "ws"
		runtime.CodexWSSilentRetry = false
		runtime.CodexWSSilentRetries = 0
		runtime.CodexTurnIDScopeMode = v.turnMode
		proxy.ApplyRuntimeSettings(runtime)
		rules := ""
		if v.rules == "rules" {
			rules = chainPayloadRules
			if run.payloadRules != "" {
				rules = run.payloadRules
			}
		}
		if err := proxy.SetPayloadRulesJSON(rules); err != nil {
			t.Fatal(err)
		}
		store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0, MaxRateLimitRetries: 0})
		store.SetRetryIntervalMS(0)
		store.AddAccount(accounts[v.account]())
		h := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
		router := gin.New()
		if run.middleware != nil {
			run.middleware(router)
		}
		router.POST("/v1/responses", h.Responses)
		router.POST("/v1/chat/completions", h.ChatCompletions)
		server := httptest.NewServer(router)

		for _, tc := range chainCases() {
			if tc.promaxOnly && v.account != "promax" {
				continue
			}
			key := fmt.Sprintf("%s/%s/%s/%s/%s", v.transport, v.account, v.rules, v.turnMode, tc.name)
			var all []chainCapture
			for stepIndex, step := range tc.steps {
				req, err := http.NewRequest(http.MethodPost, server.URL+step.path, strings.NewReader(step.body))
				if err != nil {
					t.Fatal(err)
				}
				for name, values := range downstreamHeaders {
					req.Header[name] = values
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				respBody, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%s step %d: status %d: %.400s", key, stepIndex, resp.StatusCode, respBody)
				}
				stepCaptures := drain()
				if len(stepCaptures) != 1 {
					t.Fatalf("%s step %d: expected exactly one upstream request, got %d", key, stepIndex, len(stepCaptures))
				}
				all = append(all, stepCaptures...)
			}
			got[key] = chainDigest(all)
			order = append(order, key)
			if run.onCase != nil {
				run.onCase(t, key, all)
			}
			if dir := os.Getenv("OUTBOUND_BASELINE_DUMP"); dir != "" {
				dumpChainCaptures(t, dir, key, all)
			}
		}
		if run.afterCases != nil {
			run.afterCases(t, server, drain)
		}
		server.Close()
		store.Stop()
	}
	return got, order
}

func checkHandlerOutboundChainDigests(t *testing.T, got map[string]string, order []string) {
	t.Helper()
	if len(order) != len(outboundChainBaselineDigests) {
		t.Errorf("ran %d cases, baseline has %d", len(order), len(outboundChainBaselineDigests))
	}
	for _, key := range order {
		want, ok := outboundChainBaselineDigests[key]
		if !ok {
			t.Errorf("%s: no baseline digest recorded", key)
			continue
		}
		if got[key] != want {
			t.Errorf("%s: outbound request changed: digest %s, baseline %s", key, got[key], want)
		}
	}
}

// dumpChainCaptures writes the raw outbound requests for diffing two commits
// (OUTBOUND_BASELINE_DUMP=<dir>).
func dumpChainCaptures(t *testing.T, dir, key string, captures []chainCapture) {
	t.Helper()
	var b strings.Builder
	for i, capture := range captures {
		names := make([]string, 0, len(capture.headers))
		for name := range capture.headers {
			if http.CanonicalHeaderKey(name) == "Sec-Websocket-Key" {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		fmt.Fprintf(&b, "#%d %s\n", i, capture.transport)
		for _, name := range names {
			fmt.Fprintf(&b, "%s=%q\n", name, capture.headers[name])
		}
		payload := capture.payload
		if capture.headers.Get("Content-Encoding") == "zstd" {
			if decoder, err := zstd.NewReader(nil); err == nil {
				if decoded, err := decoder.DecodeAll(payload, nil); err == nil {
					payload = decoded
				}
				decoder.Close()
			}
		}
		fmt.Fprintf(&b, "\n%s\n\n", payload)
	}
	name := strings.NewReplacer("/", "__").Replace(key) + ".txt"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/"+name, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Recorded on cbfb6076 (see the comment at the top of this file).
var outboundChainBaselineDigests = map[string]string{
	"ws/plain/no-rules/off/responses-plain":                                    "fd640addc86bb245dcdc051a",
	"ws/plain/no-rules/off/responses-large-nonstream":                          "bf5b625dd603fbfd3704f9e5",
	"ws/plain/no-rules/off/responses-image-tools":                              "17207c3820d6dbaaa2a49426",
	"ws/plain/no-rules/off/responses-input-image-tools":                        "0c0edcb07e9979ac57a47ef8",
	"ws/plain/no-rules/off/responses-input-image-tools-only":                   "ee299224987351d0fc87be2f",
	"ws/plain/no-rules/off/responses-snake-tier-after-input":                   "37aab4b5e40fc2c449135160",
	"ws/plain/no-rules/off/responses-camel-tier-before-input":                  "37aab4b5e40fc2c449135160",
	"ws/plain/no-rules/off/responses-both-tiers":                               "e99e8fc214c57a4892c584a9",
	"ws/plain/no-rules/off/responses-priority-tier":                            "3071b45029b4b84406c2e0e3",
	"ws/plain/no-rules/off/responses-metadata":                                 "321da551af64d0ce30df4e69",
	"ws/plain/no-rules/off/responses-metadata-session-b":                       "9814807dce2b0f4fd148a2cb",
	"ws/plain/no-rules/off/responses-continuation":                             "a0ad8b7ee8f6b5be585ded22",
	"ws/plain/no-rules/off/chat-plain":                                         "9e97dc21b9739eeddcdd6d58",
	"ws/plain/no-rules/off/chat-nonstream-tools-tier":                          "89d9948f2a88eb2034e2efbe",
	"ws/plain/no-rules/off/chat-response-format":                               "1d7419d813a9748ce30f1df2",
	"ws/plain/rules/off/responses-plain":                                       "625a91b520d20be7e23cbc7d",
	"ws/plain/rules/off/responses-large-nonstream":                             "d498004fa0cf2c99c8c1375f",
	"ws/plain/rules/off/responses-image-tools":                                 "ef214d3b4c55b99d25d747b9",
	"ws/plain/rules/off/responses-input-image-tools":                           "0c0edcb07e9979ac57a47ef8",
	"ws/plain/rules/off/responses-input-image-tools-only":                      "40955845afa427e9da1d4d57",
	"ws/plain/rules/off/responses-snake-tier-after-input":                      "f6f6228e42de841ec56f34c4",
	"ws/plain/rules/off/responses-camel-tier-before-input":                     "f6f6228e42de841ec56f34c4",
	"ws/plain/rules/off/responses-both-tiers":                                  "c74e1ae0be624469196acd70",
	"ws/plain/rules/off/responses-priority-tier":                               "c1c1cf8544390c1fe177c41c",
	"ws/plain/rules/off/responses-metadata":                                    "57f3006b6817f9abdd92955b",
	"ws/plain/rules/off/responses-metadata-session-b":                          "9814807dce2b0f4fd148a2cb",
	"ws/plain/rules/off/responses-continuation":                                "9eb00461807d95c260d6aab6",
	"ws/plain/rules/off/chat-plain":                                            "d772171736dedfcb1a31433b",
	"ws/plain/rules/off/chat-nonstream-tools-tier":                             "2bc98c42ba96e5893853a8ca",
	"ws/plain/rules/off/chat-response-format":                                  "a0996cac2916f317bec85fbe",
	"ws/single-machine/no-rules/off/responses-plain":                           "889f08b4833f0bebaf7c997d",
	"ws/single-machine/no-rules/off/responses-large-nonstream":                 "74930bc790b2125d45e7b5a4",
	"ws/single-machine/no-rules/off/responses-image-tools":                     "6ffac6830f1c60ac861ab8a0",
	"ws/single-machine/no-rules/off/responses-input-image-tools":               "56af9d8516271f9fd448e2b0",
	"ws/single-machine/no-rules/off/responses-input-image-tools-only":          "3d1ca6102458d9bf98cffd46",
	"ws/single-machine/no-rules/off/responses-snake-tier-after-input":          "b626116b693426e972f476c5",
	"ws/single-machine/no-rules/off/responses-camel-tier-before-input":         "b626116b693426e972f476c5",
	"ws/single-machine/no-rules/off/responses-both-tiers":                      "564381b71a1b8c704e36161d",
	"ws/single-machine/no-rules/off/responses-priority-tier":                   "10618408e1a07473355fbbe7",
	"ws/single-machine/no-rules/off/responses-metadata":                        "590a7ec0246727f0a174b019",
	"ws/single-machine/no-rules/off/responses-metadata-session-b":              "3959674348d8822935608bd9",
	"ws/single-machine/no-rules/off/responses-continuation":                    "3dacb6823b2fa55a2674f369",
	"ws/single-machine/no-rules/off/chat-plain":                                "447552d284095ec117b33976",
	"ws/single-machine/no-rules/off/chat-nonstream-tools-tier":                 "9305c069ec7378ec3aeeb918",
	"ws/single-machine/no-rules/off/chat-response-format":                      "529de02bfc33b229d97d0662",
	"ws/single-machine/rules/off/responses-plain":                              "65d887f77d64b46b3be610bb",
	"ws/single-machine/rules/off/responses-large-nonstream":                    "6fb2cdc899e42541450331c3",
	"ws/single-machine/rules/off/responses-image-tools":                        "a220641c97feb475780a7eb6",
	"ws/single-machine/rules/off/responses-input-image-tools":                  "56af9d8516271f9fd448e2b0",
	"ws/single-machine/rules/off/responses-input-image-tools-only":             "dac49c1d805173297b312822",
	"ws/single-machine/rules/off/responses-snake-tier-after-input":             "e93690d2e94091b10e2de152",
	"ws/single-machine/rules/off/responses-camel-tier-before-input":            "e93690d2e94091b10e2de152",
	"ws/single-machine/rules/off/responses-both-tiers":                         "c20020fb0574e99ee62a4b6f",
	"ws/single-machine/rules/off/responses-priority-tier":                      "cb4a167a02f43e361747c16c",
	"ws/single-machine/rules/off/responses-metadata":                           "ad1bcb78a77f42ef2a8bc4e9",
	"ws/single-machine/rules/off/responses-metadata-session-b":                 "3959674348d8822935608bd9",
	"ws/single-machine/rules/off/responses-continuation":                       "9ad2e343caa8c2e34d9d0226",
	"ws/single-machine/rules/off/chat-plain":                                   "86d32a4f2be33887cb1ede19",
	"ws/single-machine/rules/off/chat-nonstream-tools-tier":                    "03faba9a06ee87f2e068d7e7",
	"ws/single-machine/rules/off/chat-response-format":                         "0ce996607024b4e0e96f12aa",
	"ws/promax/no-rules/off/responses-plain":                                   "893f5367aed0aae7a8655d7d",
	"ws/promax/no-rules/off/responses-large-nonstream":                         "a36db775455599f299d897cd",
	"ws/promax/no-rules/off/responses-image-tools":                             "5044d8fbd79e89928dd8ffbc",
	"ws/promax/no-rules/off/responses-input-image-tools":                       "9d936becd3632bd264e0b6d3",
	"ws/promax/no-rules/off/responses-input-image-tools-only":                  "a6578ca94c0424e938a6fdf0",
	"ws/promax/no-rules/off/responses-snake-tier-after-input":                  "016077cc5a97c4763c14c927",
	"ws/promax/no-rules/off/responses-camel-tier-before-input":                 "016077cc5a97c4763c14c927",
	"ws/promax/no-rules/off/responses-both-tiers":                              "d103eda785be7b65062fb05c",
	"ws/promax/no-rules/off/responses-priority-tier":                           "c8430ead748c19a30a2d8fcd",
	"ws/promax/no-rules/off/responses-metadata":                                "6315c999a54b0ede4eb52cf7",
	"ws/promax/no-rules/off/responses-metadata-session-b":                      "5637ccd1016e24d60aae20ad",
	"ws/promax/no-rules/off/responses-continuation":                            "703e1f277e086a192b084b64",
	"ws/promax/no-rules/off/chat-plain":                                        "e7c5178345d6ec274dc8ee2f",
	"ws/promax/no-rules/off/chat-nonstream-tools-tier":                         "d57457a057804a8a161de3f5",
	"ws/promax/no-rules/off/chat-response-format":                              "c8a13de5422e473d9c4a62b9",
	"ws/promax/no-rules/off/responses-ultrafast-snake":                         "7b135e1a0382e5950b26731e",
	"ws/promax/no-rules/off/responses-ultrafast-camel":                         "c6cb939fe854125548c8bb3d",
	"ws/promax/no-rules/off/responses-daybreak-alias":                          "22ee9abc020fcf70a397da4b",
	"ws/promax/no-rules/off/responses-daybreak-explicit":                       "8232828828ad3c618f52d84b",
	"ws/promax/rules/off/responses-plain":                                      "d6fb73e37caed30f03ba520d",
	"ws/promax/rules/off/responses-large-nonstream":                            "ff8e5e9b7504cc323c78d1e4",
	"ws/promax/rules/off/responses-image-tools":                                "cab1c570398714864887dd14",
	"ws/promax/rules/off/responses-input-image-tools":                          "9d936becd3632bd264e0b6d3",
	"ws/promax/rules/off/responses-input-image-tools-only":                     "d4c9d85971168d7e3f43c951",
	"ws/promax/rules/off/responses-snake-tier-after-input":                     "110928e6b4d898565f786fcd",
	"ws/promax/rules/off/responses-camel-tier-before-input":                    "110928e6b4d898565f786fcd",
	"ws/promax/rules/off/responses-both-tiers":                                 "35645a49ec6e6084aee82ddf",
	"ws/promax/rules/off/responses-priority-tier":                              "a725fc0f49745673dfb0627e",
	"ws/promax/rules/off/responses-metadata":                                   "2a43e21139c262cc6c8ddb9f",
	"ws/promax/rules/off/responses-metadata-session-b":                         "5637ccd1016e24d60aae20ad",
	"ws/promax/rules/off/responses-continuation":                               "9778fe4f70c5017ed7d3ed2d",
	"ws/promax/rules/off/chat-plain":                                           "eac1819fbb60555695ef58aa",
	"ws/promax/rules/off/chat-nonstream-tools-tier":                            "d53afe0fab42fe07db60464b",
	"ws/promax/rules/off/chat-response-format":                                 "fa8f892b2fb26afa3ac1d957",
	"ws/promax/rules/off/responses-ultrafast-snake":                            "5a2ab59a73c9cc9b44f746d3",
	"ws/promax/rules/off/responses-ultrafast-camel":                            "79076c8dcac9c1b9c3e7ea4c",
	"ws/promax/rules/off/responses-daybreak-alias":                             "d98721eb2cac188596979651",
	"ws/promax/rules/off/responses-daybreak-explicit":                          "63344da6a5e6b60a52541a6e",
	"http/plain/no-rules/off/responses-plain":                                  "a5f526eaa5aab8b24171515f",
	"http/plain/no-rules/off/responses-large-nonstream":                        "9f398a8b3afad5beb051b083",
	"http/plain/no-rules/off/responses-image-tools":                            "6fc43a23b47fdb53fc19fc25",
	"http/plain/no-rules/off/responses-input-image-tools":                      "0c0edcb07e9979ac57a47ef8",
	"http/plain/no-rules/off/responses-input-image-tools-only":                 "47a5fcf3f5b4ff4c10108e92",
	"http/plain/no-rules/off/responses-snake-tier-after-input":                 "72d223bf2f5ed45b14365e8e",
	"http/plain/no-rules/off/responses-camel-tier-before-input":                "72d223bf2f5ed45b14365e8e",
	"http/plain/no-rules/off/responses-both-tiers":                             "61598d10c7de31d0ef2388b1",
	"http/plain/no-rules/off/responses-priority-tier":                          "3071b45029b4b84406c2e0e3",
	"http/plain/no-rules/off/responses-metadata":                               "f788a3b350073365e084b7d8",
	"http/plain/no-rules/off/responses-metadata-session-b":                     "31838b976687228d6ffff82e",
	"http/plain/no-rules/off/responses-continuation":                           "82ea13f5eafd22d0d73dffdd",
	"http/plain/no-rules/off/chat-plain":                                       "211dbd398d9eddf3b5db6dcb",
	"http/plain/no-rules/off/chat-nonstream-tools-tier":                        "666ba0a86769884ec5474845",
	"http/plain/no-rules/off/chat-response-format":                             "55f6908fea9fb6bbd0cee485",
	"http/plain/rules/off/responses-plain":                                     "aa980a4ca7474e534a2ac146",
	"http/plain/rules/off/responses-large-nonstream":                           "4f09636a6810e56aa6ff6ac7",
	"http/plain/rules/off/responses-image-tools":                               "4747e9b6c8d6b78c4da1b2e3",
	"http/plain/rules/off/responses-input-image-tools":                         "0c0edcb07e9979ac57a47ef8",
	"http/plain/rules/off/responses-input-image-tools-only":                    "7eb76eecda496cb836109502",
	"http/plain/rules/off/responses-snake-tier-after-input":                    "91dcf4a022943916c7ff05ea",
	"http/plain/rules/off/responses-camel-tier-before-input":                   "91dcf4a022943916c7ff05ea",
	"http/plain/rules/off/responses-both-tiers":                                "4370a326487d797743c2edc1",
	"http/plain/rules/off/responses-priority-tier":                             "c1c1cf8544390c1fe177c41c",
	"http/plain/rules/off/responses-metadata":                                  "440f53290fc547b611d30de0",
	"http/plain/rules/off/responses-metadata-session-b":                        "31838b976687228d6ffff82e",
	"http/plain/rules/off/responses-continuation":                              "1ba649203a202ed3b4a86f6a",
	"http/plain/rules/off/chat-plain":                                          "7904ee8fdb1018fae500816f",
	"http/plain/rules/off/chat-nonstream-tools-tier":                           "6c988e6d2d66d66ea44fdf5b",
	"http/plain/rules/off/chat-response-format":                                "ab678027459a8359b1008449",
	"http/single-machine/no-rules/off/responses-plain":                         "1b4d450a33fd3a3a7e963bdb",
	"http/single-machine/no-rules/off/responses-large-nonstream":               "2ccee6d148d77d214c52aff6",
	"http/single-machine/no-rules/off/responses-image-tools":                   "e4527f497240eb8f1f4e1306",
	"http/single-machine/no-rules/off/responses-input-image-tools":             "56af9d8516271f9fd448e2b0",
	"http/single-machine/no-rules/off/responses-input-image-tools-only":        "4361a73b87eafaf3f87e2b9d",
	"http/single-machine/no-rules/off/responses-snake-tier-after-input":        "731da0a7ef73bba215144817",
	"http/single-machine/no-rules/off/responses-camel-tier-before-input":       "731da0a7ef73bba215144817",
	"http/single-machine/no-rules/off/responses-both-tiers":                    "06692d5997dab466e0c61d20",
	"http/single-machine/no-rules/off/responses-priority-tier":                 "10618408e1a07473355fbbe7",
	"http/single-machine/no-rules/off/responses-metadata":                      "9f2e633179322c11706aa346",
	"http/single-machine/no-rules/off/responses-metadata-session-b":            "1fda51af57959a6c03d6cf9e",
	"http/single-machine/no-rules/off/responses-continuation":                  "53320a80ce9ff36af6d94f7e",
	"http/single-machine/no-rules/off/chat-plain":                              "d2ec8e0637af057ad43332b6",
	"http/single-machine/no-rules/off/chat-nonstream-tools-tier":               "683b96132e8e0aa2c0bd558f",
	"http/single-machine/no-rules/off/chat-response-format":                    "7af467f7b884ee834a90445d",
	"http/single-machine/rules/off/responses-plain":                            "53aaec90f893948c79db6b11",
	"http/single-machine/rules/off/responses-large-nonstream":                  "15a1462daf4eb4f9f3ead764",
	"http/single-machine/rules/off/responses-image-tools":                      "6366801e32cffbecb9c54f9f",
	"http/single-machine/rules/off/responses-input-image-tools":                "56af9d8516271f9fd448e2b0",
	"http/single-machine/rules/off/responses-input-image-tools-only":           "8958d7403d2b38f83ed1e252",
	"http/single-machine/rules/off/responses-snake-tier-after-input":           "076275a53c7ef658d3a86882",
	"http/single-machine/rules/off/responses-camel-tier-before-input":          "076275a53c7ef658d3a86882",
	"http/single-machine/rules/off/responses-both-tiers":                       "b686dd8a4d3a587a7f4ad648",
	"http/single-machine/rules/off/responses-priority-tier":                    "cb4a167a02f43e361747c16c",
	"http/single-machine/rules/off/responses-metadata":                         "319c0ca310fef222c83bd775",
	"http/single-machine/rules/off/responses-metadata-session-b":               "1fda51af57959a6c03d6cf9e",
	"http/single-machine/rules/off/responses-continuation":                     "4f03bc69927eceaf5f231868",
	"http/single-machine/rules/off/chat-plain":                                 "fbc7c80e5185d8f83eb39cff",
	"http/single-machine/rules/off/chat-nonstream-tools-tier":                  "f4ed12942550e6d30c0bbd2b",
	"http/single-machine/rules/off/chat-response-format":                       "3bcf7bb866294e6eec883581",
	"http/promax/no-rules/off/responses-plain":                                 "cc7cd935f0b34dae2992bae0",
	"http/promax/no-rules/off/responses-large-nonstream":                       "7c09d8bad7e8b5b9919056ea",
	"http/promax/no-rules/off/responses-image-tools":                           "ccd8eff55e2ec161cafa5be4",
	"http/promax/no-rules/off/responses-input-image-tools":                     "9d936becd3632bd264e0b6d3",
	"http/promax/no-rules/off/responses-input-image-tools-only":                "0312fd1e0baf00a0a958ee47",
	"http/promax/no-rules/off/responses-snake-tier-after-input":                "585c820e14f2ea2185b8da69",
	"http/promax/no-rules/off/responses-camel-tier-before-input":               "585c820e14f2ea2185b8da69",
	"http/promax/no-rules/off/responses-both-tiers":                            "a4034ab3f446fadb63d01853",
	"http/promax/no-rules/off/responses-priority-tier":                         "c8430ead748c19a30a2d8fcd",
	"http/promax/no-rules/off/responses-metadata":                              "eda8b801a7221eb6a02c643e",
	"http/promax/no-rules/off/responses-metadata-session-b":                    "052c9a05b54aa8f481ac5865",
	"http/promax/no-rules/off/responses-continuation":                          "0721e75e3cdbc375fb372ed0",
	"http/promax/no-rules/off/chat-plain":                                      "f70db75b2fcc41bec534be4a",
	"http/promax/no-rules/off/chat-nonstream-tools-tier":                       "b07ea16e6408fd4b122d8788",
	"http/promax/no-rules/off/chat-response-format":                            "223bdfa07ab6947a8100e58f",
	"http/promax/no-rules/off/responses-ultrafast-snake":                       "7b135e1a0382e5950b26731e",
	"http/promax/no-rules/off/responses-ultrafast-camel":                       "c6cb939fe854125548c8bb3d",
	"http/promax/no-rules/off/responses-daybreak-alias":                        "4ae92d090fdecbe5ac32d6c3",
	"http/promax/no-rules/off/responses-daybreak-explicit":                     "f831568e949df331607cbb48",
	"http/promax/rules/off/responses-plain":                                    "e711fd119e1e4b7fa7f1a320",
	"http/promax/rules/off/responses-large-nonstream":                          "d0845661a7338fba53c1b521",
	"http/promax/rules/off/responses-image-tools":                              "39a6ee757feaf72e63503732",
	"http/promax/rules/off/responses-input-image-tools":                        "9d936becd3632bd264e0b6d3",
	"http/promax/rules/off/responses-input-image-tools-only":                   "46e3c51cd1aa5210301b61c8",
	"http/promax/rules/off/responses-snake-tier-after-input":                   "5d5476629e351aa148df15ce",
	"http/promax/rules/off/responses-camel-tier-before-input":                  "5d5476629e351aa148df15ce",
	"http/promax/rules/off/responses-both-tiers":                               "01caef2f913886949e048cab",
	"http/promax/rules/off/responses-priority-tier":                            "a725fc0f49745673dfb0627e",
	"http/promax/rules/off/responses-metadata":                                 "d8ebe7b81cad2654ba3828b6",
	"http/promax/rules/off/responses-metadata-session-b":                       "052c9a05b54aa8f481ac5865",
	"http/promax/rules/off/responses-continuation":                             "0ff51ecd14acd9922d23c6d6",
	"http/promax/rules/off/chat-plain":                                         "683030678fb74eddce90a205",
	"http/promax/rules/off/chat-nonstream-tools-tier":                          "72ace2302e26cad2834225cf",
	"http/promax/rules/off/chat-response-format":                               "fde72d2c683b0e7351fda749",
	"http/promax/rules/off/responses-ultrafast-snake":                          "5a2ab59a73c9cc9b44f746d3",
	"http/promax/rules/off/responses-ultrafast-camel":                          "79076c8dcac9c1b9c3e7ea4c",
	"http/promax/rules/off/responses-daybreak-alias":                           "77d64422649965e464932693",
	"http/promax/rules/off/responses-daybreak-explicit":                        "03bea2df671caf63db45737b",
	"ws/single-machine/no-rules/turn_only/responses-plain":                     "889f08b4833f0bebaf7c997d",
	"ws/single-machine/no-rules/turn_only/responses-large-nonstream":           "74930bc790b2125d45e7b5a4",
	"ws/single-machine/no-rules/turn_only/responses-image-tools":               "6ffac6830f1c60ac861ab8a0",
	"ws/single-machine/no-rules/turn_only/responses-input-image-tools":         "56af9d8516271f9fd448e2b0",
	"ws/single-machine/no-rules/turn_only/responses-input-image-tools-only":    "3d1ca6102458d9bf98cffd46",
	"ws/single-machine/no-rules/turn_only/responses-snake-tier-after-input":    "b626116b693426e972f476c5",
	"ws/single-machine/no-rules/turn_only/responses-camel-tier-before-input":   "b626116b693426e972f476c5",
	"ws/single-machine/no-rules/turn_only/responses-both-tiers":                "564381b71a1b8c704e36161d",
	"ws/single-machine/no-rules/turn_only/responses-priority-tier":             "10618408e1a07473355fbbe7",
	"ws/single-machine/no-rules/turn_only/responses-metadata":                  "8b685e96e9a5429d40f92772",
	"ws/single-machine/no-rules/turn_only/responses-metadata-session-b":        "3959674348d8822935608bd9",
	"ws/single-machine/no-rules/turn_only/responses-continuation":              "3dacb6823b2fa55a2674f369",
	"ws/single-machine/no-rules/turn_only/chat-plain":                          "447552d284095ec117b33976",
	"ws/single-machine/no-rules/turn_only/chat-nonstream-tools-tier":           "9305c069ec7378ec3aeeb918",
	"ws/single-machine/no-rules/turn_only/chat-response-format":                "529de02bfc33b229d97d0662",
	"ws/single-machine/rules/consistent/responses-plain":                       "65d887f77d64b46b3be610bb",
	"ws/single-machine/rules/consistent/responses-large-nonstream":             "6fb2cdc899e42541450331c3",
	"ws/single-machine/rules/consistent/responses-image-tools":                 "a220641c97feb475780a7eb6",
	"ws/single-machine/rules/consistent/responses-input-image-tools":           "56af9d8516271f9fd448e2b0",
	"ws/single-machine/rules/consistent/responses-input-image-tools-only":      "dac49c1d805173297b312822",
	"ws/single-machine/rules/consistent/responses-snake-tier-after-input":      "e93690d2e94091b10e2de152",
	"ws/single-machine/rules/consistent/responses-camel-tier-before-input":     "e93690d2e94091b10e2de152",
	"ws/single-machine/rules/consistent/responses-both-tiers":                  "c20020fb0574e99ee62a4b6f",
	"ws/single-machine/rules/consistent/responses-priority-tier":               "cb4a167a02f43e361747c16c",
	"ws/single-machine/rules/consistent/responses-metadata":                    "a04db9282c175d35b033d59d",
	"ws/single-machine/rules/consistent/responses-metadata-session-b":          "3959674348d8822935608bd9",
	"ws/single-machine/rules/consistent/responses-continuation":                "9ad2e343caa8c2e34d9d0226",
	"ws/single-machine/rules/consistent/chat-plain":                            "86d32a4f2be33887cb1ede19",
	"ws/single-machine/rules/consistent/chat-nonstream-tools-tier":             "03faba9a06ee87f2e068d7e7",
	"ws/single-machine/rules/consistent/chat-response-format":                  "0ce996607024b4e0e96f12aa",
	"http/single-machine/no-rules/turn_only/responses-plain":                   "1b4d450a33fd3a3a7e963bdb",
	"http/single-machine/no-rules/turn_only/responses-large-nonstream":         "2ccee6d148d77d214c52aff6",
	"http/single-machine/no-rules/turn_only/responses-image-tools":             "e4527f497240eb8f1f4e1306",
	"http/single-machine/no-rules/turn_only/responses-input-image-tools":       "56af9d8516271f9fd448e2b0",
	"http/single-machine/no-rules/turn_only/responses-input-image-tools-only":  "4361a73b87eafaf3f87e2b9d",
	"http/single-machine/no-rules/turn_only/responses-snake-tier-after-input":  "731da0a7ef73bba215144817",
	"http/single-machine/no-rules/turn_only/responses-camel-tier-before-input": "731da0a7ef73bba215144817",
	"http/single-machine/no-rules/turn_only/responses-both-tiers":              "06692d5997dab466e0c61d20",
	"http/single-machine/no-rules/turn_only/responses-priority-tier":           "10618408e1a07473355fbbe7",
	"http/single-machine/no-rules/turn_only/responses-metadata":                "38b870164797950d5eebdf99",
	"http/single-machine/no-rules/turn_only/responses-metadata-session-b":      "1fda51af57959a6c03d6cf9e",
	"http/single-machine/no-rules/turn_only/responses-continuation":            "53320a80ce9ff36af6d94f7e",
	"http/single-machine/no-rules/turn_only/chat-plain":                        "d2ec8e0637af057ad43332b6",
	"http/single-machine/no-rules/turn_only/chat-nonstream-tools-tier":         "683b96132e8e0aa2c0bd558f",
	"http/single-machine/no-rules/turn_only/chat-response-format":              "7af467f7b884ee834a90445d",
}
