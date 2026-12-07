package proxy

import (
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
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// This test pins the exact upstream request (body bytes as sent, plus every
// header) produced by the HTTP /v1/responses and downstream WebSocket ingress
// paths for representative request bodies. The expected digests were recorded
// by running this same file on the baseline commit cbfb6076, before request
// paths started sharing one top-level scan per body version; reads were
// changed, writes were not, so the upstream fingerprint must stay identical.
//
// Regenerate (only when an intended outbound change lands) with
// OUTBOUND_BASELINE_PRINT=1 go test ./proxy -run TestOutboundRequestBytesMatchBaseline -v

type outboundCapture struct {
	headers http.Header
	body    []byte
}

func outboundLargeInput(items int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < items; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d: service_tier serviceTier \"model\" tools metadata %s"}]}`, i, strings.Repeat("x", 96))
		if i%7 == 3 {
			fmt.Fprintf(&b, `,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer %d"}]}`, i)
		}
	}
	b.WriteByte(']')
	return b.String()
}

func outboundBaselineCases() []struct{ name, body string } {
	large := outboundLargeInput(1500)
	return []struct{ name, body string }{
		{"plain", `{"model":"gpt-5.5","input":"hello","stream":true}`},
		{"large-input-tier-after", `{"model":"gpt-5.5","input":` + large + `,"stream":true,"service_tier":"priority","prompt_cache_key":"client-cache","store":false}`},
		{"camel-tier-before-input", `{"serviceTier":"fast","model":"gpt-5.5","stream":true,"input":` + large + `}`},
		{"both-tiers", `{"model":"gpt-5.5","service_tier":"flex","serviceTier":"priority","input":"hi","stream":true}`},
		{"default-tier-and-strip-fields", `{"model":"gpt-5.5","input":"hi","stream":true,"service_tier":"default","prompt_cache_retention":"24h","safety_identifier":"u1","disable_response_storage":true,"user":"someone"}`},
		{"image-and-search-tools", `{"model":"gpt-5.5","stream":true,"input":` + large + `,"tools":[{"type":"image_generation"},{"type":"web_search"},{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}],"tool_choice":"auto","parallel_tool_calls":true}`},
		{"metadata", `{"model":"gpt-5.5","instructions":"You are Codex.","input":` + large + `,"stream":true,"metadata":{"a":"b"},"client_metadata":{"x-codex-installation-id":"caller-device","installation_id":"caller-install","session_id":"sess-a","thread_id":"thread-a","x-codex-window-id":"win-a","turn_id":"0192f0a0-0000-7000-8000-000000000001","x-codex-turn-metadata":"{\"turn_id\":\"0192f0a0-0000-7000-8000-000000000001\",\"request_kind\":\"turn\"}"}}`},
		{"reasoning-and-schema", `{"model":"gpt-5.5","input":"hi","stream":true,"reasoning":{"effort":"high","summary":"auto"},"text":{"format":{"type":"json_schema","name":"r","strict":true,"schema":{"type":"object","properties":{"s":{"type":"string","minLength":2,"maxLength":5}},"required":["s"],"additionalProperties":false}}}}`},
		{"duplicate-members", `{"model":"gpt-5.5","stream":true,"stream":false,"service_tier":"priority","service_tier":"flex","input":"hi","reasoning":{"effort":"low"},"reasoning":{"effort":"high"}}`},
		{"lite-signal", `{"model":"gpt-5.5","input":"hi","stream":true,"client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"}}`},
		{"escaped-keys", `{"model":"gpt-5.5","input":"hi","stream":true,"service_tier":"fast","instructions":"line\nbreak é \"quoted\""}`},
	}
}

// One path per rule: params is a Go map, so several paths in one rule are
// applied in random order.
const outboundBaselinePayloadRules = `{
	"default":[{"models":["*"],"params":{"metadata.gateway":"c2a"}},{"models":["*"],"params":{"text.verbosity":"low"}}],
	"override":[{"models":["gpt-5.5"],"exist":["reasoning"],"params":{"reasoning.summary":"detailed"}}],
	"append":[{"models":["*"],"params":{"instructions":"Be brief."}}],
	"filter":[{"models":["*"],"params":["user"]}]
}`

func outboundDigest(capture outboundCapture) string {
	names := make([]string, 0, len(capture.headers))
	for name := range capture.headers {
		names = append(names, name)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		fmt.Fprintf(h, "%s=%q\n", name, capture.headers[name])
	}
	fmt.Fprintf(h, "\nbody=%d\n", len(capture.body))
	h.Write(capture.body)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func TestOutboundRequestBytesMatchBaseline(t *testing.T) {
	got, order := runOutboundRequestBaseline(t, outboundBaselineRun{})
	if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
		var b strings.Builder
		for _, key := range order {
			fmt.Fprintf(&b, "\t%q: %q,\n", key, got[key])
		}
		t.Logf("digests:\n%s", b.String())
		return
	}
	checkOutboundBaselineDigests(t, got, order)
}

// outboundBaselineRun adapts one run of the baseline cases; the zero value
// serves them straight from the handlers.
type outboundBaselineRun struct {
	// middleware, if set, is installed on each router ahead of the handlers.
	middleware func(router *gin.Engine)
	// afterCases, if set, runs against each router's server once its cases
	// are done; take returns the one upstream request the last downstream
	// request caused.
	afterCases func(t *testing.T, server *httptest.Server, take func(*testing.T) outboundCapture)
	// payloadRules, if set, replaces outboundBaselinePayloadRules in the
	// "rules" variant (the "no-rules" variant is unchanged).
	payloadRules string
}

// runOutboundRequestBaseline sends every baseline case over HTTP and over a
// downstream WebSocket, per account and payload-rule variant, and returns
// the digest of the upstream request each one caused, keyed and in order.
func runOutboundRequestBaseline(t *testing.T, run outboundBaselineRun) (map[string]string, []string) {
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	oldRuntime, oldResin, oldWS, oldRules := CurrentRuntimeSettings(), resinCfg.Load(), WebsocketExecuteFunc, CurrentPayloadRules()
	runtime := oldRuntime
	runtime.CodexForceWebsocket = false
	runtime.CodexWSSilentRetry = false
	runtime.CodexWSSilentRetries = 0
	ApplyRuntimeSettings(runtime)
	t.Cleanup(func() {
		ApplyRuntimeSettings(oldRuntime)
		resinCfg.Store(oldResin)
		WebsocketExecuteFunc = oldWS
		currentPayloadRuleSet.Store(oldRules)
	})
	WebsocketExecuteFunc = nil

	var mu sync.Mutex
	var captures []outboundCapture
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		captures = append(captures, outboundCapture{headers: r.Header.Clone(), body: raw})
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_fixture\"}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"completed\",\"output\":[]}}\n\n")
	}))
	t.Cleanup(upstream.Close)
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "outbound-baseline-fixture"})

	takeCapture := func(t *testing.T) outboundCapture {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(captures) != 1 {
			t.Fatalf("expected exactly one upstream request, got %d", len(captures))
		}
		capture := captures[0]
		captures = nil
		return capture
	}

	accounts := map[string]func() *auth.Account{
		"plain": func() *auth.Account {
			return &auth.Account{DBID: 7, AccountID: "acct-fixture-7", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady}
		},
		"single-machine": func() *auth.Account {
			return &auth.Account{DBID: 8, AccountID: "acct-fixture-8", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady,
				CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow}
		},
	}
	downstreamHeaders := http.Header{
		"User-Agent": {"codex_cli_rs/0.160.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10"},
		"Originator": {"codex_cli_rs"},
		"Session_id": {"0192f0a0-0000-7000-8000-00000000abcd"},
		"Version":    {"0.160.0"},
	}

	rulesVariant := outboundBaselinePayloadRules
	if run.payloadRules != "" {
		rulesVariant = run.payloadRules
	}
	got := map[string]string{}
	var order []string
	for _, accountName := range []string{"plain", "single-machine"} {
		for _, rules := range []string{"", rulesVariant} {
			if err := SetPayloadRulesJSON(rules); err != nil {
				t.Fatal(err)
			}
			store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0, MaxRateLimitRetries: 0})
			store.SetRetryIntervalMS(0)
			store.AddAccount(accounts[accountName]())
			h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
			router := gin.New()
			if run.middleware != nil {
				run.middleware(router)
			}
			router.POST("/v1/responses", h.Responses)
			router.GET("/v1/responses", h.ResponsesWebSocket)
			server := httptest.NewServer(router)

			rulesName := "no-rules"
			if rules != "" {
				rulesName = "rules"
			}
			for _, tc := range outboundBaselineCases() {
				key := fmt.Sprintf("%s/%s/http/%s", accountName, rulesName, tc.name)
				req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/responses", strings.NewReader(tc.body))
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
					t.Fatalf("%s: status %d: %.300s", key, resp.StatusCode, respBody)
				}
				got[key] = outboundDigest(takeCapture(t))
				order = append(order, key)

				key = fmt.Sprintf("%s/%s/ws/%s", accountName, rulesName, tc.name)
				frame, err := sjson.SetBytes([]byte(tc.body), "type", "response.create")
				if err != nil {
					t.Fatal(err)
				}
				dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
				conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", downstreamHeaders)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
					t.Fatal(err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				for done := false; !done; {
					_, event, err := conn.ReadMessage()
					if err != nil {
						t.Fatalf("%s: %v", key, err)
					}
					switch gjson.GetBytes(event, "type").String() {
					case "response.completed":
						done = true
					case "error":
						t.Fatalf("%s: %s", key, event)
					}
				}
				_ = conn.Close()
				got[key] = outboundDigest(takeCapture(t))
				order = append(order, key)
			}
			if run.afterCases != nil {
				run.afterCases(t, server, takeCapture)
			}
			server.Close()
			store.Stop()
		}
	}
	return got, order
}

func checkOutboundBaselineDigests(t *testing.T, got map[string]string, order []string) {
	t.Helper()
	if len(order) != len(outboundBaselineDigests) {
		t.Errorf("ran %d cases, baseline has %d", len(order), len(outboundBaselineDigests))
	}
	for _, key := range order {
		want, ok := outboundBaselineDigests[key]
		if !ok {
			t.Errorf("%s: no baseline digest recorded", key)
			continue
		}
		if got[key] != want {
			t.Errorf("%s: outbound request changed: digest %s, baseline %s", key, got[key], want)
		}
	}
}

// Recorded on cbfb6076 (see the comment at the top of this file).
var outboundBaselineDigests = map[string]string{
	"plain/no-rules/http/plain":                                  "1db4d7084e8bcd04a2053901",
	"plain/no-rules/ws/plain":                                    "3483b42e9f3e4e781e32d008",
	"plain/no-rules/http/large-input-tier-after":                 "ce8ff777c003ad2498b18688",
	"plain/no-rules/ws/large-input-tier-after":                   "ce8ff777c003ad2498b18688",
	"plain/no-rules/http/camel-tier-before-input":                "4e149eee416b4574ca6c44b0",
	"plain/no-rules/ws/camel-tier-before-input":                  "762c8af00a1a21fe84b00453",
	"plain/no-rules/http/both-tiers":                             "3745e1def5ff7c9ab737bfc1",
	"plain/no-rules/ws/both-tiers":                               "858b4eab6914a4930f3b746f",
	"plain/no-rules/http/default-tier-and-strip-fields":          "3745e1def5ff7c9ab737bfc1",
	"plain/no-rules/ws/default-tier-and-strip-fields":            "858b4eab6914a4930f3b746f",
	"plain/no-rules/http/image-and-search-tools":                 "346080132f73d0ce9751c96f",
	"plain/no-rules/ws/image-and-search-tools":                   "9380433f2d20542d17cc3103",
	"plain/no-rules/http/metadata":                               "bc516384ece4c12bac28a121",
	"plain/no-rules/ws/metadata":                                 "fc6c731587470d36fa5df17b",
	"plain/no-rules/http/reasoning-and-schema":                   "80a238528b8a9a41256ac723",
	"plain/no-rules/ws/reasoning-and-schema":                     "c73af27b553c4efe9fc1490f",
	"plain/no-rules/http/duplicate-members":                      "c76ba28310e101b01ef97ab8",
	"plain/no-rules/ws/duplicate-members":                        "cc2fcd096d5fc411b67a9e68",
	"plain/no-rules/http/lite-signal":                            "b0ce1adbf76be7718dfe829f",
	"plain/no-rules/ws/lite-signal":                              "40987eb3c971bf9beeb3e6c6",
	"plain/no-rules/http/escaped-keys":                           "50055eb289ca67755f2a4ca1",
	"plain/no-rules/ws/escaped-keys":                             "01d5194815e9bef9d2f939fe",
	"plain/rules/http/plain":                                     "8bb35e4792b038cf0ff39303",
	"plain/rules/ws/plain":                                       "018b1bc3464803905df3e9a5",
	"plain/rules/http/large-input-tier-after":                    "b91fa9390577cb711ff43599",
	"plain/rules/ws/large-input-tier-after":                      "b91fa9390577cb711ff43599",
	"plain/rules/http/camel-tier-before-input":                   "15fcfd809e325406dac0ea6c",
	"plain/rules/ws/camel-tier-before-input":                     "6af2da7981a2f876fdfa18cb",
	"plain/rules/http/both-tiers":                                "413c46e5bfff84f60c426300",
	"plain/rules/ws/both-tiers":                                  "fa270a9e7cf2f5d26d9bff9a",
	"plain/rules/http/default-tier-and-strip-fields":             "413c46e5bfff84f60c426300",
	"plain/rules/ws/default-tier-and-strip-fields":               "fa270a9e7cf2f5d26d9bff9a",
	"plain/rules/http/image-and-search-tools":                    "344df0b5b570934fd98d2276",
	"plain/rules/ws/image-and-search-tools":                      "01452186ee4f1cc205941bff",
	"plain/rules/http/metadata":                                  "456cbab25e34c6610c0edea9",
	"plain/rules/ws/metadata":                                    "d12beaecae4da51cd8576ef7",
	"plain/rules/http/reasoning-and-schema":                      "2d5bfa32e9dfbfb23e984e73",
	"plain/rules/ws/reasoning-and-schema":                        "343486ff6f34ad68b18894c0",
	"plain/rules/http/duplicate-members":                         "e0c26328b59f9e83e9d43544",
	"plain/rules/ws/duplicate-members":                           "cf4da805445fec0022d1c467",
	"plain/rules/http/lite-signal":                               "ac9596d0ea0b990743b1cd1d",
	"plain/rules/ws/lite-signal":                                 "6c71c98466d731d3471f74d7",
	"plain/rules/http/escaped-keys":                              "0e7bf2de2a70b41cf0e803d6",
	"plain/rules/ws/escaped-keys":                                "14c3495660b07d30104adfc0",
	"single-machine/no-rules/http/plain":                         "e13002f3facc8a96f0ccf845",
	"single-machine/no-rules/ws/plain":                           "1146b28634402c79d22821ab",
	"single-machine/no-rules/http/large-input-tier-after":        "740ebcfc446f0d754c28c0f8",
	"single-machine/no-rules/ws/large-input-tier-after":          "740ebcfc446f0d754c28c0f8",
	"single-machine/no-rules/http/camel-tier-before-input":       "6672e6a09c78f9eaf91332da",
	"single-machine/no-rules/ws/camel-tier-before-input":         "c4e8a7509deb67fd81eb1e76",
	"single-machine/no-rules/http/both-tiers":                    "49b24a646774695d8230e1bc",
	"single-machine/no-rules/ws/both-tiers":                      "9b24b2706fbe7f010870eb42",
	"single-machine/no-rules/http/default-tier-and-strip-fields": "49b24a646774695d8230e1bc",
	"single-machine/no-rules/ws/default-tier-and-strip-fields":   "9b24b2706fbe7f010870eb42",
	"single-machine/no-rules/http/image-and-search-tools":        "b74af5c7addae226189e1fa1",
	"single-machine/no-rules/ws/image-and-search-tools":          "b5edbe072c9ee4776979ea82",
	"single-machine/no-rules/http/metadata":                      "4773fbbc86f9161cd1513d0d",
	"single-machine/no-rules/ws/metadata":                        "369259d31ab9f0fc55bedf72",
	"single-machine/no-rules/http/reasoning-and-schema":          "bb662e5de2b02279dad1271e",
	"single-machine/no-rules/ws/reasoning-and-schema":            "c55e22cbc919a4d58bb651fb",
	"single-machine/no-rules/http/duplicate-members":             "e33ee62df04fa8ca59f4162e",
	"single-machine/no-rules/ws/duplicate-members":               "97a887192d447e0de0352efd",
	"single-machine/no-rules/http/lite-signal":                   "05e51458238366daa0e58dfa",
	"single-machine/no-rules/ws/lite-signal":                     "02af013e0996bd1d032942ed",
	"single-machine/no-rules/http/escaped-keys":                  "bf2f57241ddde65851ae5046",
	"single-machine/no-rules/ws/escaped-keys":                    "f3dfca64f79069907c66c0e2",
	"single-machine/rules/http/plain":                            "432ebfd9e9230eea008e0087",
	"single-machine/rules/ws/plain":                              "02170bd06d977f201cb7a2e9",
	"single-machine/rules/http/large-input-tier-after":           "f39b60477249323cbae45499",
	"single-machine/rules/ws/large-input-tier-after":             "f39b60477249323cbae45499",
	"single-machine/rules/http/camel-tier-before-input":          "044de07d19956fc410c9251c",
	"single-machine/rules/ws/camel-tier-before-input":            "51cc21f29b206746ab9502d6",
	"single-machine/rules/http/both-tiers":                       "24335e7f2f0fbb23b5424448",
	"single-machine/rules/ws/both-tiers":                         "e5f12a8f153e06a5fb89ca13",
	"single-machine/rules/http/default-tier-and-strip-fields":    "24335e7f2f0fbb23b5424448",
	"single-machine/rules/ws/default-tier-and-strip-fields":      "e5f12a8f153e06a5fb89ca13",
	"single-machine/rules/http/image-and-search-tools":           "d481fb3f04251e020cdbefdf",
	"single-machine/rules/ws/image-and-search-tools":             "6cfd525eb63fe3398bb7b75c",
	"single-machine/rules/http/metadata":                         "900fa720d11869ea531ae6d9",
	"single-machine/rules/ws/metadata":                           "36d642aff322e6430a2283ab",
	"single-machine/rules/http/reasoning-and-schema":             "62a769d0b460c671e0062566",
	"single-machine/rules/ws/reasoning-and-schema":               "67cb195fe41350c4115a2374",
	"single-machine/rules/http/duplicate-members":                "3b92fa111c2b45a8e1b7016f",
	"single-machine/rules/ws/duplicate-members":                  "fe27607b1112a898ca072022",
	"single-machine/rules/http/lite-signal":                      "8c3c76bd0992f734fc403507",
	"single-machine/rules/ws/lite-signal":                        "52cd8715532f12340f01c99e",
	"single-machine/rules/http/escaped-keys":                     "8242c92d60cdbd0391ec7c96",
	"single-machine/rules/ws/escaped-keys":                       "d21de5e29023089dbde18711",
}
