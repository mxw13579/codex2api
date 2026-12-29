package wsrelay

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// The settings the pool runs with that the chain baseline leaves out: the API
// key strips image tools, the request filter reads the conversation, accounts
// converge every client identifier. Together they rewrite the body around ten
// times per request, which is where a carried-over field snapshot could go
// wrong.
//
// The digests were recorded by running this file on 120d08d4, before rewrites
// carried the snapshot over. Print new ones with OUTBOUND_BASELINE_PRINT=1.
var productionShapeDigests = map[string]string{
	"off/codex-turn":                "3117be2f469f78ca0dcee96f",
	"off/tools-in-input":            "9f214a4249ed11ced577be5e",
	"off/metadata-first":            "0da808c2e615ca8e16160f1c",
	"off/web-search-history":        "bcd77e1814e1f57f83416436",
	"off/image-tools-only":          "e2daafe238b4112e63bc29b0",
	"off/compaction-history":        "0f71c8ff0eecc0eff9952867",
	"consistent/codex-turn":         "a022515224ac53a4fade7a00",
	"consistent/tools-in-input":     "151f3df2c3dfa8dac2320874",
	"consistent/metadata-first":     "e8d6eef0b400673c927445a3",
	"consistent/web-search-history": "bcd77e1814e1f57f83416436",
	"consistent/image-tools-only":   "e2daafe238b4112e63bc29b0",
	"consistent/compaction-history": "e0a67ba0fa73ea9f001966ad",
	"turn_only/codex-turn":          "c459c020b6b6ffb8b4c8899c",
	"turn_only/tools-in-input":      "19f969568ea579aaa22a7467",
	"turn_only/metadata-first":      "34eb501d73eca26020551067",
	"turn_only/web-search-history":  "bcd77e1814e1f57f83416436",
	"turn_only/image-tools-only":    "e2daafe238b4112e63bc29b0",
	"turn_only/compaction-history":  "992d890f833aab9a29487fc2",
}

func productionShapeInput(turns int, extra ...string) string {
	items := make([]string, 0, turns*5+len(extra))
	for i := 0; i < turns; i++ {
		items = append(items,
			fmt.Sprintf(`{"type":"message","role":"user","content":[{"type":"input_text","text":"Step %d: inspect image_gen usage, 修复 the \"failing\" test"}]}`, i),
			fmt.Sprintf(`{"type":"reasoning","summary":[],"encrypted_content":"%s"}`, strings.Repeat("gAAAAABo", 300)),
			fmt.Sprintf(`{"type":"function_call","name":"shell","call_id":"call_%d","arguments":"{\"command\":[\"bash\",\"-lc\",\"rg -n \\\"TODO\\\" src\"]}"}`, i),
			fmt.Sprintf(`{"type":"function_call_output","call_id":"call_%d","output":"%s"}`, i, strings.Repeat(`src/main.go:42:\tfmt.Println(\"x\") // <tag>\n`, 60)),
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Found it."}]}`)
	}
	return "[" + strings.Join(append(items, extra...), ",") + "]"
}

const (
	productionShapeTools    = `"tools":[{"type":"function","name":"shell","parameters":{"type":"object","properties":{"zeta":{"type":"string"},"alpha":{"type":"string","minLength":1}}}},{"type":"image_generation"},{"type":"namespace","name":"image_gen","tools":[]},{"type":"web_search"}],"tool_choice":"auto"`
	productionShapeMetadata = `"client_metadata":{"x-codex-installation-id":"caller-device","session_id":"sess-a","thread_id":"thread-a","x-codex-window-id":"win-a:0","window_id":"win-a","turn_id":"0192f0a0-0000-7000-8000-000000000001","root_turn_id":"0192f0a0-0000-7000-8000-000000000001","turn_started_at_unix_ms":1767000000000,"x-codex-turn-state":"state-1","x-codex-turn-metadata":"{\"installation_id\":\"caller-device\",\"session_id\":\"sess-a\",\"thread_id\":\"thread-a\",\"turn_id\":\"0192f0a0-0000-7000-8000-000000000001\",\"request_kind\":\"turn\"}"}`
	productionShapeTail     = `"parallel_tool_calls":true,"reasoning":{"effort":"high","summary":"auto"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"sess-a"`
	productionShapeLite     = `{"type":"additional_tools","tools":[{"type":"image_generation"},{"type":"function","name":"keep","parameters":{"type":"object","properties":{}}}]}`
)

func productionShapeCases(turns int) []struct{ name, body string } {
	user := `{"type":"message","role":"user","content":[{"type":"input_text","text":"now fix it"}]}`
	return []struct{ name, body string }{
		{"codex-turn", `{"model":"gpt-5.5","instructions":"You are Codex.\nBe brief.","input":` + productionShapeInput(turns) + `,` + productionShapeTools + `,` + productionShapeTail + `,` + productionShapeMetadata + `}`},
		{"tools-in-input", `{"model":"gpt-5.5","input":` + productionShapeInput(turns, productionShapeLite, user) + `,` + productionShapeTail + `,` + productionShapeMetadata + `}`},
		{"metadata-first", `{ ` + productionShapeMetadata + ` , "stream" : true , "model" : "gpt-5.5" , "input" : ` + productionShapeInput(turns, user) + ` , "tool_choice":{"type":"image_generation"}, "prompt_cache_retention":"24h","safety_identifier":"u" }`},
		{"web-search-history", `{"model":"gpt-5.5","input":` + productionShapeInput(turns, `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"q"}}`, user) + `,` + productionShapeTail + `}`},
		{"image-tools-only", `{"model":"gpt-5.5","input":` + productionShapeInput(turns, user) + `,"tools":[{"type":"image_generation"}],"stream":true,"service_tier":"flex"}`},
		{"compaction-history", `{"model":"gpt-5.5","input":` + productionShapeInput(turns, `{"type":"compaction","encrypted_content":"gAAAAABsummary"}`, user) + `,` + productionShapeTail + `,` + productionShapeMetadata + `}`},
	}
}

// newProductionShapeServer serves the real handler and WebSocket executor; each
// upstream frame or HTTP request is passed to record.
func newProductionShapeServer(tb testing.TB, turnMode string, record func(chainCapture)) *httptest.Server {
	tb.Helper()
	gin.SetMode(gin.TestMode)
	tb.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	tb.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	oldRuntime, oldResin, oldWS := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
	oldLog := log.Writer()
	log.SetOutput(io.Discard)
	tb.Cleanup(func() {
		log.SetOutput(oldLog)
		proxy.ApplyRuntimeSettings(oldRuntime)
		proxy.SetResinConfig(oldResin)
		proxy.WebsocketExecuteFunc = oldWS
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshake := r.Header.Clone()
		if !websocket.IsWebSocketUpgrade(r) {
			raw, _ := io.ReadAll(r.Body)
			record(chainCapture{transport: "http", headers: handshake, payload: raw})
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: "+chainCreatedEvent+"\n\n"+"data: "+chainCompletedEvent+"\n\n")
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			tb.Error(err)
			return
		}
		defer conn.Close()
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			record(chainCapture{transport: "ws", headers: handshake, payload: frame})
			if conn.WriteMessage(websocket.TextMessage, []byte(chainCreatedEvent)) != nil ||
				conn.WriteMessage(websocket.TextMessage, []byte(chainCompletedEvent)) != nil {
				return
			}
		}
	}))
	tb.Cleanup(upstream.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: upstream.URL, PlatformName: "production-shape"})
	runtime := oldRuntime
	runtime.CodexForceWebsocket = true
	runtime.CodexTurnIDScopeMode = turnMode
	proxy.ApplyRuntimeSettings(runtime)

	manager := NewManager()
	tb.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, sessionID, proxyOverride, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, requestBody, sessionID, proxyOverride, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.5"})
	tb.Cleanup(store.Stop)
	filter := promptfilter.DefaultConfig()
	filter.Enabled = true
	filter.Mode = promptfilter.ModeBlock
	filter.Advanced.TemplateBlockEnabled = true
	filter.Advanced.KeywordPreblock.Mode = promptfilter.KeywordPreblockModeBlock
	filter.Advanced.KeywordPreblock.Phrases = []string{"no such phrase in the fixture"}
	store.SetPromptFilterConfig(filter)
	store.AddAccount(&auth.Account{DBID: 72, AccountID: "acct-shape-72", AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady,
		CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow})
	handler := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	router.Use(security.RequestSizeLimiter(int64(security.MaxRequestBodySize)), security.RequestBodyDecompressor(int64(security.MaxRequestBodySize)),
		api.BodyCacheMiddleware(), api.JSONDepthGuardMiddleware())
	row := &database.APIKeyRow{Limits: database.APIKeyLimits{ImageGenerationPolicy: database.ImageGenerationPolicyStrip}}
	router.POST("/v1/responses", func(c *gin.Context) { c.Set("apiKeyRow", row) }, handler.Responses)
	server := httptest.NewServer(router)
	tb.Cleanup(server.Close)
	return server
}

func postProductionShape(tb testing.TB, server *httptest.Server, body string) {
	tb.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/responses", strings.NewReader(body))
	if err != nil {
		tb.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "codex_cli_rs/0.160.0 (Mac OS 15.5.0; arm64) iTerm.app/3.5.10")
	req.Header.Set("Originator", "codex_cli_rs")
	req.Header.Set("Session-Id", "sess-a")
	req.Header.Set("Version", "0.160.0")
	resp, err := server.Client().Do(req)
	if err != nil {
		tb.Fatal(err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		tb.Fatalf("status %d: %.400s", resp.StatusCode, answer)
	}
}

func TestProductionShapeOutboundMatchesBaseline(t *testing.T) {
	for _, mode := range []string{database.CodexTurnIDScopeModeOff, database.CodexTurnIDScopeModeConsistent, database.CodexTurnIDScopeModeTurnOnly} {
		t.Run(mode, func(t *testing.T) {
			captures := make(chan chainCapture, 1)
			server := newProductionShapeServer(t, mode, func(capture chainCapture) { captures <- capture })
			for _, tc := range productionShapeCases(12) {
				postProductionShape(t, server, tc.body)
				capture := <-captures
				key := mode + "/" + tc.name
				digest := chainDigest([]chainCapture{capture})
				if os.Getenv("OUTBOUND_BASELINE_PRINT") != "" {
					t.Logf("digest %q: %q,", key, digest)
					if dir := os.Getenv("OUTBOUND_BASELINE_DUMP"); dir != "" {
						dumpChainCaptures(t, dir, key, []chainCapture{capture})
					}
					continue
				}
				if want := productionShapeDigests[key]; digest != want {
					t.Errorf("%s: outbound request changed: digest %s, baseline %s", key, digest, want)
				}
			}
		})
	}
}

// BenchmarkProductionShape covers one whole request, from the downstream HTTP
// body to the frame on the upstream socket and back.
func BenchmarkProductionShape(b *testing.B) {
	server := newProductionShapeServer(b, database.CodexTurnIDScopeModeConsistent, func(chainCapture) {})
	body := productionShapeCases(80)[0].body
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		postProductionShape(b, server, body)
	}
}
