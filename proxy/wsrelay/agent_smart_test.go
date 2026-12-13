package wsrelay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestSmartAgentWireAndAudit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_WS_SEND_USER_AGENT", "true")
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	wire := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	previous, err := json.Marshal(proxy.CurrentPayloadRules())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := proxy.SetPayloadRulesJSON(string(previous)); err != nil {
			t.Error(err)
		}
	})
	const template = "You are Codex, a local test template."
	if err := proxy.SetPayloadRulesJSON(`{"developer_prompt":[{"params":{"text":"` + template + `"}}]}`); err != nil {
		t.Fatal(err)
	}
	settings := proxy.CurrentRuntimeSettings()
	settings.ClientCompatMode = proxy.ClientCompatModeSmart
	settings.CodexForceWebsocket = true
	proxy.ApplyRuntimeSettings(settings)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "smart.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetUsageLogConfig(database.UsageLogModeFull, 1, 1)
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.5"})
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 9472, AccountID: "fixture-agent", AccessToken: "synthetic", PlanType: "pro", Status: auth.StatusReady})
	h := proxy.NewHandler(store, db, &config.Config{AllowAnonymousV1: true}, &proxy.DeviceProfileConfig{StabilizeDeviceProfile: true})
	router := gin.New()
	h.RegisterRoutes(router)
	const tools = `[{"type":"function","name":"read","parameters":{"type":"object","properties":{"path":{},"limit":{},"offset":{}},"required":["path"]}},{"type":"function","name":"edit","parameters":{"type":"object","properties":{"path":{},"edits":{}},"required":["edits","path"]}}]`
	const ua = "pi/1.9.1"
	const original = "  fixture instructions  "
	const user = `{"role":"user","content":"fixture text JSON"}`
	const system = `{"role":"system","content":"fixture system"},` + user
	// Codex normalizes Responses system roles to developer before payload rules.
	const normalizedSystem = `{"role":"developer","content":"fixture system"},` + user
	const developer = `{"role":"developer","content":[{"type":"input_text","text":"fixture developer"}]},` + user
	const prefix = `{"type":"message","role":"developer","content":[{"type":"input_text","text":"` + template + `"}]},`
	var lastID int64
	for _, tc := range []struct {
		name, tools, instructions, input string
		wantInstructions, wantInput      string
		kind, action                     string
	}{
		{"confirmed", tools, "", user, "", user, "pi", "agent_preserved"},
		{"UA only", "[]", "", user, "", prefix + user, "unknown", "developer_added"},
		{"top level", "[]", original, user, template + "\n\n" + original, user, "unknown", "client_prefixed"},
		{"system", "[]", "", system, "", prefix + normalizedSystem, "unknown", "client_prefixed"},
		{"developer", "[]", "", developer, "", prefix + developer, "unknown", "client_prefixed"},
		{"confirmed with instructions", tools, original, developer, original, developer, "pi", "agent_preserved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"model":"gpt-5.5","stream":true,"input":[` + tc.input + `],"tools":` + tc.tools
			if tc.instructions != "" {
				// Isolate exact whitespace preservation from the image tool bridge,
				// which normalizes whitespace during its independent insert/remove pass.
				body += `,"text":{"format":{"type":"json_object"}},"instructions":"` + tc.instructions + `"`
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body+`}`))
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("response status=%d", w.Code)
			}
			var upstream scopedWireCapture
			select {
			case upstream = <-wire.captures:
			case <-time.After(3 * time.Second):
				t.Fatal("no upstream capture")
			}
			preserved := tc.kind == "pi"
			wireUA := upstream.headers.Get("User-Agent")
			frame := gjson.ParseBytes(upstream.body)
			if upstream.transport != "ws" || frame.Get("type").Str != "response.create" || wireUA == "" || (wireUA == ua) != preserved {
				t.Error("unexpected WS handshake or frame type")
			}
			if got := frame.Get("instructions").Str; got != tc.wantInstructions {
				t.Errorf("WS instructions mismatch: got %d bytes, want %d (matches after trimming: %t)", len(got), len(tc.wantInstructions), strings.TrimSpace(got) == strings.TrimSpace(tc.wantInstructions))
			}
			if !reflect.DeepEqual(frame.Get("input").Value(), gjson.Parse(`[`+tc.wantInput+`]`).Value()) {
				t.Error("WS input mismatch: check developer prefix and original messages")
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				db.FlushUsageLogs()
				logs, err := db.ListRecentUsageLogs(context.Background(), 1)
				if err != nil {
					t.Fatal(err)
				}
				if len(logs) > 0 && logs[0].ID > lastID {
					log := logs[0]
					lastID = log.ID
					if !log.ViaWebsocket || log.ClientUserAgent != ua || log.UpstreamUserAgent != wireUA || log.UserAgentOverridden == preserved {
						t.Error("SQLite transport or User-Agent does not match request and WS handshake")
					}
					audit := gjson.Parse(log.AgentAudit)
					if audit.Get("kind").Str != tc.kind {
						t.Errorf("expected agent_audit kind=%s", tc.kind)
					}
					if audit.Get("prompt_action").Str != tc.action {
						t.Errorf("expected agent_audit prompt_action=%s", tc.action)
					}
					for _, marker := range []string{ua, template, "fixture text", "fixture instructions", "fixture system", "fixture developer"} {
						if strings.Contains(log.AgentAudit, marker) {
							t.Fatal("agent_audit contains raw UA or prompt text")
						}
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("missing usage log")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
