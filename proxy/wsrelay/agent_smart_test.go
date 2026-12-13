package wsrelay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	if err := proxy.SetPayloadRulesJSON(`{"developer_prompt":[{"params":{"text":"You are Codex, a local test template."}}]}`); err != nil {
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
	for i, tc := range []struct{ ua, tools, action, kind string }{{"pi/1.9.1", tools, "agent_preserved", "pi"}, {"pi/1.9.1", "[]", "developer_added", "unknown"}} {
		body := `{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":"fixture text"}],"tools":` + tc.tools + `}`
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header.Set("User-Agent", tc.ua)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("response status=%d body=%.250s", w.Code, w.Body.String())
		}
		var upstream scopedWireCapture
		select {
		case upstream = <-wire.captures:
		case <-time.After(3 * time.Second):
			t.Fatal("no upstream capture")
		}
		preserved := tc.kind == "pi"
		if upstream.transport != "ws" || (upstream.headers.Get("User-Agent") == tc.ua) != preserved || (gjson.GetBytes(upstream.body, "input.0.role").Str == "developer") == preserved {
			t.Fatalf("unexpected %s handshake or prompt for %s", upstream.transport, tc.kind)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			db.FlushUsageLogs()
			logs, err := db.ListRecentUsageLogs(context.Background(), 5)
			if err != nil {
				t.Fatal(err)
			}
			if len(logs) > i {
				log := logs[0]
				audit := gjson.Parse(log.AgentAudit)
				if log.UpstreamUserAgent != upstream.headers.Get("User-Agent") || log.UserAgentOverridden == preserved || audit.Get("kind").Str != tc.kind || audit.Get("prompt_action").Str != tc.action || strings.Contains(log.AgentAudit, "fixture text") {
					t.Fatalf("audit does not match wire: %s", log.AgentAudit)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("missing usage log")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
