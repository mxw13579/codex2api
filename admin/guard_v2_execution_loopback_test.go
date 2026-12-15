package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

var guardV2ExecutionPython = flag.String("guard-v2-execution-python", "", "prepared Python interpreter for offline V2 execution acceptance")

func TestGuardV2ExecutionLoopback(t *testing.T) {
	if *guardV2ExecutionPython == "" {
		t.Skip("requires -args -guard-v2-execution-python=/path/to/python")
	}
	mode := gin.Mode()
	gin.SetMode(gin.TestMode)
	t.Cleanup(func() { gin.SetMode(mode) })
	secret := func() string {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b[:])
	}
	token, adminKey, firstKey, secondKey := secret(), secret(), secret(), secret()
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", token)
	keys := filepath.Join(t.TempDir(), "fixture.keys")
	if err := os.WriteFile(keys, []byte(firstKey+"\n"+secondKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, *guardV2ExecutionPython, "-I", "-B",
		"../sidecar/guard-sidecar/tests/v2_execution_fixture.py", keys)
	cmd.Env = []string{}
	cmd.Stdin = strings.NewReader(token + "\n")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal("cannot start V2 execution fixture")
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	var port int
	if _, err := fmt.Fscan(out, &port); err != nil || port < 1 || port > 65535 {
		t.Fatal("V2 execution fixture did not become ready")
	}

	const keyword = "orchid poster demo"
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled, cfg.LogMatches = true, false
	cfg.Advanced.TemplateBlockEnabled = false
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{keyword}}
	cfg.Advanced.Sidecar.BaseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	store.SetPromptFilterConfig(cfg)
	ctrl := proxy.NewGuardV2Control()
	gateway := proxy.NewHandler(store, nil, nil, nil)
	gateway.SetGuardV2Control(ctrl)
	h := &Handler{store: store, adminSecretEnv: adminKey, adminAuthThrottle: newAdminAuthThrottle()}
	h.SetGuardV2Control(ctrl)
	router := gin.New()
	h.RegisterRoutes(router)

	redacted := func(w *httptest.ResponseRecorder) {
		t.Helper()
		wire := fmt.Sprint(w.Header()) + w.Body.String()
		for _, value := range []string{token, adminKey, firstKey, secondKey, keys, "fixture", keyword, "The sky is blue today."} {
			if strings.Contains(wire, value) {
				t.Fatal("response exposed private fixture data")
			}
		}
	}
	adminExchange := func(method, route, body string, want int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, "/api/admin/prompt-filter/guard-v2/"+route, strings.NewReader(body))
		req.Header.Set("X-Admin-Key", adminKey)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		redacted(w)
		var result map[string]any
		if route == "slots" && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("slot response missing no-store")
		}
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("%s %s: status=%d or invalid JSON", method, route, w.Code)
		}
		return result
	}
	adminRequest := func(method, route, body string) map[string]any {
		t.Helper()
		return adminExchange(method, route, body, 200)
	}
	degraded := proxy.GuardV2DegradedCount()
	execution := func(command string, active bool) {
		t.Helper()
		method, rules, revision := "GET", "off", 0.0
		if command != "" {
			method = "POST"
		}
		if active {
			rules, revision = "observe", 1
		}
		want := map[string]any{"enabled": true, "active": active, "revision": revision, "rules": rules, "l1a": false, "l1b": "third_party", "degraded": float64(degraded)}
		if !reflect.DeepEqual(adminRequest(method, "execution", command), want) {
			t.Fatal("unexpected execution state")
		}
	}
	// Stop at the proxy admission boundary for continuing requests: no inference upstream.
	// For terminal decisions exercise the full Responses handler with no accounts.
	review := func(text string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"model":"gpt-5.5","input":%q}`, text)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		if want == 200 {
			if gateway.InspectPromptFilterOpenAI(c, []byte(body), "/v1/responses", "gpt-5.5", nil) || c.Writer.Written() || c.IsAborted() || w.Body.Len() != 0 || w.Header().Get("Retry-After") != "" {
				t.Fatalf("admission stopped: status=%d", w.Code)
			}
		} else {
			gateway.Responses(c)
		}
		redacted(w)
		if w.Code != want || (want == 503 && w.Header().Get("Retry-After") != "1") {
			t.Fatalf("unexpected review status=%d want=%d or missing retry hint", w.Code, want)
		}
	}

	execution("", false)
	review("calendar fixture", 200)
	review(keyword, 400)
	draft := strings.Replace(profileUpdateFixture, `"slot_count":1`, `"slot_count":2`, 1)
	saved := adminRequest("PUT", "profile", draft)
	if saved["configured"] != true || saved["revision"] != 1.0 || saved["available_slots"] != 2.0 {
		t.Fatal("draft or service binding unavailable")
	}
	initial := adminRequest("GET", "slots", "")
	generation, _ := initial["generation"].(string)
	if decoded, err := hex.DecodeString(generation); err != nil || len(decoded) != 16 || generation != strings.ToLower(generation) {
		t.Fatal("invalid pool generation")
	}
	update := func(revision int, enabled bool) string {
		return fmt.Sprintf(`{"generation":%q,"revision":%d,"slot":1,"enabled":%t}`, generation, revision, enabled)
	}
	checkSlots := func(got map[string]any, revision float64, firstEnabled bool, ok, failed float64) {
		t.Helper()
		row := func(slot float64, enabled bool, successes, failures float64) map[string]any {
			return map[string]any{"slot": slot, "enabled": enabled, "calls": successes + failures,
				"in_flight": 0.0, "http_ok": successes, "failed": failures, "cancelled": 0.0}
		}
		want := map[string]any{"generation": generation, "revision": revision,
			"slots": []any{row(1, firstEnabled, 0, 0), row(2, true, ok, failed)}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected slot state at revision %.0f", revision)
		}
	}
	checkSlots(initial, 0, true, 0, 0)
	checkSlots(adminRequest("POST", "slots", update(0, false)), 1, false, 0, 0)
	adminExchange("POST", "slots", update(0, true), 409)
	checkSlots(adminRequest("GET", "slots", ""), 1, false, 0, 0)
	execution("", false)
	execution(`{"action":"activate","revision":1,"rules":"observe","l1a":false,"l1b":"third_party"}`, true)
	execution("", true)
	review("calendar fixture", 200)
	review("marigold fixture", 400)
	review(keyword, 400)
	review("iris fixture", 503) // Invalid supplier 200: no service outage.
	execution("", true)
	review("violet fixture", 200) // Supplier 503: continue, but not a pass.
	degraded++
	execution("", true)
	checkSlots(adminRequest("GET", "slots", ""), 1, false, 4, 1)
	checkSlots(adminRequest("POST", "slots", update(1, true)), 2, true, 4, 1)
	execution("", true)
	execution(`{"action":"deactivate"}`, false)
	execution("", false)
	review("calendar fixture", 200)
	review(keyword, 400)
	checkSlots(adminRequest("GET", "slots", ""), 2, true, 4, 1)
	execution("", false)
	status := adminRequest("GET", "status", "")
	quota, _ := status["quota"].(map[string]any)
	if status["provider_ready"] != true || status["requests"] != 4.0 || status["provider_calls"] != 4.0 ||
		status["violations"] != 1.0 || status["incomplete"] != 2.0 || quota["rpm_used"] != 5.0 {
		t.Fatal("unexpected coverage or project usage after deactivation")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("fixture failed dispatch, isolation or shutdown checks")
	}
}
