package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

var guardV2RestartPython = flag.String("guard-v2-restart-python", "", "prepared Python interpreter for the opt-in V2 SQLite restart test")

func TestGuardV2RestartLoopback(t *testing.T) {
	if *guardV2RestartPython == "" {
		t.Skip("requires -args -guard-v2-restart-python=/path/to/python")
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(nonce[:])
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", token)
	database := filepath.Join(t.TempDir(), "restart-fixture.sqlite")
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	h := &Handler{store: store}
	router := gin.New()
	const path = "/api/admin/prompt-filter/guard-v2/profile"
	router.GET(path, h.GuardV2Profile)
	router.PUT(path, h.GuardV2Profile)
	const executionPath = "/api/admin/prompt-filter/guard-v2/execution"
	router.GET(executionPath, h.guardV2Execution)

	request := func(t *testing.T, method, body string, code int, want string) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != code || w.Body.String() != want {
			t.Fatalf("%s profile: status=%d want=%d or unexpected response fields", method, w.Code, code)
		}
	}
	durable := func(snapshot string) string {
		return strings.TrimSuffix(snapshot, "}") + `,"storage":"sqlite"}`
	}
	changed := func(body string) string {
		return strings.Replace(body, `"rpm_limit":60`, `"rpm_limit":37`, 1)
	}
	saved := durable(changed(profileSavedFixture))
	for _, phase := range []string{"save", "restore"} {
		if !t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, *guardV2RestartPython, "-I", "-B",
				"../sidecar/guard-sidecar/tests/v2_restart_fixture.py", database, phase)
			cmd.Env = []string{}
			cmd.Stdin = strings.NewReader(token + "\n")
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal("cannot start V2 restart fixture")
			}
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			var port int
			if _, err := fmt.Fscan(out, &port); err != nil || port < 1 || port > 65535 {
				t.Fatal("V2 restart fixture did not become ready")
			}
			h.SetGuardV2Control(proxy.NewGuardV2Control())
			cfg := promptfilter.DefaultConfig()
			cfg.Enabled = true
			cfg.Advanced.Sidecar.BaseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
			store.SetPromptFilterConfig(cfg)
			if phase == "save" {
				request(t, "GET", "", 200, durable(profileInitialFixture))
				request(t, "PUT", changed(profileUpdateFixture), 200, saved)
			} else {
				request(t, "GET", "", 200, saved)
				request(t, "PUT", profileUpdateFixture, 409, `{"error":"guard v2 profile revision conflict"}`)
				request(t, "GET", "", 200, saved)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest("GET", executionPath, nil))
			var state map[string]any
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil || state["enabled"] != true ||
				state["active"] != false || state["revision"] != 0.0 || state["rules"] != "off" ||
				state["degraded"] != float64(proxy.GuardV2DegradedCount()) {
				t.Fatal("saved profile must not enable external review on startup")
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal("fixture failed storage, isolation or shutdown checks")
			}
		}) {
			return
		}
	}
}
