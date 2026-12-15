package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2ExecutionRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		path       = "/api/admin/prompt-filter/guard-v2/execution"
		key        = "fixture-admin"
		tokenEnv   = "PROMPT_FILTER_SIDECAR_API_KEY"
		urlEnv     = "PROMPT_GUARD_V2_SIDECAR_URL"
		activate   = `{"action":"activate","revision":1,"rules":"observe","l1a":false,"l1b":"third_party"}`
		deactivate = `{"action":"deactivate"}`
		ready      = `{"protocol":"guard-v2","policy_version":"local-v2-1","revision":1,"ready":true}`
	)
	count := strconv.FormatUint(proxy.GuardV2DegradedCount(), 10)
	disabled := `{"active":false,"degraded":` + count + `,"enabled":false,"l1a":false,"l1b":"third_party","revision":0,"rules":"off"}`
	idle := `{"active":false,"degraded":` + count + `,"enabled":true,"l1a":false,"l1b":"third_party","revision":0,"rules":"off"}`
	active := `{"active":true,"degraded":` + count + `,"enabled":true,"l1a":false,"l1b":"third_party","revision":1,"rules":"observe"}`
	t.Setenv(tokenEnv, "fixture-internal")
	type reply struct {
		code int
		body string
	}
	var profile, probe atomic.Value
	profile.Store(profileSavedFixture)
	probe.Store(reply{200, ready})
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	var disableAt atomic.Value
	disableAt.Store("")
	var reads, probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-internal" || r.Header.Get("X-Admin-Key") != "" {
			t.Error("incorrect sidecar authentication")
		}
		if r.URL.Path == disableAt.Load().(string) {
			cfg := store.GetPromptFilterConfig()
			cfg.Enabled = false
			store.SetPromptFilterConfig(cfg)
		}
		body, _ := io.ReadAll(r.Body)
		switch r.Method + " " + r.RequestURI {
		case "GET /v1/guard/v2/profile":
			reads.Add(1)
			if len(body) != 0 {
				t.Error("unexpected profile body")
			}
			io.WriteString(w, profile.Load().(string))
		case "POST /v1/guard/v2/activate":
			probes.Add(1)
			if string(body) != `{"revision":1}` || r.Header.Get("Content-Type") != "application/json" {
				t.Error("unexpected activation request")
			}
			out := probe.Load().(reply)
			if out.code == 307 {
				w.Header().Set("Location", "/private")
			}
			w.WriteHeader(out.code)
			io.WriteString(w, out.body)
		default:
			t.Error("unexpected sidecar request")
		}
	}))
	defer srv.Close()
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = false
	cfg.Advanced.Sidecar.BaseURL = srv.URL
	store.SetPromptFilterConfig(cfg)
	routes := func(ctrl *proxy.GuardV2Control) *gin.Engine {
		h := &Handler{store: store, adminSecretEnv: key, adminAuthThrottle: newAdminAuthThrottle()}
		h.SetGuardV2Control(ctrl)
		router := gin.New()
		h.RegisterRoutes(router)
		return router
	}
	router := routes(nil)
	request := func(method, secret, suffix, body string, code int, want string, get, post int32) {
		t.Helper()
		beforeGet, beforePost := reads.Load(), probes.Load()
		r := httptest.NewRequest(method, path+suffix, strings.NewReader(body))
		r.Header.Set("X-Admin-Key", secret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != code || (secret == key && w.Header().Get("Cache-Control") != "no-store") ||
			reads.Load()-beforeGet != get || probes.Load()-beforePost != post {
			t.Fatalf("status=%d want=%d, profile=%d probe=%d", w.Code, code, reads.Load()-beforeGet, probes.Load()-beforePost)
		}
		out := w.Body.String()
		if (want != "" && out != want) || strings.Contains(out, "private") || strings.Contains(out, "fixture-") {
			t.Fatal("unexpected execution response or leaked details")
		}
	}
	request("GET", key, "", "", 200, disabled, 0, 0)
	request("POST", key, "", activate, 503, "", 0, 0)
	request("POST", key, "", deactivate, 503, "", 0, 0)
	ctrl := proxy.NewGuardV2Control()
	router = routes(ctrl)
	request("GET", "", "", "", 401, "", 0, 0)
	request("POST", "", "", activate, 401, "", 0, 0)
	request("GET", key, "", "", 200, idle, 0, 0)
	request("POST", key, "", activate, 412, `{"error":"enable prompt_filter_enabled before activating external review"}`, 0, 0)
	request("GET", key, "", "", 200, idle, 0, 0)
	cfg.Enabled = true
	store.SetPromptFilterConfig(cfg)
	request("GET", key, "", "{}", 400, "", 0, 0)
	request("POST", key, "?url=private", activate, 400, "", 0, 0)
	for _, body := range []string{
		`{"action":"rollback"}`, `{"action":"deactivate","revision":1}`, `{"action":"activate"}`, deactivate + `{}`,
		strings.Replace(activate, "1,", "0,", 1), strings.Replace(activate, "observe", "shadow", 1),
		strings.Replace(activate, "false", "null", 1), strings.Replace(activate, "false", "true", 1),
		strings.Replace(activate, "third_party", "local", 1), strings.Replace(activate, "rules", "Rules", 1),
		strings.Replace(activate, `"l1a":false,`, "", 1), strings.Replace(activate, "{", `{"revision":1,`, 1),
		strings.Replace(activate, "{", `{"url":"private",`, 1), strings.Repeat(" ", guardV2ProfileLimit) + activate,
	} {
		request("POST", key, "", body, 400, "", 0, 0)
	}
	t.Setenv(tokenEnv, "")
	request("POST", key, "", activate, 503, "", 0, 0)
	t.Setenv(tokenEnv, "fixture-internal")
	available := strings.Replace(profileSavedFixture, `"available_slots":0`, `"available_slots":1`, 1)
	for _, draft := range []string{profileInitialFixture, profileSavedFixture,
		strings.Replace(available, `"slot_count":1`, `"slot_count":2`, 1),
		strings.Replace(available, "5000", "30001", 1)} {
		profile.Store(draft)
		request("POST", key, "", activate, 503, "", 1, 0)
	}
	profile.Store(available)
	for i, route := range []string{"profile", "activate"} {
		disableAt.Store("/v1/guard/v2/" + route)
		request("POST", key, "", activate, 412, "", 1, int32(i))
		request("GET", key, "", "", 200, idle, 0, 0)
		store.SetPromptFilterConfig(cfg)
	}
	disableAt.Store("")
	for _, invalid := range []string{"", "  ", "http://192.0.2.1", srv.URL + "/private"} {
		t.Setenv(urlEnv, invalid)
		request("POST", key, "", activate, 503, "", 0, 0)
	}
	if err := os.Unsetenv(urlEnv); err != nil {
		t.Fatal(err)
	}
	request("POST", key, "", strings.Replace(activate, "1,", "2,", 1), 409, "", 1, 0)
	probe.Store(reply{503, "private"})
	request("POST", key, "", activate, 503, "", 1, 1)
	request("GET", key, "", "", 200, idle, 0, 0)
	probe.Store(reply{200, ready})
	cfg.Advanced.Sidecar.BaseURL = ""
	store.SetPromptFilterConfig(cfg)
	t.Setenv(urlEnv, srv.URL)
	request("POST", key, "", activate, 200, active, 1, 1)
	if on, rev, rules := ctrl.Snapshot(); !on || rev != 1 || rules != "observe" {
		t.Fatal("gateway did not receive selection")
	}
	for _, failure := range []reply{
		{409, "private"}, {307, "private"}, {503, "private"}, {200, ready + `{}`},
		{200, strings.Replace(ready, "true", "false", 1)}, {200, strings.Replace(ready, "guard-v2", "private", 1)},
		{200, strings.Replace(ready, "local-v2-1", "private", 1)}, {200, strings.Replace(ready, "1,", "2,", 1)},
		{200, strings.Replace(ready, "{", `{"extra":"private",`, 1)}, {200, ready + strings.Repeat(" ", guardV2ProfileLimit)},
	} {
		probe.Store(failure)
		code := 503
		if failure.code == 409 || strings.Contains(failure.body, `"revision":2`) {
			code = 409
		}
		request("POST", key, "", strings.Replace(activate, "observe", "required", 1), code, "", 1, 1)
		request("GET", key, "", "", 200, active, 0, 0)
	}
	srv.Close()
	t.Setenv(tokenEnv, "")
	cfg.Enabled = false
	store.SetPromptFilterConfig(cfg)
	request("POST", "", "", deactivate, 401, "", 0, 0)
	request("POST", key, "", `{"action":"rollback"}`, 400, "", 0, 0)
	request("GET", key, "", "", 200, active, 0, 0)
	request("POST", key, "", deactivate, 200, idle, 0, 0)
	request("GET", key, "", "", 200, idle, 0, 0)
}
