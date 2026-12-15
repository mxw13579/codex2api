package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const profileDraftFixture = `{"provider":"openai_compatible","model":"omni-moderation-latest","slot_count":1,"max_concurrent":4,"rpm_limit":60,"timeout_ms":5000}`
const profileUpdateFixture = `{"revision":0,"draft":` + profileDraftFixture + `}`
const profileInitialFixture = `{"revision":0,"draft":` + profileDraftFixture + `,"configured":false,"available_slots":0}`
const profileSavedFixture = `{"revision":1,"draft":` + profileDraftFixture + `,"configured":true,"available_slots":0}`

func TestGuardV2ProfileRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "fixture-internal")
	var calls atomic.Int32
	type response struct {
		code int
		body string
	}
	var reply atomic.Value
	reply.Store(response{200, profileInitialFixture})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != "/v1/guard/v2/profile" || r.Header.Get("Authorization") != "Bearer fixture-internal" || r.Header.Get("X-Admin-Key") != "" {
			t.Error("unexpected sidecar request")
		}
		body, _ := io.ReadAll(r.Body)
		switch r.Method {
		case "PUT":
			if string(body) != profileUpdateFixture || r.Header.Get("Content-Type") != "application/json" {
				t.Error("expected canonical update")
			}
		case "GET":
			if len(body) != 0 {
				t.Error("unexpected GET body")
			}
		default:
			t.Error("unexpected method")
		}
		out := reply.Load().(response)
		if out.code == 0 {
			<-r.Context().Done()
			return
		}
		if out.code == 307 {
			w.Header().Set("Location", "/private")
		}
		w.WriteHeader(out.code)
		_, _ = io.WriteString(w, out.body)
	}))
	defer srv.Close()
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	cfg := promptfilter.DefaultConfig()
	cfg.Advanced.Sidecar.BaseURL = srv.URL
	store.SetPromptFilterConfig(cfg)
	h := &Handler{store: store, adminSecretEnv: "fixture-admin", adminAuthThrottle: newAdminAuthThrottle()}
	router := gin.New()
	h.RegisterRoutes(router)
	request := func(method, key, body string, code int, forwarded bool) string {
		t.Helper()
		before := calls.Load()
		req := httptest.NewRequest(method, "/api/admin/prompt-filter/guard-v2/profile", strings.NewReader(body))
		req.Header.Set("X-Admin-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if forwarded {
			before++
		}
		if w.Code != code || calls.Load() != before || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("unexpected %s response or sidecar count: status=%d want=%d", method, w.Code, code)
		}
		return w.Body.String()
	}
	const key = "fixture-admin"
	request("GET", "", "", 401, false)
	request("PUT", "", profileUpdateFixture, 401, false)
	request("POST", key, "", 404, false)
	request("GET", key, "{}", 400, false)
	if request("GET", key, "", 200, true) != profileInitialFixture {
		t.Fatal("initial snapshot mismatch")
	}
	reply.Store(response{200, profileSavedFixture})
	if request("PUT", key, "  "+profileUpdateFixture, 200, true) != profileSavedFixture {
		t.Fatal("saved snapshot mismatch")
	}
	withStorage := func(body, value string) string {
		return strings.TrimSuffix(body, "}") + `,"storage":` + value + `}`
	}
	initial := withStorage(profileInitialFixture, `"sqlite"`)
	saved := withStorage(profileSavedFixture, `"sqlite"`)
	reply.Store(response{200, initial})
	if request("GET", key, "", 200, true) != initial {
		t.Fatal("durable initial snapshot mismatch")
	}
	reply.Store(response{200, saved})
	if request("PUT", key, profileUpdateFixture, 200, true) != saved {
		t.Fatal("durable saved snapshot mismatch")
	}
	request("PUT", key, withStorage(profileUpdateFixture, `"sqlite"`), 400, false)
	for _, value := range []string{`""`, `null`, `"memory"`, `"SQLite"`, `true`, `1`, `{}`, `[]`,
		`"sqlite","stor\u0061ge":"sqlite"`, `"sqlite","path":"private"`} {
		request("PUT", key, withStorage(profileUpdateFixture, value), 400, false)
		reply.Store(response{200, withStorage(profileSavedFixture, value)})
		request("GET", key, "", 503, true)
		request("PUT", key, profileUpdateFixture, 503, true)
	}
	for _, change := range [][2]string{
		{`"draft":`, `"path":"private","draft":`}, {`"provider":`, `"storage":"sqlite","provider":`},
		{`"revision":0`, `"revision":0,"re\u0076ision":0`}, {`"revision":0`, `"revision":null`},
		{`"revision":0`, `"revision":2147483648`}, {`"revision":0`, `"revision":-1`},
		{`"draft":`, `"api_key":"private","draft":`}, {`"provider":`, `"url":"private","provider":`},
		{`openai_compatible`, `private`}, {`omni-moderation-latest`, `private`},
		{`"slot_count":1`, `"slot_count":false`}, {`"slot_count":1`, `"slot_count":65`},
		{`"slot_count":1`, `"slot_count":0`}, {`"slot_count":1`, `"slot_count":1.0`},
		{`"max_concurrent":4`, `"max_concurrent":257`}, {`"max_concurrent":4`, `"max_concurrent":"4"`},
		{`"rpm_limit":60`, `"rpm_limit":100001`}, {`"rpm_limit":60`, `"rpm_limit":1e2`},
		{`"rpm_limit":60`, `"rpm_limit":1,"rpm_limit":1`}, {`"rpm_limit":60,`, ``},
		{`5000`, `99`}, {`5000`, `30001`}, {`timeout_ms`, `Timeout_ms`}, {`5000}`, `5000} {}`},
		{`5000}`, `5000}` + strings.Repeat(" ", guardV2ProfileLimit)},
	} {
		request("PUT", key, strings.Replace(profileUpdateFixture, change[0], change[1], 1), 400, false)
		reply.Store(response{200, strings.Replace(profileInitialFixture, change[0], change[1], 1)})
		request("GET", key, "", 503, true)
	}
	for _, body := range []string{profileUpdateFixture, strings.Replace(profileInitialFixture, "false", "0", 1),
		strings.Replace(profileInitialFixture, `"available_slots":0`, `"available_slots":65`, 1),
		profileInitialFixture + strings.Repeat(" ", guardV2ProfileLimit)} {
		reply.Store(response{200, body})
		request("GET", key, "", 503, true)
	}
	reply.Store(response{200, profileInitialFixture})
	request("PUT", key, profileUpdateFixture, 503, true)
	for _, code := range []int{400, 409, 503, 401, 307, 0} {
		reply.Store(response{code, "private"})
		want := 503
		if code == 400 || code == 409 {
			want = code
		}
		got := request("PUT", key, profileUpdateFixture, want, true)
		if code == 409 && got != `{"error":"guard v2 profile revision conflict"}` {
			t.Fatal("unexpected conflict response")
		}
		if code == 503 {
			const unavailable = `{"error":"guard v2 profile unavailable"}`
			if got != unavailable || request("GET", key, "", 503, true) != unavailable {
				t.Fatal("unexpected storage failure response")
			}
		}
	}
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	request("GET", key, "", 503, false)
	request("PUT", key, profileUpdateFixture, 503, false)
}
