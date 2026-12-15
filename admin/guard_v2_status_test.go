package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const guardV2Fixture = `{"protocol":"guard-v2","policy_version":"local-v2-1","mode":"v2","provider_ready":false,"requests":0,"provider_calls":0,"incomplete":0,"violations":0,"quota":{"configured":false,"in_flight":0,"max_concurrent":0,"rpm_limit":0,"rpm_used":0,"cooldown_seconds":0}}`
const guardV2ReadyFixture = `{"protocol":"guard-v2","policy_version":"local-v2-1","mode":"v2","provider_ready":true,"requests":7,"provider_calls":5,"incomplete":2,"violations":1,"quota":{"configured":true,"in_flight":1,"max_concurrent":2,"rpm_limit":10,"rpm_used":5,"cooldown_seconds":3}}`

func TestGuardV2StatusRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "fixture-internal")
	var calls atomic.Int32
	var reply atomic.Value
	reply.Store(guardV2Fixture)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.RequestURI != "/v1/guard/v2/status" ||
			r.Header.Get("Authorization") != "Bearer fixture-internal" || r.Header.Get("X-Admin-Key") != "" {
			t.Error("unexpected sidecar request")
		}
		body := reply.Load().(string)
		switch body {
		case "redirect":
			w.Header().Set("Location", "/private")
			w.WriteHeader(http.StatusFound)
		case "private-error":
			w.WriteHeader(http.StatusUnauthorized)
		case "timeout":
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	cfg := promptfilter.DefaultConfig()
	cfg.Advanced.Sidecar.BaseURL = srv.URL
	store.SetPromptFilterConfig(cfg)
	h := &Handler{store: store, adminSecretEnv: "fixture-admin", adminAuthThrottle: newAdminAuthThrottle()}
	r := gin.New()
	h.RegisterRoutes(r)
	request := func(method, key string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/admin/prompt-filter/guard-v2/status?base_url=ignored", nil)
		req.Header.Set("X-Admin-Key", key)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("status = %d, want %d", w.Code, code)
		}
		if code == 503 && w.Body.String() != `{"error":"guard v2 status unavailable"}` {
			t.Fatal("unexpected error payload")
		}
		return w.Body.String()
	}
	request("GET", "", 401)
	request("POST", "fixture-admin", 404)
	if calls.Load() != 0 {
		t.Fatal("sidecar called before authorized GET")
	}
	for _, body := range []string{guardV2Fixture, guardV2ReadyFixture} {
		reply.Store(body)
		var got, want any
		if json.Unmarshal([]byte(request("GET", "fixture-admin", 200)), &got) != nil || json.Unmarshal([]byte(body), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("status mismatch")
		}
	}
	for _, body := range []string{"private-error", "redirect", "timeout", `{"error":"private"}`, guardV2Fixture + strings.Repeat(" ", guardV2StatusLimit)} {
		reply.Store(body)
		before := calls.Load()
		request("GET", "fixture-admin", 503)
		if calls.Load() != before+1 {
			t.Fatal("unexpected redirect or retry")
		}
	}
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	before := calls.Load()
	request("GET", "fixture-admin", 503)
	if calls.Load() != before {
		t.Fatal("unauthenticated sidecar call")
	}
}

func TestGuardV2StatusValidation(t *testing.T) {
	for _, tc := range [][2]string{
		{`"mode":"v2",`, ""}, {`"mode":"v2"`, `"mode":"v2","mode":"v2"`},
		{`"quota":`, `"secret":"private","quota":`}, {`"configured":`, `"url":"private","configured":`},
		{`"rpm_used":0`, `"rpm_used":null`}, {`"requests":0`, `"requests":false`},
		{`"requests":0`, `"requests":-1`}, {`"incomplete":0`, `"incomplete":1`},
		{`"provider_ready":false`, `"provider_ready":true`}, {`"configured":false`, `"configured":true`},
		{`"in_flight":0`, `"in_flight":1`}, {`"rpm_used":0`, `"rpm_used":1`},
		{`"cooldown_seconds":0`, `"cooldown_seconds":2`}, {`local-v2-1`, `other`}, {`}}`, `}} {}`},
	} {
		if parseGuardV2Status([]byte(strings.Replace(guardV2Fixture, tc[0], tc[1], 1))) != nil {
			t.Errorf("accepted invalid field %s", tc[0])
		}
	}
	for _, base := range []string{"", "http://example.invalid", "http://192.0.2.1", "http://localhost/private", "http://localhost?x=1", "http://user@localhost", "file:///tmp"} {
		if guardV2StatusEndpoint(base) != "" {
			t.Errorf("accepted invalid base %s", base)
		}
	}
	if guardV2StatusEndpoint("http://localhost:9000/") != "http://127.0.0.1:9000/v1/guard/v2/status" || guardV2StatusEndpoint("http://[::1]:9000") != "http://[::1]:9000/v1/guard/v2/status" {
		t.Fatal("invalid loopback endpoint")
	}
}
