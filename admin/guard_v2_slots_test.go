package admin

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2SlotsRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "fixture-internal")
	const prefix = `{"generation":"0123456789abcdef0123456789abcdef","revision":`
	const update = prefix + `0,"slot":2,"enabled":false}`
	const first = `{"slot":1,"enabled":true,"calls":4,"in_flight":1,"http_ok":1,"failed":1,"cancelled":1}`
	const second = `{"slot":2,"enabled":false,"calls":1,"in_flight":1,"http_ok":0,"failed":0,"cancelled":0}`
	const snapshot = prefix + `1,"slots":[` + first + `,` + second + `]}`
	const adminKey = "fixture-admin"
	type response struct {
		code int
		body string
	}
	var reply atomic.Value
	reply.Store(response{200, snapshot})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != "/v1/guard/v2/slots" || r.Header.Get("Authorization") != "Bearer fixture-internal" || r.Header.Get("X-Admin-Key") != "" {
			t.Error("unexpected sidecar request")
		}
		data, _ := io.ReadAll(r.Body)
		switch r.Method {
		case "GET":
			if len(data) != 0 {
				t.Error("unexpected GET body")
			}
		case "POST":
			if string(data) != update || r.Header.Get("Content-Type") != "application/json" {
				t.Error("expected canonical update")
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
	h := &Handler{store: store, adminSecretEnv: adminKey, adminAuthThrottle: newAdminAuthThrottle()}
	router := gin.New()
	h.RegisterRoutes(router)
	request := func(method, key, suffix, body string, want int, forwarded bool) string {
		t.Helper()
		before := calls.Load()
		r := httptest.NewRequest(method, "/api/admin/prompt-filter/guard-v2/slots"+suffix, strings.NewReader(body))
		r.Header.Set("X-Admin-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if forwarded {
			before++
		}
		if w.Code != want || calls.Load() != before || strings.Contains(w.Body.String(), "private") || w.Header().Get("Location") != "" ||
			(key == adminKey && w.Header().Get("Cache-Control") != "no-store") {
			t.Fatalf("unexpected %s result: status=%d want=%d, calls=%d want=%d", method, w.Code, want, calls.Load(), before)
		}
		return w.Body.String()
	}
	request("GET", "", "", "", 401, false)
	request("POST", "", "", update, 401, false)
	request("POST", adminKey, "", update, 503, false)
	if request("GET", adminKey, "", "", 200, true) != snapshot {
		t.Fatal("unexpected snapshot")
	}
	h.SetGuardV2Control(proxy.NewGuardV2Control())
	request("GET", adminKey, "?", "", 400, false)
	request("GET", adminKey, "", "{}", 400, false)
	request("POST", adminKey, "?slot=1", update, 400, false)
	if request("POST", adminKey, "", "  "+update, 200, true) != snapshot {
		t.Fatal("unexpected update response")
	}
	for _, change := range [][2]string{
		{"abcdef", "ABCDEF"}, {"abcdef", "abcde"}, {`"revision":0`, `"revision":2147483648`},
		{`"slot":2`, `"slot":0`}, {`"slot":2`, `"slot":65`}, {`"slot":2`, `"slot":2.0`},
		{`"slot":2`, `"slot":2,"sl\u006ft":1`}, {`"enabled"`, `"Enabled"`}, {`false`, `null`},
		{`false`, `0`}, {`,"enabled":false`, ``}, {`}`, `,"url":"private"}`}, {`}`, `} {}`},
		{`}`, `}` + strings.Repeat(" ", guardV2ProfileLimit)},
	} {
		request("POST", adminKey, "", strings.Replace(update, change[0], change[1], 1), 400, false)
	}
	for _, change := range [][2]string{
		{"abcdef", "ABCDEf"}, {`"revision":1`, `"revision":-1`}, {`"revision":1`, `"revision":2147483648`},
		{`"slots":`, `"path":"private","slots":`}, {first + `,` + second, ``}, {`"slot":2`, `"slot":1`},
		{`true`, `false`}, {`true`, `null`}, {`"calls":4`, `"calls":3`}, {`"calls":4`, `"calls":4,"calls":4`},
		{`"calls":4`, `"key":"private","calls":4`}, {`"in_flight":1`, `"in_flight":false`},
		{`"http_ok":1`, `"http_ok":-1`}, {`"failed":1`, `"failed":1.0`}, {`,"cancelled":1`, ``},
		{`"calls":4,"in_flight":1`, `"calls":9007199254740992,"in_flight":9007199254740989`},
		{`]}`, `]}` + strings.Repeat(" ", guardV2SlotsLimit)},
	} {
		reply.Store(response{200, strings.Replace(snapshot, change[0], change[1], 1)})
		request("GET", adminKey, "", "", 503, true)
	}
	for _, change := range [][2]string{{"abcdef", "aaaaaa"}, {`"revision":1`, `"revision":2`}, {`false`, `true`}, {`,` + second, ``}} {
		reply.Store(response{200, strings.Replace(snapshot, change[0], change[1], 1)})
		request("POST", adminKey, "", update, 503, true)
	}
	reply.Store(response{200, strings.Replace(snapshot, `"revision":1`, `"revision":0`, 1)})
	request("POST", adminKey, "", update, 200, true)
	var rows []string
	for i := 1; i <= 65; i++ {
		rows = append(rows, strings.Replace(first, `"slot":1`, fmt.Sprintf(`"slot":%d`, i), 1))
	}
	for _, n := range []int{64, 65} {
		body := prefix + `2147483647,"slots":[` + strings.Join(rows[:n], ",") + `]}`
		reply.Store(response{200, body + strings.Repeat(" ", guardV2SlotsLimit-len(body))})
		if n == 64 {
			request("GET", adminKey, "", "", 200, true)
		} else {
			request("GET", adminKey, "", "", 503, true)
		}
	}
	for _, code := range []int{400, 409, 401, 429, 503, 307, 0} {
		reply.Store(response{code, "private"})
		want := 503
		if code == 400 || code == 409 {
			want = code
		}
		request("POST", adminKey, "", update, want, true)
	}
	cfg.Advanced.Sidecar.BaseURL = srv.URL + "/private"
	store.SetPromptFilterConfig(cfg)
	request("GET", adminKey, "", "", 503, false)
	cfg.Advanced.Sidecar.BaseURL = srv.URL
	store.SetPromptFilterConfig(cfg)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	request("POST", adminKey, "", update, 503, false)
}
