package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func TestGuardV2ControlSelection(t *testing.T) {
	ctrl := NewGuardV2Control()
	h := &Handler{}
	h.SetGuardV2Control(ctrl)
	prechecks := &gin.Context{}
	if h.requestGuardV2(prechecks) != nil {
		t.Fatal("startup must not enable external review")
	}
	const base = "http://127.0.0.1:12345"
	if err := ctrl.Activate(base, "fixture", 7, "required", time.Second); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		base, token, rules string
		rev                int
		timeout            time.Duration
	}{
		{"http://invalid.example", "fixture", "off", 1, time.Second},
		{base + "/other", "fixture", "off", 1, time.Second},
		{base, "bad token", "off", 1, time.Second},
		{base, "fixture", "allow", 1, time.Second},
		{base, "fixture", "off", 0, time.Second},
		{base, "fixture", "off", 1, 0},
	} {
		if ctrl.Activate(bad.base, bad.token, bad.rev, bad.rules, bad.timeout) == nil {
			t.Fatal("invalid activation accepted")
		}
	}
	if active, rev, rules := ctrl.Snapshot(); !active || rev != 7 || rules != "required" || h.requestGuardV2(prechecks.Copy()) != nil {
		t.Fatal("failed activation changed current selection or opted in an existing connection")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				c := &gin.Context{}
				before := h.requestGuardV2(c)
				ctrl.Deactivate()
				if err := ctrl.Activate(base, "fixture", 8, "off", time.Second); err != nil {
					t.Error(err)
				}
				if before != h.requestGuardV2(c) || before != h.requestGuardV2(c.Copy()) {
					t.Error("request changed executor")
				}
			}
		}()
	}
	wg.Wait()
	ctrl.Deactivate()
	if active, rev, rules := ctrl.Snapshot(); active || rev != 0 || rules != "off" {
		t.Fatal("deactivation failed")
	}
}

func TestGuardV2ControlMaxTimeout(t *testing.T) {
	ctrl := NewGuardV2Control()
	const base = "http://127.0.0.1:12345"
	const budget = 30*time.Second + time.Second
	if err := ctrl.Activate(base, "fixture", 1, "off", budget); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Activate(base, "fixture", 2, "off", budget+time.Millisecond); err == nil {
		t.Fatal("accepted excess timeout")
	}
	if s := ctrl.current.Load(); s.revision != 1 || s.executor.policy.Timeout != budget {
		t.Fatal("lost gateway timeout margin")
	}
}

func TestGuardV2ControlDispatch(t *testing.T) {
	var calls, legacy atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID              string `json:"request_id"`
			Rules, Business string
		}
		if r.URL.Path != "/v1/guard/v2/check" {
			legacy.Add(1)
			w.WriteHeader(503)
			return
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture" || json.NewDecoder(r.Body).Decode(&msg) != nil || msg.Rules != "observe" || msg.Business != "off" {
			t.Error("unexpected check")
			w.WriteHeader(400)
			return
		}
		switch calls.Add(1) {
		case 1:
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		case 2:
			w.WriteHeader(503)
			return
		case 3:
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
				t.Error("check timeout did not cancel request")
			}
			return
		}
		fmt.Fprintf(w, `{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":%q,"coverage":{"rules":"pass","business":"missing","text":"violation","images":"missing","images_covered":0}}`, msg.ID)
	}))
	defer sidecar.Close()
	cfg := keywordGatewayConfig()
	cfg.Advanced.Sidecar.BaseURL = sidecar.URL
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	ctrl := NewGuardV2Control()
	h.SetGuardV2Control(ctrl)
	r := gin.New()
	r.POST("/v1/responses", h.Responses)
	r.GET("/v1/responses", h.ResponsesWebSocket)
	activate := func() {
		t.Helper()
		if err := ctrl.Activate(sidecar.URL, "fixture", 1, "observe", 4*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	post := func(input string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"model":"gpt-5.5","input":"`+input+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Guard-Version", "legacy")
		r.ServeHTTP(w, req)
		return w.Code
	}
	activate()
	result := make(chan int, 1)
	go func() { result <- post("calendar fixture") }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("check not reached")
	}
	ctrl.Deactivate()
	status := post(keywordFixture)
	close(release)
	if got := <-result; got != 400 || status != 400 || calls.Load() != 1 || legacy.Load() != 0 {
		t.Fatalf("in-flight=%d precheck=%d checks=%d", got, status, calls.Load())
	}
	activate()
	for i, failure := range []string{"503", "timeout"} {
		if i == 1 {
			if err := ctrl.Activate(sidecar.URL, "fixture", 1, "observe", 250*time.Millisecond); err != nil {
				t.Fatal(err)
			}
		}
		before := GuardV2DegradedCount()
		const body = `{"model":"gpt-5.5","input":"calendar fixture"}`
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(body))
		if h.InspectPromptFilterOpenAI(c, []byte(body), "/v1/responses", "gpt-5.5", nil) || c.Writer.Written() || c.IsAborted() ||
			GuardV2DegradedCount() != before+1 || calls.Load() != int32(2+i) || legacy.Load() != 0 {
			t.Fatalf("%s did not degrade exactly once without a retry", failure)
		}
	}
	activate()
	done := make(chan struct{})
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(done)
		r.ServeHTTP(w, req)
	}))
	defer ws.Close()
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(ws.URL, "http")+"/v1/responses", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("WS did not stop")
		}
	}()
	ctrl.Deactivate()
	for i := range 2 {
		if err := conn.WriteJSON(map[string]string{"type": "response.create", "model": "gpt-5.5", "input": "calendar fixture"}); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, payload, err := conn.ReadMessage()
		if err != nil || gjson.GetBytes(payload, "status").Int() != 400 || calls.Load() != int32(4+i) || legacy.Load() != 0 {
			t.Fatalf("WS selection changed at frame %d", i)
		}
	}
}
