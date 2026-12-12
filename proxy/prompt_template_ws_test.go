package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const websocketTemplateMarker = "synthetic-ws-template-"

func websocketTemplateConfig(t *testing.T, text string) (promptfilter.Config, *atomic.Int32) {
	t.Helper()
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	want := promptfilter.TemplateTextDigests(text)
	if len(want) != 1 {
		t.Fatal("expected one synthetic template digest")
	}
	var calls atomic.Int32
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request struct {
			Digests []string `json:"digests"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if r.Method != http.MethodPost || r.URL.Path != "/v1/guard/templates/check" ||
			decoder.Decode(&request) != nil || !slices.Equal(request.Digests, want) {
			t.Error("unexpected template check request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"action":"block","tier":"TEMPLATE"}`)
	}))
	t.Cleanup(sidecar.Close)
	cfg := promptGuardTestConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.Enabled = false
	cfg.Advanced.Sidecar.BaseURL = sidecar.URL
	cfg.Review.Enabled = false
	return cfg, &calls
}

func TestPromptTemplateWebSocketNextFrameOnSameConnection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	text := websocketTemplateMarker + strings.Repeat("x", 4096)
	cfg, checks := websocketTemplateConfig(t, text)
	const normal = "Explain Go context."
	var upstreamCalls atomic.Int32
	previousExec := WebsocketExecuteFunc
	t.Cleanup(func() { WebsocketExecuteFunc = previousExec })
	WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, body []byte, _, _, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		upstreamCalls.Add(1)
		if !bytes.Contains(body, []byte(normal)) || bytes.Contains(body, []byte(websocketTemplateMarker)) {
			t.Error("upstream should receive only the normal turn")
		}
		return nativeWSResponse("resp_template_next"), nil
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0})
	t.Cleanup(store.Stop)
	store.SetPromptFilterConfig(cfg)
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "fixture", PlanType: "plus", AccountID: "acct-template-ws", Status: auth.StatusReady})
	handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	handler.RegisterRoutes(router)
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("WebSocket handler did not stop")
		}
	})
	turn := func(input string) []byte {
		t.Helper()
		if err := conn.WriteJSON(map[string]string{"type": "response.create", "model": "gpt-5.5", "input": input}); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return readResponsesWSTerminalEvent(t, conn)
	}

	blocked := turn(text)
	if gjson.GetBytes(blocked, "type").String() != "error" || gjson.GetBytes(blocked, "status").Int() != http.StatusBadRequest ||
		gjson.GetBytes(blocked, "error.code").String() != "prompt_blocked" || bytes.Contains(blocked, []byte(websocketTemplateMarker)) {
		t.Fatal("expected a template rejection without prompt text")
	}
	if checks.Load() != 1 || upstreamCalls.Load() != 0 {
		t.Fatalf("blocked turn: template checks = %d, upstream calls = %d", checks.Load(), upstreamCalls.Load())
	}

	completed := turn(normal)
	if gjson.GetBytes(completed, "type").String() != "response.completed" || gjson.GetBytes(completed, "response.id").String() != "resp_template_next" {
		t.Fatal("normal turn did not complete on the same connection")
	}
	if checks.Load() != 1 || upstreamCalls.Load() != 1 {
		t.Fatalf("after normal turn: template checks = %d, upstream calls = %d", checks.Load(), upstreamCalls.Load())
	}
}

func TestPromptTemplateWebSocketBlockWriteFailure(t *testing.T) {
	text := strings.Repeat("x", 3348)
	cfg, checks := websocketTemplateConfig(t, text)
	handler := newPromptGuardTestHandler(cfg)
	t.Cleanup(handler.store.Stop)
	server, _, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	body := []byte(`{"model":"gpt-5.5","input":"` + text + `"}`)
	handled, keepOpen := handler.inspectPromptFilterOpenAIForWebSocket(c, server, body, "/v1/responses", "gpt-5.5", "write-failure")
	if checks.Load() != 1 || !handled || keepOpen {
		t.Fatal("failed template rejection write should end the connection without forwarding")
	}
}
