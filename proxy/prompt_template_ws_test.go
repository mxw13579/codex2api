package proxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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

func websocketTemplateConfig(t *testing.T) promptfilter.Config {
	t.Helper()
	cfg := templateTestConfig()
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	return cfg
}

func TestPromptTemplateWebSocketNextFrameOnSameConnection(t *testing.T) {
	cfg := websocketTemplateConfig(t)
	testPreblockWebSocketNextFrame(t, cfg, templateTestText(), 1)
}

func TestKeywordPreblockWebSocketNextFrameOnSameConnection(t *testing.T) {
	cfg := websocketTemplateConfig(t)
	cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
	before := promptfilter.KeywordPreblockStatsSnapshot()
	testPreblockWebSocketNextFrame(t, cfg, keywordFixture, 0)
	after := promptfilter.KeywordPreblockStatsSnapshot()
	if after.Checks-before.Checks != 2 || after.Blocks-before.Blocks != 1 || after.ShadowHits != before.ShadowHits {
		t.Fatal("expected one keyword check per frame and only one rejection")
	}
}

func newPromptTestSocket(t *testing.T, cfg promptfilter.Config, executor *guardV2Executor) (*websocket.Conn, *atomic.Int32) {
	t.Helper()
	return newPromptSequenceSocket(t, cfg, executor, "Explain Go context.")
}

func newPromptSequenceSocket(t *testing.T, cfg promptfilter.Config, executor *guardV2Executor, expected ...string) (*websocket.Conn, *atomic.Int32) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var upstreamCalls atomic.Int32
	previousExec := WebsocketExecuteFunc
	t.Cleanup(func() { WebsocketExecuteFunc = previousExec })
	WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, body []byte, _, _, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		n := int(upstreamCalls.Add(1))
		if n > len(expected) || !bytes.Contains(body, []byte(expected[n-1])) || bytes.Contains(body, []byte(templateTestMarker)) || bytes.Contains(body, []byte(keywordFixture)) {
			t.Errorf("unexpected upstream turn %d", n)
		}
		return nativeWSResponse("resp_template_next"), nil
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.5", MaxRetries: 0})
	t.Cleanup(store.Stop)
	store.SetPromptFilterConfig(cfg)
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "fixture", PlanType: "plus", AccountID: "acct-template-ws", Status: auth.StatusReady})
	handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	handler.matchTemplates = matchTemplateFixture
	handler.guardV2 = executor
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
	return conn, &upstreamCalls
}

func testPreblockWebSocketNextFrame(t *testing.T, cfg promptfilter.Config, text string, wantChecks uint64) {
	t.Helper()
	before := promptfilter.LocalTemplateStats()
	degraded := GuardV2DegradedCount()
	const normal = "Explain Go context."
	conn, upstreamCalls := newPromptTestSocket(t, cfg, nil)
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
		gjson.GetBytes(blocked, "error.code").String() != "prompt_blocked" || bytes.Contains(blocked, []byte(templateTestMarker)) || bytes.Contains(blocked, []byte(keywordFixture)) {
		t.Fatal("expected a request-only rejection without prompt text")
	}
	assertTemplateDelta(t, before, wantChecks, wantChecks)
	if upstreamCalls.Load() != 0 {
		t.Fatalf("blocked turn: upstream calls = %d", upstreamCalls.Load())
	}

	completed := turn(normal)
	if gjson.GetBytes(completed, "type").String() != "response.completed" || gjson.GetBytes(completed, "response.id").String() != "resp_template_next" {
		t.Fatal("normal turn did not complete on the same connection")
	}
	assertTemplateDelta(t, before, wantChecks, wantChecks)
	if upstreamCalls.Load() != 1 || GuardV2DegradedCount() != degraded {
		t.Fatalf("after normal turn: upstream calls = %d, degraded=%d", upstreamCalls.Load(), GuardV2DegradedCount()-degraded)
	}
}

func TestPromptTemplateWebSocketBlockWriteFailure(t *testing.T) {
	cfg := websocketTemplateConfig(t)
	handler := newPromptGuardTestHandler(cfg)
	handler.matchTemplates = matchTemplateFixture
	t.Cleanup(handler.store.Stop)
	server, _, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	before := promptfilter.LocalTemplateStats()
	handled, keepOpen := handler.inspectPromptFilterOpenAIForWebSocket(c, server, templateTestBody(), "/v1/responses", "gpt-5.5", "write-failure")
	assertTemplateDelta(t, before, 1, 1)
	if !handled || keepOpen {
		t.Fatal("failed template rejection write should end the connection without forwarding")
	}
}
