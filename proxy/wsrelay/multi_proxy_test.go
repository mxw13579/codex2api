package wsrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func TestMultiProxyWebSocketBorrowedContinuation(t *testing.T) {
	oldResin, oldSettings := proxy.GetResinConfig(), proxy.CurrentRuntimeSettings()
	oldExecute, oldRoute := proxy.WebsocketExecuteFunc, proxy.WebsocketContinuationProxy
	t.Cleanup(func() {
		proxy.SetResinConfig(oldResin)
		proxy.ApplyRuntimeSettings(oldSettings)
		proxy.WebsocketExecuteFunc, proxy.WebsocketContinuationProxy = oldExecute, oldRoute
	})
	proxy.SetResinConfig(nil)
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var connects atomic.Int32
	var entries []auth.MultiProxyEntry
	newRoute := func() string {
		route := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			connects.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(route.Close)
		id, err := db.InsertProxy(t.Context(), route.URL, "loopback")
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, auth.MultiProxyEntry{ProxyID: id, Concurrency: 1})
		return route.URL
	}
	original, borrowed := newRoute(), newRoute()
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	store.SetAffinityMode(auth.AffinityModeStrict)
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	account := &auth.Account{DBID: 790114, AccessToken: "synthetic", PlanType: "plus", ProxyURL: original}
	account.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: entries})
	store.AddAccount(account)
	const session = "ws-borrowed"
	store.BindSessionAffinity(session, account, original)
	busy := account.AcquireMultiProxy(t.Context(), session, original, 0, true, nil)
	if busy == nil {
		t.Fatal("could not occupy original route")
	}
	defer busy.Release()
	proxy.WebsocketContinuationProxy = func(id string, accountID int64, key string) string {
		if id == "resp_borrowed_1" && accountID == account.ID() {
			return borrowed
		}
		return ""
	}
	var calls atomic.Int32
	proxy.WebsocketExecuteFunc = func(_ context.Context, a *auth.Account, _ []byte, _, route, _ string, _ *proxy.DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		n := calls.Add(1)
		if n == 3 {
			if route != original {
				t.Error("fresh turn did not return to the original proxy")
			}
			store.ApplyAccountMultiProxy(a.ID(), auth.MultiProxyConfig{})
			return nil, errors.New("websocket: close 1009 (message too big)")
		}
		if route != borrowed {
			t.Error("continuation lost the borrowed proxy")
		}
		sse := fmt.Sprintf(`data: {"type":"response.completed","response":{"id":"resp_borrowed_%d","status":"completed","output":[]}}`+"\n\n", n)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(sse))}, nil
	}
	h := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	done := make(chan struct{})
	router.GET("/v1/responses", func(c *gin.Context) {
		defer close(done)
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": {session}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("handler did not exit")
		}
	}()
	for turn := 1; turn <= 3; turn++ {
		proxy.UpdateRuntimeSettings(func(settings proxy.RuntimeSettings) proxy.RuntimeSettings {
			settings.ContinuousRetryPolicy.Enabled = turn == 2
			settings.CodexWSSilentRetry = false
			return settings
		})
		frame := map[string]string{"type": "response.create", "model": "gpt-5.5", "input": "hello"}
		if turn == 2 {
			busy.Release()
			frame["previous_response_id"] = "resp_borrowed_1"
		}
		if err := client.WriteJSON(frame); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, event, err := client.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for account.GetActiveRequests() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if account.GetActiveRequests() != 0 || calls.Load() != int32(turn) {
			t.Fatalf("turn %d failed to complete a single attempt", turn)
		}
		if turn == 3 {
			if connects.Load() != 0 || gjson.GetBytes(event, "type").String() != "error" {
				t.Error("HTTP fallback reached a proxy after multi-proxy was disabled")
			}
		} else if gjson.GetBytes(event, "type").String() != "response.completed" || store.SessionProxyForAccount(session, account.ID()) != original {
			t.Errorf("turn %d did not preserve the original session binding", turn)
		}
	}
}
