package wsrelay

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
)

func TestWebsocketPoolIsolatesWebSearchSockets(t *testing.T) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	previousResin := proxy.GetResinConfig()
	t.Cleanup(func() { proxy.SetResinConfig(previousResin) })

	var dials atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dials.Add(1)
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_pool_1","status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "ws-pool-search-test"})

	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	account := &auth.Account{DBID: 19, AccessToken: "fixture-token"}
	plainBody := []byte(`{"model":"gpt-5.4","input":"hello"}`)
	searchBody := []byte(`{"model":"gpt-5.4","tools":[{"type":"web_search"}],"input":"search"}`)

	call := func(body []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		wsResp, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, "sess-ws-search-iso", "", "api-key-1", nil, http.Header{}, "")
		if err != nil {
			t.Fatalf("ExecuteRequestViaWebsocket: %v", err)
		}
		httpResp := websocketResponseToHTTP(ctx, wsResp, http.StatusOK, nil)
		_, _ = io.Copy(io.Discard, httpResp.Body)
		_ = httpResp.Body.Close()
	}

	// Plain turn #1 -> dials socket 1 (initialized without web_search).
	call(plainBody)
	if dials.Load() != 1 {
		t.Fatalf("plain #1 dials = %d, want 1", dials.Load())
	}
	// Plain turn #2 -> reuses socket 1.
	call(plainBody)
	if dials.Load() != 1 {
		t.Fatalf("plain #2 dials = %d, want reuse (1)", dials.Load())
	}
	// Search turn #1 -> isolated "|ws:1" pool key dials socket 2 instead of reusing plain socket 1.
	call(searchBody)
	if dials.Load() != 2 {
		t.Fatalf("search #1 dials = %d, want separate socket (2)", dials.Load())
	}
	// Search turn #2 -> reuses "|ws:1" socket 2.
	call(searchBody)
	if dials.Load() != 2 {
		t.Fatalf("search #2 dials = %d, want reuse (2)", dials.Load())
	}
}

func TestWebsocketContinuationRejectsWebSearchActivation(t *testing.T) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	previousResin := proxy.GetResinConfig()
	t.Cleanup(func() { proxy.SetResinConfig(previousResin) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_plain_cont_1","status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "ws-cont-search-test"})

	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	account := &auth.Account{DBID: 23, AccessToken: "fixture-token"}

	// First turn on socket without web_search establishes resp_plain_cont_1 binding.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	wsResp, err := executor.ExecuteRequestViaWebsocket(ctx, account, []byte(`{"model":"gpt-5.4","input":"hello"}`), "sess-cont-search", "", "api-key-1", nil, http.Header{}, "")
	if err != nil {
		t.Fatalf("initial ExecuteRequestViaWebsocket: %v", err)
	}
	httpResp := websocketResponseToHTTP(ctx, wsResp, http.StatusOK, nil)
	_, _ = io.Copy(io.Discard, httpResp.Body)
	_ = httpResp.Body.Close()

	// Both top-level tools and additional_tools activating web_search on continuation must signal reconnect.
	for _, body := range [][]byte{
		[]byte(`{"model":"gpt-5.4","previous_response_id":"resp_plain_cont_1","tools":[{"type":"web_search"}],"input":"now search"}`),
		[]byte(`{"model":"gpt-5.4","previous_response_id":"resp_plain_cont_1","input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]},{"role":"user","content":"now search"}]}`),
	} {
		_, contErr := executor.ExecuteRequestViaWebsocket(ctx, account, body, "sess-cont-search", "", "api-key-1", nil, http.Header{}, "")
		var lost *proxy.ResponsesContinuationLostError
		if !errors.As(contErr, &lost) || lost.Reason != "web_search_activation_requires_reconnect" {
			t.Fatalf("continuation error = %v, want ResponsesContinuationLostError(web_search_activation_requires_reconnect)", contErr)
		}
	}
}
