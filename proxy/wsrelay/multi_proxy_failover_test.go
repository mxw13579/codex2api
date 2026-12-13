package wsrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

// Each CONNECT endpoint tunnels exclusively to its own loopback WSS server.
// Never resolve or dial the authority from the CONNECT request.
func newFailoverWSRoute(t *testing.T, roots *x509.CertPool, serve func(*websocket.Conn)) (string, *atomic.Int32) {
	t.Helper()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		serve(conn)
	}))
	t.Cleanup(upstream.Close)
	roots.AddCert(upstream.Certificate())
	var connects atomic.Int32
	tunnel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		if r.Method != http.MethodConnect {
			t.Errorf("unexpected proxy method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		target, err := net.DialTimeout("tcp", upstream.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer target.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer client.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Error(err)
			return
		}
		relayConnsForTest(client, target)
	}))
	t.Cleanup(tunnel.Close)
	return tunnel.URL, &connects
}

func TestMultiProxyWebSocketFailoverReadPump(t *testing.T) {
	t.Run("no output switches A to B", func(t *testing.T) { testWSFailoverReadPump(t, false) })
	t.Run("previous_response_id stays on A", func(t *testing.T) { testWSFailoverReadPump(t, true) })
}

func testWSFailoverReadPump(t *testing.T, continuation bool) {
	oldResin, oldSettings := proxy.GetResinConfig(), proxy.CurrentRuntimeSettings()
	oldExecute, oldRoute := proxy.WebsocketExecuteFunc, proxy.WebsocketContinuationProxy
	t.Cleanup(func() {
		proxy.SetResinConfig(oldResin)
		proxy.ApplyRuntimeSettings(oldSettings)
		proxy.WebsocketExecuteFunc, proxy.WebsocketContinuationProxy = oldExecute, oldRoute
	})
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	proxy.SetResinConfig(nil)
	settings := oldSettings
	settings.ContinuousRetryPolicy.Enabled = false
	settings.CodexWSSilentRetry = true
	settings.CodexWSSilentRetries = 1
	proxy.ApplyRuntimeSettings(settings)

	const session = "ws-read-pump-failover"
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	store.SetSchedulerEngine("legacy")
	store.SetAffinityMode(auth.AffinityModeStrict)
	store.SetTransportRetryPolicy("rotate")
	store.SetRetryIntervalMS(0)
	account := &auth.Account{DBID: 790115, AccessToken: "synthetic", PlanType: "plus"}

	// Wait for the executor's write to commit so the disconnect is a read
	// failure, not a send failure (which has its own reconnect loop).
	committed := make(chan struct{}, 1)
	readCreate := func(conn *websocket.Conn, previous string) {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, frame, err := conn.ReadMessage()
		if err != nil {
			t.Error(err)
			return
		}
		if gjson.GetBytes(frame, "type").String() != "response.create" || gjson.GetBytes(frame, "previous_response_id").String() != previous {
			t.Errorf("expected response.create with previous_response_id=%q", previous)
		}
		select {
		case <-committed:
		case <-t.Context().Done():
		}
	}
	complete := func(conn *websocket.Conn, id string) {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"`+id+`","status":"completed","output":[]}}`)); err != nil {
			t.Error(err)
		}
	}
	roots := x509.NewCertPool()
	a, connectsA := newFailoverWSRoute(t, roots, func(conn *websocket.Conn) {
		previous := ""
		if continuation {
			readCreate(conn, "")
			previous = "resp_ws_parent"
			complete(conn, previous)
		}
		readCreate(conn, previous)
		// Drop the socket without sending any event or WS close frame.
	})
	b, connectsB := newFailoverWSRoute(t, roots, func(conn *websocket.Conn) {
		readCreate(conn, "")
		if store.SessionProxyForAccount(session, account.ID()) != a {
			t.Error("binding changed before B completed")
		}
		complete(conn, "resp_ws_recovered")
		_, _, _ = conn.ReadMessage() // Keep B healthy until the manager shuts down.
	})
	account.ProxyURL = a
	account.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
		{ProxyURL: a, Concurrency: 1}, {ProxyURL: b, Concurrency: 1},
	}})
	store.AddAccount(account)
	store.BindSessionAffinity(session, account, a)

	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.dialer.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
	manager.dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if "http://"+addr != a && "http://"+addr != b {
			return nil, errors.New("unexpected dial outside loopback proxies")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketContinuationProxy = manager.ContinuationProxy
	var attempts []*WsConnection
	proxy.WebsocketExecuteFunc = func(ctx context.Context, acc *auth.Account, body []byte, sid, route, key string, cfg *proxy.DeviceProfileConfig, headers http.Header, poolKey string) (*http.Response, error) {
		if acc != account {
			t.Error("changed account during WS retry")
		}
		ws, err := executor.ExecuteRequestViaWebsocket(ctx, acc, body, sid, route, key, cfg, headers, poolKey)
		if err != nil {
			t.Errorf("WS dispatch: %v", err)
			return nil, err
		}
		attempts = append(attempts, ws.conn)
		committed <- struct{}{}
		handshake := ws.HTTPResponse()
		if handshake == nil || handshake.StatusCode != http.StatusSwitchingProtocols {
			t.Error("missing upstream WS 101 handshake")
		}
		status, header, _ := normalizeWebsocketHandshakeResponse(handshake)
		return websocketResponseToHTTP(ctx, ws, status, header), nil
	}

	runWSFailoverTurns(t, store, account, session, continuation)
	wantRoute, wantB := b, int32(1)
	if continuation {
		wantRoute, wantB = a, 0
	}
	if connectsA.Load() != 1 || connectsB.Load() != wantB || len(attempts) != 2 {
		t.Fatalf("CONNECT A/B = %d/%d, WS attempts = %d; want 1/%d and 2", connectsA.Load(), connectsB.Load(), len(attempts), wantB)
	}
	if attempts[0].dialProxyURL != a || attempts[1].dialProxyURL != wantRoute || (attempts[0] == attempts[1]) != continuation {
		t.Fatal("wrong WS route or original connection reuse")
	}
	var closeErr *websocket.CloseError
	cause := attempts[0].waitForEarlyReadFailure(t.Context(), 0)
	if !errors.As(cause, &closeErr) || closeErr.Code != websocket.CloseAbnormalClosure || closeErr.Text != io.ErrUnexpectedEOF.Error() {
		t.Fatalf("A read pump cause = %v, want 1006 unexpected EOF", cause)
	}
	if store.SessionProxyForAccount(session, account.ID()) != wantRoute {
		t.Fatal("wrong session binding after terminal")
	}
}

func runWSFailoverTurns(t *testing.T, store *auth.Store, account *auth.Account, session string, continuation bool) {
	t.Helper()
	h := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	done := make(chan struct{})
	router.GET("/v1/responses", func(c *gin.Context) {
		defer close(done)
		h.ResponsesWebSocket(c)
	})
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client, _, err := (&websocket.Dialer{HandshakeTimeout: 3 * time.Second}).Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": {session}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("handler did not exit")
		}
	}()
	turn := func(previous, wantType, wantID string) {
		t.Helper()
		frame := map[string]string{"type": "response.create", "model": "gpt-5.5", "input": "synthetic"}
		if previous != "" {
			frame["previous_response_id"] = previous
		}
		if err := client.WriteJSON(frame); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, event, err := client.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		kind, id := gjson.GetBytes(event, "type").String(), gjson.GetBytes(event, "response.id").String()
		if kind != wantType || id != wantID {
			t.Errorf("first downstream event = %s/%s, want %s/%s", kind, id, wantType, wantID)
		}
		waitForReadPumpCondition(t, func() bool { return account.GetOccupiedRequests() == 0 }, "account still occupied")
	}
	if continuation {
		turn("", "response.completed", "resp_ws_parent")
		turn("resp_ws_parent", "error", "")
	} else {
		turn("", "response.completed", "resp_ws_recovered")
	}
}
