package wsrelay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

// Run through the real executor and reusable slot selection. Inspect each
// frame against its socket's frozen handshake, not just the pool-key helper.
func TestSessionIdentityFingerprintReusableWebsocket(t *testing.T) {
	testSessionIdentityFingerprintReusableWebsocket(t, false)
}

func TestSessionIdentityTimePreservingReusableWebsocket(t *testing.T) {
	// Restore the effective cutoff in force before the test, not a reload of the
	// restored environment (the unconfigured process value differs from "unset").
	setIdentityTimeEnvForTest(t, "1")
	// keep：1.0.29 行为，派生 thread 的时间戳等于原值；shift（默认）：比原值早 [60s, 2h)。
	for _, mode := range []string{proxy.CodexIdentitySourceTimeKeep, proxy.CodexIdentitySourceTimeShift} {
		t.Run(mode, func(t *testing.T) {
			setIdentitySourceTimeEnvForTest(t, mode)
			testSessionIdentityFingerprintReusableWebsocket(t, true)
		})
	}
}

func testSessionIdentityFingerprintReusableWebsocket(t *testing.T, timePreserving bool) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	previous := proxy.GetResinConfig()
	t.Cleanup(func() { proxy.SetResinConfig(previous) })
	type observation struct {
		headers http.Header
		body    []byte
	}
	frames := make(chan observation, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			frames <- observation{r.Header.Clone(), frame}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	account := &auth.Account{DBID: 42, AccessToken: "fixture-token", CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var sockets []*WsConnection
	root, child := "root", "child"
	if timePreserving {
		root, child = "01a1e838-fc93-7ef0-b32b-c0c0c3466899", "01a1e838-fc94-7ef0-b32b-c0c0c3466899"
	}
	for i, thread := range []string{root, child, root} {
		original := []byte(fmt.Sprintf(`{"model":"gpt-5.4","input":"test","prompt_cache_key":"private-cache","client_metadata":{"session_id":%q,"thread_id":%q}}`, root, thread))
		headers := proxy.PrepareCodexFingerprintHeaders(account, nil, original)
		body := proxy.ApplyCodexFingerprintToBody(original, account, headers, "")
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, fmt.Sprintf("stateless-fixture-%d", i), "", "fixture-key", nil, headers, "fixture-key-pool")
		if err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, response.conn)
		httpResponse := websocketResponseToHTTP(ctx, response, http.StatusOK, nil)
		_, readErr := io.Copy(io.Discard, httpResponse.Body)
		httpResponse.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		select {
		case frame := <-frames:
			session, mappedThread := proxy.ConvergedCodexSessionIdentity(account, headers)
			if frame.headers.Get("Session-Id") != session || frame.headers.Get("Thread-Id") != mappedThread ||
				gjson.GetBytes(frame.body, "client_metadata.thread_id").String() != mappedThread {
				t.Fatalf("frame identity differs from its frozen handshake: session=%s thread=%s want=(%s,%s) body=%s",
					frame.headers.Get("Session-Id"), frame.headers.Get("Thread-Id"), session, mappedThread, frame.body)
			}
			if gjson.GetBytes(frame.body, "prompt_cache_key").String() != proxy.ScopeCodexSessionIDForAccount(account, "private-cache") {
				t.Fatal("cache partition changed")
			}
			if timePreserving {
				mappedSec, mappedNsec := uuid.MustParse(mappedThread).Time().UnixTime()
				sourceSec, sourceNsec := uuid.MustParse(thread).Time().UnixTime()
				delta := (sourceSec*1000 + sourceNsec/1_000_000) - (mappedSec*1000 + mappedNsec/1_000_000)
				if proxy.CodexIdentitySourceTime() == proxy.CodexIdentitySourceTimeKeep && delta != 0 {
					t.Fatal("actual WebSocket handshake/frame lost thread creation time")
				}
				if proxy.CodexIdentitySourceTime() == proxy.CodexIdentitySourceTimeShift && (delta < 60_000 || delta >= 2*60*60*1000) {
					t.Fatalf("actual WebSocket handshake/frame thread time not shifted back by [60s, 2h): delta=%dms", delta)
				}
			}
		case <-ctx.Done():
			t.Fatal("no local WebSocket frame")
		}
	}
	if sockets[0] == sockets[1] {
		t.Fatal("parent and child reused the same frozen handshake")
	}
	if sockets[0] != sockets[2] {
		t.Fatal("same conversation lost connection reuse")
	}
}
