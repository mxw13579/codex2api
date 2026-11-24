package wsrelay

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const (
	overrideFixtureOriginalTurnID = "22222222-2222-4222-8222-222222222222"
	overrideFixtureRootTurnID     = "11111111-1111-4111-8111-111111111111"
	overrideFixtureNewTurnID      = "44444444-4444-4444-8444-444444444444"
	overrideFixtureHeader         = `{"session_id":"sess-a","turn_id":"` + overrideFixtureOriginalTurnID + `","root_turn_id":"` + overrideFixtureRootTurnID + `"}`
)

func TestPrepareWebsocketHeadersAppliesTurnIDOverride(t *testing.T) {
	ginHeaders := http.Header{}
	ginHeaders.Set("X-Codex-Turn-Metadata", overrideFixtureHeader)
	account := &auth.Account{DBID: 7, AccountID: "acct-7"}
	e := NewExecutor()

	plain := e.prepareWebsocketHeaders(context.Background(), "token", account, "acct-7", "sess", "key", nil, ginHeaders, []byte(`{}`), "")
	if plain.Get("X-Codex-Turn-Metadata") != overrideFixtureHeader {
		t.Fatalf("no override must forward unchanged: %s", plain.Get("X-Codex-Turn-Metadata"))
	}

	ctx := proxy.WithCodexTurnIDHeaderOverride(context.Background(), overrideFixtureNewTurnID)
	got := e.prepareWebsocketHeaders(ctx, "token", account, "acct-7", "sess", "key", nil, ginHeaders, []byte(`{}`), "")
	value := got.Get("X-Codex-Turn-Metadata")
	if gjson.Get(value, "turn_id").String() != overrideFixtureNewTurnID || gjson.Get(value, "root_turn_id").String() != overrideFixtureRootTurnID {
		t.Fatalf("handshake turn metadata = %s", value)
	}
	if ginHeaders.Get("X-Codex-Turn-Metadata") != overrideFixtureHeader {
		t.Fatal("downstream headers must not be modified")
	}
}

// Through the real executor and a local WS server: a freshly dialed connection
// sends the overridden handshake header; a reused connection does not re-send
// its handshake, so only the frame body carries the new turn_id there.
func TestWebsocketTurnIDOverrideReachesHandshakeOnlyOnNewDial(t *testing.T) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	previous := proxy.GetResinConfig()
	t.Cleanup(func() { proxy.SetResinConfig(previous) })
	type observation struct {
		handshake string
		body      []byte
	}
	frames := make(chan observation, 4)
	dials := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dials <- r.Header.Get("X-Codex-Turn-Metadata")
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
			frames <- observation{r.Header.Get("X-Codex-Turn-Metadata"), frame}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ginHeaders := http.Header{}
	ginHeaders.Set("X-Codex-Turn-Metadata", overrideFixtureHeader)
	bodyFor := func(turnID string) []byte {
		return []byte(`{"model":"gpt-5.4","input":"test","prompt_cache_key":"cache","client_metadata":{"turn_id":"` + turnID + `","root_turn_id":"` + overrideFixtureRootTurnID + `"}}`)
	}
	send := func(t *testing.T, executor *Executor, account *auth.Account, attemptCtx context.Context, body []byte) observation {
		t.Helper()
		response, err := executor.ExecuteRequestViaWebsocket(attemptCtx, account, body, "stateless-turn-id-override", "", "fixture-key", nil, ginHeaders, "fixture-key-pool")
		if err != nil {
			t.Fatal(err)
		}
		httpResponse := websocketResponseToHTTP(attemptCtx, response, http.StatusOK, nil)
		_, _ = io.Copy(io.Discard, httpResponse.Body)
		httpResponse.Body.Close()
		select {
		case frame := <-frames:
			return frame
		case <-ctx.Done():
			t.Fatal("no local WebSocket frame")
		}
		return observation{}
	}
	newExecutor := func(t *testing.T) *Executor {
		manager := NewManager()
		t.Cleanup(manager.Stop)
		manager.probeFunc = func(*WsConnection) bool { return true }
		return NewExecutorWithManager(manager)
	}

	t.Run("new dial", func(t *testing.T) {
		executor := newExecutor(t)
		account := &auth.Account{DBID: 71, AccessToken: "fixture-token"}
		overrideCtx := proxy.WithCodexTurnIDHeaderOverride(ctx, overrideFixtureNewTurnID)
		frame := send(t, executor, account, overrideCtx, bodyFor(overrideFixtureNewTurnID))
		if gjson.Get(<-dials, "turn_id").String() != overrideFixtureNewTurnID || gjson.Get(frame.handshake, "turn_id").String() != overrideFixtureNewTurnID {
			t.Fatalf("new dial handshake turn metadata = %s", frame.handshake)
		}
		if gjson.Get(frame.handshake, "root_turn_id").String() != overrideFixtureRootTurnID {
			t.Fatal("handshake root_turn_id changed")
		}
		if gjson.GetBytes(frame.body, "client_metadata.turn_id").String() != overrideFixtureNewTurnID {
			t.Fatalf("frame body = %s", frame.body)
		}
	})
	t.Run("reused connection keeps frozen handshake", func(t *testing.T) {
		executor := newExecutor(t)
		account := &auth.Account{DBID: 72, AccessToken: "fixture-token"}
		first := send(t, executor, account, ctx, bodyFor(overrideFixtureOriginalTurnID))
		if gjson.Get(<-dials, "turn_id").String() != overrideFixtureOriginalTurnID {
			t.Fatalf("first dial handshake = %s", first.handshake)
		}
		overrideCtx := proxy.WithCodexTurnIDHeaderOverride(ctx, overrideFixtureNewTurnID)
		second := send(t, executor, account, overrideCtx, bodyFor(overrideFixtureNewTurnID))
		select {
		case header := <-dials:
			t.Fatalf("expected connection reuse, got a new dial with %s", header)
		default:
		}
		if gjson.Get(second.handshake, "turn_id").String() != overrideFixtureOriginalTurnID {
			t.Fatalf("reused connection handshake unexpectedly changed: %s", second.handshake)
		}
		if gjson.GetBytes(second.body, "client_metadata.turn_id").String() != overrideFixtureNewTurnID {
			t.Fatalf("frame body must carry the new turn_id: %s", second.body)
		}
	})
}
