package wsrelay

import (
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/auth"
	"github.com/gorilla/websocket"
)

func TestWSConnectionObservationIdleFailedFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := auth.NewStore(nil, nil, nil)
		defer store.Stop()
		newObserver := func(id int64) *auth.ProxyWSObserver {
			t.Helper()
			account := &auth.Account{DBID: id}
			store.AddAccount(account)
			lease, ok := account.AcquireFixedProxy("", nil)
			if !ok || lease == nil {
				t.Fatal("missing observation lease")
			}
			observer := lease.WSObserver()
			lease.Release()
			if observer == nil {
				t.Fatal("missing connection observer")
			}
			return observer
		}

		wc := NewWsConnection(nil, nil, "")
		wc.wsObserver = newObserver(1)
		payload := []byte(`{"type":"response.failed","response":{"error":{"code":"server_is_overloaded"}}}`)
		err := wc.handleIdleFrame(payload)
		if !errors.Is(err, errReadPumpIdleFrame) || err.Error() != errReadPumpIdleFrame.Error()+`: type="response.failed"` {
			t.Fatal("idle frame error lost its classification or changed its diagnostic")
		}
		wc.finishReadPump(err, true)
		_ = wc.Close() // repeated close must not count twice

		got := store.ProxyObservationSnapshots([]int64{1}, time.Now(), 1)[1].Exits[0]
		if got.WSReadFailures60s != 1 || got.WSIdleFailedFrames60s != 1 || got.WSPeerCloses60s != 0 {
			t.Fatal("expected exactly one read failure in the idle response.failed subset")
		}
		if got.Overloaded60s != 0 || got.WSOverloaded60s != 0 || got.TotalOverloaded != 0 || got.Errors60s != 0 {
			t.Fatal("idle frame counted as a business result")
		}
	})
}

func TestWSConnectionObservationTrailingFailure(t *testing.T) {
	// 先导 error 已结束读租约。随后到达的失败帧只能关闭旧连接。
	follow := make(chan struct{})
	manager, wc := newReadPumpTestConnection(t, func(conn *websocket.Conn) {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"error","code":"server_is_overloaded"}`)); err != nil {
			return
		}
		select {
		case <-follow:
		case <-t.Context().Done():
			return
		}
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.failed","response":{"status":"failed"}}`))
		_, _, _ = conn.ReadMessage()
	})
	if err := NewExecutorWithManager(manager).sendRequest(wc, []byte(`{"type":"response.create"}`), "synthetic", nil); err != nil {
		t.Fatal(err)
	}
	_, payload, err := readPumpMessage(t, wc)
	if err != nil {
		t.Fatal(err)
	}
	lease := &auth.MultiProxyLease{}
	response := &WsResponse{observation: lease}
	if err := response.handleMessage(payload, func([]byte) bool { return true }); err != io.EOF || !lease.UpstreamOverloaded() {
		t.Fatal("initial error did not end the request with an overload")
	}
	close(follow)
	waitForReadPumpCondition(t, func() bool {
		_, exists := manager.connections.Load(wc.PoolKey)
		return !exists && !wc.IsConnected()
	}, "connection still reusable after trailing failure")
	if cause := wc.closeCause.Load(); cause == nil || !cause.idleFailedFrame || cause.reason != "read_failure" {
		t.Fatal("trailing failure did not produce the idle frame close reason")
	}
}

func TestWSConnectionObservationCloseCause(t *testing.T) {
	wc := NewWsConnection(nil, nil, "")
	wc.recordReadClose(wc.handleIdleFrame([]byte(`{"type":"response.completed","detail":"response.failed"}`)))
	if cause := wc.closeCause.Load(); cause.reason != "read_failure" || cause.idleFailedFrame {
		t.Fatal("unrelated idle frame counted as response.failed")
	}

	wc = NewWsConnection(nil, nil, "")
	wc.recordReadClose(&websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "response.failed"})
	wc.recordReadClose(errReadPumpIdleFailedFrame)
	if cause := wc.closeCause.Load(); cause.reason != "peer_close" || cause.idleFailedFrame {
		t.Fatal("late idle failure replaced the peer close")
	}
}
