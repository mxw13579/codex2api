package wsrelay

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
)

type wsObservationSpy struct {
	conn     *WsConnection
	locked   bool
	sends    int
	ws       bool
	reused   bool
	accepted atomic.Int32
}

func (s *wsObservationSpy) RecordSend(ws, reused bool) {
	if s.conn != nil {
		if s.conn.writeMu.TryLock() {
			s.conn.writeMu.Unlock()
		} else {
			s.locked = true
		}
	}
	s.sends++
	s.ws, s.reused = ws, reused
}

func (s *wsObservationSpy) RecordAccepted() {
	s.accepted.Add(1)
}

func TestWSObservationRequestWritesAndResponses(t *testing.T) {
	turns := []struct {
		id     string
		frames []string
		first  int // 首个非错误响应的位置，0 表示整轮没有。
	}{
		{"failure", []string{`{"type":"error","status":503}`}, 0},
		{"stream", []string{`{"type":"response.metadata"}`, `{"type":"response.created"}`, `{"type":"response.output_text.delta"}`, `{"type":"response.failed"}`}, 2},
		{"queued", []string{`{"type":"response.queued"}`, `{"type":"response.completed"}`}, 1},
		{"progress", []string{`{"type":"response.in_progress","response":{"status":"in_progress","error":null}}`, `{"type":"response.completed"}`}, 1},
		{"delta", []string{`{"type":"response.output_item.added"}`, `{"type":"response.output_text.delta"}`, `{"type":"response.completed"}`}, 2},
		{"plain-delta", []string{`{"type":"response.delta"}`, `{"type":"response.completed"}`}, 1},
		{"terminal", []string{`{"type":"response.done","response":{"status":"completed"}}`}, 1},
		{"completed", []string{`{"type":"response.completed"}`}, 1},
		{"incomplete", []string{`{"type":"response.incomplete"}`}, 0},
		{"failed-terminal", []string{`{"type":"response.completed","response":{"status":"failed"}}`}, 0},
	}
	manager, wc := newReadPumpTestConnection(t, func(conn *websocket.Conn) {
		for _, turn := range turns {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			for _, frame := range turn.frames {
				if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
					return
				}
			}
		}
		_, _, _ = conn.ReadMessage() // 保持连接直到测试端关闭。
	})
	exec := NewExecutorWithManager(manager)
	body := []byte(`{"type":"response.create"}`)
	failed := NewWsConnection(newClosedTestWebsocketConn(t), NewSession(1, nil), "")
	for i, turn := range turns {
		spy := &wsObservationSpy{conn: wc}
		if i == 0 {
			if err := exec.sendRequest(failed, body, turn.id, spy); err == nil || spy.sends != 0 {
				t.Fatal("failed write counted as a send")
			}
		}
		if err := exec.sendRequest(wc, body, turn.id, spy); err != nil {
			t.Fatal(err)
		}
		if spy.locked {
			t.Fatal("RecordSend called under writeMu")
		}
		if spy.sends != 1 || !spy.ws || spy.reused != (i > 0) || spy.accepted.Load() != 0 {
			t.Fatalf("%s: incorrect observation after write", turn.id)
		}
		response := &WsResponse{conn: wc, observation: spy}
		seen := 0
		err := response.ReadStream(func([]byte) bool {
			seen++
			var want int32
			if turn.first > 0 && seen >= turn.first {
				want = 1
			}
			if got := spy.accepted.Load(); got != want {
				t.Errorf("%s frame %d: accepted = %d, want %d", turn.id, seen, got, want)
			}
			return true
		})
		if err != nil || seen != len(turn.frames) {
			t.Fatalf("%s: read %d events, err = %v", turn.id, seen, err)
		}
	}
}

func TestWSObservationReuseAfterUnobservedWrite(t *testing.T) {
	manager, wc := newReadPumpTestConnection(t, func(conn *websocket.Conn) {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed"}`)); err != nil {
				return
			}
		}
	})
	exec := NewExecutorWithManager(manager)
	spy := &wsObservationSpy{conn: wc}
	if err := manager.SendHeartbeat(wc); err != nil {
		t.Fatal(err)
	}
	if err := exec.sendRequest(wc, []byte(`{"type":"ping"}`), "control", spy); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPumpMessage(t, wc); err != nil {
		t.Fatal(err)
	}
	if spy.sends != 0 || wc.initialWebSearchKnown.Load() {
		t.Fatal("control frame counted as first request")
	}
	body := []byte(`{"type":"response.create"}`)
	if err := wc.BeginReadLease("unobserved"); err != nil {
		t.Fatal(err)
	}
	if err := wc.WriteMessage(websocket.TextMessage, body); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readPumpMessage(t, wc); err != nil {
		t.Fatal(err)
	}
	if err := exec.sendRequest(wc, body, "observed", spy); err != nil {
		t.Fatal(err)
	}
	if spy.sends != 1 || !spy.reused || !wc.initializedWithoutWebSearch() {
		t.Fatal("unobserved first write did not initialize the connection")
	}
}

func TestWSObservationOnlyFirstBusinessEvent(t *testing.T) {
	spy := &wsObservationSpy{}
	response := &WsResponse{observation: spy}
	for _, frame := range []string{
		`{"type":"ping"}`, `{"type":"pong"}`, `{"type":"response.heartbeat"}`,
		`{"type":"codex.rate_limits"}`, `{"type":"responsesapi.websocket_timing"}`,
		`{"type":"response.error"}`, `{"type":"response.created","error":{"code":"server_error"}}`,
		`{"type":"response.created","status_code":503}`, `{"type":"response.in_progress","response":{"status":"failed"}}`,
		`{"type":"response.queued","response":{"status_code":"429"}}`,
		`{"type":"response.delta","response":{"status_details":{"error":{"code":"failed"}}}}`,
		`{"type":"response.output_text.delta","response":{"error":{"message":"failed"}}}`,
		`{"type":"response.output_text.done"}`, `{"type":"response.interrupted"}`, `{"type":"response.tool.completed"}`,
		`{"type":"response.created"`, `{"status":200}`,
	} {
		if err := response.handleMessage([]byte(frame), func([]byte) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	for _, ack := range []string{"response.interrupt.accepted", "response.interrupt.failed"} {
		response.observeUpstreamResponse(ack, []byte(`{"type":"`+ack+`"}`))
	}
	if spy.accepted.Load() != 0 {
		t.Fatal("control, metadata or error event counted as accepted")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			response.observeUpstreamResponse("response.output_text.delta", []byte(`{"type":"response.output_text.delta","delta":"synthetic"}`))
		})
	}
	wg.Wait()
	if got := spy.accepted.Load(); got != 1 {
		t.Fatalf("accepted = %d, want 1", got)
	}
}
