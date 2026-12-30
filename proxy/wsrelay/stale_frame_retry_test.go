package wsrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

// The upstream reports an overload as two frames: "error", then the
// "response.failed" that really ends the response, with a timing frame around
// it. The gateway treats the first one as the end. If the retry takes the same
// socket before the rest arrives, the rest lands in the retry.
//
// The fake upstream below makes that race certain: a turn's late frames are
// sent when the next request shows up on the same socket.

const (
	staleOverload  = `{"type":"error","status":500,"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`
	staleTiming    = `{"type":"responsesapi.websocket_timing","timing_metrics":{"responses_duration_excl_engine_and_client_tool_time_ms":1}}`
	staleRateLimit = `{"type":"codex.rate_limits","rate_limits":{"primary":{"used_percent":1}}}`
	staleMetadata  = `{"type":"codex.response.metadata","headers":{}}`
	staleEncrypted = `{"type":"error","status":400,"error":{"type":"invalid_request_error","code":"invalid_encrypted_content","message":"The encrypted content could not be verified."}}`
)

// staleTurn is what the upstream does with one request.
type staleTurn struct {
	frames []string // sent right away
	late   []string // sent when the next request arrives on this socket
}

type staleUpstream struct {
	mu      sync.Mutex
	sockets int
	turns   []int // socket number that carried each request
}

func (u *staleUpstream) seen() (sockets int, turns []int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sockets, append([]int(nil), u.turns...)
}

func staleCreated(id string) string {
	return `{"type":"response.created","response":{"id":"` + id + `","status":"in_progress","output":[]}}`
}

func staleInProgress(id string) string {
	return `{"type":"response.in_progress","response":{"id":"` + id + `","status":"in_progress","output":[]}}`
}

func staleFailed(id string) string {
	return `{"type":"response.failed","response":{"id":"` + id + `","status":"failed","error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}}`
}

// overloadedTurn follows the order seen in production.
func overloadedTurn(id string) staleTurn {
	return staleTurn{
		frames: []string{staleRateLimit, staleMetadata, staleCreated(id), staleInProgress(id), staleOverload},
		late:   []string{staleTiming, staleFailed(id)},
	}
}

func answeredTurn(id, text string) staleTurn {
	item := `{"type":"message","id":"msg_` + id + `","role":"assistant","status":"completed","content":[{"type":"output_text","text":"` + text + `","annotations":[]}]}`
	return staleTurn{frames: []string{
		staleRateLimit, staleMetadata, staleCreated(id), staleInProgress(id),
		`{"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_` + id + `","role":"assistant","status":"in_progress","content":[]}}`,
		`{"type":"response.output_text.delta","item_id":"msg_` + id + `","output_index":0,"content_index":0,"delta":"` + text + `"}`,
		`{"type":"response.output_item.done","output_index":0,"item":` + item + `}`,
		staleTiming,
		`{"type":"response.completed","response":{"id":"` + id + `","status":"completed","output":[` + item + `],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}}}`,
	}}
}

// newStaleFrameGateway runs the real handler and executor against script, which
// is called with the request's number (from 1) and its user text.
func newStaleFrameGateway(t *testing.T, passthrough bool, script func(n int, prompt string) staleTurn) (*httptest.Server, *staleUpstream) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	oldRuntime, oldResin, oldWS := proxy.CurrentRuntimeSettings(), proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
	oldLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() {
		log.SetOutput(oldLog)
		proxy.ApplyRuntimeSettings(oldRuntime)
		proxy.SetResinConfig(oldResin)
		proxy.WebsocketExecuteFunc = oldWS
	})

	seen := &staleUpstream{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer conn.Close()
		seen.mu.Lock()
		seen.sockets++
		socket := seen.sockets
		seen.mu.Unlock()
		var late []string
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			seen.mu.Lock()
			seen.turns = append(seen.turns, socket)
			n := len(seen.turns)
			seen.mu.Unlock()
			input := gjson.GetBytes(frame, "input")
			prompt := input.String()
			if input.IsArray() {
				prompt = input.Get("0.content.0.text").String()
				if prompt == "" {
					prompt = input.Get("0.content").String()
				}
			}
			turn := script(n, prompt)
			for _, out := range append(late, turn.frames...) {
				if conn.WriteMessage(websocket.TextMessage, []byte(out)) != nil {
					return
				}
			}
			late = turn.late
		}
	}))
	t.Cleanup(upstream.Close)

	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: upstream.URL, PlatformName: "stale-frames"})
	runtime := oldRuntime
	runtime.CodexForceWebsocket = true
	runtime.CodexPreflightSSEPassthrough = passthrough
	runtime.ContinuousRetryPolicy.Enabled = false
	runtime.CodexWSSilentRetry = true
	runtime.CodexWSSilentRetries = 4
	proxy.ApplyRuntimeSettings(runtime)

	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyOverride, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, sessionID, proxyOverride, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}

	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, MaxRetries: 4, TestConcurrency: 1, TestModel: "gpt-5.5"})
	t.Cleanup(store.Stop)
	store.SetRetryIntervalMS(0)
	// The WebSocket entry changes account on every overload; the HTTP entries
	// stay on one account for two retries.
	for id := int64(81); id <= 84; id++ {
		store.AddAccount(&auth.Account{DBID: id, AccountID: fmt.Sprintf("acct-stale-%d", id), AccessToken: "fixture-token", PlanType: "pro", Status: auth.StatusReady})
	}
	handler := proxy.NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	router.POST("/v1/responses", handler.Responses)
	router.POST("/v1/chat/completions", handler.ChatCompletions)
	router.GET("/v1/responses", handler.ResponsesWebSocket)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server, seen
}

// staleClient sends one prompt and returns the event types and text received.
type staleClient func(t *testing.T, server *httptest.Server, prompt string) (events []string, text string)

func staleHTTPClient(path, bodyFormat string) staleClient {
	return func(t *testing.T, server *httptest.Server, prompt string) (events []string, text string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(fmt.Sprintf(bodyFormat, prompt)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Session-Id", "sess-stale")
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			return []string{fmt.Sprintf("http %d", resp.StatusCode)}, string(raw)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			data, ok := strings.CutPrefix(line, "data: ")
			if !ok || !gjson.Valid(data) {
				continue
			}
			events = append(events, gjson.Get(data, "type").String())
			if gjson.Get(data, "type").String() == "response.output_text.delta" {
				text += gjson.Get(data, "delta").String()
			}
			text += gjson.Get(data, "choices.0.delta.content").String()
		}
		return events, text
	}
}

func staleWebSocketClient(t *testing.T, server *httptest.Server, prompt string) (events []string, text string) {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": {"sess-stale"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-5.5", "input": prompt}); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		_, frame, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("after %v: %v", events, err)
		}
		kind := gjson.GetBytes(frame, "type").String()
		events = append(events, kind)
		switch kind {
		case "response.output_text.delta":
			text += gjson.GetBytes(frame, "delta").String()
		case "response.completed":
			return events, text
		case "response.failed", "error":
			return append(events, string(frame)), text
		}
	}
}

var staleClients = []struct {
	name string
	send staleClient
}{
	{"responses", staleHTTPClient("/v1/responses", `{"model":"gpt-5.5","input":"%s","stream":true}`)},
	{"chat", staleHTTPClient("/v1/chat/completions", `{"model":"gpt-5.5","messages":[{"role":"user","content":"%s"}],"stream":true}`)},
	{"websocket", staleWebSocketClient},
}

func forEachStaleClient(t *testing.T, run func(t *testing.T, passthrough bool, name string, send staleClient)) {
	for _, passthrough := range []bool{false, true} {
		for _, client := range staleClients {
			t.Run(fmt.Sprintf("%s/passthrough=%v", client.name, passthrough), func(t *testing.T) {
				run(t, passthrough, client.name, client.send)
			})
		}
	}
}

func countEvents(events []string, kind string) (n int) {
	for _, event := range events {
		if event == kind {
			n++
		}
	}
	return n
}

// assertCleanAnswer checks that the client sees one whole response and nothing
// left over from a failed attempt.
func assertCleanAnswer(t *testing.T, name string, events []string, text, want string) {
	t.Helper()
	if text != want {
		t.Fatalf("answer = %q, want %q; events %v", text, want, events)
	}
	if name == "chat" {
		return
	}
	if countEvents(events, "response.created") != 1 || countEvents(events, "response.completed") != 1 ||
		countEvents(events, "response.failed") != 0 || countEvents(events, "error") != 0 {
		t.Fatalf("want exactly one successful response, got %v", events)
	}
	for _, event := range events {
		if event == "response.created" {
			break
		}
		if strings.HasPrefix(event, "responsesapi.") {
			t.Fatalf("a timing frame of an earlier response came first: %v", events)
		}
	}
}

// Every overloaded attempt must be charged only with its own overload. With the
// leftovers in the way, one retry is used up by a request the upstream answered.
func TestOverloadRetryIgnoresFramesOfTheFailedAttempt(t *testing.T) {
	for _, overloads := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("overloads=%d", overloads), func(t *testing.T) {
			forEachStaleClient(t, func(t *testing.T, passthrough bool, name string, send staleClient) {
				server, upstream := newStaleFrameGateway(t, passthrough, func(n int, prompt string) staleTurn {
					if n <= overloads {
						return overloadedTurn(fmt.Sprintf("resp_%d", n))
					}
					return answeredTurn(fmt.Sprintf("resp_%d", n), "answer to "+prompt)
				})
				events, text := send(t, server, "first")
				assertCleanAnswer(t, name, events, text, "answer to first")
				if _, turns := upstream.seen(); len(turns) != overloads+1 {
					t.Fatalf("upstream requests = %d (sockets %v), want %d", len(turns), turns, overloads+1)
				}
			})
		})
	}
}

// The next turn of the session must get its own answer.
func TestTurnAfterOverloadGetsItsOwnAnswer(t *testing.T) {
	forEachStaleClient(t, func(t *testing.T, passthrough bool, name string, send staleClient) {
		server, _ := newStaleFrameGateway(t, passthrough, func(n int, prompt string) staleTurn {
			if n == 1 {
				return overloadedTurn("resp_1")
			}
			return answeredTurn(fmt.Sprintf("resp_%d", n), "answer to "+prompt)
		})
		for _, prompt := range []string{"first", "second", "third"} {
			events, text := send(t, server, prompt)
			assertCleanAnswer(t, name, events, text, "answer to "+prompt)
		}
	})
}

// The upstream may send the timing frame a second or two after a successful
// response. Landing in the next turn, it must not count as that turn's output.
func TestLateTimingFrameDoesNotStopRetry(t *testing.T) {
	forEachStaleClient(t, func(t *testing.T, passthrough bool, name string, send staleClient) {
		server, upstream := newStaleFrameGateway(t, passthrough, func(n int, prompt string) staleTurn {
			switch n {
			case 1:
				turn := answeredTurn("resp_1", "answer to "+prompt)
				turn.late = []string{staleTiming}
				return turn
			case 2:
				return overloadedTurn("resp_2")
			}
			return answeredTurn(fmt.Sprintf("resp_%d", n), "answer to "+prompt)
		})
		for _, prompt := range []string{"first", "second"} {
			events, text := send(t, server, prompt)
			assertCleanAnswer(t, name, events, text, "answer to "+prompt)
		}
		if _, turns := upstream.seen(); len(turns) != 3 || turns[0] != turns[1] {
			t.Fatalf("requests per socket = %v, want the second on the first one's socket and a retry", turns)
		}
	})
}

// A request refused before a response starts is complete after one frame. Its
// socket holds the session's context, so it must stay in use.
func TestRejectedRequestKeepsConnection(t *testing.T) {
	forEachStaleClient(t, func(t *testing.T, passthrough bool, name string, send staleClient) {
		server, upstream := newStaleFrameGateway(t, passthrough, func(n int, prompt string) staleTurn {
			if n == 1 {
				return staleTurn{frames: []string{staleRateLimit, staleEncrypted}}
			}
			return answeredTurn(fmt.Sprintf("resp_%d", n), "answer to "+prompt)
		})
		if events, text := send(t, server, "first"); text == "answer to first" {
			t.Fatalf("a rejected request was answered: %v", events)
		}
		events, text := send(t, server, "second")
		assertCleanAnswer(t, name, events, text, "answer to second")
		if sockets, turns := upstream.seen(); sockets != 1 || len(turns) != 2 {
			t.Fatalf("sockets = %d, requests = %v; want both requests on one socket", sockets, turns)
		}
	})
}

func TestErrorFrameDecidesConnectionReuse(t *testing.T) {
	const created = `{"type":"response.created","response":{"id":"resp_1"}}`
	policy := `{"type":"error","status":400,"error":{"code":"cyber_policy","message":"refused"}}`
	for _, tc := range []struct {
		name    string
		frames  []string
		discard bool
	}{
		{"overload after created", []string{created, staleOverload}, true},
		{"overload before created", []string{staleOverload}, true},
		{"overload code without status", []string{`{"type":"error","error":{"code":"Server_Is_Overloaded"}}`}, true},
		{"top-level overload code", []string{`{"type":"error","code":"slow_down"}`}, true},
		{"server error", []string{`{"type":"error","status":503,"error":{"code":"server_error"}}`}, true},
		{"server error in status_code", []string{`{"type":"error","status_code":500,"error":{"message":"boom"}}`}, true},
		{"refused while answering", []string{created, policy}, true},
		{"refused before answering", []string{policy}, false},
		{"encrypted content", []string{staleRateLimit, staleEncrypted}, false},
		{"rate limited", []string{`{"type":"error","status":429,"error":{"code":"rate_limit_exceeded"}}`}, false},
		{"failed frame ends the response", []string{created, staleFailed("resp_1")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := NewManager()
			t.Cleanup(manager.Stop)
			wc := addConnectedConn(t, manager, 1, "s1")
			response := &WsResponse{conn: wc, pendingReq: wc.session.AddPendingRequest("s1"), sessionID: "s1", manager: manager}
			delivered := 0
			for i, frame := range tc.frames {
				err := response.handleMessage([]byte(frame), func([]byte) bool { delivered++; return true })
				if last := i == len(tc.frames)-1; last != errors.Is(err, io.EOF) {
					t.Fatalf("frame %d: err = %v", i, err)
				}
			}
			response.markStreamCompleted()
			if err := response.Close(); err != nil {
				t.Fatal(err)
			}
			if delivered != len(tc.frames) {
				t.Fatalf("delivered %d of %d frames", delivered, len(tc.frames))
			}
			if _, pooled := manager.connections.Load(wc.PoolKey); pooled == tc.discard || wc.IsConnected() == tc.discard {
				t.Fatalf("pooled = %v, connected = %v; want discarded = %v", pooled, wc.IsConnected(), tc.discard)
			}
		})
	}
}

func TestTimingFrameIsForwardedOnlyWithinItsResponse(t *testing.T) {
	response := &WsResponse{}
	var got []string
	for _, frame := range []string{staleTiming, staleRateLimit, staleCreated("resp_1"), staleTiming, `{"type":"response.completed","response":{"id":"resp_1"}}`} {
		if err := response.handleMessage([]byte(frame), func(data []byte) bool {
			got = append(got, gjson.GetBytes(data, "type").String())
			return true
		}); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	}
	want := "codex.rate_limits response.created responsesapi.websocket_timing response.completed"
	if strings.Join(got, " ") != want {
		t.Fatalf("forwarded %v, want %s", got, want)
	}
}
