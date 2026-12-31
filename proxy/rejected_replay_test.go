package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const replayBlocked = `{"error":{"code":"invalid_response","type":"invalid_request_error","message":"Request blocked."}}`
const replayPolicy = `{"error":{"code":"invalid_prompt","type":"invalid_request_error","message":"synthetic refusal"}}`
const replayBody = `{"model":"gpt-5.5","input":"synthetic test"}`

func TestRejectedReplayRetryBoundaries(t *testing.T) {
	policy := database.ContinuousRetryPolicy{Enabled: true, CatchAll: true}
	for _, raw := range []string{replayBlocked, replayPolicy, `{"error":{"type":"content_policy_violation"}}`, `{"error":{"code":"cyber_policy"}}`, `{"error":{"codex_error_info":"cyber_policy"}}`} {
		body := []byte(raw)
		var g, r int
		err := continuousRetryTestHTTPError{status: 400, body: body}
		if shouldRetryHTTPStatus(400, body, &g, &r, -1, -1, policy) || shouldRetryRequestError(err, &g, -1, policy) || isRetryableRequestErrorForContext(t.Context(), err, policy) || classifyHTTPFailure(400, body) != "" {
			t.Fatalf("retried or penalized HTTP rejection %s", raw)
		}
		for _, wire := range []string{`{"type":"response.failed","response":` + raw + `}`, `{"type":"error",` + raw[1:]} {
			outcome := classifyResponseFailedOutcome([]byte(wire))
			if outcome.penalize || outcome.logStatusCode != 400 {
				t.Fatalf("stream outcome: %+v", outcome)
			}
			outcome.penalize = true
			if shouldTransparentRetryStreamWithBudgets(outcome, &g, &r, -1, -1, false, nil, nil, policy) || g+r != 0 {
				t.Fatalf("retried stream rejection %s", wire)
			}
		}
	}
	for _, tc := range []struct {
		status int
		raw    string
	}{
		{400, `{"error":{"message":"Request blocked."}}`},
		{400, strings.Replace(replayBlocked, "invalid_response", "different", 1)},
		{400, strings.Replace(replayBlocked, "Request blocked.", "Request blocked. Try again.", 1)},
		{400, `{"error":{"code":"context_length_exceeded"}}`},
		{400, `{"error":{"code":"invalid_encrypted_content"}}`},
		{401, replayBlocked}, {429, replayBlocked}, {503, replayBlocked},
	} {
		if classifyRejectedReplay(tc.status, []byte(tc.raw)) != "" || !continuousRetryHTTPSelected(policy, tc.status, []byte(tc.raw)) {
			t.Fatalf("unexpected new retry restriction: %+v", tc)
		}
	}
}

func replayContext(body, session string, key int64) *gin.Context {
	return replayContextAt("/v1/responses", body, session, key)
}

func replayContextAt(endpoint, body, session string, key int64) *gin.Context {
	c, _ := promptLockUnsigned(endpoint, session, "", key, []byte(body))
	capturePromptConversationSessionBody(c, []byte(body), false)
	return c
}

func newReplayBlockHandler(t *testing.T) *Handler {
	t.Helper()
	old := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(old) })
	settings := old
	settings.ContinuousRetryPolicy.RejectedReplayMode = "block"
	ApplyRuntimeSettings(settings)
	return &Handler{rejectedReplays: newRejectedReplayCache()}
}

func TestRejectedReplayIsolationAndExpiry(t *testing.T) {
	h := newReplayBlockHandler(t)
	now := time.Unix(100, 0)
	h.rejectedReplays.now = func() time.Time { return now }
	const session = "session-local-user-one"
	const body = ` {"request_id":"r1","model":"gpt-5.5","instructions":"system","input":[{"role":"user","content":"prior"},{"type":"function_call_output","call_id":"k","output":"tool result"},{"role":"user","content":[{"type":"input_image","image_url":"img1"},{"type":"input_audio","audio_url":"audio1"},{"type":"input_text","text":"same"}]}],"tools":[{"name":"lookup"}]}`
	check := func(c *gin.Context) bool { return h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false) }
	first := replayContext(body, session, 1)
	if check(first) {
		t.Fatal("blocked first request")
	}
	h.rejectedReplays.record(first, "policy")
	for _, field := range []string{"system", "prior", "tool result", "lookup", "img1", "audio1", "same"} {
		if check(replayContext(strings.Replace(body, field, "changed", 1), session, 1)) {
			t.Errorf("ignored change to %s", field)
		}
	}
	if check(replayContext(body, "session-local-user-two", 1)) || check(replayContext(body, session, 2)) || h.checkRejectedReplay(replayContext(body, session, 1), "/v1/responses/compact", "gpt-5.5", false) || h.checkRejectedReplay(replayContext(body, session, 1), "/v1/responses", "gpt-5.5-other", false) {
		t.Fatal("scope, model or endpoint leaked")
	}
	turn := replayContext(body, session, 1)
	turn.Request.Header.Set(codexTurnStateHeader, "different-context")
	if check(turn) {
		t.Fatal("changed turn state was blocked")
	}
	if check(replayContext(body, "", 1)) {
		t.Fatal("session refusal leaked to sessionless history")
	}
	for range 2 {
		c := replayContext(replayBody, "", 1)
		if check(c) {
			t.Fatal("sessionless single turn blocked")
		}
		h.rejectedReplays.record(c, "policy")
	}
	now = now.Add(10*time.Minute - time.Second)
	retry := strings.Replace(body, `"request_id":"r1"`, `"request_id":"r2","timestamp":123,"trace_id":"new"`, 1)
	if !check(replayContext(retry, session, 1)) {
		t.Fatal("trace id prevented match")
	}
	now = now.Add(time.Second)
	if check(replayContext(body, session, 1)) {
		t.Fatal("hit extended fixed TTL")
	}
	if stats := h.RejectedReplayStats(); stats.UnscopedRefusals != 2 || stats.LocalBlocks != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestRejectedReplaySessionlessChatCYB(t *testing.T) {
	h := newReplayBlockHandler(t)
	now := time.Unix(100, 0)
	h.rejectedReplays.now = func() time.Time { return now }
	const endpoint = "/v1/chat/completions"
	const body = `{"model":"gpt-5.5","request_id":"r1","messages":[
		{"role":"user","content":"prior"},
		{"role":"assistant","tool_calls":[{"id":"k","type":"function","function":{"name":"lookup","arguments":"{}"}}]},
		{"role":"tool","tool_call_id":"k","content":"result"},
		{"role":"user","content":"继续"}]}`
	check := func(c *gin.Context) bool { return h.checkRejectedReplay(c, endpoint, "gpt-5.5", false) }
	first := replayContextAt(endpoint, body, "", 1)
	if check(first) {
		t.Fatal("blocked first chat request")
	}
	refuse := func(c *gin.Context) {
		h.logUpstreamCyberPolicy(c, endpoint, "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`), upstreamCyberPolicyAttempt{StatusCode: 400})
	}
	refuse(first)
	second := replayContextAt(endpoint, body, "", 1)
	if check(second) {
		t.Fatal("one sessionless CYB refusal blocked the whole key")
	}
	refuse(second)
	for _, field := range []string{"prior", "lookup", "result"} {
		if check(replayContextAt(endpoint, strings.Replace(body, field, "changed", 1), "", 1)) {
			t.Errorf("ignored chat history change to %s", field)
		}
	}
	if check(replayContextAt(endpoint, body, "", 2)) || check(replayContextAt(endpoint, body, "session-local-user-one", 1)) {
		t.Fatal("sessionless refusal leaked to another key or session")
	}
	now = now.Add(3*time.Minute - time.Second)
	retry := strings.Replace(body, `"request_id":"r1"`, `"request_id":"r2","event_id":"e","stream_id":"s","trace_id":"t","timestamp":123`, 1)
	if !check(replayContextAt(endpoint, retry, "", 1)) {
		t.Fatal("CYB replay with fresh tracking fields was not blocked")
	}
	now = now.Add(time.Second)
	if check(replayContextAt(endpoint, body, "", 1)) {
		t.Fatal("chat replay hit extended the 3-minute TTL")
	}
}

func TestRejectedReplayHistoryAndScope(t *testing.T) {
	h := newReplayBlockHandler(t)
	h.store = auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1})
	t.Cleanup(h.store.Stop)
	h.store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
		APIKeyID: 101, PlatformCode: "gateway-a", Secret: "fixture-secret", Enabled: true,
	}})
	const responses = "/v1/responses"
	const output = `{"input":[{"type":"function_call_output","call_id":"k","output":"result"},{"role":"user","content":"继续"}]}`
	item := func(raw string) string { return `{"input":[` + raw + `,{"role":"user","content":"继续"}]}` }
	long := strings.Repeat("synthetic", 1024)
	single := fmt.Sprintf(`{"tools":[{"type":"function","function":{"name":"lookup","description":%q}}],"messages":[{"role":"system","content":%q},{"role":"user","content":"继续"}]}`, long, long)
	for _, tc := range []struct {
		name, endpoint, body, session string
		key                           int64
		refusals                      int // needed before a replay is blocked; 0 means never
	}{
		{"tool output", responses, output, "", 1, 2},
		{"compact tool call", "/v1/responses/compact", `{"input":[{"type":"function_call","call_id":"k","name":"lookup","arguments":"{}"}]}`, "", 1, 2},
		{"previous response", responses, `{"previous_response_id":"resp_prior","input":"继续"}`, "", 1, 2},
		{"blank previous response", responses, `{"previous_response_id":" ","input":"继续"}`, "", 1, 0},
		{"long single turn", "/v1/chat/completions", single, "", 1, 0},
		{"missing key", responses, output, "", 0, 0},
		{"custom tool call", responses, item(`{"type":"custom_tool_call","call_id":"k","name":"exec","input":"ls"}`), "", 1, 2},
		{"custom tool output", responses, item(`{"type":"custom_tool_call_output","call_id":"k","output":"result"}`), "", 1, 2},
		{"local shell output", responses, item(`{"type":"local_shell_call_output","call_id":"k","output":"result"}`), "", 1, 2},
		{"tool search output", responses, item(`{"type":"tool_search_output","call_id":"k","tools":[]}`), "", 1, 2},
		{"reasoning", responses, item(`{"type":"reasoning","encrypted_content":"opaque"}`), "", 1, 2},
		{"compaction", responses, item(`{"type":"compaction","encrypted_content":"opaque"}`), "", 1, 2},
		{"context compaction", responses, item(`{"type":"context_compaction","encrypted_content":"opaque"}`), "", 1, 2},
		{"compaction summary", "/v1/responses/compact", item(`{"type":"compaction_summary","encrypted_content":"opaque"}`), "", 1, 2},
		{"compaction trigger only", responses, item(`{"type":"compaction_trigger"}`), "", 1, 0},
		{"tool declarations only", responses, item(`{"type":"additional_tools","role":"developer","tools":[{"type":"custom","name":"exec"}]}`), "", 1, 0},
		{"unbound session", responses, replayBody, "session-local-user-one", 1, 1},
		{"invalid signature", responses, output, "", 101, 0},
		{"invalid signature with session", responses, output, "session-local-user-one", 101, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := func() *gin.Context {
				c := replayContextAt(tc.endpoint, tc.body, tc.session, tc.key)
				if tc.key == 101 {
					c.Request.Header.Set("X-NewAPI-Signature", "invalid")
				}
				return c
			}
			// One attempt more than any case needs, so the never-blocked ones
			// also prove that repeated refusals do not add up.
			for refused := range 3 {
				c := request()
				want := tc.refusals > 0 && refused >= tc.refusals
				if got := h.checkRejectedReplay(c, tc.endpoint, "gpt-5.5", false); got != want {
					t.Fatalf("after %d refusals blocked=%v, want %v", refused, got, want)
				} else if got {
					break
				}
				h.rejectedReplays.record(c, "policy")
			}
		})
	}
}

// Without a session the scope is a whole API key, so a policy refusal must be
// confirmed by a second one before anyone's identical request is blocked.
func TestRejectedReplaySessionlessPolicyWindow(t *testing.T) {
	const history = `{"input":[{"role":"user","content":"prior"},{"role":"assistant","content":"reply"},{"role":"user","content":"next"}]}`
	type step struct {
		after       time.Duration
		key         int64
		block, pass bool // expected local block; otherwise the upstream accepts (pass) or refuses
	}
	const session = "session-policy-window"
	for _, tc := range []struct {
		name, mode, session string
		steps               []step
		want                RejectedReplayStats
	}{
		{"second refusal cools for 3 minutes", "block", "", []step{
			{key: 1}, {after: 59 * time.Second, key: 1},
			{after: 179 * time.Second, key: 1, block: true},
			{after: time.Second, key: 1, pass: true}, // the hit did not extend the cooldown
		}, RejectedReplayStats{PolicyRefusals: 2, RepeatedRefusals: 1, LocalBlocks: 1}},
		{"window expiry restarts the count", "block", "", []step{
			{key: 1}, {after: time.Minute, key: 1}, {after: time.Minute, key: 1}, {after: time.Second, key: 1},
			{after: time.Second, key: 1, block: true},
		}, RejectedReplayStats{PolicyRefusals: 4, RepeatedRefusals: 1, LocalBlocks: 1}},
		{"success clears the first refusal", "block", "", []step{
			{key: 1}, {after: time.Second, key: 1, pass: true},
			{after: time.Second, key: 1}, {after: time.Second, key: 1},
			{after: time.Second, key: 1, block: true},
		}, RejectedReplayStats{PolicyRefusals: 3, RepeatedRefusals: 1, LocalBlocks: 1}},
		{"keys are independent", "block", "", []step{
			{key: 1}, {key: 2}, {key: 1}, {key: 1, block: true}, {key: 2}, {key: 2, block: true}, {key: 3, pass: true},
		}, RejectedReplayStats{PolicyRefusals: 4, RepeatedRefusals: 2, LocalBlocks: 2}},
		{"session still cools after one refusal", "block", session, []step{
			{key: 1}, {after: 10*time.Minute - time.Second, key: 1, block: true},
			{after: time.Second, key: 1, pass: true},
		}, RejectedReplayStats{PolicyRefusals: 1, LocalBlocks: 1}},
		{"observe never blocks", "observe", "", []step{
			{key: 1}, {key: 1, pass: true}, // not a predicted block, so not a false positive either
			{key: 1}, {key: 1}, {key: 1}, {key: 1, pass: true},
		}, RejectedReplayStats{PolicyRefusals: 4, RepeatedRefusals: 2, WouldBlock: 2, WouldBlockSuccess: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplayBlockHandler(t)
			UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
				s.ContinuousRetryPolicy.RejectedReplayMode = tc.mode
				return s
			})
			now := time.Unix(100, 0)
			h.rejectedReplays.now = func() time.Time { return now }
			for i, s := range tc.steps {
				now = now.Add(s.after)
				c := replayContext(history, tc.session, s.key)
				if got := h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false); got != s.block {
					t.Fatalf("step %d blocked=%v, want %v", i, got, s.block)
				}
				if s.pass {
					h.rejectedReplays.success(c)
				} else if !s.block {
					h.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`), upstreamCyberPolicyAttempt{StatusCode: 400})
				}
			}
			tc.want.Mode = tc.mode
			if got := h.RejectedReplayStats(); got != tc.want {
				t.Fatalf("stats %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRejectedReplayBlockedWindow(t *testing.T) {
	h := newReplayBlockHandler(t)
	now := time.Unix(100, 0)
	h.rejectedReplays.now = func() time.Time { return now }
	try := func(after time.Duration, wantBlock bool, success bool) {
		t.Helper()
		now = now.Add(after)
		c := replayContext(replayBody, "session-generic-test", 1)
		if got := h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false); got != wantBlock {
			t.Fatalf("at %s blocked=%v", now, got)
		}
		if wantBlock {
			return
		}
		if success {
			h.rejectedReplays.success(c)
			return
		}
		for range 2 {
			h.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(replayBlocked), upstreamCyberPolicyAttempt{StatusCode: 400})
		}
	}
	try(0, false, false)
	try(time.Minute, false, false) // previous window expired
	try(time.Second, false, true)  // a successful recheck clears the pending hit
	try(time.Second, false, false)
	try(59*time.Second, false, false)
	try(179*time.Second, true, false)
	try(time.Second, false, false)
	if s := h.RejectedReplayStats(); s.BlockedRefusals != 5 || s.RepeatedRefusals != 1 || s.LocalBlocks != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestRejectedReplayConcurrentRefusals(t *testing.T) {
	h := newReplayBlockHandler(t)
	var wg sync.WaitGroup
	for range 30 {
		c := replayContext(replayBody, "session-concurrent-test", 1)
		wg.Go(func() {
			if !h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false) {
				h.rejectedReplays.record(c, "blocked")
			}
		})
	}
	wg.Wait()
	s := h.RejectedReplayStats()
	if s.BlockedRefusals+s.LocalBlocks != 30 || s.BlockedRefusals < 2 || h.rejectedReplays.count != 1 || !h.checkRejectedReplay(replayContext(replayBody, "session-concurrent-test", 1), "/v1/responses", "gpt-5.5", false) {
		t.Fatalf("concurrent results: %+v", s)
	}
}

func TestRejectedReplaySignedResponses(t *testing.T) {
	for _, mode := range []string{"block", "observe", "off"} {
		t.Run(mode, func(t *testing.T) {
			old := CurrentRuntimeSettings()
			t.Cleanup(func() { ApplyRuntimeSettings(old) })
			s := old
			s.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, CatchAll: true, RejectedReplayMode: mode}
			ApplyRuntimeSettings(s)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 1 && mode == "block" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(400)
					io.WriteString(w, replayPolicy)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if n == 1 {
					io.WriteString(w, `data: {"type":"response.failed","response":{"status":"failed","status_code":400,"error":{"code":"invalid_prompt","message":"synthetic refusal"}}}`+"\n\n")
					return
				}
				io.WriteString(w, devPromptChainSSE(fmt.Sprintf("resp_replay_%d", n)))
			}))
			t.Cleanup(upstream.Close)
			h, _ := newPromptConversationLockTestHandler(t)
			t.Cleanup(h.store.Stop)
			h.store.AddAccount(&auth.Account{DBID: 1, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: upstream.URL, APIKey: "fixture", Models: []string{"gpt-4.1-direct"}, PlanType: "api"})
			body := []byte(`{"model":"gpt-4.1-direct","input":"synthetic","stream":true}`)
			request := func(id, user string) *httptest.ResponseRecorder {
				c, w := signedBoundPromptConversationContextWithRecorder(t, id, newAPIIdentity{UserID: user, ClientIP: "203.0.113.8"}, body, "0123456789abcdef0123456789abcdef")
				ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
				defer cancel()
				c.Request = c.Request.WithContext(ctx)
				h.Responses(c)
				if _, strike := newAPIUpstreamCyberPolicyDecision(c); strike {
					t.Fatal("replay became a strike")
				}
				return w
			}
			if w := request("replay-first", "42"); w.Code != 400 || calls.Load() != 1 {
				t.Fatalf("first %d: %s calls=%d", w.Code, w.Body.String(), calls.Load())
			}
			w := request("replay-second", "42")
			if mode == "block" {
				if w.Code != 400 || calls.Load() != 1 || gjson.Get(w.Body.String(), "error.code").Str != "repeated_request_rejected" {
					t.Fatalf("replay %d: %s calls=%d", w.Code, w.Body.String(), calls.Load())
				}
			} else if w.Code != 200 || calls.Load() != 2 {
				t.Fatalf("unexpected block %d: %s", w.Code, w.Body.String())
			}
			if w := request("replay-other", "43"); w.Code != 200 {
				t.Fatalf("different user blocked: %s", w.Body.String())
			}
			stats := h.RejectedReplayStats()
			if stats.Mode != mode || mode == "observe" && (stats.WouldBlock != 1 || stats.WouldBlockSuccess != 1 || stats.LocalBlocks != 0) || mode == "block" && stats.LocalBlocks != 1 {
				t.Fatalf("stats %+v", stats)
			}
		})
	}
}

func TestRejectedReplayStandaloneSSE(t *testing.T) {
	chain := newDevPromptChain(t, "", 83143, 0, true)
	h := chain.handler
	settings := CurrentRuntimeSettings()
	settings.CodexForceWebsocket = true
	settings.CodexSafePreflightRetry = false
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{RejectedReplayMode: "block"}
	ApplyRuntimeSettings(settings)
	var calls atomic.Int32
	WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
		calls.Add(1)
		wire := `data: {"type":"error",` + replayBlocked[1:] + "\n\n"
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(wire))}, nil
	}
	for i := range 3 {
		body := []byte(`{"model":"gpt-5.5","input":"hello","stream":true}`)
		c, w := promptLockUnsigned("/v1/responses", "session-sse-replay", "", 3, body)
		h.Responses(c)
		if w.Code != 400 || calls.Load() != int32(min(i+1, 2)) || (i == 2) != (gjson.Get(w.Body.String(), "error.code").Str == "repeated_request_rejected") {
			t.Fatalf("attempt %d: status=%d calls=%d payload=%s stats=%+v", i, w.Code, calls.Load(), w.Body.String(), h.RejectedReplayStats())
		}
	}
}

func TestRejectedReplayCapacity(t *testing.T) {
	h := newReplayBlockHandler(t)
	r := h.rejectedReplays
	now := time.Unix(100, 0)
	r.now = func() time.Time { return now }
	for i := range rejectedReplayLimit + 1 {
		c := replayContext(fmt.Sprintf(`{"input":"%d"}`, i), "session-capacity", 1)
		h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false)
		r.record(c, "policy")
	}
	if r.count != rejectedReplayLimit || h.RejectedReplayStats().CapacitySkips != 1 {
		t.Fatalf("entries=%d stats=%+v", r.count, h.RejectedReplayStats())
	}
	now = now.Add(10 * time.Minute)
	c := replayContext(replayBody, "session-capacity", 1)
	h.checkRejectedReplay(c, "/v1/responses", "gpt-5.5", false)
	r.record(c, "policy")
	if r.count != 1 {
		t.Fatalf("sweep left %d entries", r.count)
	}
}

func TestRejectedReplayWebSocketFrameIsolation(t *testing.T) {
	chain := newDevPromptChain(t, "", 83142, 0, true)
	settings := CurrentRuntimeSettings()
	settings.CodexWSHideErrors = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{RejectedReplayMode: "observe"}
	ApplyRuntimeSettings(settings)
	h := chain.handler
	var calls atomic.Int32
	WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
		wire := devPromptChainSSE("resp_replay_ws")
		if calls.Add(1) == 1 {
			wire = `data: {"type":"response.failed","response":{"status":"failed","error":{"code":"invalid_prompt","message":"synthetic refusal"}}}` + "\n\n"
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(wire))}, nil
	}
	router := gin.New()
	router.GET("/v1/responses", func(c *gin.Context) { c.Set(contextAPIKeyID, int64(3)); h.ResponsesWebSocket(c) })
	server := httptest.NewServer(router)
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Session-Id": {"session-ws-replay"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i, input := range []string{"first", "first", "other", "first"} {
		// Apply the same settings publication between turns without reconnecting.
		if i == 1 || i == 3 {
			UpdateRuntimeSettings(func(current RuntimeSettings) RuntimeSettings {
				current.ContinuousRetryPolicy.RejectedReplayMode = "block"
				if i == 3 {
					current.ContinuousRetryPolicy.RejectedReplayMode = "off"
				}
				return current
			})
		}
		if err := conn.WriteJSON(map[string]any{"type": "response.create", "model": "gpt-5.5", "input": input, "event_id": fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
		for {
			_, payload, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("frame %d: %v, stats %+v", i, err, h.RejectedReplayStats())
			}
			typ := gjson.GetBytes(payload, "type").Str
			if typ != "error" && typ != "response.failed" && typ != "response.completed" {
				continue
			}
			if i == 0 && (gjson.GetBytes(payload, "status").Int() != 400 || strings.Contains(string(payload), "synthetic refusal")) ||
				i == 1 && (gjson.GetBytes(payload, "error.code").Str != "repeated_request_rejected" || gjson.GetBytes(payload, "status").Int() != 400) ||
				i >= 2 && typ != "response.completed" {
				t.Fatalf("frame %d: %s; stats %+v", i, payload, h.RejectedReplayStats())
			}
			break
		}
	}
	if calls.Load() != 3 || h.RejectedReplayStats().LocalBlocks != 1 {
		t.Fatalf("WS calls %d, stats %+v", calls.Load(), h.RejectedReplayStats())
	}
}
