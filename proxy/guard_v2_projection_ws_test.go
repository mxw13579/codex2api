package proxy

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func TestGuardV2WSProjectionEnvelope(t *testing.T) {
	const endpoint = "/v1/responses"
	const result = `{"type":"function_call_output","call_id":"call_a","output":"fixture"}`
	for _, tc := range []struct {
		fields string
		scope  guardV2Scope
	}{
		{`"input":[` + result + `]`, guardV2ToolOnlyScope},
		{`"input":[` + result + `],"instructions":"brief"`, guardV2ReviewScope},
		{`"input":[{"role":"user","content":"fresh"},` + result + `]`, guardV2ReviewScope},
		{`"input":[{"role":"assistant","content":"old"},{"role":"user","content":"fresh"}],"tools":[]`, guardV2ReviewScope},
		{`"previous_response_id":"resp_a","input":"fresh"`, guardV2ReviewScope},
		{`"previous_response_id":"resp_a"`, guardV2IncompleteScope},
		{`"input":[{"role":"assistant","content":"old"}]`, guardV2IncompleteScope},
	} {
		body := `{"model":"fixture",` + tc.fields + `}`
		httpIn, httpScope := guardV2Project("fixture", []byte(body), endpoint)
		for _, frame := range []string{body, `{"type":"response.create",` + body[1:]} {
			in, scope := guardV2WSProject([]byte(frame), endpoint)
			if scope != tc.scope || scope != httpScope || !slices.Equal(in.Segments, httpIn.Segments) {
				t.Errorf("WS scope %d, HTTP scope %d, want %d with matching segments", scope, httpScope, tc.scope)
			}
			legacy, ok := guardV2WSInput([]byte(frame), endpoint)
			if ok != (scope == guardV2ReviewScope) || !slices.Equal(in.Segments, legacy.Segments) {
				t.Error("legacy WS projection mismatch")
			}
		}
	}
	for i, frame := range []string{
		`{"input":"x"}`, `{"model":" ","input":"x"}`, `{"model":1,"input":"x"}`,
		`{"model":"fixture","input":[{"type":"function_call_output","call_id":"a","output":"a","out\u0070ut":"b"}]}`,
		`{"model":"fixture","input":[` + result + `]} null`,
		`{"model":"fixture","input":[{"role":"user","content":[` + guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 1)) + `]}]}`,
	} {
		in, scope := guardV2WSProject([]byte(frame), endpoint)
		if scope != guardV2IncompleteScope || len(in.Images)+len(in.Segments) != 0 {
			t.Errorf("invalid frame %d yielded scope %d or retained content", i, scope)
		}
	}
}

func TestGuardV2WSProjectionSequence(t *testing.T) {
	const normal = "Explain Go context."
	const result = `{"type":"function_call_output","call_id":"call_a","output":"` + normal + `"}`
	want := [][]guardV2Segment{
		{{"instructions", "brief"}, {"current_user", normal}},
		{{"current_user", normal + " Again."}},
		{{"instructions", "restricted"}},
		{{"current_user", "failure"}},
		{{"current_user", "service"}},
		{{"current_user", "provider"}},
		{{"current_user", normal}},
	}
	var checks atomic.Int32
	executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		n := checks.Add(1)
		if n > int32(len(want)) || !slices.Equal(req.Segments, want[n-1]) || len(req.Images) != 0 {
			t.Errorf("unexpected review at call %d", n)
		}
		reply := guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}
		switch n {
		case 3:
			reply.Coverage.Text = guardV2Violation
		case 4:
			return guardV2Reply{}, errors.New("fixture unavailable")
		case 5:
			return guardV2Reply{}, errGuardV2Unavailable
		case 6:
			return guardV2Reply{Header: req.Header, Unavailable: "provider"}, nil
		}
		return reply, nil
	})
	before := GuardV2DegradedCount()
	conn, upstream := newPromptSequenceSocket(t, keywordGatewayConfig(), executor, normal, normal, normal+" Again.", "service", "provider", normal)
	turn := func(fields string, status int64, calls, sent int32) {
		t.Helper()
		frame := `{"type":"response.create","model":"gpt-5.5",` + fields + `}`
		if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		event := readResponsesWSTerminalEvent(t, conn)
		kind := gjson.GetBytes(event, "type").String()
		got := gjson.GetBytes(event, "status").Int()
		if status == 200 && kind != "response.completed" || status != 200 && (kind != "error" || got != status) {
			t.Fatalf("terminal %s status %d, want %d", kind, got, status)
		}
		if checks.Load() != calls || upstream.Load() != sent {
			t.Fatalf("review calls %d, upstream calls %d; want %d, %d", checks.Load(), upstream.Load(), calls, sent)
		}
	}
	turn(`"instructions":"brief","input":"`+normal+`","tools":[{"type":"function","name":"fixture","description":"ignored"}]`, 200, 1, 1)
	turn(`"input":[`+result+`]`, 200, 1, 2)
	turn(`"previous_response_id":"resp_template_next","input":"`+normal+` Again."`, 200, 2, 3)
	// A keyword confined to tool output must not preempt the instruction review.
	turn(`"instructions":"restricted","input":[{"type":"function_call_output","call_id":"call_b","output":"`+keywordFixture+`"}]`, 400, 3, 3)
	turn(`"input":[`+result+`,{"type":"unknown"}]`, 503, 3, 3)
	turn(`"input":"failure"`, 503, 4, 3)
	turn(`"input":"service"`, 200, 5, 4)
	turn(`"input":"provider"`, 200, 6, 5)
	turn(`"input":"`+normal+`"`, 200, 7, 6)
	if n := GuardV2DegradedCount() - before; n != 2 {
		t.Fatalf("degraded frames = %d, want 2", n)
	}
}
