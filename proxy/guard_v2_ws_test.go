package proxy

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func TestGuardV2WSFrameShape(t *testing.T) {
	for _, fields := range []string{
		`"type":null,"input":"x"`, `"type":"response.append","input":"x"`,
		`"type":"response.create","ty\u0070e":"response.create","input":"x"`,
		`"input":"x","input":"y"`, `"input":"x","conversation":"fixture"`,
		`"previous_response_id":"ref"`, `"input":"x","tools":[],"tools":[]`,
		`"input":[{"role":"user","content":"b"},{"role":"assistant","content":"a"}]`,
		`"input":[{"role":"user","content":"x","extra":true}]`,
		`"input":"x"} {"input":"y"`,
	} {
		if _, ok := guardV2WSInput([]byte(`{"model":"fixture",`+fields+`}`), "/v1/responses"); ok {
			t.Errorf("accepted unsupported fields: %s", fields)
		}
	}
	for fields, text := range map[string]string{
		`"input":"x","previous_response_id":null`: "x",
		`"input":"x","tools":[]`:                  "x",

		`"input":[{"role":"assistant","content":"a"},{"role":"user","content":"b"}]`: "b",
	} {
		got, ok := guardV2WSInput([]byte(`{"model":"fixture",`+fields+`}`), "/v1/responses")
		if !ok || got.RequestID == "" || !slices.Equal(got.Segments, []guardV2Segment{{"current_user", text}}) || len(got.Images) != 0 {
			t.Error("wrong WS frame projection")
		}
	}
	if _, ok := guardV2WSInput([]byte(`{"type":"response.create","model":"fixture","input":"x"}`), "/v1/realtime"); ok {
		t.Fatal("accepted translated realtime frame")
	}
}

func TestGuardV2WSCurrentTurn(t *testing.T) {
	text := templateTestText()
	cfg := websocketTemplateConfig(t)
	templates := promptfilter.LocalTemplateStats()
	cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
	before := promptfilter.KeywordPreblockStatsSnapshot()
	var checks atomic.Int32
	const normal = "Explain Go context."
	executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		want := []guardV2Segment{{"current_user", normal}}
		verdict := guardV2Pass
		switch checks.Add(1) {
		case 1:
			want = []guardV2Segment{{"instructions", "brief"}, {"current_user", "first"}}
			verdict = guardV2Violation
		case 2:
			want = []guardV2Segment{{"current_user", "missing"}}
			verdict = guardV2Missing
		case 4, 5:
			want = []guardV2Segment{{"current_user", "next"}}
		}
		if req.Header.RequestID == "" || !slices.Equal(req.Segments, want) || len(req.Images) != 0 {
			t.Error("review did not match current frame")
		}
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: verdict}}, nil
	})
	conn, upstream := newPromptSequenceSocket(t, cfg, executor, normal, `"next"`, "result", `"next"`, normal)
	turn := func(fields string, status int, wantChecks, wantUpstream int32) {
		t.Helper()
		frame := `{"type":"response.create","model":"gpt-5.5",` + fields + `}`
		if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		event := readResponsesWSTerminalEvent(t, conn)
		kind := gjson.GetBytes(event, "type").String()
		got := gjson.GetBytes(event, "status").Int()
		if status == 200 && kind != "response.completed" || status != 200 && (kind != "error" || got != int64(status)) {
			t.Fatalf("terminal event %s status %d, want %d", kind, got, status)
		}
		if checks.Load() != wantChecks || upstream.Load() != wantUpstream {
			t.Fatalf("unexpected calls: V2=%d upstream=%d", checks.Load(), upstream.Load())
		}
	}
	turn(`"instructions":"brief","input":[{"role":"user","content":[{"type":"input_text","text":"first"}]}]`, 400, 1, 0)
	turn(`"input":"`+text+`"`, 400, 1, 0)
	turn(`"input":"`+keywordFixture+`"`, 400, 1, 0)
	turn(`"input":"missing"`, 503, 2, 0)
	turn(`"input":"`+normal+`"`, 200, 3, 1)
	turn(`"input":"`+text+`","previous_response_id":"resp_template_next"`, 400, 3, 1)
	turn(`"input":"next","previous_response_id":"resp_template_next"`, 200, 4, 2)
	turn(`"input":[{"type":"function_call_output","call_id":"fixture","output":"result"}]`, 200, 4, 3)
	turn(`"input":[{"type":"input_text","text":"next"},{"type":"input_image","image_url":"data:image/png;base64,YQ=="}]`, 503, 4, 3)
	turn(`"input":"next","tools":[]`, 200, 5, 4)
	turn(`"input":"`+normal+`"`, 200, 6, 5)
	after := promptfilter.KeywordPreblockStatsSnapshot()
	assertTemplateDelta(t, templates, 2, 2)
	if after.Checks-before.Checks != 9 || after.Blocks-before.Blocks != 1 {
		t.Fatalf("unexpected preblock counts: keywords=%d blocks=%d", after.Checks-before.Checks, after.Blocks-before.Blocks)
	}
}
