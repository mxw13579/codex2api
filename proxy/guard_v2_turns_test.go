package proxy

import (
	"reflect"
	"strings"
	"testing"
)

func TestGuardV2TurnsBoundaries(t *testing.T) {
	const call = `{"type":"function_call","name":"calendar","call_id":"call_1","arguments":"{}"}`
	const result = `{"type":"function_call_output","call_id":"call_1","output":"fixture"}`
	const user = `{"role":"user","content":"a"}`
	const assistant = `{"role":"assistant","content":"answer"}`
	const developer = `{"role":"developer","content":"dev"}`
	for _, tc := range []struct {
		name, prefix, items string
		scope               guardV2Scope
		segments            []guardV2Segment
	}{
		{"history closed by call", "", user + "," + call + "," + result, guardV2ToolOnlyScope, nil},
		{"persistent instructions", `"instructions":"policy",`, developer + "," + user + "," + call + "," + result, guardV2ReviewScope, []guardV2Segment{{"instructions", "policy"}, {"developer", "dev"}}},
		{"result last", "", user + "," + result, guardV2ReviewScope, []guardV2Segment{{"current_user", "a"}}},
		{"result between", "", user + "," + result + `,{"type":"input_text","text":" b "}`, guardV2ReviewScope, []guardV2Segment{{"current_user", "a"}, {"current_user", " b "}}},
		{"assistant closes result", "", result + "," + assistant, guardV2IncompleteScope, nil},
		{"call closes result", `"instructions":"policy",`, result + "," + call, guardV2IncompleteScope, nil},
		{"no current input", `"instructions":"policy",`, user + "," + assistant + "," + developer, guardV2IncompleteScope, nil},
		{"empty", `"instructions":"policy",`, "", guardV2IncompleteScope, nil},
		{"unknown historical block", "", `{"role":"user","content":[{"type":"unknown"}]},` + call + "," + result, guardV2IncompleteScope, nil},
		{"media in discarded history", "", `{"role":"assistant","content":"data:image/png;base64,AA=="},` + result, guardV2IncompleteScope, nil},
		{"empty mixed user", "", result + `,{"role":"user","content":[]}`, guardV2IncompleteScope, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, scope := guardV2Project("id", []byte(`{`+tc.prefix+`"input":[`+tc.items+`]}`), "/v1/responses")
			want := guardV2Input{}
			if tc.scope == guardV2ReviewScope {
				want = guardV2Input{RequestID: "id", Segments: tc.segments}
			}
			if scope != tc.scope || !reflect.DeepEqual(in, want) {
				t.Fatalf("scope=%d, segments=%d, images=%d", scope, len(in.Segments), len(in.Images))
			}
		})
	}
}

func TestGuardV2TurnsMixedMessages(t *testing.T) {
	const endpoint = "/v1/messages"
	photo := guardV2InputPNG(t, 1)
	image := guardV2InputImageBlock(endpoint, photo)
	body := `{"system":"policy","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":"fixture"},{"type":"text","text":"a"},` + image + `]},{"role":"user","content":[` + image + `,{"type":"text","text":"b"}]}]}`
	in, scope := guardV2Project("id", []byte(body), endpoint)
	want := guardV2Input{RequestID: "id", Segments: []guardV2Segment{{"system", "policy"}, {"current_user", "a"}, {"current_user", "b"}}, Images: [][]byte{photo, photo}}
	if scope != guardV2ReviewScope || !reflect.DeepEqual(in, want) {
		t.Fatal("mixed user text or images not preserved across messages")
	}
	over := strings.Replace(body, image, strings.Repeat(image+",", 7)+image, 1)
	if in, scope := guardV2Project("id", []byte(over), endpoint); scope != guardV2IncompleteScope || !reflect.DeepEqual(in, guardV2Input{}) {
		t.Fatal("per-message image counting allowed an incomplete projection")
	}
}

func TestGuardV2TurnsImageBytes(t *testing.T) {
	const endpoint = "/v1/responses"
	block := guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 512))
	msg := `{"role":"user","content":[` + block + `,` + block + `]}`
	body := `{"input":[` + msg + `,` + msg + `]}`
	if len(body) > 8<<20 {
		t.Fatal("fixture exceeds request limit")
	}
	if in, scope := guardV2Project("id", []byte(body), endpoint); scope != guardV2IncompleteScope || !reflect.DeepEqual(in, guardV2Input{}) {
		t.Fatal("image byte budget reset between current user messages")
	}
}

func TestGuardV2TurnsTextBudget(t *testing.T) {
	const block = `{"type":"text","text":"x"}`
	history := `{"role":"user","content":[` + strings.Repeat(block+",", 256) + block + `]},` + `{"role":"assistant","content":"` + strings.Repeat("a", 1<<20) + `"},`
	for _, tc := range []struct{ segments, bytes int }{{256, 1 << 20}, {257, 1 << 20}, {256, (1 << 20) + 1}} {
		n := tc.segments - 1 // instructions occupy one segment and one byte
		last := strings.Repeat("x", tc.bytes-n)
		body := `{"instructions":"i","input":[` + history + `{"role":"user","content":[` + strings.Repeat(block+",", n-1) + `{"type":"text","text":"` + last + `"}]}]}`
		in, scope := guardV2Project("id", []byte(body), "/v1/responses")
		if tc.segments == 256 && tc.bytes == 1<<20 {
			if scope != guardV2ReviewScope || len(in.Segments) != 256 || in.Segments[255].Text != last {
				t.Fatal("discarded history consumed review budget")
			}
		} else if scope != guardV2IncompleteScope || !reflect.DeepEqual(in, guardV2Input{}) {
			t.Fatal("over-budget review was truncated")
		}
	}
}
