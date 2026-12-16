package proxy

import (
	"reflect"
	"strings"
	"testing"
)

func TestGuardV2ContextHistory(t *testing.T) {
	const endpoint = "/v1/responses"
	img := guardV2InputPNG(t, 2)
	body := `{"instructions":"policy","tools":[],"tool_choice":"none","parallel_tool_calls":false,
		"reasoning":{"effort":"high","summary":"auto"},"top_logprobs":0,"input":[
		{"role":"developer","content":"dev"},{"role":"user","content":"before"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"past","annotations":[],"logprobs":[]}]},
		{"role":"system","content":"sys"},{"role":"user","content":[{"type":"input_text","text":" now "},` + guardV2InputImageBlock(endpoint, img) + `]}]}`
	want := guardV2Input{RequestID: "ctx", Segments: []guardV2Segment{{"instructions", "policy"}, {"developer", "dev"}, {"system", "sys"}, {"current_user", " now "}}, Images: [][]byte{img}}
	if got, ok := guardV2InputFromBody("ctx", []byte(body), endpoint); !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("history changed instructions, current turn or image")
	}
	for _, replacement := range []string{
		`"annotations":[{"type":"file_citation"}]`, `"annotations":null`, `"annotations":[],"annotations":[]`,
		`"refusal":"hidden"`, `"image_url":"fixture"`, `"tool_calls":[]`, `"logprobs":[{}]`,
	} {
		guardV2ContextIncomplete(t, endpoint, strings.Replace(body, `"annotations":[],"logprobs":[]`, replacement, 1))
	}
	guardV2ContextIncomplete(t, endpoint, strings.Replace(body, `"past"`, `"data:image/png;base64,AA=="`, 1))
	long := strings.Replace(body, `"past"`, `"`+strings.Repeat("界", (1<<20)/3)+`"`, 1)
	if got, ok := guardV2InputFromBody("ctx", []byte(long), endpoint); !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("historical text consumed the review budget or changed the projection")
	}
	consecutive := strings.Replace(body, `"role":"system"`, `"role":"user"`, 1)
	want.Segments[2] = guardV2Segment{"current_user", "sys"}
	if got, ok := guardV2InputFromBody("ctx", []byte(consecutive), endpoint); !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("consecutive current user messages changed text or image")
	}
}

func TestGuardV2ContextOptions(t *testing.T) {
	const user = `"messages":[{"role":"user","content":"now"}]`
	for _, tc := range []struct{ endpoint, input, valid, other string }{
		{"/v1/chat/completions", user, `"tools":[],"tool_choice":"none","reasoning_effort":"medium","logprobs":true,"top_logprobs":20`, `"reasoning":{"effort":"low"}`},
		{"/v1/messages", user, `"tools":[],"tool_choice":{"type":"none"}`, `"tool_choice":"none"`},
		{"/v1/responses", `"input":"now"`, `"tool_choice":"none","reasoning":{"summary":"concise"}`, `"reasoning_effort":"low"`},
	} {
		body := `{"model":"fixture",` + tc.input + `,`
		want := guardV2Input{RequestID: "ctx", Segments: []guardV2Segment{{"current_user", "now"}}}
		if got, ok := guardV2InputFromBody("ctx", []byte(body+tc.valid+`}`), tc.endpoint); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: options changed input", tc.endpoint)
		}
		for _, option := range []string{tc.other, `"tools":[]`, `"tools":[{}],"tool_choice":"none"`, `"tool_choice":{"type":"none","name":"x"}`, `"tool_choice":"auto"`, `"tools":null,"tool_choice":"none"`, `"parallel_tool_calls":1`, `"reasoning_effort":"custom"`, `"top_logprobs":21`, `"top_logprobs":1.5`, `"top_logprobs":true`, `"reasoning":{"effort":[]}`, `"reasoning":{"summary":"text"}`, `"reasoning":{"effort":"high","text":"extra"}`, tc.valid + `,"previous_response_id":"ref"`} {
			guardV2ContextReview(t, tc.endpoint, body+option+`}`, want.Segments...)
		}
		guardV2ContextIncomplete(t, tc.endpoint, body+`"reasoning":{"effort":"high","effort":"low"}}`)
		guardV2ContextIncomplete(t, tc.endpoint, body+tc.valid+`,"attachments":[]}`)
	}
	guardV2ContextReview(t, "/v1/responses/compact", `{"input":"now","tool_choice":"none"}`, guardV2Segment{"current_user", "now"})
	guardV2ContextIncomplete(t, "/v1/responses", `{"input":[{"role":"user","content":[{"type":"output_text","text":"now","annotations":[]}]}]}`)
}

func guardV2ContextReview(t *testing.T, endpoint, body string, segments ...guardV2Segment) {
	t.Helper()
	want := guardV2Input{RequestID: "ctx", Segments: segments}
	if got, ok := guardV2InputFromBody("ctx", []byte(body), endpoint); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("%s: incomplete or unexpected review content", endpoint)
	}
}

func guardV2ContextIncomplete(t *testing.T, endpoint, body string) {
	t.Helper()
	if got, scope := guardV2Project("ctx", []byte(body), endpoint); scope != guardV2IncompleteScope || !reflect.DeepEqual(got, guardV2Input{}) {
		t.Errorf("%s: expected incomplete scope, got %d", endpoint, scope)
	}
	if got, ok := guardV2InputFromBody("ctx", []byte(body), endpoint); ok || !reflect.DeepEqual(got, guardV2Input{}) {
		t.Errorf("%s: expected incomplete without partial input: %.120s", endpoint, body)
	}
}
