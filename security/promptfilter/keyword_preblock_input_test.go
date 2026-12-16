package promptfilter

import (
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestKeywordPreblockInput(t *testing.T) {
	long := strings.Repeat("星", 60000) + "尾"
	for _, tc := range []struct {
		name, body string
		want       []KeywordPreblockSegment
	}{
		{"scalar", `{"input":"短"}`, []KeywordPreblockSegment{{"current_user", "短"}}},
		{"ws", `{"type":"response.create","instructions":"guide","input":[{"role":"user","content":"old"},{"type":"input_text","text":"one"},{"type":"input_image","image_url":"ignored"},{"type":"input_text","text":"two"},{"type":"agent_message","text":"ignored"}]}`, []KeywordPreblockSegment{{"instructions", "guide"}, {"current_user", "one"}, {"current_user", "two"}}},
		{"chat", `{"messages":[{"role":"system","content":"a"},{"role":"developer","content":"b"},{"role":"developer","content":"c"},{"role":"user","content":"old"},{"role":"assistant","content":"reply"},{"role":"user","content":[{"type":"text","text":"d"},{"type":"image_url","text":"ignored"},{"type":"text","text":"e"}]}]}`, []KeywordPreblockSegment{{"system", "a"}, {"developer", "b"}, {"developer", "c"}, {"current_user", "d"}, {"current_user", "e"}}},
		{"messages", `{"system":[{"type":"text","text":"guide"}],"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"ignored"}]},{"type":"text","text":"next"}]}]}`, []KeywordPreblockSegment{{"system", "guide"}, {"current_user", "next"}}},
		{"compact", `{"input":[{"type":"compaction","encrypted_content":"ignored"},{"type":"message","role":"user","content":"` + long + `"}]}`, []KeywordPreblockSegment{{"current_user", long}}},
		{"image prompt", `{"prompt":"draw","style":"blue","image":"ignored"}`, []KeywordPreblockSegment{{"prompt", "draw"}, {"style", "blue"}}},
		{"continuation", `{"instructions":"guide","input":[{"role":"user","content":"old"},{"type":"function_call_output","output":"ignored"}]}`, []KeywordPreblockSegment{{"instructions", "guide"}}},
		{"tool", `{"messages":[{"role":"user","content":"old"},{"role":"assistant","tool_calls":[{"arguments":"ignored"}]},{"role":"tool","content":"ignored"}]}`, nil},
		{"image only", `{"messages":[{"role":"user","content":"old"},{"role":"user","content":[{"type":"image","source":{"data":"ignored"}}]}]}`, nil},
		{"not direct", `{"tools":[{"description":"ignored"}],"metadata":{"prompt":"ignored"},"input":[{"role":"user","content":[{"type":"encrypted_content","text":"ignored"},{"type":"output_text","text":"ignored"},{"type":"thinking","text":"ignored"},{"type":"document","text":"ignored"},{"type":"other","content":"ignored"},{"role":"assistant","text":"ignored"},{"type":"text","text":"data:image/png;base64,YWJj"}]}]}`, nil},
		{"inline image", `{"input":"A: first DATA:IMAGE/png;base64,YWJj second data:image/jpeg;base64,YWJj"}`, []KeywordPreblockSegment{{"current_user", "A: first"}, {"current_user", "second"}}},
		{"tool result only", `{"messages":[{"role":"user","content":"old"},{"role":"user","content":[{"type":"tool_result","content":"ignored"}]}]}`, nil},
		{"instructions only", `{"developer":"guide","messages":[{"role":"user","content":"old"},{"role":"assistant","content":"reply"}]}`, []KeywordPreblockSegment{{"developer", "guide"}}},
		{"raw", `"not a request"`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractKeywordPreblockSegments([]byte(tc.body))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("unexpected segments: got %d, want %d", len(got), len(tc.want))
			}
			root := gjson.Parse(tc.body)
			digests, shared := TemplateDigestsAndKeywordSegments(root)
			if !slices.Equal(shared, got) || !slices.Equal(digests, TemplateDigests(root)) {
				t.Fatal("shared extraction differs")
			}
		})
	}
}

func TestKeywordPreblockInputSeparateScopes(t *testing.T) {
	long := strings.Repeat("a", minTemplateBytes)
	root := gjson.Parse(`{"input":[{"role":"user","content":[{"type":"text","text":"ok"},{"type":"summary_text","text":"` + long + `"}]}]}`)
	digests, segments := TemplateDigestsAndKeywordSegments(root)
	if !slices.Equal(digests, TemplateTextDigests("ok"+long)) || !slices.Equal(digests, TemplateDigests(root)) {
		t.Fatal("template-only subtree changed")
	}
	if !slices.Equal(segments, []KeywordPreblockSegment{{"current_user", "ok"}}) {
		t.Fatal("non-direct block included")
	}
}

func TestKeywordPreblockInputTemplateParity(t *testing.T) {
	a, b := strings.Repeat("a", minTemplateBytes), strings.Repeat("b", minTemplateBytes)
	root := gjson.Parse(`{"system":[{"type":"text","text":"` + a + `"},{"type":"text","text":"` + b + `"}],"input":[{"role":"developer","content":"` + a + `"},{"type":"input_text","text":"` + b + `"},{"type":"input_text","text":"` + a + `"}],"prompt":"` + b + `"}`)
	var want []string
	for _, s := range []string{b, a + b, a, a + b + a, b, a, b + a} {
		want = append(want, TemplateTextDigests(s)...)
	}
	digests, segments := TemplateDigestsAndKeywordSegments(root)
	if !slices.Equal(digests, want) || !slices.Equal(TemplateDigests(root), want) {
		t.Fatal("digest order or grouping changed")
	}
	if len(segments) != 6 {
		t.Fatal("joined template candidates leaked into keyword segments")
	}
}
