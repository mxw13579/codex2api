package promptfilter

import (
	"reflect"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestKeywordPreblockToolScope(t *testing.T) {
	user := strings.Repeat("fresh", minTemplateBytes)
	tool := strings.Repeat("other", minTemplateBytes)
	want, segments := TemplateDigestsAndKeywordSegments(gjson.Parse(`{"messages":[{"role":"user","content":"` + user + `"}]}`))
	if len(want) == 0 || len(segments) != 1 {
		t.Fatal("invalid direct input control")
	}
	for name, fixture := range map[string]string{
		"chat":      `{"tools":[{"type":"function","function":{"name":"f","description":"OTHER"}}],"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"f","arguments":"{\"q\":\"OTHER\"}"}}]},{"role":"tool","tool_call_id":"a","content":"OTHER"},{"role":"user","content":"FRESH"}]}`,
		"responses": `{"tools":[{"type":"custom","name":"f","description":"OTHER"}],"input":[{"type":"custom_tool_call","name":"f","call_id":"a","input":"OTHER"},{"type":"custom_tool_call_output","call_id":"a","output":"OTHER"},{"role":"user","content":"FRESH"}]}`,
		"anthropic": `{"tools":[{"name":"f","description":"OTHER","input_schema":{"type":"object"}}],"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"f","input":{"q":"OTHER"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"OTHER"}]},{"type":"text","text":"FRESH"}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.NewReplacer("OTHER", tool, "FRESH", user).Replace(fixture)
			root := gjson.Parse(body)
			got, parts := TemplateDigestsAndKeywordSegments(root)
			if !reflect.DeepEqual(parts, segments) || !reflect.DeepEqual(ExtractKeywordPreblockSegments([]byte(body)), segments) {
				t.Error("keyword segments differ from direct input")
			}
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(TemplateDigests(root), want) {
				t.Error("template digests differ from direct input")
			}
		})
	}
}
