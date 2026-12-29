package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

const constraintSchemaJSON = `{"type":"object","properties":{
	"title":{"type":"string","minLength":1,"maxLength":36,"pattern":"^[a-z]+$"},
	"when":{"type":"string","format":"date-time"},
	"link":{"type":"string","format":"uri"},
	"score":{"type":"number","minimum":-0.5,"maximum":9,"exclusiveMinimum":-1,"exclusiveMaximum":10,"multipleOf":0.5},
	"tags":{"type":"array","items":{"type":"string","maxLength":8},"minItems":0,"maxItems":3,"uniqueItems":true},
	"extra":{"type":"object","properties":{},"minProperties":1,"maxProperties":2}
},"required":["title","when","link","score","tags","extra"],"additionalProperties":false,
"$defs":{"nested":{"type":"string","minLength":2}}}`

func assertSchemaConstraints(t *testing.T, schema gjson.Result) {
	t.Helper()
	for path, want := range map[string]string{
		"properties.title.minLength":        "1",
		"properties.title.maxLength":        "36",
		"properties.title.pattern":          `"^[a-z]+$"`,
		"properties.when.format":            `"date-time"`,
		"properties.score.minimum":          "-0.5",
		"properties.score.maximum":          "9",
		"properties.score.exclusiveMinimum": "-1",
		"properties.score.exclusiveMaximum": "10",
		"properties.score.multipleOf":       "0.5",
		"properties.tags.minItems":          "0",
		"properties.tags.maxItems":          "3",
		"properties.tags.items.maxLength":   "8",
		"$defs.nested.minLength":            "2",
	} {
		if got := schema.Get(path).Raw; got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	for _, path := range []string{
		"properties.link.format", "properties.tags.uniqueItems",
		"properties.extra.minProperties", "properties.extra.maxProperties",
	} {
		if schema.Get(path).Exists() {
			t.Errorf("%s must be stripped: upstream rejects it", path)
		}
	}
	if t.Failed() {
		t.Logf("schema = %s", schema.Raw)
	}
}

// 每个入口、每种传输方式最终发给上游的字节都要带上受支持的约束，与模型和 Lite 无关。
func TestSchemaConstraintsReachUpstream(t *testing.T) {
	tool := `{"type":"function","name":"f","strict":true,"parameters":` + constraintSchemaJSON + `}`
	format := `{"type":"json_schema","name":"r","strict":true,"schema":` + constraintSchemaJSON + `}`
	chatTool := `{"type":"function","function":{"name":"f","strict":true,"parameters":` + constraintSchemaJSON + `}}`
	chatFormat := `{"type":"json_schema","json_schema":{"name":"r","strict":true,"schema":` + constraintSchemaJSON + `}}`

	for _, tc := range []struct {
		name    string
		prepare func() []byte
		tool    string
	}{
		{"responses", func() []byte {
			body, _ := PrepareResponsesBody([]byte(`{"model":"gpt-6.1-terra","input":"hi","tools":[` + tool + `],"text":{"format":` + format + `}}`))
			return body
		}, "tools.0.parameters"},
		{"responses legacy format", func() []byte {
			body, _ := PrepareResponsesBody([]byte(`{"model":"gpt-6.1-terra","input":"hi","tools":[` + tool + `],"response_format":` + chatFormat + `}`))
			return body
		}, "tools.0.parameters"},
		{"native websocket additional tools", func() []byte {
			body, _ := PrepareResponsesWebSocketBody([]byte(`{"model":"gpt-6-astra","client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"},"input":[{"type":"additional_tools","tools":[` + tool + `]}],"text":{"format":` + format + `}}`))
			return body
		}, "input.0.tools.0.parameters"},
		{"chat", func() []byte {
			body, err := TranslateRequest([]byte(`{"model":"gpt-6.1-terra","messages":[{"role":"user","content":"hi"}],"tools":[` + chatTool + `],"response_format":` + chatFormat + `}`))
			if err != nil {
				t.Fatal(err)
			}
			return body
		}, "tools.0.parameters"},
	} {
		for _, websocket := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/http", true: "/ws"}[websocket], func(t *testing.T) {
				var captured []byte
				var capturedHeaders http.Header
				stubWebsocketExecute(t, &captured, &capturedHeaders)
				bodies := make(chan []byte, 1)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					bodies <- readUpstreamRequestBody(r)
					_, _ = io.WriteString(w, `{}`)
				}))
				t.Cleanup(server.Close)
				previousResin := resinCfg.Load()
				SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "test"})
				t.Cleanup(func() { resinCfg.Store(previousResin) })

				account := &auth.Account{DBID: 8191, AccessToken: "test-token", AccountID: "test-account"}
				resp, err := ExecuteRequest(context.Background(), account, tc.prepare(), "schema-test", "", "test-key", nil, make(http.Header), websocket)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if !websocket {
					captured = <-bodies
				}
				assertSchemaConstraints(t, gjson.GetBytes(captured, tc.tool))
				assertSchemaConstraints(t, gjson.GetBytes(captured, "text.format.schema"))
			})
		}
	}
}

func TestAnthropicToolSchemaConstraintsReachUpstream(t *testing.T) {
	body, _, err := TranslateAnthropicToCodex([]byte(`{"model":"claude-opus-4-6","max_tokens":10,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"f","input_schema":`+constraintSchemaJSON+`}]}`), "")
	if err != nil {
		t.Fatal(err)
	}
	assertSchemaConstraints(t, gjson.GetBytes(body, "tools.0.parameters"))
}

// 取值不合法的约束过去会被整体删除，放开后仍要删掉，不能让原本成功的请求变成 400。
func TestInvalidSchemaConstraintValuesAreDropped(t *testing.T) {
	got, _ := PrepareResponsesBody([]byte(`{"model":"gpt-6.1-terra","input":"hi","tools":[{"type":"function","name":"f","parameters":{"type":"object","properties":{
		"a":{"type":"string","minLength":null,"maxLength":-1,"format":["email"]},
		"b":{"type":"array","items":{},"minItems":1.5,"maxItems":"3"},
		"c":{"type":"number","exclusiveMinimum":true,"exclusiveMaximum":null,"multipleOf":0},
		"minLength":{"type":"string","description":"a property that shares a keyword name"}
	}}}]}`))
	props := gjson.GetBytes(got, "tools.0.parameters.properties")
	for _, path := range []string{"a.minLength", "a.maxLength", "a.format", "b.minItems", "b.maxItems", "c.exclusiveMinimum", "c.exclusiveMaximum", "c.multipleOf"} {
		if props.Get(path).Exists() {
			t.Errorf("%s survived: %s", path, props.Raw)
		}
	}
	if props.Get("minLength.type").String() != "string" {
		t.Errorf("a property named like a keyword was removed: %s", props.Raw)
	}
}

func TestPrepareResponsesBodyDropsMaxToolCalls(t *testing.T) {
	got, _ := PrepareResponsesBody([]byte(`{"model":"gpt-6.1-terra","input":"hi","max_tool_calls":3}`))
	if gjson.GetBytes(got, "max_tool_calls").Exists() {
		t.Fatalf("upstream rejects max_tool_calls: %s", got)
	}
}

func TestTranslateRequestForwardsChatControls(t *testing.T) {
	const tools = `,"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{}}}}]`
	longName := strings.Repeat("long_tool_name_", 6)
	for _, tc := range []struct{ name, extra, path, want string }{
		{"required", tools + `,"tool_choice":"required"`, "tool_choice", `"required"`},
		{"none", tools + `,"tool_choice":"none"`, "tool_choice", `"none"`},
		{"named function", tools + `,"tool_choice":{"type":"function","function":{"name":"lookup"}}`, "tool_choice", `{"name":"lookup","type":"function"}`},
		{"undeclared function", tools + `,"tool_choice":{"type":"function","function":{"name":"missing"}}`, "tool_choice", ""},
		{"unknown mode", tools + `,"tool_choice":"sometimes"`, "tool_choice", ""},
		{"choice without tools", `,"tool_choice":"required"`, "tool_choice", ""},
		{"parallel off", tools + `,"parallel_tool_calls":false`, "parallel_tool_calls", "false"},
		{"parallel omitted", tools, "parallel_tool_calls", ""},
		{"parallel null", tools + `,"parallel_tool_calls":null`, "parallel_tool_calls", ""},
		{"parallel without tools", `,"parallel_tool_calls":false`, "parallel_tool_calls", ""},
		{"verbosity", `,"verbosity":"low"`, "text", `{"verbosity":"low"}`},
		{"verbosity keeps format", `,"verbosity":"high","response_format":{"type":"text"}`, "text", `{"format":{"type":"text"},"verbosity":"high"}`},
		{"unknown verbosity", `,"verbosity":"loud"`, "text", ""},
		{"non-string verbosity", `,"verbosity":3`, "text", ""},
		{"sampling stays out", `,"temperature":0.2,"top_p":0.5,"stop":"x","max_tokens":9`, "temperature", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TranslateRequest([]byte(`{"model":"gpt-6.1-terra","messages":[{"role":"user","content":"hi"}]` + tc.extra + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if raw := gjson.GetBytes(got, tc.path).Raw; raw != tc.want {
				t.Fatalf("%s = %s, want %s; body=%s", tc.path, raw, tc.want, got)
			}
		})
	}

	got, err := TranslateRequest([]byte(`{"model":"gpt-6.1-terra","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"` + longName + `"}}],"tool_choice":{"type":"function","function":{"name":"` + longName + `"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	declared, chosen := gjson.GetBytes(got, "tools.0.name").String(), gjson.GetBytes(got, "tool_choice.name").String()
	if declared == longName || chosen != declared {
		t.Fatalf("shortened tool name mismatch: declared=%q chosen=%q", declared, chosen)
	}
}
