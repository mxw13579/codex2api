package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

const orderedSchemaJSON = `{"type":"object","properties":{
	"reasoning":{"type":"string"},
	"answer":{"type":"object","properties":{"z":{"type":"string"},"a":{"$ref":"#/$defs/step"}},"required":["z","a"],"additionalProperties":false},
	"confidence":{"anyOf":[{"type":"object","properties":{"value":{"type":"number"},"basis":{"type":"string"}},"required":["value","basis"],"additionalProperties":false},{"type":"null"}]},
	"<b>&\"é":{"type":"array","items":{"type":"object","properties":{"y":{"type":"string"},"x":{"type":"string"}},"required":["y","x"],"additionalProperties":false}}
},"required":["reasoning","answer","confidence","<b>&\"é"],"additionalProperties":false,
"$defs":{"step":{"type":"object","properties":{"second":{"type":"string"},"first":{"type":"string"}},"required":["second","first"],"additionalProperties":false}}}`

func schemaKeys(schema gjson.Result, path string) string {
	var keys []string
	schema.Get(path).ForEach(func(key, _ gjson.Result) bool {
		keys = append(keys, key.String())
		return true
	})
	return strings.Join(keys, ",")
}

func assertSchemaKeyOrder(t *testing.T, label string, schema gjson.Result) {
	t.Helper()
	for path, want := range map[string]string{
		"properties":                               `reasoning,answer,confidence,<b>&"é`,
		"properties.answer.properties":             "z,a",
		"properties.confidence.anyOf.0.properties": "value,basis",
		"$defs.step.properties":                    "second,first",
	} {
		if got := schemaKeys(schema, path); got != want {
			t.Errorf("%s %s = %q, want %q", label, path, got, want)
		}
	}
	items := schema.Get("properties").Map()[`<b>&"é`].Get("items")
	if got := schemaKeys(items, "properties"); got != "y,x" {
		t.Errorf("%s items.properties = %q, want y,x", label, got)
	}
}

// 每个入口、每种传输方式最终发给上游的字节都要保持客户端定义的字段顺序。
func TestSchemaKeyOrderReachesUpstream(t *testing.T) {
	tool := `{"type":"function","name":"f","strict":true,"parameters":` + orderedSchemaJSON + `}`
	// 第一个工具会被剔除，验证下标变化后仍能对上。
	tools := `[{"description":"no type and no name"},` + tool + `]`
	format := `{"type":"json_schema","name":"r","strict":true,"schema":` + orderedSchemaJSON + `}`
	chatTools := `[{"description":"dropped"},{"type":"function","function":{"name":"f","strict":true,"parameters":` + orderedSchemaJSON + `}}]`
	chatFormat := `{"type":"json_schema","json_schema":{"name":"r","strict":true,"schema":` + orderedSchemaJSON + `}}`
	responses := func(body string) func() []byte {
		return func() []byte { out, _ := PrepareResponsesBody([]byte(body)); return out }
	}
	for _, tc := range []struct {
		name    string
		prepare func() []byte
		tool    string
		format  bool
	}{
		{"responses", responses(`{"model":"gpt-6.1-terra","input":"hi","tools":` + tools + `,"text":{"format":` + format + `}}`), "tools.0.parameters", true},
		{"responses chat-shaped", responses(`{"model":"gpt-6.1-terra","input":"hi","tools":` + chatTools + `,"response_format":` + chatFormat + `}`), "tools.0.parameters", true},
		{"native websocket additional tools", func() []byte {
			out, _ := PrepareResponsesWebSocketBody([]byte(`{"model":"gpt-6-astra","client_metadata":{"ws_request_header_x_openai_internal_codex_responses_lite":"true"},"input":[{"role":"user","content":"hi"},{"type":"additional_tools","tools":` + tools + `},{"role":"user","content":"go"}],"text":{"format":` + format + `}}`))
			return out
		}, "input.1.tools.0.parameters", true},
		{"chat", func() []byte {
			out, err := TranslateRequest([]byte(`{"model":"gpt-6.1-terra","messages":[{"role":"user","content":"hi"}],"tools":` + chatTools + `,"response_format":` + chatFormat + `}`))
			if err != nil {
				t.Fatal(err)
			}
			return out
		}, "tools.0.parameters", true},
		{"anthropic", func() []byte {
			out, _, err := TranslateAnthropicToCodex([]byte(`{"model":"claude-opus-4-6","max_tokens":10,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"f","input_schema":`+orderedSchemaJSON+`}]}`), "")
			if err != nil {
				t.Fatal(err)
			}
			return out
		}, "tools.0.parameters", false},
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

				account := &auth.Account{DBID: 8192, AccessToken: "test-token", AccountID: "test-account"}
				resp, err := ExecuteRequest(context.Background(), account, tc.prepare(), "order-test", "", "test-key", nil, make(http.Header), websocket)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if !websocket {
					captured = <-bodies
				}
				assertSchemaKeyOrder(t, "tool", gjson.GetBytes(captured, tc.tool))
				if tc.format {
					assertSchemaKeyOrder(t, "format", gjson.GetBytes(captured, "text.format.schema"))
				}
			})
		}
	}
}

// 会重新序列化整个请求体的旁路也不能打乱顺序，否则重试或续链会改变缓存前缀。
func TestSchemaKeyOrderSurvivesBodyRewrites(t *testing.T) {
	tool := `{"type":"function","name":"f","parameters":` + orderedSchemaJSON + `}`
	carrier := `{"type":"additional_tools","id":"at_1","tools":[` + tool + `]}`
	body := `{"model":"gpt-6.1-terra","tools":[` + tool + `],"input":[` + carrier + `,{"type":"reasoning","encrypted_content":"x"},{"role":"user","content":"hi"}]}`

	stripped, changed := stripInvalidEncryptedContentFromResponsesBody([]byte(body))
	if !changed {
		t.Fatal("encrypted reasoning was not stripped")
	}
	assertSchemaKeyOrder(t, "stripped tools", gjson.GetBytes(stripped, "tools.0.parameters"))
	assertSchemaKeyOrder(t, "stripped carrier", gjson.GetBytes(stripped, "input.0.tools.0.parameters"))

	assertSchemaKeyOrder(t, "relay", gjson.GetBytes(PrepareOpenAIResponsesBody([]byte(body)), "tools.0.parameters"))

	item, ok := stripResponseItemID(json.RawMessage(carrier))
	if !ok || gjson.GetBytes(item, "id").Exists() {
		t.Fatalf("id not stripped: %s", item)
	}
	assertSchemaKeyOrder(t, "cached item", gjson.GetBytes(item, "tools.0.parameters"))

	sanitized := sanitizeResponseCacheInput([]byte(`[` + carrier + `,{"type":"function_call","call_id":"c1","name":"f","arguments":"{\"a\":"}]`))
	if len(gjson.ParseBytes(sanitized).Array()) != 1 {
		t.Fatalf("malformed call was not removed: %s", sanitized)
	}
	assertSchemaKeyOrder(t, "cached input", gjson.GetBytes(sanitized, "0.tools.0.parameters"))

	replayed, _ := prepareResponsesBodyWithOptions([]byte(`{"model":"gpt-6.1-terra","previous_response_id":"resp_1","input":[{"role":"user","content":"next"}]}`),
		responsesBodyPrepareOptions{forceStoreFalse: true, cachedResponseItems: []json.RawMessage{json.RawMessage(carrier)}})
	assertSchemaKeyOrder(t, "replayed carrier", gjson.GetBytes(replayed, "input.0.tools.0.parameters"))

	realtime, err := buildResponsesTurnFromRealtime(&realtimeTextSession{}, []byte(`{"type":"response.create","response":`+body+`}`))
	if err != nil {
		t.Fatal(err)
	}
	assertSchemaKeyOrder(t, "realtime", gjson.GetBytes(realtime, "tools.0.parameters"))
}

func TestOrderedSchemaPropertiesMarshal(t *testing.T) {
	got, err := json.Marshal(orderedSchemaProperties{
		keys:   []string{"c", "gone", "a", "c"},
		values: map[string]any{"a": 1, "b": 2, "c": 3, "d": 4},
	})
	if err != nil || string(got) != `{"c":3,"a":1,"b":2,"d":4}` {
		t.Fatalf("got %s, %v", got, err)
	}
}

// 已是字母序的 schema 不做任何处理，出站字节和缓存前缀不变；重复键和超深嵌套不会出错。
func TestSchemaKeyOrderEdgeCases(t *testing.T) {
	record := func(raw string) (*schemaKeyOrder, map[string]any) {
		var body map[string]any
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatal(err)
		}
		return recordSchemaKeyOrder([]byte(raw), body), body
	}
	if order, _ := record(`{"tools":[{"parameters":{"properties":{"a":{},"b":{}}}}],"input":[{"type":"message"}]}`); len(order.entries) != 0 {
		t.Errorf("sorted properties were recorded: %+v", order.entries)
	}
	order, body := record(`{"input":[1,2,{"tools":[]}],"input":[{"tools":[{"properties":{"b":1,"a":2}}]}],"tools":[{"properties":{"b":1,"a":2},"properties":{"d":1,"c":2}}]}`)
	order.restore()
	if out, err := json.Marshal(body); err != nil || !json.Valid(out) || gjson.GetBytes(out, "tools.0.properties.c").Int() != 2 {
		t.Errorf("duplicate keys: %s, %v", out, err)
	}
	deep := strings.Repeat(`{"properties":{"b":`, 2000) + `1` + strings.Repeat(`,"a":1}}`, 2000)
	if order, _ := record(`{"tools":[` + deep + `]}`); len(order.entries) == 0 || len(order.entries) > schemaKeyOrderMaxDepth {
		t.Errorf("deep nesting recorded %d entries", len(order.entries))
	}
}

func BenchmarkRecordSchemaKeyOrder(b *testing.B) {
	tool := `{"type":"function","name":"f","description":"` + strings.Repeat("d", 1500) + `","parameters":` + orderedSchemaJSON + `}`
	raw := []byte(`{"model":"m","input":[` + strings.Repeat(`{"role":"user","content":"`+strings.Repeat("x", 2000)+`"},`, 500) + `{"role":"user","content":"hi"}],"tools":[` + strings.Repeat(tool+",", 49) + tool + `]}`)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		b.Fatal(err)
	}
	b.Run("record", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			recordSchemaKeyOrder(raw, body)
		}
	})
	b.Run("prepare", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			PrepareResponsesBody(raw)
		}
	})
}
