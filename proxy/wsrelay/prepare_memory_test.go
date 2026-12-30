package wsrelay

import (
	"bytes"
	"strings"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/sjson"
)

// 保留优化前的逐路径写法，逐字节比较输出，并在相同快照条件下测分配。
func prepareWebsocketBodyBeforeBatch(fields *jsonbody.Fields, body []byte, sessionID string) []byte {
	out := body
	if !fields.Exists(out, "instructions") && !proxy.PreserveCodexOfficialRequestFieldsWith(fields, out) {
		out, _ = sjson.SetBytes(out, "instructions", "")
	}
	for _, path := range []string{"prompt_cache_retention", "safety_identifier", "disable_response_storage", "stream_id"} {
		out = jsonbody.DeletePathWith(fields, out, path)
	}
	key := strings.TrimSpace(fields.Get(out, "prompt_cache_key").String())
	if sessionID != "" && !proxy.IsStatelessWebsocketSessionID(sessionID) {
		out = jsonbody.SetStringWith(fields, out, "prompt_cache_key", sessionID)
	} else if key != "" {
		out = jsonbody.SetStringWith(fields, out, "prompt_cache_key", key)
	}
	out = jsonbody.SetStringWith(fields, out, "type", "response.create")
	out = jsonbody.SetBoolWith(fields, out, "stream", true)
	if sameWebsocketBodySlice(out, body) {
		return bytes.Clone(body)
	}
	return out
}

func TestPrepareWebsocketBodyEnvelopeBytes(t *testing.T) {
	t.Setenv("CODEX_PRESERVE_OFFICIAL_REQUEST_FIELDS", "true")
	for _, tc := range []struct{ name, body, session string }{
		{"missing", `{"input":[{"stream":false,"type":"message"}]}`, "<a>&"},
		{"empty", " \t{  }\n", "s"},
		{"spaced", " \n{ \"stream\" : false, \"input\": [] \t} \r\n", "s"},
		{"replace", ` { "stream" : 0, "type":null, "instructions":null, "prompt_cache_key":12 } `, "\"\\\n<>&中\u2028"},
		{"duplicate", `{"str\u0065am":false,"stream":false,"type":"x","type":"y","prompt_cache_key":"  a  ","prompt_cache_key":1}`, "stateless-s"},
		{"non-string", `{"prompt_cache_key":{"n": 1},"type":{},"stream":[]}`, ""},
		{"blank", `{"prompt_cache_key":"  ","instructions":""}`, "stateless-s"},
		{"escaped", `{"prompt_cache_key":"a\u003cb","type":"response\u002ecreate","stream":true}`, ""},
		{"non-ascii", `{"type":"x"}`, "中<>&"},
		{"official", `{"client_metadata":{"x-codex-installation-id":"i","x-codex-turn-metadata":"{\"installation_id\":\"i\",\"session_id\":\"s\",\"thread_id\":\"t\",\"request_kind\":\"turn\"}"}}`, "s"},
		{"cleanup", `{"stream_id":"lane", "prompt_cache_retention":1,"disable_response_storage":false,"safety_identifier":"id","input":[]}`, "s"},
		{"cleanup-last", ` { "instructions":null, "type":false, "stream_id":"lane" } `, "s"},
		{"malformed", `{"type":"x", "input":[}`, "s"},
		{"array", `[1,2]`, "s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			want := prepareWebsocketBodyBeforeBatch(&jsonbody.Fields{}, body, tc.session)
			for _, fields := range []*jsonbody.Fields{nil, {}} {
				got := (&Executor{}).prepareWebsocketBodyWith(fields, body, tc.session)
				if !bytes.Equal(got, want) || string(body) != tc.body || sameWebsocketBodySlice(got, body) {
					t.Fatalf("snapshot=%t: got %q, want private %q; input %q", fields != nil, got, want, body)
				}
			}
		})
	}
}

func BenchmarkPrepareWebsocketBodyWith(b *testing.B) {
	input := `"input":[{"type":"message","content":"` + strings.Repeat("x", 1<<20) + `"}]`
	for _, tc := range []struct{ name, envelope string }{
		{"Missing", ""},
		{"Mixed", `,"stream":false,"prompt_cache_key":"old"`},
		{"Replace", `,"stream":false,"type":"old","instructions":"","prompt_cache_key":"old"`},
		{"Cleanup", `,"stream_id":"lane"`},
		{"Unchanged", `,"type":"response.create","stream":true,"instructions":"","prompt_cache_key":"session"`},
	} {
		body := []byte(`{` + input + tc.envelope + `}`)
		for _, impl := range []struct {
			name    string
			prepare func(*jsonbody.Fields, []byte, string) []byte
		}{
			{"Before", prepareWebsocketBodyBeforeBatch},
			{"After", (&Executor{}).prepareWebsocketBodyWith},
		} {
			b.Run(tc.name+"/"+impl.name, func(b *testing.B) {
				fields := &jsonbody.Fields{}
				fields.Get(body, "input")
				b.ReportAllocs()
				for b.Loop() {
					impl.prepare(fields, body, "session")
				}
			})
		}
	}
}
