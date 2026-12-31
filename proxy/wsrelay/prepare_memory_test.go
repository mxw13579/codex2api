package wsrelay

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codex2api/proxy"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// 以下两份是旧实现的完整副本，只作逐字节比较和基准的参照，不要跟着生产代码改。

// prepareWebsocketBodySequential 是批量改写之前（e67befca 的父提交）的实现：每改一个字段复制一次整份帧体。
func prepareWebsocketBodySequential(fields *jsonbody.Fields, body []byte, sessionID string) []byte {
	if len(body) == 0 {
		return nil
	}
	wsBody := body
	if !fields.Get(wsBody, "instructions").Exists() && !proxy.PreserveCodexOfficialRequestFieldsWith(fields, wsBody) {
		wsBody, _ = jsonbody.SetWith(fields, wsBody, "instructions", "")
	}
	wsBody = jsonbody.DeletePathWith(fields, wsBody, "prompt_cache_retention")
	wsBody = jsonbody.DeletePathWith(fields, wsBody, "safety_identifier")
	wsBody = jsonbody.DeletePathWith(fields, wsBody, "disable_response_storage")
	wsBody = jsonbody.DeletePathWith(fields, wsBody, "stream_id")
	existingCacheKey := strings.TrimSpace(fields.Get(wsBody, "prompt_cache_key").String())
	if sessionID != "" && !proxy.IsStatelessWebsocketSessionID(sessionID) {
		wsBody = jsonbody.SetStringWith(fields, wsBody, "prompt_cache_key", sessionID)
	} else if existingCacheKey != "" {
		wsBody = jsonbody.SetStringWith(fields, wsBody, "prompt_cache_key", existingCacheKey)
	}
	wsBody = jsonbody.SetStringWith(fields, wsBody, "type", "response.create")
	wsBody = jsonbody.SetBoolWith(fields, wsBody, "stream", true)
	if sameWebsocketBodySlice(wsBody, body) {
		wsBody = bytes.Clone(body)
	}
	return wsBody
}

// prepareWebsocketBodyBatch 是 e67befca 的批量改写：只复制一次，但新帧体没有字段快照。
func prepareWebsocketBodyBatch(fields *jsonbody.Fields, body []byte, sessionID string) []byte {
	if len(body) == 0 {
		return nil
	}
	if fields == nil {
		fields = &jsonbody.Fields{}
	}
	addInstructions := !fields.Exists(body, "instructions") && !proxy.PreserveCodexOfficialRequestFieldsWith(fields, body)
	cleanup := []string{"prompt_cache_retention", "safety_identifier", "disable_response_storage", "stream_id"}
	batch := fields.ValidObject(body)
	wsBody := body
	if !batch || slices.ContainsFunc(cleanup, func(path string) bool { return fields.Exists(body, path) }) {
		if addInstructions {
			wsBody, _ = jsonbody.SetWith(fields, wsBody, "instructions", "")
			addInstructions = false
		}
		for _, path := range cleanup {
			wsBody = jsonbody.DeletePathWith(fields, wsBody, path)
		}
		batch = batch && fields.ValidObject(wsBody)
	}
	cacheKey := sessionID
	if sessionID == "" || proxy.IsStatelessWebsocketSessionID(sessionID) {
		cacheKey = strings.TrimSpace(fields.Get(wsBody, "prompt_cache_key").String())
	}
	if batch {
		wsBody = writeWebsocketEnvelopeBatch(fields, wsBody, addInstructions, cacheKey)
	} else {
		if cacheKey != "" {
			wsBody = jsonbody.SetStringWith(fields, wsBody, "prompt_cache_key", cacheKey)
		}
		wsBody = jsonbody.SetStringWith(fields, wsBody, "type", "response.create")
		wsBody = jsonbody.SetBoolWith(fields, wsBody, "stream", true)
	}
	if sameWebsocketBodySlice(wsBody, body) {
		wsBody = bytes.Clone(body)
	}
	return wsBody
}

func writeWebsocketEnvelopeBatch(fields *jsonbody.Fields, body []byte, addInstructions bool, cacheKey string) []byte {
	type replacement struct {
		start, end int
		raw        string
	}
	replacements := make([]replacement, 0, 3)
	tail := make([]byte, 0, 128)
	delta := 0
	set := func(old gjson.Result, member, raw string) {
		if !old.Exists() {
			tail = append(tail, member...)
			tail = append(tail, raw...)
		} else if old.Raw != raw {
			replacements = append(replacements, replacement{old.Index, old.Index + len(old.Raw), raw})
			delta += len(raw) - len(old.Raw)
		}
	}
	if addInstructions {
		tail = append(tail, `,"instructions":""`...)
	}
	if cacheKey != "" {
		set(fields.Get(body, "prompt_cache_key"), `,"prompt_cache_key":`, quoteStringBatch(cacheKey))
	}
	set(fields.Get(body, "type"), `,"type":`, `"response.create"`)
	set(fields.Get(body, "stream"), `,"stream":`, "true")

	if len(replacements) == 0 && len(tail) == 0 {
		return body
	}
	start, end := 0, len(body)
	if len(tail) != 0 {
		start, end = bytes.IndexByte(body, '{'), bytes.LastIndexByte(body, '}')
		if len(bytes.TrimSpace(body[start+1:end])) == 0 {
			tail = tail[1:]
		}
		tail = append(tail, '}')
	}
	slices.SortFunc(replacements, func(a, b replacement) int { return a.start - b.start })
	out := make([]byte, 0, end-start+delta+len(tail))
	for _, r := range replacements {
		out = append(out, body[start:r.start]...)
		out = append(out, r.raw...)
		start = r.end
	}
	out = append(out, body[start:end]...)
	return append(out, tail...)
}

func quoteStringBatch(value string) string {
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' || value[i] > 0x7f || value[i] == '"' || value[i] == '\\' {
			raw, _ := json.Marshal(value)
			return string(raw)
		}
	}
	return `"` + value + `"`
}

// checkPreparedWebsocketBody 要求出站帧与两份旧实现逐字节一致、与入参不共享内存，
// 且帧体的字段快照已随改写沿用、内容与重新扫描相同。
func checkPreparedWebsocketBody(t *testing.T, raw, session string) {
	t.Helper()
	body := []byte(raw)
	want := prepareWebsocketBodyBatch(&jsonbody.Fields{}, body, session)
	if sequential := prepareWebsocketBodySequential(&jsonbody.Fields{}, body, session); !bytes.Equal(sequential, want) {
		t.Fatalf("references disagree on %q: %q, %q", raw, sequential, want)
	}
	for _, fields := range []*jsonbody.Fields{nil, {}} {
		got := (&Executor{}).prepareWebsocketBodyWith(fields, body, session)
		if !bytes.Equal(got, want) || string(body) != raw || sameWebsocketBodySlice(got, body) {
			t.Fatalf("snapshot=%t: got %q, want private %q; input %q", fields != nil, got, want, body)
		}
		if fields == nil || !(&jsonbody.Fields{}).ValidObject(body) {
			continue
		}
		var fresh jsonbody.Fields
		for _, name := range []string{"input", "in", "tools", "instructions", "type", "stream", "stream_id", "prompt_cache_key", "client_metadata", "model"} {
			if a, b := fields.Get(got, name), fresh.Get(got, name); !reflect.DeepEqual(a, b) {
				t.Fatalf("%q in %q: carried %#v, scanned %#v", name, got, a, b)
			}
		}
	}
}

// websocketBodyScanned 报告 fields 读 body 时是否要重新扫描：已有快照的切片会忽略 Seed，
// 否则这个故意写错的结论会被采用。
func websocketBodyScanned(fields *jsonbody.Fields, body []byte) bool {
	fields.Seed(body, false)
	return !fields.Valid(body)
}

func TestPrepareWebsocketBodyKeepsSnapshot(t *testing.T) {
	history := `"input":[{"type":"message","content":"` + strings.Repeat("x", 4096) + `"}]`
	for name, raw := range map[string]string{
		"missing":   `{` + history + `}`,
		"replace":   `{"stream":false,"type":"old","prompt_cache_key":"old",` + history + `,"instructions":"i"}`,
		"cleanup":   `{"stream_id":"lane",` + history + `,"safety_identifier":"id"}`,
		"unchanged": `{` + history + `,"type":"response.create","stream":true,"instructions":"","prompt_cache_key":"session"}`,
		"no input":  `{"model":"m","type":"old"}`,
	} {
		t.Run(name, func(t *testing.T) {
			fields := &jsonbody.Fields{}
			body := []byte(raw)
			fields.Get(body, "model")
			got := (&Executor{}).prepareWebsocketBodyWith(fields, body, "session")
			if websocketBodyScanned(fields, body) {
				t.Error("preparing the frame dropped the request body's snapshot")
			}
			if websocketBodyScanned(fields, got) {
				t.Error("reading the prepared frame scans all of it again")
			}
			if fields.String(got, "prompt_cache_key") != "session" {
				t.Error("wrong prompt_cache_key")
			}
		})
	}
}

func TestPrepareWebsocketBodyMatchesOldImplementationsRandom(t *testing.T) {
	t.Setenv("CODEX_PRESERVE_OFFICIAL_REQUEST_FIELDS", "true")
	rng := rand.New(rand.NewSource(446))
	values := []string{`""`, `"x"`, `"a\u003cb"`, `" pad "`, `null`, `0`, `12`, `true`, `false`, `{"n": 1}`, `[ ]`, `"response.create"`, `"session"`}
	names := []string{"type", "stream", "instructions", "prompt_cache_key", "stream_id", "prompt_cache_retention",
		"safety_identifier", "disable_response_storage", "model", "tools", "input", "Input", `in\u0070ut`, `str\u0065am`, `t\u0079pe`}
	big := []string{`"` + strings.Repeat("s", 300) + `"`, `[{"type":"message","stream":false,"content":"` + strings.Repeat("x", 300) + `"} , 1]`}
	sessions := []string{"", "session", "stateless-s", " ", "<中>\"\\"}
	pad := func() string { return []string{"", "", "", " ", "\n\t"}[rng.Intn(5)] }
	for n := 0; n < 6000; n++ {
		var sb strings.Builder
		sb.WriteString(pad() + "{" + pad())
		for i, count := 0, rng.Intn(9); i < count; i++ {
			if i > 0 {
				sb.WriteString(pad() + "," + pad())
			}
			name, value := names[rng.Intn(len(names))], values[rng.Intn(len(values))]
			if name == "input" || name == "tools" || rng.Intn(12) == 0 {
				value = big[rng.Intn(len(big))]
			}
			if rng.Intn(20) == 0 {
				name, value = "client_metadata", `{"x-codex-installation-id":"i","x-codex-turn-metadata":"{\"installation_id\":\"i\",\"session_id\":\"s\",\"thread_id\":\"t\",\"request_kind\":\"turn\"}"}`
			}
			sb.WriteString(`"` + name + `"` + pad() + ":" + pad() + value)
		}
		sb.WriteString(pad() + "}" + pad())
		raw, session := sb.String(), sessions[rng.Intn(len(sessions))]
		checkPreparedWebsocketBody(t, raw, session)
		checkPreparedWebsocketBody(t, raw[:rng.Intn(len(raw))], session)
	}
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
			checkPreparedWebsocketBody(t, tc.body, tc.session)
		})
	}
}

func BenchmarkPrepareWebsocketBodyWith(b *testing.B) {
	input := `"input":[{"type":"message","content":"` + strings.Repeat("x", 2<<20) + `"}]`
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
			{"Sequential", prepareWebsocketBodySequential},
			{"Batch", prepareWebsocketBodyBatch},
			{"After", (&Executor{}).prepareWebsocketBodyWith},
		} {
			b.Run(tc.name+"/"+impl.name, func(b *testing.B) {
				fields := &jsonbody.Fields{}
				fields.Get(body, "input")
				b.ReportAllocs()
				for b.Loop() {
					// 紧接着的读取和缓存键改写也算在内：没有快照的帧体在这里要整份重扫。
					frame := impl.prepare(fields, body, "session")
					fields.String(frame, "prompt_cache_key")
					jsonbody.SetStringWith(fields, frame, "prompt_cache_key", "outbound")
				}
			})
		}
	}
}
