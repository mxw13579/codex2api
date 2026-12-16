package proxy

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"reflect"
	"strings"
	"testing"
)

func TestGuardV2InputFromBody(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, body string
		want                 []guardV2Segment
	}{
		{"scalar", "/v1/responses", `{"model":"demo","stream":true,"instructions":"规则","input":"  日历\n"}`,
			[]guardV2Segment{{"instructions", "规则"}, {"current_user", "  日历\n"}}},
		{"blocks and history", "/v1/responses", `{"input":[
			{"role":"developer","content":"dev"}, {"role":"user","content":"old"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"reply"}]},
			{"role":"system","content":"sys"}, {"type":"input_text","text":"A"},
			{"role":"user","content":[{"type":"input_text","text":"B"}]}, {"type":"text","text":"C"}]}`,
			[]guardV2Segment{{"developer", "dev"}, {"system", "sys"}, {"current_user", "A"}, {"current_user", "B"}, {"current_user", "C"}}},
		{"compact scalar", "/v1/responses/compact", `{"model":"demo","instructions":"policy","input":"  now "}`,
			[]guardV2Segment{{"instructions", "policy"}, {"current_user", "  now "}}},
		{"compact history", "/v1/responses/compact", `{"input":[{"role":"developer","content":"dev"},{"type":"input_text","text":"old"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"reply"}]},{"role":"user","content":"now"},{"type":"input_text","text":"next"}]}`,
			[]guardV2Segment{{"developer", "dev"}, {"current_user", "now"}, {"current_user", "next"}}},
		{"chat consecutive users", "/v1/chat/completions", `{"max_completion_tokens":32,"messages":[{"role":"developer","content":[{"type":"text","text":"d"}]},{"role":"user","content":"a"},{"role":"user","content":" b "}]}`,
			[]guardV2Segment{{"developer", "d"}, {"current_user", "a"}, {"current_user", " b "}}},
		{"messages history", "/v1/messages", `{"system":"policy","messages":[{"role":"user","content":"old"},{"role":"assistant","content":[{"type":"text","text":"reply"}]},{"role":"user","content":[{"type":"text","text":"A"},{"type":"text","text":"B"}]}]}`,
			[]guardV2Segment{{"system", "policy"}, {"current_user", "A"}, {"current_user", "B"}}},
		{"bare", "/v1/responses", `{"input":[{"type":"input_text","text":"\ud83d\ude00"}]}`,
			[]guardV2Segment{{"current_user", "😀"}}},
		{"chat", "/v1/chat/completions", `{"messages":[{"role":"system","content":"s"},{"role":"user","content":"old"},{"role":"assistant","content":"reply"},{"role":"developer","content":"d"},{"role":"user","content":[{"type":"text","text":"now"}]}]}`,
			[]guardV2Segment{{"system", "s"}, {"developer", "d"}, {"current_user", "now"}}},
		{"messages", "/v1/messages", `{"max_tokens":120,"system":[{"type":"text","text":"s"}],"messages":[{"role":"user","content":"one"},{"role":"user","content":"two"}]}`,
			[]guardV2Segment{{"system", "s"}, {"current_user", "one"}, {"current_user", "two"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := guardV2InputFromBody("case:1", []byte(tc.body), tc.endpoint)
			if !ok || !reflect.DeepEqual(got, guardV2Input{RequestID: "case:1", Segments: tc.want}) {
				t.Fatalf("ok=%v got=%+v", ok, got)
			}
		})
	}
}

func TestGuardV2InputIncomplete(t *testing.T) {
	const responses = "/v1/responses"
	reject := func(id, endpoint, body string) {
		t.Helper()
		if got, scope := guardV2Project(id, []byte(body), endpoint); scope != guardV2IncompleteScope || !reflect.DeepEqual(got, guardV2Input{}) {
			t.Errorf("%s: expected incomplete scope, got %d", endpoint, scope)
		}
		got, ok := guardV2InputFromBody(id, []byte(body), endpoint)
		if ok || !reflect.DeepEqual(got, guardV2Input{}) {
			t.Errorf("expected incomplete with no partial result: %.100q", body)
		}
	}
	for _, body := range []string{
		`{`, `null`, `{"input":"hi"}{}`, `{"input":"\ud800"}`, "{\"input\":\"\xff\"}",
		`{"input":"hi","in\u0070ut":"x"}`, `{"input":"hi","messages":[]}`, `{"previous_response_id":"ref"}`,
		`{"input":"hi","conversation":"ref"}`, `{"input":[{"type":"compaction","encrypted_content":"fixture"},{"role":"user","content":"now"}]}`,
		`{"input":"hi","attachments":[]}`, `{"input":"hi","tools":[],"tools":[{}]}`, `{"input":"hi","prompt":{"id":"ref"}}`,
		`{"instructions":"s","input":[]}`, `{"input":" \n"}`, `{"input":[{"role":"user","role":"assistant","content":"old"},{"role":"user","content":"new"}]}`,
		`{"input":[{"role":"user","content":"a","content":"b"}]}`, `{"input":[{"type":"input_text","text":"a","text":"b"}]}`,
		`{"input":[{"role":"user","content":"ok"},{"type":"function_call_output","output":"x"}]}`,
		`{"input":[{"role":"user","content":"ok"},{"role":"assistant","content":"reply"}]}`,
		`{"input":[{"role":"user","content":"ok","text":"also"}]}`, `{"input":[{"role":"user","content":"ok"},{"text":"x"}]}`,
		`{"input":[{"role":"user","content":[{"type":"input_text","text":"ok"},{"type":"input_image","image_url":"fixture"}]}]}`,
		`{"input":[{"type":"input_file"},{"role":"assistant","content":"reply"},{"role":"user","content":"new"}]}`,
		`{"input":[{"type":"input_text","text":"ok","image":"x"}]}`,
	} {
		reject("id", responses, body)
		reject("id", "/v1/responses/compact", body)
	}
	for _, endpoint := range []string{responses, "/v1/responses/compact"} {
		for _, body := range []string{`{"input":"hi","previous_response_id":"ref"}`, `{"input":"hi","tools":[{}]}`} {
			guardV2ContextReview(t, endpoint, body, guardV2Segment{"current_user", "hi"})
		}
	}
	for _, endpoint := range []string{"/v1/chat/completions", "/v1/messages"} {
		guardV2ContextReview(t, endpoint, `{"messages":[{"role":"user","content":"now"}],"tools":[]}`, guardV2Segment{"current_user", "now"})
		for _, body := range []string{
			`{"messages":[{"role":"user","content":"now"}],"conversation":"ref"}`,
			`{"messages":[{"role":"user","content":"now"}],"messag\u0065s":[]}`,
			`{"messages":[{"role":"user","content":[{"type":"text","text":"now","te\u0078t":"other"}]}]}`,
			`{"messages":[{"role":"user","content":[{"type":"image","source":"fixture"}]},{"role":"assistant","content":"reply"},{"role":"user","content":"now"}]}`,
			`{"messages":[{"role":"assistant","content":"reply","tool_calls":[]},{"role":"user","content":"now"}]}`,
			`{"messages":[{"role":"user","content":"past"},{"role":"assistant","content":"reply"}]}`,
			`{"messages":[{"role":"user","content":[{"type":"input_text","text":"now"}]}]}`,
		} {
			reject("id", endpoint, body)
		}
	}
	reject("id", "/v1/chat/completions", `{"system":"s","messages":[{"role":"user","content":"now"}]}`)
	reject("id", "/v1/messages", `{"messages":[{"role":"developer","content":"d"},{"role":"user","content":"now"}]}`)
	for _, id := range []string{"", "bad id", "非", strings.Repeat("x", 129)} {
		reject(id, responses, `{"input":"x"}`)
	}
	reject("id", "/unsupported", `{"input":"x"}`)
	reject("id", "/v1/chat/completions", `{"messages":[{"role":"user","content":"x"},{"role":"tool","content":"y"}]}`)
	reject("id", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"document"}]}]}`)
}

func guardV2InputPNG(t *testing.T, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.NoCompression}
	if err := enc.Encode(&buf, image.NewNRGBA(image.Rect(0, 0, size, size))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func guardV2InputImageBlock(endpoint string, raw []byte) string {
	data := base64.StdEncoding.EncodeToString(raw)
	switch endpoint {
	case "/v1/messages":
		return `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + data + `"}}`
	case "/v1/chat/completions":
		return `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + data + `"}}`
	default:
		return `{"type":"input_image","image_url":"data:image/png;base64,` + data + `"}`
	}
}

func TestGuardV2InputImages(t *testing.T) {
	a, b := guardV2InputPNG(t, 1), guardV2InputPNG(t, 2)
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages"} {
		t.Run(endpoint, func(t *testing.T) {
			key, text := "messages", "text"
			if endpoint == "/v1/responses" {
				key, text = "input", "input_text"
			}
			body := func(items string) []byte { return []byte(`{"` + key + `":[` + items + `]}`) }
			msg := func(role, blocks string) string {
				return `{"role":"` + role + `","content":[` + blocks + `]}`
			}
			first, second := guardV2InputImageBlock(endpoint, a), guardV2InputImageBlock(endpoint, b)
			photo := msg("user", first)
			got, ok := guardV2InputFromBody("id", body(photo), endpoint)
			if !ok || !reflect.DeepEqual(got, guardV2Input{RequestID: "id", Images: [][]byte{a}}) {
				t.Fatal("pure image was not preserved")
			}
			const user = `{"role":"user","content":"now"}`
			const reply = `{"role":"assistant","content":"reply"}`
			mixed := msg("user", `{"type":"`+text+`","text":" A "},`+second+`,{"type":"`+text+`","text":"B"},`+first)
			got, ok = guardV2InputFromBody("id", body(user+","+reply+","+mixed), endpoint)
			want := guardV2Input{RequestID: "id", Segments: []guardV2Segment{{"current_user", " A "}, {"current_user", "B"}}, Images: [][]byte{b, a}}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Fatal("mixed content changed order, bytes or segmentation")
			}
			for _, items := range []string{photo + "," + user, user + "," + photo, photo + "," + photo} {
				want := guardV2Input{RequestID: "id", Images: [][]byte{a}}
				if strings.Contains(items, user) {
					want.Segments = []guardV2Segment{{"current_user", "now"}}
				} else {
					want.Images = append(want.Images, a)
				}
				if got, ok := guardV2InputFromBody("id", body(items), endpoint); !ok || !reflect.DeepEqual(got, want) {
					t.Error("consecutive user content lost or duplicated")
				}
			}
			for i, items := range []string{
				photo + "," + reply + "," + user, first, first + "," + user,
				msg("assistant", first) + "," + user, msg("system", first) + "," + user,
				msg("developer", first) + "," + user, msg("user", first+`,{"type":"input_file"}`),
				`{"role":"user","content":"data:image/png;base64,AA=="},` + reply + "," + photo,
			} {
				got, ok := guardV2InputFromBody("id", body(items), endpoint)
				if ok || !reflect.DeepEqual(got, guardV2Input{}) {
					t.Errorf("ambiguous or incomplete case %d returned input", i)
				}
			}
			if endpoint == "/v1/responses" {
				if _, ok := guardV2InputFromBody("id", body(photo), endpoint+"/compact"); ok {
					t.Fatal("compact accepted an image")
				}
			}
		})
	}
}

func TestGuardV2InputImageLimits(t *testing.T) {
	const endpoint = "/v1/responses"
	check := func(block string, count, segments int, valid bool) {
		t.Helper()
		body := `{"input":[{"role":"user","content":[` + strings.Repeat(`{"type":"input_text","text":"x"},`, segments) + strings.Repeat(block+",", count-1) + block + `]}]}`
		if len(body) > 8<<20 {
			t.Fatal("fixture exceeds request limit")
		}
		got, ok := guardV2InputFromBody("id", []byte(body), endpoint)
		if ok != valid || ok && (len(got.Images) != count || len(got.Segments) != segments) || !ok && !reflect.DeepEqual(got, guardV2Input{}) {
			t.Errorf("images=%d segments=%d valid=%v got ok=%v", count, segments, valid, ok)
		}
	}
	small := guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 1))
	check(small, 8, 256, true)
	check(small, 9, 1, false)
	check(small, 1, 257, false)
	large := guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 512))
	check(large, 3, 0, true)
	check(large, 4, 0, false)
}

func TestGuardV2InputHistoryBudget(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/responses/compact", "/v1/chat/completions", "/v1/messages"} {
		key := "messages"
		if strings.HasPrefix(endpoint, "/v1/responses") {
			key = "input"
		}
		const user = `{"role":"user","content":"x"}`
		prefix := `{"` + key + `":[` + strings.Repeat(user+",", 257) + `{"role":"assistant","content":"reply"},`
		for _, count := range []int{1, 256, 257} {
			body := prefix + strings.Repeat(user+",", count-1) + user + `]}`
			got, ok := guardV2InputFromBody("id", []byte(body), endpoint)
			if count <= 256 && (!ok || len(got.Segments) != count) || count > 256 && (ok || len(got.Segments) != 0) {
				t.Errorf("%s current=%d ok=%v segments=%d", endpoint, count, ok, len(got.Segments))
			}
		}
	}
}

func TestGuardV2InputLimits(t *testing.T) {
	check := func(body string, count int) {
		t.Helper()
		got, ok := guardV2InputFromBody("id", []byte(body), "/v1/responses")
		if ok != (count > 0) || len(got.Segments) != count {
			t.Errorf("ok=%v count=%d want %d", ok, len(got.Segments), count)
		}
	}
	text := strings.Repeat("日", (1<<20)/3)
	check(`{"instructions":"x","input":"`+text+`"}`, 2)
	check(`{"instructions":"xx","input":"`+text+`"}`, 0)
	const block = `{"type":"input_text","text":"x"}`
	check(`{"input":[`+strings.Repeat(block+",", 255)+block+`]}`, 256)
	check(`{"input":[`+strings.Repeat(block+",", 256)+block+`]}`, 0)
	check(strings.Repeat(" ", 8<<20)+`{"input":"x"}`, 0)
}
