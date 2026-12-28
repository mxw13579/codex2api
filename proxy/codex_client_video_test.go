package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	videoClientRequest = `{"model":"gpt-6.3-astra","store":false,"include":["reasoning.encrypted_content"],"parallel_tool_calls":false,"tools":[{"type":"video_read","execution":"client"}],"input":[{"role":"user","content":[{"type":"input_text","text":"Describe the clip."},{"type":"input_video_reference","execution":"client","video_id":"clip"}]}]}`
	videoMetaResult    = `{"type":"video_metadata_call_output","execution":"client","call_id":"call_m","output":{"duration_seconds":12,"width":640,"height":480,"source_fps":30,"has_audio":true}}`
	videoFrameResult   = `{"type":"video_read_call_output","execution":"client","call_id":"call_r","status":"completed","output":{"frames":[{"timestamp_seconds":1,"image_url":"data:image/jpeg;base64,YQ=="},{"timestamp_seconds":1.5,"image_url":"data:image/png;base64,Yg=="}]}}`
	videoMetaCall      = `{"type":"video_metadata_call","id":"vmc_call_m","call_id":"call_m","execution":"client","video_id":"clip"}`
	videoAudio         = `{"start_seconds":1,"audio_url":"data:audio/wav;base64,Yw=="}`
	videoFrameCall     = `{"type":"video_read_call","id":"vrc_call_r","call_id":"call_r","execution":"client","video_id":"clip","status":"completed","modalities":["frames"],"start_seconds":1,"end_seconds":2,"frames":{"fps":2}}`
)

func appendVideoHistory(t *testing.T, body string, items ...string) string {
	t.Helper()
	for _, item := range items {
		var err error
		body, err = sjson.SetRaw(body, "input.-1", item)
		if err != nil {
			t.Fatal(err)
		}
	}
	return body
}

func videoTestSSE(body []byte, modes string) string {
	choice := gjson.GetBytes(body, "tool_choice.name").String()
	var out string
	var s strings.Builder
	switch choice {
	case videoMetadataFunction:
		out = `{"type":"function_call","name":"codex2api_video_metadata","id":"fc_m","call_id":"call_m","arguments":"{}","status":"completed"}`
	case videoReadFunction:
		fps := "2"
		if modes == `["audio"]` {
			fps = "null"
		}
		args := fmt.Sprintf(`{"start_seconds":1,"end_seconds":2,"fps":%s,"modalities":%s}`, fps, modes)
		out = fmt.Sprintf(`{"type":"function_call","name":"codex2api_video_read","id":"fc_r","call_id":"call_r","arguments":%q,"status":"completed"}`, args)
	default:
		out = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A moving ball."}]}`
	}
	if choice != "" {
		added, _ := sjson.Set(out, "arguments", "")
		added, _ = sjson.Set(added, "status", "in_progress")
		fmt.Fprintf(&s, "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":%s}\n\n", added)
		s.WriteString("data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{}\"}\n\ndata: {\"type\":\"response.function_call_arguments.done\",\"arguments\":\"{}\"}\n\n")
	}
	fmt.Fprintf(&s, "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":%s}\n\n", out)
	fmt.Fprintf(&s, `data: {"type":"response.completed","response":{"id":"resp_video_%s","status":"completed","tools":%s,"tool_choice":%q,"output":[%s],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}}}`+"\n\n", gjson.Get(out, "call_id"), gjson.GetBytes(body, "tools").Raw, choice, out)
	// Some Codex transports return a sparse terminal after output_item.done.
	if choice == videoMetadataFunction {
		return strings.Replace(s.String(), `"output":[`+out+`]`, `"output":[]`, 1)
	}
	return s.String()
}

func TestCodexClientVideoRoundTrip(t *testing.T) {
	for _, modes := range []string{`["frames"]`, `["audio"]`, `["frames","audio"]`} {
		t.Run(modes, func(t *testing.T) { runVideoRoundTrip(t, modes) })
	}
}

func runVideoRoundTrip(t *testing.T, modes string) {
	hasAudio := strings.Contains(modes, "audio")
	hasFrames := strings.Contains(modes, "frames")
	result := videoFrameResult
	if hasAudio {
		result, _ = sjson.SetRaw(result, "output.audio", videoAudio)
	}
	if !hasFrames {
		result, _ = sjson.Delete(result, "output.frames")
	}
	gin.SetMode(gin.TestMode)
	resetResponseCacheForTest()
	t.Cleanup(resetResponseCacheForTest)
	oldExec, oldResin, oldSettings := WebsocketExecuteFunc, GetResinConfig(), CurrentRuntimeSettings()
	t.Cleanup(func() { WebsocketExecuteFunc = oldExec; SetResinConfig(oldResin); ApplyRuntimeSettings(oldSettings) })
	settings := oldSettings
	settings.CodexForceWebsocket = false
	ApplyRuntimeSettings(settings)
	bodies := make(chan []byte, 10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		bodies <- body
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, videoTestSSE(body, modes))
	}))
	defer upstream.Close()
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyOverride, apiKey string, cfg *DeviceProfileConfig, headers http.Header, poolKey string) (*http.Response, error) {
		bodies <- body
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(videoTestSSE(body, modes)))}, nil
	}
	store := newContinuationCodexStore()
	defer store.Stop()
	router := gin.New()
	NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil).RegisterRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()
	for _, transport := range []string{"json", "sse", "ws"} {
		t.Run(transport, func(t *testing.T) {
			body := videoClientRequest
			var conn *websocket.Conn
			if transport == "ws" {
				var err error
				conn, _, err = websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", nil)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				body, _ = sjson.Set(body, "type", "response.create")
			} else if transport == "sse" {
				body, _ = sjson.Set(body, "stream", true)
			}
			for round, want := range []string{"video_metadata_call", "video_read_call", "message"} {
				var raw, resp string
				if conn != nil {
					if err := conn.WriteMessage(websocket.TextMessage, []byte(body)); err != nil {
						t.Fatal(err)
					}
					conn.SetReadDeadline(time.Now().Add(5 * time.Second))
					for {
						_, msg, err := conn.ReadMessage()
						if err != nil {
							t.Fatalf("%v: %s", err, raw)
						}
						raw += string(msg)
						typ := gjson.GetBytes(msg, "type").String()
						if typ == "response.completed" {
							resp = gjson.GetBytes(msg, "response").Raw
							break
						}
						if typ == "response.failed" || typ == "error" {
							t.Fatal(raw)
						}
					}
				} else {
					req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					raw = rec.Body.String()
					if rec.Code != 200 {
						t.Fatalf("status=%d %s", rec.Code, raw)
					}
					if transport == "json" {
						resp = raw
					} else {
						for _, line := range strings.Split(raw, "\n") {
							event := strings.TrimPrefix(line, "data: ")
							if gjson.Get(event, "type").String() == "response.completed" {
								resp = gjson.Get(event, "response").Raw
							}
						}
					}
				}
				if strings.Contains(raw, "codex2api_video_") || strings.Contains(raw, "function_call") || gjson.Get(resp, "tools.0.type").String() != "video_read" || gjson.Get(resp, "usage.total_tokens").Int() != 5 {
					t.Fatalf("bad downstream response: %s", raw)
				}
				item := gjson.Get(resp, "output.0")
				if item.Get("type").String() != want {
					t.Fatalf("want %s: %s", want, raw)
				}
				var sent []byte
				select {
				case sent = <-bodies:
				default:
					t.Fatal("no upstream request")
				}
				if strings.Contains(string(sent), "input_video_reference") || strings.Contains(string(sent), `"type":"video_`) || gjson.GetBytes(sent, "tools.#").Int() != 2 || gjson.GetBytes(sent, "tools.0.type").String() != "function" {
					t.Fatalf("unexpected upstream body %s", sent)
				}
				if round < 2 && (item.Get("video_id").String() != "clip" || item.Get("execution").String() != "client" || item.Get("id").String() == "") {
					t.Fatal(item.Raw)
				}
				switch round {
				case 0:
					body = appendVideoHistory(t, body, item.Raw, videoMetaResult)
				case 1:
					if item.Get("modalities").Raw != modes || item.Get("frames").Exists() != hasFrames || (hasFrames && item.Get("frames.fps").Int() != 2) || gjson.GetBytes(sent, "input.2.call_id").String() != "call_m" || !strings.Contains(gjson.GetBytes(sent, "input.2.output").String(), "source_fps") {
						t.Fatalf("bad metadata replay %s / %s", sent, raw)
					}
					if gjson.GetBytes(sent, "tools.1.parameters.properties.modalities.items.enum.1").String() != "audio" {
						t.Fatal("missing audio option after metadata")
					}
					body = appendVideoHistory(t, body, item.Raw, result)
				case 2:
					args := gjson.GetBytes(sent, "input.3.arguments").String()
					if gjson.GetBytes(sent, "input.4.call_id").String() != "call_r" || gjson.Get(args, "modalities").Raw != modes {
						t.Fatalf("bad call replay: %s", sent)
					}
					parts := gjson.GetBytes(sent, "input.5.content")
					if parts.Get(`#(type=="input_image")`).Exists() != hasFrames || parts.Get(`#(type=="input_audio")`).Exists() != hasAudio {
						t.Fatalf("wrong media types: %s", parts.Raw)
					}
					if hasFrames && (!strings.Contains(parts.Get("2.text").String(), "1.5") || !strings.HasSuffix(parts.Get("3.image_url").String(), "Yg==")) {
						t.Fatalf("bad frame replay: %s", parts.Raw)
					}
					if hasAudio {
						list := parts.Array()
						if !strings.Contains(list[len(list)-2].Get("text").String(), "1 seconds") || list[len(list)-1].Get("audio_url").String() != gjson.Get(videoAudio, "audio_url").String() {
							t.Fatalf("bad audio replay: %s", parts.Raw)
						}
					}
				}
			}
		})
	}
}

func TestCodexClientVideoRetryWithPersistentHistory(t *testing.T) {
	bodies := make(chan []byte, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		bodies <- body
		if len(bodies) == 1 {
			http.Error(w, `{"error":{"type":"server_error","message":"synthetic upstream failure"}}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, videoTestSSE(body, `["audio"]`))
	}))
	defer upstream.Close()
	defer SetResinConfig(GetResinConfig())
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	store := newContinuationCodexStore()
	defer store.Stop()
	store.AddAccount(&auth.Account{DBID: 2, AccountID: "codex-retry", AccessToken: "fixture", PlanType: "plus", Status: auth.StatusReady})
	store.SetMaxRetries(1)
	store.SetRetryIntervalMS(0)
	h := NewHandler(store, nil, nil, nil)
	const reasoning = `{"type":"reasoning","summary":[],"encrypted_content":"gAAAAfixture"}`
	const call = `{"type":"video_read_call","id":"vrc_call_r","call_id":"call_r","execution":"client","video_id":"clip","status":"completed","modalities":["audio"],"start_seconds":1,"end_seconds":2}`
	const output = `{"type":"video_read_call_output","execution":"client","call_id":"call_r","status":"completed","output":{"audio":{"start_seconds":1,"audio_url":"data:audio/mp4;base64,AQID"}}}`
	body := appendVideoHistory(t, videoClientRequest, videoMetaCall, videoMetaResult, reasoning, call, output)
	body, _ = sjson.SetRaw(body, "include", `[]`)
	body, _ = sjson.Set(body, "reasoning.effort", "persistent")
	rec := invokeResponsesHandler(t, h.Responses, []byte(body))
	if rec.Code != 200 || len(bodies) != 2 {
		t.Fatalf("attempts=%d: %d %s", len(bodies), rec.Code, rec.Body.String())
	}
	for range 2 {
		sent := <-bodies
		request := gjson.ParseBytes(sent)
		if request.Get("reasoning.effort").String() != "disabled" || !request.Get(`include.#(=="reasoning.encrypted_content")`).Exists() || request.Get("input.3.encrypted_content").String() != "gAAAAfixture" {
			t.Fatal("lost persistent mode or encrypted reasoning on replay")
		}
		if request.Get("input.4.call_id").String() != "call_r" || request.Get("input.5.call_id").String() != "call_r" || request.Get("input.6.content.1.audio_url").String() != "data:audio/mp4;base64,AQID" || request.Get("input.#").Int() != 7 {
			t.Fatal("lost or duplicated audio history on retry")
		}
	}
}

func TestCodexClientVideoNativeRelay(t *testing.T) {
	seen := make(chan []byte, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- readUpstreamRequestBody(r)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_native_video","status":"completed","output":[`+videoFrameCall+`]}`)
	}))
	defer server.Close()
	store := newContinuationRelayStore(server.URL)
	defer store.Stop()
	account := store.FindByID(1)
	account.Mu().Lock()
	account.Models = []string{"gpt-6.3-astra"}
	account.Mu().Unlock()
	handler := NewHandler(store, nil, nil, nil)
	read, _ := sjson.Set(videoFrameCall, "compression", 0.05)
	result, _ := sjson.Set(videoFrameResult, "output.audio.audio_url", "data:audio/wav;base64,Yw==")
	read, _ = sjson.Set(read, "modalities.-1", "audio")
	body := appendVideoHistory(t, videoClientRequest, videoMetaCall, videoMetaResult, read, result)
	serverBody := strings.NewReplacer("client", "server", "video_id", "file_id", "clip", "file-abc").Replace(videoClientRequest)
	for _, req := range []string{body, serverBody} {
		rec := invokeResponsesHandler(t, handler.Responses, []byte(req))
		if rec.Code != 200 || gjson.Get(rec.Body.String(), "output.0.id").String() != "vrc_call_r" {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		select {
		case sent := <-seen:
			for _, path := range []string{"tools.0.type", "tools.0.execution", "input.0.content.1.file_id", "input.0.content.1.video_id", "input.0.content.1.execution", "input.1.type", "input.2.type", "input.3.id", "input.3.call_id", "input.3.compression", "input.3.modalities.1", "input.4.output.frames.1.image_url", "input.4.output.audio.audio_url"} {
				if gjson.GetBytes(sent, path).Raw != gjson.Get(req, path).Raw {
					t.Errorf("changed %s: %s", path, sent)
				}
			}
		default:
			t.Fatal("no native request")
		}
	}
}

func TestCodexClientVideoInvalidHistory(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid video request reached upstream")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	defer SetResinConfig(GetResinConfig())
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	store := newContinuationCodexStore()
	defer store.Stop()
	h := NewHandler(store, nil, nil, nil)
	valid := appendVideoHistory(t, videoClientRequest, videoFrameCall, videoFrameResult)
	read := strings.Replace(videoFrameCall, `["frames"]`, `["frames","audio"]`, 1)
	result, _ := sjson.SetRaw(videoFrameResult, "output.audio", videoAudio)
	av := appendVideoHistory(t, videoClientRequest, videoMetaCall, videoMetaResult, read, result)
	for name, req := range map[string]string{
		"missing audio":     appendVideoHistory(t, videoClientRequest, videoMetaCall, videoMetaResult, read, videoFrameResult),
		"extra audio":       appendVideoHistory(t, videoClientRequest, videoFrameCall, result),
		"wrong start":       strings.Replace(av, videoAudio, strings.Replace(videoAudio, `:1,`, `:1.5,`, 1), 1),
		"silent source":     strings.Replace(av, `"has_audio":true`, `"has_audio":false`, 1),
		"duplicate mode":    strings.Replace(av, `["frames","audio"]`, `["audio","audio"]`, 1),
		"no such mode":      strings.Replace(av, `["frames","audio"]`, `["speech"]`, 1),
		"beyond duration":   strings.Replace(av, `"duration_seconds":12`, `"duration_seconds":1`, 1),
		"remote audio":      strings.Replace(av, `data:audio/wav;base64,`, `https://example.invalid/`, 1),
		"unsupported audio": strings.Replace(av, `audio/wav`, `audio/flac`, 1),
		"invalid base64":    strings.Replace(av, `Yw==`, `!w==`, 1),
		"invalid frame":     strings.Replace(av, `YQ==`, `!Q==`, 1),
		"server":            strings.ReplaceAll(videoClientRequest, "client", "server"),
		"stored":            strings.Replace(av, `"store":false`, `"store":true`, 1),
		"choice":            strings.Replace(av, `"tools":`, `"tool_choice":"required","tools":`, 1),
		"unfinished read":   strings.Replace(av, `"status":"completed"`, `"status":"in_progress"`, 1),
		"duplicate id":      appendVideoHistory(t, av, read, result),
		"missing reference": strings.Replace(videoClientRequest, "input_video_reference", "input_text", 1),
		"wrong video":       strings.Replace(valid, `"video_id":"clip"`, `"video_id":"other"`, 1),
		"mismatched id":     strings.Replace(valid, "call_r\",\"execution", "wrong\",\"execution", 1),
		"mixed unfinished":  appendVideoHistory(t, videoClientRequest, videoMetaCall, videoFrameCall, videoFrameResult),
		"no result":         appendVideoHistory(t, videoClientRequest, videoMetaCall),
		"orphan":            appendVideoHistory(t, videoClientRequest, videoFrameResult),
		"metadata":          appendVideoHistory(t, videoClientRequest, videoMetaCall, strings.Replace(videoMetaResult, "duration_seconds", "missing", 1)),
		"no audio metadata": strings.Replace(valid, `["frames"]`, `["frames","audio"]`, 1),
		"invalid fps":       strings.Replace(valid, `"fps":2`, `"fps":61`, 1),
		"empty frames":      strings.Replace(valid, gjson.Get(videoFrameResult, "output.frames").Raw, `[]`, 1),
		"out of range":      strings.Replace(valid, `"timestamp_seconds":1.5`, `"timestamp_seconds":2`, 1),
		"not inline":        strings.Replace(valid, "data:image/jpeg;base64,", "https://example.invalid/", 1),
		"mixed tools":       strings.Replace(valid, `"tools":[`, `"tools":[{"type":"web_search"},`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			rec := invokeResponsesHandler(t, h.Responses, []byte(req))
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Codex video_read") {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			if store.FindByID(1).ActiveRequests.Load() != 0 {
				t.Fatal("account not released")
			}
		})
	}
}

func TestCodexClientVideoParallelReads(t *testing.T) {
	seen := make(chan []byte, 3)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readUpstreamRequestBody(r)
		seen <- body
		w.Header().Set("Content-Type", "text/event-stream")
		if gjson.GetBytes(body, "tool_choice").Str != "required" {
			io.WriteString(w, videoTestSSE(body, `["frames"]`))
			return
		}
		calls := make([]string, 0, 2)
		for id, start := range []int{1, 8} {
			args := fmt.Sprintf(`{"start_seconds":%d,"end_seconds":%d,"fps":2,"modalities":["frames"]}`, start, start+1)
			call := fmt.Sprintf(`{"type":"function_call","name":"codex2api_video_read","call_id":"r%d","arguments":%q,"status":"completed"}`, id, args)
			calls = append(calls, call)
			fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"output_index\":%d,\"item\":%s}\n\n", id, call)
		}
		fmt.Fprintf(w, `data: {"type":"response.completed","response":{"id":"resp_batch","status":"completed","parallel_tool_calls":%s,"output":[%s]}}`+"\n\n", gjson.GetBytes(body, "parallel_tool_calls").Raw, strings.Join(calls, ","))
	}))
	defer upstream.Close()
	defer SetResinConfig(GetResinConfig())
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	store := newContinuationCodexStore()
	defer store.Stop()
	h := NewHandler(store, nil, nil, nil)
	send := func(body string) (gjson.Result, gjson.Result) {
		t.Helper()
		rec := invokeResponsesHandler(t, h.Responses, []byte(body))
		if rec.Code != 200 || len(seen) != 1 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		sent := gjson.ParseBytes(<-seen)
		if sent.Get("parallel_tool_calls").Raw != gjson.Get(body, "parallel_tool_calls").Raw {
			t.Fatal("parallel_tool_calls changed")
		}
		return gjson.Parse(rec.Body.String()), sent
	}
	body, _ := sjson.Set(videoClientRequest, "parallel_tool_calls", true)
	meta, _ := send(body)
	body = appendVideoHistory(t, body, meta.Get("output.0").Raw, videoMetaResult)
	resp, sent := send(body)
	calls := resp.Get("output").Array()
	if sent.Get("tools.#").Int() != 1 || sent.Get("tools.0.name").Str != videoReadFunction || !resp.Get("parallel_tool_calls").Bool() || len(calls) != 2 || calls[0].Get("type").Str != "video_read_call" || calls[1].Get("type").Str != "video_read_call" {
		t.Fatalf("bad parallel reads: %s / %s", sent.Raw, resp.Raw)
	}
	batch := appendVideoHistory(t, body, calls[0].Raw, calls[1].Raw)
	first, _ := sjson.Set(videoFrameResult, "call_id", "r0")
	second := strings.NewReplacer(`"r0"`, `"r1"`, `"timestamp_seconds":1`, `"timestamp_seconds":8`).Replace(first)
	for name, outputs := range map[string][]string{
		"missing":      {second},
		"duplicate":    {second, second, first},
		"wrong window": {strings.Replace(first, `"r0"`, `"r1"`, 1), first},
	} {
		bad := appendVideoHistory(t, batch, outputs...)
		if _, _, err := prepareCodexClientVideo(&auth.Account{}, []byte(bad), []byte(bad)); err == nil {
			t.Errorf("accepted %s output", name)
		}
	}
	// Results may arrive in reverse order. Only the first batch is required.
	body = appendVideoHistory(t, batch, second, first)
	_, sent = send(body)
	if sent.Get("tool_choice").Str == "required" || sent.Get("tools.#").Int() != 1 {
		t.Fatalf("unexpected follow-up tools: %s", sent.Raw)
	}
	if sent.Get("input.5.call_id").Str != "r1" || sent.Get("input.6.call_id").Str != "r0" || sent.Get("input.7.content.0.text").Str != "Video frame at 8 seconds:" || sent.Get("input.8.content.0.text").Str != "Video frame at 1 seconds:" {
		t.Fatalf("mispaired parallel results: %s", sent.Raw)
	}
	// Changing the next turn's flag must not invalidate parallel history.
	body, _ = sjson.Set(body, "parallel_tool_calls", false)
	send(body)
	body, _ = sjson.Delete(body, "parallel_tool_calls")
	send(body)
}

// An upstream that parallelizes by default can return metadata and a read in
// one turn. The history the client then sends back must stay replayable.
func TestCodexClientVideoMixedMetadataBatch(t *testing.T) {
	failedMeta := `{"type":"video_metadata_call_output","execution":"client","call_id":"call_m","output":"probe failed"}`
	metaCall2 := strings.ReplaceAll(videoMetaCall, "call_m", "call_m2")
	readCall2 := strings.ReplaceAll(videoFrameCall, "call_r", "call_r2")
	metaResult2 := strings.Replace(videoMetaResult, "call_m", "call_m2", 1)
	readResult2 := strings.Replace(videoFrameResult, "call_r", "call_r2", 1)
	for _, parallel := range []string{"omitted", "true"} {
		for name, history := range map[string][]string{
			"after a read":          {videoMetaCall, videoMetaResult, videoFrameCall, videoFrameResult},
			"after failed metadata": {videoMetaCall, failedMeta},
		} {
			t.Run(parallel+"/"+name, func(t *testing.T) {
				seen := make(chan []byte, 2)
				var turns int
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body := readUpstreamRequestBody(r)
					seen <- body
					w.Header().Set("Content-Type", "text/event-stream")
					if turns++; turns > 1 {
						io.WriteString(w, videoTestSSE(body, `["frames"]`))
						return
					}
					io.WriteString(w, `data: {"type":"response.completed","response":{"id":"resp_mixed","status":"completed","output":[`+
						`{"type":"function_call","name":"codex2api_video_metadata","call_id":"call_m2","arguments":"{}","status":"completed"},`+
						`{"type":"function_call","name":"codex2api_video_read","call_id":"call_r2","arguments":"{\"start_seconds\":1,\"end_seconds\":2,\"fps\":2,\"modalities\":[\"frames\"]}","status":"completed"}]}}`+"\n\n")
				}))
				defer upstream.Close()
				defer SetResinConfig(GetResinConfig())
				SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
				store := newContinuationCodexStore()
				defer store.Stop()
				h := NewHandler(store, nil, nil, nil)
				body, _ := sjson.Delete(videoClientRequest, "parallel_tool_calls")
				if parallel == "true" {
					body, _ = sjson.Set(body, "parallel_tool_calls", true)
				}
				body = appendVideoHistory(t, body, history...)
				rec := invokeResponsesHandler(t, h.Responses, []byte(body))
				calls := gjson.Get(rec.Body.String(), "output").Array()
				if rec.Code != 200 || len(calls) != 2 || calls[0].Get("type").Str != "video_metadata_call" || calls[1].Get("type").Str != "video_read_call" {
					t.Fatalf("mixed turn: %d %s", rec.Code, rec.Body.String())
				}
				<-seen
				// Results arrive in reverse order; frames follow the whole batch.
				body = appendVideoHistory(t, body, calls[0].Raw, calls[1].Raw, readResult2, metaResult2)
				rec = invokeResponsesHandler(t, h.Responses, []byte(body))
				if rec.Code != 200 {
					t.Fatalf("mixed history rejected: %d %s", rec.Code, rec.Body.String())
				}
				input := gjson.GetBytes(<-seen, "input").Array()
				tail := input[len(input)-3:]
				if tail[0].Get("call_id").Str != "call_r2" || tail[1].Get("call_id").Str != "call_m2" || tail[2].Get("role").Str != "user" || tail[2].Get("content.1.type").Str != "input_image" {
					t.Fatalf("mispaired mixed batch: %v", tail)
				}
			})
		}
	}
	replay := func(items ...string) string {
		t.Helper()
		body := []byte(appendVideoHistory(t, videoClientRequest, items...))
		sent, _, err := prepareCodexClientVideo(&auth.Account{}, body, body)
		if err != nil {
			t.Fatal(err)
		}
		return gjson.GetBytes(sent, "tool_choice.name").Str
	}
	if got := replay(videoMetaCall, readCall2, videoMetaResult, readResult2); got != "" {
		t.Fatalf("a batch that already read frames forced %q", got)
	}
	if got := replay(videoMetaCall, metaCall2, videoMetaResult, metaResult2); got != videoReadFunction {
		t.Fatalf("metadata-only batch forced %q, want a read", got)
	}
}

func TestCodexClientVideoDenseRead(t *testing.T) {
	v := &codexClientVideo{id: "clip", duration: 100}
	event := []byte(`{"type":"response.completed","response":{"output":[{"type":"function_call","call_id":"call_r","name":"codex2api_video_read","arguments":"{\"start_seconds\":0,\"end_seconds\":100,\"fps\":2,\"modalities\":[\"frames\"]}"}]}}`)
	call := gjson.GetBytes(v.project("", event), "response.output.0")
	if call.Get("type").Str != "video_read_call" || call.Get("frames.fps").Float() != 2 {
		t.Fatalf("missing dense read: %s", call.Raw)
	}
	frames := make([]string, 200)
	for i := range frames {
		frames[i] = fmt.Sprintf(`{"timestamp_seconds":%g,"image_url":"data:image/jpeg;base64,YQ=="}`, float64(i)/2)
	}
	result, _ := sjson.SetRaw(videoFrameResult, "output.frames", "["+strings.Join(frames, ",")+"]")
	meta, _ := sjson.Set(videoMetaResult, "output.duration_seconds", 100)
	body := []byte(appendVideoHistory(t, videoClientRequest, videoMetaCall, meta, call.Raw, result))
	sent, _, err := prepareCodexClientVideo(&auth.Account{}, body, body)
	if err != nil {
		t.Fatal(err)
	}
	if got := gjson.GetBytes(sent, `input.5.content.#(type=="input_image")#`).Array(); len(got) != len(frames) {
		t.Fatalf("forwarded %d of %d frames", len(got), len(frames))
	}
}

func TestCodexClientVideoOutputGuardrails(t *testing.T) {
	v := &codexClientVideo{id: "clip"}
	bad := []byte(`{"type":"response.completed","response":{"output":[{"type":"function_call","call_id":"call_1","name":"codex2api_video_read","arguments":"{\"start_seconds\":0,\"end_seconds\":100,\"fps\":61,\"modalities\":[\"frames\"]}"}]}}`)
	if got := v.project("", bad); gjson.GetBytes(got, "type").String() != "response.failed" || gjson.GetBytes(got, "response.output.#").Int() != 0 {
		t.Fatal(string(got))
	}
	const normal = `{"model":"gpt-6.3-astra","tools":[{"type":"function","name":"video_read","parameters":{"type":"object"}}],"input":"hello"}`
	prepared, _ := PrepareResponsesBody([]byte(normal))
	if b, bridge, err := prepareCodexClientVideo(&auth.Account{}, []byte(normal), prepared); bridge != nil || err != nil || string(b) != string(prepared) {
		t.Fatal("changed a user-defined function")
	}
}
