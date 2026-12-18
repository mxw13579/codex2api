package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Wire shapes from Sub2API v0.2.30 and CLIProxyAPI v8.1.31 respectively.
const subServerVideo = `{"model":"gpt-6.3-astra","instructions":"Inspect the uploaded video.","tools":[{"type":"video_read","execution":"server"}],"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Verify frames."},{"type":"input_video_reference","execution":"server","file_id":"FILE"}]}]}`
const cpaServerVideo = `{"model":"gpt-6.3-astra","tools":[{"type":"video_read","execution":"server"}],"input":[{"role":"user","content":[{"type":"input_video_reference","execution":"server","file_id":"FILE"},{"type":"input_text","text":"What changes?"}]}]}`

func TestCodexServerVideoHTTP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mp4 := videoDecoderFixture(t, "color=blue:s=96x64:r=8:d=2", true)
	accounts := make(chan string, 16)
	var fail atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accounts <- r.Header.Get("ChatGPT-Account-ID")
		raw := readUpstreamRequestBody(r)
		doc := gjson.ParseBytes(raw)
		if bytes.Contains(raw, []byte(videoFilePrefix)) || bytes.Contains(raw, []byte("input_video_reference")) || bytes.Contains(raw, mp4) || doc.Get("tools.0.name").Str != videoReadFunction || doc.Get("tools.#").Int() != 1 {
			t.Error("unexpected upload or tool on inference wire")
		}
		pairs := doc.Get(`input.#(type=="function_call_output")#`).Array()
		if len(accounts) == 1 || len(pairs) > 0 && fail.Load() {
			http.Error(w, `{"error":{"code":"server_error","message":"fixture failed"}}`, 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		switch len(pairs) {
		case 0:
			if doc.Get("tool_choice.name").Str != videoReadFunction || !strings.Contains(doc.Get("input").Raw, "has_audio=true") {
				t.Error("initial read not forced or missing metadata")
			}
			io.WriteString(w, videoTestSSE(raw, `["frames","audio"]`))
		case 1:
			if pairs[0].Get("call_id").Str != "call_r" || doc.Get("tool_choice").Exists() || !bytes.Contains(raw, []byte("data:audio/wav;base64,UklGR")) || bytes.Count(raw, []byte("data:image/jpeg;base64,/9j/")) != 2 {
				t.Error("missing frames, audio, or associated call")
			}
			io.WriteString(w, `data: {"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","encrypted_content":"gAAAAfixture","summary":[]}}`+"\n\n")
			io.WriteString(w, `data: {"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","name":"codex2api_video_read","id":"fc_2","call_id":"call_2","arguments":"{\"start_seconds\":0,\"end_seconds\":1,\"fps\":null,\"modalities\":[\"audio\"]}","status":"completed"}}`+"\n\n")
			io.WriteString(w, `data: {"type":"response.completed","response":{"id":"resp_2","status":"completed","output":[],"usage":{"input_tokens":7,"output_tokens":4,"total_tokens":11,"input_tokens_details":{"cached_tokens":2}}}}`+"\n\n")
		case 2:
			if pairs[1].Get("call_id").Str != "call_2" || !bytes.Contains(raw, []byte("gAAAAfixture")) || bytes.Count(raw, []byte("data:audio/wav;base64,")) != 2 {
				t.Error("missing history on second read")
			}
			io.WriteString(w, videoTestSSE(raw, ""))
		default:
			t.Error("unexpected inference turn")
			w.WriteHeader(400)
		}
	}))
	defer upstream.Close()
	defer SetResinConfig(GetResinConfig())
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	db := newTestModelRegistryDB(t)
	for _, key := range []string{"fixture-one", "fixture-two"} {
		if _, err := db.InsertAPIKeyWithOptions(t.Context(), database.APIKeyInput{Key: key, Name: key}); err != nil {
			t.Fatal(err)
		}
	}
	store := newContinuationCodexStore()
	defer store.Stop()
	store.AddAccount(&auth.Account{DBID: 2, AccountID: "alternate", AccessToken: "fixture", PlanType: "plus", Status: auth.StatusReady})
	store.SetMaxRetries(2)
	store.SetRetryIntervalMS(0)
	h := NewHandler(store, db, &config.Config{CodexServerVideo: true}, nil)
	router := gin.New()
	router.Use(security.RequestSizeLimiter(int64(security.MaxRequestBodySize)), api.BodyCacheMiddleware(), api.JSONDepthGuardMiddleware())
	h.RegisterRoutes(router)
	request := func(req *http.Request, owner string, status int) gjson.Result {
		t.Helper()
		req.Header.Set("Authorization", "Bearer "+owner)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: status %d want %d %.220s", req.Method, req.URL.Path, w.Code, status, w.Body.String())
		}
		if len(h.videoSlots) != 0 || store.FindByID(1).ActiveRequests.Load() != 0 || store.FindByID(2).ActiveRequests.Load() != 0 {
			t.Fatal("leaked reader or account lease")
		}
		return gjson.ParseBytes(w.Body.Bytes())
	}
	// An MP4 free atom may contain arbitrary binary data, not JSON nesting.
	mp4 = append(mp4, []byte("\x00\x00\x40\x08free"+strings.Repeat("[", 16384))...)
	file := request(videoFileRequest(t, videoFilePart{"purpose", "", "user_data"}, videoFilePart{"file", "clip.mp4", string(mp4)}), "fixture-one", 200)
	id := file.Get("id").Str
	if !strings.HasPrefix(id, videoFilePrefix) {
		t.Fatal("missing file ID")
	}
	run := func(body, owner string, status int) gjson.Result {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(strings.ReplaceAll(body, "FILE", id)))
		r.Header.Set("Content-Type", "application/json")
		return request(r, owner, status)
	}
	run(subServerVideo, "fixture-two", 404)
	for field, v := range map[string]any{"stream": true, "tool_choice": "required", "previous_response_id": "resp_prev"} {
		body, _ := sjson.Set(subServerVideo, field, v)
		run(body, "fixture-one", 400)
	}
	if len(accounts) != 0 {
		t.Fatal("invalid local read reached upstream")
	}
	for _, body := range []string{subServerVideo, cpaServerVideo} {
		got := run(body, "fixture-one", 200)
		if got.Get("output.0.execution").Str != "server" || got.Get("output.0.type").Str != "video_read_call" || got.Get("output.0.modalities.1").Str != "audio" || got.Get("output.1.call_id").Str != "call_2" || got.Get("output.2.type").Str != "message" || got.Get("tools.0.type").Str != "video_read" || got.Get("usage.total_tokens").Int() != 21 || got.Get("usage.input_tokens_details.cached_tokens").Int() != 2 || strings.Contains(got.Raw, "codex2api_video") || strings.Contains(got.Raw, "base64,") {
			t.Fatalf("unexpected result %.700s", got.Raw)
		}
	}
	fail.Store(true)
	run(subServerVideo, "fixture-one", 500)
	if len(accounts) != 9 {
		t.Fatalf("unexpected retry or missing read: %d", len(accounts))
	}
	first := <-accounts
	for i, rounds := range []int{3, 3, 2} {
		owner := <-accounts
		if owner == "" || (i == 0 && first == owner) {
			t.Fatal("initial upstream failure did not switch accounts")
		}
		for range rounds - 1 {
			if owner != <-accounts {
				t.Fatal("video changed account after a read")
			}
		}
	}
	db.FlushUsageLogs()
	logs, err := db.ListUsageLogsByFilter(t.Context(), database.UsageLogFilter{Start: time.Now().Add(-time.Minute), End: time.Now().Add(time.Minute), IncludeCanceled: true})
	if err != nil {
		t.Fatal(err)
	}
	var successful, partial int
	for _, entry := range logs {
		switch {
		case entry.StatusCode == 200 && entry.TotalTokens == 21:
			successful++
		case entry.StatusCode == 500 && entry.TotalTokens == 5:
			partial++
		case entry.StatusCode == 500 && entry.TotalTokens == 0: // pre-read retry
		default:
			t.Fatalf("unexpected billing: status=%d total=%d", entry.StatusCode, entry.TotalTokens)
		}
	}
	if successful != 2 || partial != 1 {
		t.Fatalf("usage log counts: successes=%d partial=%d", successful, partial)
	}
	request(httptest.NewRequest("DELETE", "/v1/files/"+id, nil), "fixture-one", 200)
	run(cpaServerVideo, "fixture-one", 404)
}

func TestCodexServerVideoOptIn(t *testing.T) {
	store := newContinuationCodexStore()
	defer store.Stop()
	for _, enabled := range []bool{false, true} {
		router := gin.New()
		h := NewHandler(store, nil, &config.Config{CodexServerVideo: enabled, AllowAnonymousV1: true}, nil)
		h.RegisterRoutes(router)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, videoFileUpload(t))
		if !enabled && rec.Code != 404 || enabled && rec.Code != 401 {
			t.Fatalf("enabled=%t anonymous upload returned %d", enabled, rec.Code)
		}
	}
}

func TestCodexServerVideoRejectsInvalidCall(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prior int
		args  string
	}{
		{"too many reads", serverVideoReads, `{"start_seconds":0,"end_seconds":1,"fps":1,"modalities":["frames"]}`},
		{"excess audio", 0, `{"start_seconds":0,"end_seconds":121,"fps":null,"modalities":["audio"]}`},
		{"too many frames", 0, `{"start_seconds":0,"end_seconds":2,"fps":9,"modalities":["frames"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &serverVideo{decoder: &videoDecoder{hasAudio: true, duration: 300}, calls: make([]map[string]any, tc.prior)}
			event := fmt.Sprintf(`{"type":"response.completed","response":{"output":[{"type":"function_call","name":"codex2api_video_read","call_id":"call_1","arguments":%q}]}}`, tc.args)
			next, output, err := s.advance(t.Context(), nil, []byte(event))
			if err == nil || err.StatusCode() != 502 || next != nil || output != nil {
				t.Fatal("invalid call not rejected")
			}
		})
	}
}
