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
	mp4 := []byte(videoFileFixture + "\x00\x00\x40\x08free" + strings.Repeat("[", 16384))
	accounts := make(chan string, 32)
	var fail, failInitial, denyView atomic.Bool
	var uploads, reads, closed, creates atomic.Int32
	var owner atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := readUpstreamRequestBody(r)
		doc := gjson.ParseBytes(raw)
		workspace := r.Header.Get("ChatGPT-Account-ID")
		if r.Method == "PUT" {
			uploads.Add(1)
			if !strings.HasSuffix(r.URL.Path, "/upload.blob.core.windows.net/clip") || r.URL.Query().Get("sig") != "synthetic" || !bytes.Equal(mp4, raw) || workspace != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Ms-Blob-Type") != "BlockBlob" || r.Header.Get("X-Ms-Version") != "test" {
				t.Error("incorrect or credential-bearing blob request")
			}
			w.WriteHeader(201)
			return
		}
		if workspace == "" || r.Header.Get("Authorization") == "" {
			t.Error("missing OAuth identity")
		}
		if strings.HasSuffix(r.URL.Path, "/backend-api/files") {
			if doc.Get("file_size").Int() != int64(len(mp4)) || doc.Get("file_name").Str != "video.mp4" || doc.Get("use_case").Str != "codex" || doc.Get("codex_action_name").Str != "video_view" || doc.Get("codex_model").Str != "gpt-6.3-astra" || doc.Get("codex_connector_id").Str != "connector_openai_video_tool" {
				t.Error("invalid file reservation")
			}
			if creates.Add(1) == 1 {
				accounts <- workspace
				w.WriteHeader(429)
				return
			}
			owner.Store(workspace)
			io.WriteString(w, `{"file_id":"file_clip","upload_url":"https://upload.blob.core.windows.net/clip?sig=synthetic","upload_headers":{"Cookie":"blocked","Authorization":"blocked","X-Ms-Version":"test"}}`)
			return
		}
		if workspace != owner.Load() {
			t.Error("changed account after upload")
		}
		if strings.HasSuffix(r.URL.Path, "/files/file_clip/uploaded") {
			io.WriteString(w, `{"status":"success","download_url":"https://files.oaiusercontent.com/video.mp4"}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/ps/mcp") {
			w.Header().Set("Content-Type", "application/json")
			if doc.Get("method").Str == "initialize" {
				w.Header().Set("Mcp-Session-Id", "fixture-session")
				io.WriteString(w, `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18"}}`)
				return
			}
			if r.Header.Get("Mcp-Session-Id") != "fixture-session" || r.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
				t.Error("missing negotiated MCP headers")
			}
			if r.Method == "DELETE" {
				closed.Add(1)
				w.WriteHeader(204)
				return
			}
			if doc.Get("method").Str == "notifications/initialized" {
				w.WriteHeader(202)
				return
			}
			reads.Add(1)
			if denyView.Load() {
				http.Error(w, "private-fixture", http.StatusForbidden)
				return
			}
			a := doc.Get("params.arguments")
			if doc.Get("method").Str != "tools/call" || doc.Get("params.name").Str != "video_understanding.video_view" || a.Get("source_ref").Str != "sediment://file_clip" || a.Get("modalities").Raw != `["frames"]` || a.Get("resolution").Int() != 360 || a.Get("fps").Int() != 2 || a.Get("end").Int() != a.Get("start").Int()+1 {
				t.Error("wrong video_view call")
			}
			out := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"image","mimeType":"image/jpeg","data":"YQ=="},{"type":"image","mimeType":"image/png","data":"Yg=="}]}}`
			if a.Get("start").Int() == 0 {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "data: {\"method\":\"notifications/progress\"}\n\ndata: %s\n\n", out)
			} else {
				io.WriteString(w, out)
			}
			return
		}
		accounts <- workspace
		if bytes.Contains(raw, []byte(videoFilePrefix)) || bytes.Contains(raw, []byte("input_video_reference")) || bytes.Contains(raw, mp4) || doc.Get("tools.0.name").Str != "video_read" || doc.Get("tools.#").Int() != 1 || bytes.Contains(raw, []byte("sediment://")) || bytes.Contains(raw, []byte("input_audio")) {
			t.Error("unexpected upload or tool on inference wire")
		}
		pairs := doc.Get(`input.#(type=="function_call_output")#`).Array()
		if failInitial.Load() || len(pairs) > 0 && fail.Load() {
			http.Error(w, `{"error":{"code":"server_error","message":"fixture failed"}}`, 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		switch len(pairs) {
		case 0:
			if doc.Get("tool_choice.name").Str != "video_read" || doc.Get("tools.0.parameters.required").Raw != `["start","end","fps"]` {
				t.Error("initial read not forced or invalid schema")
			}
			io.WriteString(w, `data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[{"type":"function_call","name":"video_read","id":"fc_1","call_id":"call_r","arguments":"{\"start\":0,\"end\":1,\"fps\":2}","status":"completed"}],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}}}`+"\n\n")
		case 1:
			if pairs[0].Get("call_id").Str != "call_r" || doc.Get("tool_choice").Str != "auto" || !bytes.Contains(raw, []byte("data:image/jpeg;base64,YQ==")) || !bytes.Contains(raw, []byte("data:image/png;base64,Yg==")) {
				t.Error("missing remote frames or associated call")
			}
			io.WriteString(w, `data: {"type":"response.output_item.done","output_index":0,"item":{"type":"reasoning","encrypted_content":"gAAAAfixture","summary":[]}}`+"\n\n")
			io.WriteString(w, `data: {"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","name":"video_read","id":"fc_2","call_id":"call_2","arguments":"{\"start\":1,\"end\":2,\"fps\":2}","status":"completed"}}`+"\n\n")
			io.WriteString(w, `data: {"type":"response.completed","response":{"id":"resp_2","status":"completed","output":[],"usage":{"input_tokens":7,"output_tokens":4,"total_tokens":11,"input_tokens_details":{"cached_tokens":2}}}}`+"\n\n")
		case 2:
			if pairs[1].Get("call_id").Str != "call_2" || !bytes.Contains(raw, []byte("gAAAAfixture")) || bytes.Count(raw, []byte("data:image/jpeg;base64,")) != 2 {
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
	store.SetMaxRateLimitRetries(1)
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
		if got.Get("output.0.execution").Str != "server" || got.Get("output.0.type").Str != "video_read_call" || got.Get("output.0.modalities").Raw != `["frames"]` || got.Get("output.1.call_id").Str != "call_2" || got.Get("output.2.type").Str != "message" || got.Get("tools.0.type").Str != "video_read" || got.Get("usage.total_tokens").Int() != 21 || got.Get("usage.input_tokens_details.cached_tokens").Int() != 2 || strings.Contains(got.Raw, "codex2api_video") || strings.Contains(got.Raw, "base64,") {
			t.Fatalf("unexpected result %.700s", got.Raw)
		}
	}
	denyView.Store(true)
	denied := run(subServerVideo, "fixture-one", 502)
	if denied.Get("output").Exists() || !strings.Contains(denied.Get("error.message").Str, "403") || strings.Contains(denied.Raw, "private-fixture") {
		t.Fatal("tool denial must fail closed without exposing provider data")
	}
	denyView.Store(false)
	fail.Store(true)
	run(subServerVideo, "fixture-one", 500)
	failInitial.Store(true)
	run(cpaServerVideo, "fixture-one", 500)
	if creates.Load() != 6 || uploads.Load() != 5 || reads.Load() != 6 || closed.Load() != 6 {
		t.Fatalf("create/put/read/close = %d/%d/%d/%d", creates.Load(), uploads.Load(), reads.Load(), closed.Load())
	}
	if len(accounts) != 11 {
		t.Fatalf("unexpected retry or missing read: %d", len(accounts))
	}
	first := <-accounts
	for i, rounds := range []int{3, 3, 1, 2, 1} {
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
		case (entry.StatusCode == 500 || entry.StatusCode == 502) && entry.TotalTokens == 5:
			partial++
		case (entry.StatusCode == 429 || entry.StatusCode == 500) && entry.TotalTokens == 0:
		default:
			t.Fatalf("unexpected billing: status=%d total=%d", entry.StatusCode, entry.TotalTokens)
		}
	}
	if successful != 2 || partial != 2 {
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
		{"too many reads", serverVideoReads, `{"start":0,"end":1,"fps":1}`},
		{"audio not allowed", 0, `{"start":0,"end":1,"fps":1,"modalities":["audio"]}`},
		{"too many frames", 0, `{"start":0,"end":2,"fps":9}`},
		{"invalid fps", 0, `{"start":0,"end":1,"fps":"2"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &serverVideo{remote: &videoRemote{ref: "sediment://file_clip"}, calls: make([]map[string]any, tc.prior)}
			event := fmt.Sprintf(`{"type":"response.completed","response":{"output":[{"type":"function_call","name":"video_read","call_id":"call_1","arguments":%q}]}}`, tc.args)
			next, output, err := s.advance(t.Context(), nil, []byte(event))
			if err == nil || err.StatusCode() != 502 || next != nil || output != nil {
				t.Fatal("invalid call not rejected")
			}
		})
	}
}
