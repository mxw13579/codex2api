package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

func TestVideoRemoteUploadTargets(t *testing.T) {
	for _, target := range []string{"https://chatgpt.com/backend-api/upload/clip", "https://files.oaiusercontent.com/clip", "https://media.blob.core.windows.net/clip?sig=test"} {
		if !validVideoUploadURL(target) {
			t.Errorf("rejected permitted target %s", target)
		}
	}
	for _, target := range []string{"http://files.oaiusercontent.com/path", "https://chatgpt.com.example/path", "https://notchatgpt.com/path", "https://chatgpt.com:9000/path", "https://example@chatgpt.com/path", "https://a.blob.core.windows.net.example/path", "https://.oaiusercontent.com/path", "https://chatgpt.com/path#fragment", "https://127.0.0.1/path"} {
		if validVideoUploadURL(target) {
			t.Errorf("accepted invalid target %s", target)
		}
	}
}

func TestVideoRemoteUploadDoesNotRedirect(t *testing.T) {
	var puts, other atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/backend-api/files"):
			io.WriteString(w, `{"file_id":"file_test","upload_url":"https://chatgpt.com/upload?sig=private-fixture"}`)
		case strings.HasSuffix(r.URL.Path, "/upload"):
			puts.Add(1)
			if r.Header.Get("Authorization") != "" || r.Header.Get("ChatGPT-Account-ID") != "" {
				t.Error("unexpected credentials on signed request")
			}
			http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
		default:
			other.Add(1)
			w.WriteHeader(500)
		}
	}))
	defer upstream.Close()
	defer SetResinConfig(GetResinConfig())
	SetResinConfig(&ResinConfig{BaseURL: upstream.URL, PlatformName: "test"})
	s := &serverVideo{data: []byte(videoFileFixture)}
	v := &videoRemote{account: &auth.Account{DBID: 7, AccountID: "fixture", AccessToken: "fixture-token"}, workspace: "fixture", model: "gpt-6.3-astra"}
	resp, err := s.upload(t.Context(), v)
	if err == nil || resp != nil || s.remote != v || v.ref != "" || strings.Contains(err.Error(), "private-fixture") || puts.Load() != 1 || other.Load() != 0 {
		t.Fatal("redirected upload, unexpected retry or sensitive error")
	}
}

func TestVideoRemoteMCPFailures(t *testing.T) {
	for _, tc := range []struct {
		name, payload  string
		status, budget int
	}{
		{"permission", `denied private-fixture`, 403, videoFrameBudget},
		{"rpc error", `{"jsonrpc":"2.0","id":1,"error":{"message":"private-fixture"}}`, 200, videoFrameBudget},
		{"tool error", `{"id":1,"result":{"isError":true,"content":[{"type":"text","text":"private-fixture"}]}}`, 200, videoFrameBudget},
		{"wrong response", `{"id":2,"result":{"content":[{"type":"image","mimeType":"image/png","data":"YQ=="}]}}`, 200, videoFrameBudget},
		{"no frames", `{"id":1,"result":{"content":[{"type":"text","text":"private-fixture"}]}}`, 200, videoFrameBudget},
		{"bad base64", `{"id":1,"result":{"content":[{"type":"image","mimeType":"image/png","data":"!Q=="}]}}`, 200, videoFrameBudget},
		{"over budget", `{"id":1,"result":{"content":[{"type":"image","mimeType":"image/png","data":"YQ=="}]}}`, 200, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var closed atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "DELETE" {
					closed.Add(1)
					w.WriteHeader(204)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch gjson.GetBytes(readUpstreamRequestBody(r), "method").Str {
				case "initialize":
					w.Header().Set("Mcp-Session-Id", "fixture")
					io.WriteString(w, `{"id":0,"result":{"protocolVersion":"2025-06-18"}}`)
				case "notifications/initialized":
					w.WriteHeader(202)
				case "tools/call":
					w.WriteHeader(tc.status)
					io.WriteString(w, tc.payload)
				default:
					t.Error("unexpected method")
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			defer SetResinConfig(GetResinConfig())
			SetResinConfig(&ResinConfig{BaseURL: srv.URL, PlatformName: "test"})
			v := &videoRemote{account: &auth.Account{DBID: 9, AccessToken: "fixture-token"}, ref: "sediment://file_video"}
			got, err := v.view(t.Context(), 0, 1, 1, tc.budget)
			if err == nil || len(got) != 0 || strings.Contains(err.Error(), "private-fixture") || closed.Load() != 1 {
				t.Fatal("unexpected media fallback, raw error, or unclosed MCP session")
			}
		})
	}
}

func TestVideoRemoteVerifyEachRound(t *testing.T) {
	account := &auth.Account{DBID: 11, AccountID: "fixture", AccessToken: "fixture-token", CredentialGeneration: 2}
	h := make(http.Header)
	h.Set("Authorization", "Bearer fixture-token")
	h.Set("ChatGPT-Account-ID", "fixture")
	const frame = "data:image/png;base64,YQ=="
	const wire = `{"model":"gpt-6.3-astra","tools":[{"type":"function","name":"video_read"}],"input":[{"role":"user","content":[{"type":"input_image","image_url":%q}]}]}`
	s := &serverVideo{remote: &videoRemote{account: account, generation: 2, workspace: "fixture", model: "gpt-6.3-astra", ref: "sediment://file_video"}, frames: []string{frame}}
	check := func(body string, want bool) {
		t.Helper()
		_, err := s.beforeInference(t.Context(), account, "", h, []byte(body))
		if (err == nil) != want {
			t.Fatalf("unexpected verification result: %v", err)
		}
	}
	b := fmt.Sprintf(wire, frame)
	check(b, true)
	check(fmt.Sprintf(wire, "data:image/png;base64,Yg=="), false)
	check(strings.Replace(b, "video_read", "other", 1), false)
	account.CredentialGeneration++
	check(b, false)
}
