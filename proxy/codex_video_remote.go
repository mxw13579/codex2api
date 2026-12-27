package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/version"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

const (
	videoBackend     = "https://chatgpt.com/backend-api"
	videoMCP         = videoBackend + "/ps/mcp"
	videoFrameBudget = 16 << 20
)

var videoRemoteFileID = regexp.MustCompile(`^file_[A-Za-z0-9_-]{1,960}$`)

// A remote reference is created for this request only. Never accept an upstream
// file reference, upload URL, or MCP session from a downstream caller.
type videoRemote struct {
	account                         *auth.Account
	generation                      int64
	workspace, proxyURL, model, ref string
}

func (v *videoRemote) current() bool {
	return v.account.GetCredentialGeneration() == v.generation && v.account.EffectiveAccountID() == v.workspace
}

// Resolve the same account-bound egress as inference. Blob PUTs use only the
// signed URL and upload-specific headers, even when the host is chatgpt.com.
func (v *videoRemote) send(ctx context.Context, method, target string, headers http.Header, data []byte) (*http.Response, error) {
	if !v.current() {
		return nil, fmt.Errorf("video account changed")
	}
	authRequest := method != http.MethodPut
	route := ResolveCodexRequestEgress(ctx, v.account, target, v.proxyURL, false)
	req, err := http.NewRequestWithContext(ctx, method, route.URL, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid video endpoint")
	}
	req.Header = headers.Clone()
	if authRequest {
		token := v.account.GetAccessToken()
		if token == "" || !v.current() {
			return nil, fmt.Errorf("missing video authorization")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if v.workspace != "" {
			req.Header.Set("ChatGPT-Account-ID", v.workspace)
		}
		req.Header.Set("Content-Type", "application/json")
	}
	route.ApplyHeaders(req.Header)
	client := *route.Client()
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("video transport failed")
	}
	return resp, nil
}

func validVideoUploadURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Port() != "" && u.Port() != "443") || strings.Contains(raw, "#") || u.Path == "" || u.Path == "/" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "chatgpt.com" {
		return true
	}
	if !strings.HasSuffix(host, ".blob.core.windows.net") && !strings.HasSuffix(host, ".oaiusercontent.com") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Called after the final body, identity and model quota have been checked.
// Only a rejected reservation (before PUT) can go through normal 401/429 handling.
func (s *serverVideo) upload(ctx context.Context, v *videoRemote) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	create, _ := json.Marshal(map[string]any{
		"file_name": "video.mp4", "file_size": len(s.data), "use_case": "codex",
		"codex_connector_id": "connector_openai_video_tool", "codex_action_name": "video_view", "codex_model": v.model,
	})
	resp, err := v.send(ctx, http.MethodPost, videoBackend+"/files", http.Header{}, create)
	if err != nil {
		return nil, ErrUpstream(502, "Video file reservation failed", nil)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 429 {
		// Do not forward provider bodies or signed URLs to logs or the caller.
		return &http.Response{
			StatusCode: resp.StatusCode, Header: http.Header{"Retry-After": resp.Header.Values("Retry-After")},
			Body: io.NopCloser(strings.NewReader(`{"error":{"message":"Video file reservation rejected"}}`)),
		}, nil
	}
	if resp.StatusCode/100 != 2 {
		return nil, ErrUpstream(502, fmt.Sprintf("Video file reservation rejected (HTTP %d)", resp.StatusCode), nil)
	}
	var slot struct {
		ID       string            `json:"file_id"`
		URL      string            `json:"upload_url"`
		Headers  map[string]string `json:"upload_headers"`
		Reserved bool              `json:"pdf_c2pa_reservation"`
	}
	b, err := readAllLimited(resp.Body, 1<<20)
	if err != nil || json.Unmarshal(b, &slot) != nil || !videoRemoteFileID.MatchString(slot.ID) || !validVideoUploadURL(slot.URL) {
		return nil, ErrUpstream(502, "Invalid video upload reservation", nil)
	}
	headers := make(http.Header)
	headers.Set("X-Ms-Blob-Type", "BlockBlob")
	headers.Set("X-Ms-Client-Request-Id", uuid.NewString())
	for k, value := range slot.Headers {
		name := strings.ToLower(k)
		if name == "content-type" || name == "content-md5" || strings.HasPrefix(name, "x-ms-") {
			headers.Set(k, value)
		}
	}
	// Even a failed PUT may have sent bytes. Never replay it on another account.
	s.remote = v
	put, err := v.send(ctx, http.MethodPut, slot.URL, headers, s.data)
	if err != nil {
		return nil, ErrUpstream(502, "Video upload transport failed", nil)
	}
	put.Body.Close()
	if put.StatusCode/100 != 2 {
		return nil, ErrUpstream(502, fmt.Sprintf("Video upload rejected (HTTP %d)", put.StatusCode), nil)
	}
	payload := []byte(`{}`)
	if slot.Reserved {
		payload, _ = json.Marshal(map[string]json.RawMessage{"pdf_c2pa_create_request": create})
	}
	for {
		done, err := v.send(ctx, http.MethodPost, videoBackend+"/files/"+slot.ID+"/uploaded", http.Header{}, payload)
		if err != nil {
			return nil, ErrUpstream(502, "Video upload confirmation failed", nil)
		}
		reply, err := readAllLimited(done.Body, 1<<20)
		done.Body.Close()
		var ack struct {
			Status      string `json:"status"`
			DownloadURL string `json:"download_url"`
		}
		if err != nil || done.StatusCode/100 != 2 || json.Unmarshal(reply, &ack) != nil {
			return nil, ErrUpstream(502, "Invalid video upload confirmation", nil)
		}
		if ack.Status == "success" && ack.DownloadURL != "" {
			v.ref = "sediment://" + slot.ID
			return nil, nil
		}
		if ack.Status != "retry" {
			return nil, ErrUpstream(502, "Video upload was not confirmed", nil)
		}
		select {
		case <-ctx.Done():
			return nil, ErrUpstream(504, "Video upload confirmation timed out", nil)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Each read owns a fresh Streamable HTTP session. Only the video_view action
// is exposed; the model cannot supply an MCP method, origin or resource URI.
type videoMCPClient struct {
	remote            *videoRemote
	session, protocol string
}

func (m *videoMCPClient) headers() http.Header {
	h := http.Header{}
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("X-OpenAI-Product-Sku", "codex")
	h.Set("Originator", Originator)
	if m.session != "" {
		h.Set("Mcp-Session-Id", m.session)
	}
	if m.protocol != "" {
		h.Set("MCP-Protocol-Version", m.protocol)
	}
	return h
}

func (m *videoMCPClient) close(ctx context.Context) {
	if m.session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if resp, err := m.remote.send(ctx, http.MethodDelete, videoMCP, m.headers(), nil); err == nil {
		resp.Body.Close()
	}
}

func (m *videoMCPClient) rpc(ctx context.Context, method string, id int, params any) (gjson.Result, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if id >= 0 {
		msg["id"] = id
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return gjson.Result{}, fmt.Errorf("invalid video request")
	}
	resp, err := m.remote.send(ctx, http.MethodPost, videoMCP, m.headers(), b)
	if err != nil {
		return gjson.Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return gjson.Result{}, fmt.Errorf("video tool returned HTTP %d", resp.StatusCode)
	}
	if id == 0 {
		m.session = resp.Header.Get("Mcp-Session-Id")
	}
	if id < 0 {
		return gjson.Result{}, nil
	}
	var match gjson.Result
	accept := func(raw []byte) bool {
		if !json.Valid(raw) {
			return false
		}
		obj := gjson.ParseBytes(raw)
		if obj.Get("method").Exists() || obj.Get("id").Raw != fmt.Sprint(id) {
			return false
		}
		match = obj
		return true
	}
	const limit = videoFrameBudget + (1 << 20)
	typ, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "application/json":
		raw, e := readAllLimited(resp.Body, limit)
		if e == nil {
			accept(raw)
		}
	case "text/event-stream":
		err = ReadSSEStreamWithEvent(io.LimitReader(resp.Body, limit), func(event string, raw []byte) bool { return (event != "" && event != "message") || !accept(raw) })
	}
	result := match.Get("result")
	if err != nil || match.Get("error").Exists() || !result.IsObject() || result.Get("isError").Bool() {
		return gjson.Result{}, fmt.Errorf("video tool failed or returned an invalid response")
	}
	return result, nil
}

func (v *videoRemote) view(ctx context.Context, start, end, fps float64, remaining int) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	m := videoMCPClient{remote: v}
	defer m.close(ctx)
	init, err := m.rpc(ctx, "initialize", 0, map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "codex2api", "version": version.Current()},
	})
	if err != nil {
		return nil, err
	}
	m.protocol = init.Get("protocolVersion").Str
	if m.protocol == "" {
		return nil, fmt.Errorf("missing MCP protocol version")
	}
	if _, err = m.rpc(ctx, "notifications/initialized", -1, nil); err != nil {
		return nil, err
	}
	result, err := m.rpc(ctx, "tools/call", 1, map[string]any{
		"name":      "video_understanding.video_view",
		"arguments": map[string]any{"source_ref": v.ref, "start": start, "end": end, "fps": fps, "resolution": 360, "modalities": []string{"frames"}},
		"_meta": map[string]any{"_codex_apps": map[string]any{
			"resource_uri":        "/connector_openai_video_tool/implicit_link::connector_openai_video_tool/video_view",
			"contains_mcp_source": true, "call_id": "call_" + uuid.NewString(),
		}},
	})
	if err != nil {
		return nil, err
	}
	var frames []string
	for _, block := range result.Get("content").Array() {
		if block.Get("type").Str != "image" {
			continue
		}
		mime, data := block.Get("mimeType").Str, block.Get("data").Str
		prefix := "data:" + mime + ";base64,"
		remaining -= len(prefix) + len(data)
		if len(frames) >= serverVideoFrameLimit || remaining < 0 || (mime != "image/jpeg" && mime != "image/png" && mime != "image/webp") || !validInlineMediaBase64(data) {
			return nil, fmt.Errorf("invalid video frames or frame budget exceeded")
		}
		frames = append(frames, prefix+data)
	}
	if len(frames) == 0 {
		return nil, fmt.Errorf("video tool returned no frames")
	}
	return frames, nil
}
