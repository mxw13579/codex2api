package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/codex2api/auth"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	serverVideoReads      = 4
	serverVideoFrameLimit = 12
)

type serverVideoKey struct{}

// The upload and all frame reads are bound to a single selected account.
// Native Responses file IDs remain opaque and never enter this bridge.
type serverVideo struct {
	data      []byte
	remote    *videoRemote
	frames    []string
	remaining int
	calls     []map[string]any
	usage     json.RawMessage
}

// Validate the final payload, not only the inbound request: payload rules and
// account headers are applied before the first upload and on every replay.
func (s *serverVideo) beforeInference(ctx context.Context, account *auth.Account, proxyURL string, headers http.Header, body []byte) (*http.Response, error) {
	model := gjson.GetBytes(body, "model").Str
	generation := account.GetCredentialGeneration()
	workspace, token := account.EffectiveAccountID(), account.GetAccessToken()
	if account.IsRelayStyle() || account.IsCodexAgentIdentity() || token == "" || headers.Get("Authorization") != "Bearer "+token || headers.Get("ChatGPT-Account-ID") != workspace {
		return nil, ErrBadRequest("Video reads require the selected Codex OAuth account.")
	}
	tools := gjson.GetBytes(body, "tools").Array()
	if model == "" || len(tools) != 1 || tools[0].Get("type").Str != "function" || tools[0].Get("name").Str != "video_read" {
		return nil, ErrBadRequest("Video tool changed before inference.")
	}
	if s.remote == nil {
		if gjson.GetBytes(body, "tool_choice.name").Str != "video_read" {
			return nil, ErrBadRequest("First inference requires video_read.")
		}
		v := &videoRemote{account: account, generation: generation, workspace: workspace, proxyURL: proxyURL, model: model}
		return s.upload(ctx, v)
	}
	v := s.remote
	if !v.current() || account != v.account || proxyURL != v.proxyURL || model != v.model || v.ref == "" {
		return nil, ErrBadRequest("Video inference account or route changed.")
	}
	seen := 0
	for _, item := range gjson.GetBytes(body, "input").Array() {
		for _, p := range item.Get("content").Array() {
			if p.Get("type").Str != "input_image" {
				continue
			}
			if seen >= len(s.frames) || p.Get("image_url").Str != s.frames[seen] {
				return nil, ErrBadRequest("Video frames changed before inference.")
			}
			seen++
		}
	}
	if seen != len(s.frames) {
		return nil, ErrBadRequest("Video frames missing before inference.")
	}
	return nil, nil
}

func videoHTTPFailure(ctx context.Context, resp *http.Response) []byte {
	b, err := readUpstreamErrorBody(ctx, resp.Body)
	code, message := "upstream_error", http.StatusText(resp.StatusCode)
	if err == nil {
		if c := gjson.GetBytes(b, "error.code").Str; c != "" {
			code = c
		}
		if m := gjson.GetBytes(b, "error.message").Str; m != "" {
			message = m
		}
	}
	event, _ := json.Marshal(gin.H{"type": "response.failed", "response": gin.H{"status": "failed", "status_code": resp.StatusCode, "error": gin.H{"code": code, "message": message}}})
	return event
}

func localVideoID(raw []byte) string {
	var id string
	gjson.GetBytes(raw, "input").ForEach(func(_, item gjson.Result) bool {
		item.Get("content").ForEach(func(_, part gjson.Result) bool {
			if part.Get("type").Str == "input_video_reference" && strings.HasPrefix(part.Get("file_id").Str, videoFilePrefix) {
				id = part.Get("file_id").Str
			}
			return id == ""
		})
		return id == ""
	})
	return id
}

func (h *Handler) openServerVideo(c *gin.Context, raw []byte, id string) (*serverVideo, *Error) {
	req := gjson.ParseBytes(raw)
	bad := ErrBadRequest("Local video_read requires one server tool, one uploaded MP4 and user text in a non-streaming Responses request without previous_response_id or tool_choice.")
	if req.Get("stream").Bool() || req.Get("previous_response_id").String() != "" || req.Get("tool_choice").Exists() ||
		req.Get("tools.#").Int() != 1 || req.Get("tools.0.execution").Str != "server" ||
		req.Get("input.#").Int() != 1 || req.Get("input.0.role").Str != "user" {
		return nil, bad
	}
	refs, text := 0, false
	for _, p := range req.Get("input.0.content").Array() {
		switch p.Get("type").Str {
		case "input_video_reference":
			if p.Get("execution").Str != "server" || p.Get("video_id").Exists() || p.Get("file_id").Str != id {
				return nil, bad
			}
			refs++
		case "input_text":
			text = text || strings.TrimSpace(p.Get("text").Str) != ""
		default:
			return nil, bad
		}
	}
	if refs != 1 || !text {
		return nil, bad
	}
	owner := requestAPIKeyID(c)
	if owner <= 0 {
		return nil, ErrInvalidAPIKey()
	}
	if h.videoSlots == nil {
		return nil, ErrBadRequest("Server video reads are disabled.")
	}
	select {
	case h.videoSlots <- struct{}{}:
	default:
		return nil, ErrRateLimited("Video readers are busy.")
	}
	data := h.videoFiles.get(owner, id)
	if data == nil {
		<-h.videoSlots
		err := ErrBadRequest("Video file not found or expired.")
		err.HTTPStatus = http.StatusNotFound
		return nil, err
	}
	return &serverVideo{data: data, remaining: videoFrameBudget}, nil
}

func (s *serverVideo) prepare(body []byte) ([]byte, *Error) {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return nil, ErrBadRequest("Invalid video request.")
	}
	recordSchemaKeyOrder(body, doc).restore()
	input, _ := doc["input"].([]any)
	found := false
	for _, it := range input {
		msg, _ := it.(map[string]any)
		parts, _ := msg["content"].([]any)
		for _, p := range parts {
			part, _ := p.(map[string]any)
			if part["type"] != "input_video_reference" {
				continue
			}
			clear(part)
			part["type"] = "input_text"
			part["text"] = "[Attached video. Inspect it with video_read before answering. Only visual frames are available.]"
			found = true
		}
	}
	if !found {
		return nil, ErrBadRequest("Missing video reference.")
	}
	doc["store"] = false
	doc["parallel_tool_calls"] = false
	doc["tools"] = []any{map[string]any{
		"type": "function", "name": "video_read", "strict": true,
		"description": fmt.Sprintf("Inspect frames only in [start,end) seconds, starting at zero. Choose fps for at most %d frames per call and %d calls total. A short result may indicate end of video.", serverVideoFrameLimit, serverVideoReads),
		"parameters": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"start", "end", "fps"}, "properties": map[string]any{
			"start": map[string]string{"type": "number"}, "end": map[string]string{"type": "number"}, "fps": map[string]string{"type": "number"},
		}},
	}}
	doc["tool_choice"] = map[string]string{"type": "function", "name": "video_read"}
	ensureEncryptedReasoningInclude(doc)
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, ErrInternalError("Cannot prepare video request", err)
	}
	return b, nil
}

// advance consumes a completed inference round. Only the final answer and the
// public read receipts leave the gateway; intermediate reasoning stays in input.
func (s *serverVideo) advance(ctx context.Context, body, event []byte) (next, final []byte, failure *Error) {
	r := gjson.GetBytes(event, "response")
	if u := r.Get("usage"); u.IsObject() {
		s.usage = mergeAnthropicSearchUsage(s.usage, json.RawMessage(u.Raw))
	}
	invalid := ErrUpstream(http.StatusBadGateway, "Invalid upstream video read", nil)
	var call gjson.Result
	var replay []json.RawMessage
	for _, item := range r.Get("output").Array() {
		switch item.Get("type").Str {
		case "function_call":
			if call.Exists() || item.Get("name").Str != "video_read" {
				return nil, nil, invalid
			}
			call = item
		case "reasoning":
			if item.Get("encrypted_content").Str == "" {
				continue
			}
		case "message":
		default:
			return nil, nil, invalid
		}
		replay = append(replay, json.RawMessage(item.Raw))
	}
	if !call.Exists() {
		if len(s.calls) == 0 || !r.Get(`output.#(type=="message")`).Exists() {
			return nil, nil, ErrUpstream(http.StatusBadGateway, "No video read or final answer from upstream", nil)
		}
		out := make([]any, 0, len(s.calls)+len(replay))
		for _, receipt := range s.calls {
			out = append(out, receipt)
		}
		for _, item := range r.Get("output").Array() {
			out = append(out, json.RawMessage(item.Raw))
		}
		event, _ = sjson.SetBytes(event, "response.output", out)
		event, _ = sjson.SetRawBytes(event, "response.tools", []byte(`[{"type":"video_read","execution":"server"}]`))
		event, _ = sjson.SetBytes(event, "response.tool_choice", "auto")
		if len(s.usage) > 0 {
			event, _ = sjson.SetRawBytes(event, "response.usage", s.usage)
		}
		return nil, event, nil
	}
	if len(s.calls) >= serverVideoReads || gjson.GetBytes(event, "type").Str != "response.completed" || (r.Get("status").Exists() && r.Get("status").Str != "completed") {
		return nil, nil, invalid
	}
	id := call.Get("call_id").Str
	var args map[string]any
	if strings.TrimSpace(id) == "" || (call.Get("status").Exists() && call.Get("status").Str != "completed") || json.Unmarshal([]byte(call.Get("arguments").Str), &args) != nil || len(args) != 3 {
		return nil, nil, invalid
	}
	for _, prev := range s.calls {
		if prev["call_id"] == id {
			return nil, nil, invalid
		}
	}
	start, startOK := args["start"].(float64)
	end, endOK := args["end"].(float64)
	fps, fpsOK := args["fps"].(float64)
	if !startOK || !endOK || !fpsOK || start < 0 || end <= start || end > 36000 || !validVideoFrameRate(fps) ||
		math.Ceil((end-start)*fps-1e-9) > serverVideoFrameLimit || s.remote == nil || s.remote.ref == "" {
		return nil, nil, invalid
	}
	frames, err := s.remote.view(ctx, start, end, fps, s.remaining)
	if err != nil {
		return nil, nil, ErrUpstream(http.StatusBadGateway, "Video Understanding: "+err.Error(), nil)
	}
	parts := make([]map[string]string, 0, len(frames))
	for _, image := range frames {
		s.remaining -= len(image)
		parts = append(parts, map[string]string{"type": "input_image", "image_url": image})
	}
	s.frames = append(s.frames, frames...)
	s.calls = append(s.calls, map[string]any{
		"type": "video_read_call", "id": "vrc_" + id, "call_id": id, "status": "completed", "execution": "server",
		"start_seconds": start, "end_seconds": end, "modalities": []string{"frames"}, "frames": map[string]float64{"fps": fps},
	})
	// Keep store=false history self-contained; Codex does not accept the
	// server-assigned IDs or display-only reasoning fields in a replay.
	for i, item := range replay {
		item, _ = sjson.DeleteBytes(item, "id")
		if gjson.GetBytes(item, "type").Str == "reasoning" {
			item, _ = sjson.DeleteBytes(item, "status")
			item, _ = sjson.DeleteBytes(item, "content")
		}
		replay[i] = item
	}
	summary := fmt.Sprintf("%d frames in order for [%g, %g) seconds at %g fps. %d further reads available.", len(frames), start, end, fps, serverVideoReads-len(s.calls))
	result, _ := json.Marshal(map[string]any{"type": "function_call_output", "call_id": id, "output": summary})
	media, _ := json.Marshal(map[string]any{"role": "user", "content": parts})
	// Append to the existing JSON array without decoding all prior media again.
	tail, _ := json.Marshal(append(replay, result, media))
	input := gjson.GetBytes(body, "input").Raw
	body, _ = sjson.SetRawBytes(body, "input", []byte(input[:len(input)-1]+","+string(tail[1:])))
	body, _ = sjson.SetBytes(body, "tool_choice", "auto")
	if len(s.calls) == serverVideoReads {
		body, _ = sjson.SetBytes(body, "tool_choice", "none")
	}
	if len(body) > security.MaxRequestBodySize {
		return nil, nil, ErrBadRequest("Video history exceeds request size limit.")
	}
	return body, nil, nil
}
