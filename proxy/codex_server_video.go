package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	serverVideoReads        = 4
	serverVideoAudioSeconds = 120
)

// The staged file and the decoder belong to a single HTTP request. Only the
// server-generated file namespace is local; native Responses IDs stay opaque.
type serverVideo struct {
	decoder *videoDecoder
	calls   []map[string]any
	usage   json.RawMessage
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
	d, err := openVideoDecoder(c.Request.Context(), data)
	if err != nil {
		<-h.videoSlots
		return nil, ErrBadRequest("Cannot open MP4: " + err.Error())
	}
	return &serverVideo{decoder: d}, nil
}

func (s *serverVideo) prepare(body []byte) ([]byte, *Error) {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return nil, ErrBadRequest("Invalid video request.")
	}
	d := s.decoder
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
			part["text"] = fmt.Sprintf("[Attached video: duration %g seconds, %dx%d, %g fps, has_audio=%t. Inspect relevant intervals before answering. Up to %d reads, 12 frames each. For audiovisual questions request both frames and audio when available.]", d.duration, d.width, d.height, d.fps, d.hasAudio, serverVideoReads)
			found = true
		}
	}
	if !found {
		return nil, ErrBadRequest("Missing video reference.")
	}
	doc["store"] = false
	doc["parallel_tool_calls"] = false
	doc["tools"] = []any{videoReadTool(d.hasAudio, serverVideoAudioSeconds)}
	doc["tool_choice"] = map[string]string{"type": "function", "name": videoReadFunction}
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
			if call.Exists() || item.Get("name").Str != videoReadFunction {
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
	v := codexClientVideo{duration: s.decoder.duration, hasAudio: s.decoder.hasAudio}
	w, receipt := v.readCall(call, "server")
	if receipt == nil || (w.audio && w.End-w.Start > serverVideoAudioSeconds) {
		return nil, nil, invalid
	}
	for _, prev := range s.calls {
		if prev["call_id"] == receipt["call_id"] {
			return nil, nil, invalid
		}
	}
	data, err := s.decoder.read(ctx, w)
	if err != nil {
		return nil, nil, ErrBadRequest("Cannot read requested video interval: " + err.Error())
	}
	parts, mediaErr := w.mediaParts(data)
	if mediaErr != nil {
		return nil, nil, ErrBadRequest(mediaErr.Message)
	}
	s.calls = append(s.calls, receipt)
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
	result, _ := json.Marshal(map[string]any{"type": "function_call_output", "call_id": receipt["call_id"], "output": w.summary()})
	media, _ := json.Marshal(map[string]any{"role": "user", "content": parts})
	// Append to the existing JSON array without decoding all prior media again.
	tail, _ := json.Marshal(append(replay, result, media))
	input := gjson.GetBytes(body, "input").Raw
	body, _ = sjson.SetRawBytes(body, "input", []byte(input[:len(input)-1]+","+string(tail[1:])))
	body, _ = sjson.DeleteBytes(body, "tool_choice")
	if len(s.calls) == serverVideoReads {
		body, _ = sjson.SetBytes(body, "tool_choice", "none")
	}
	if len(body) > security.MaxRequestBodySize {
		return nil, nil, ErrBadRequest("Video history exceeds request size limit.")
	}
	return body, nil, nil
}
