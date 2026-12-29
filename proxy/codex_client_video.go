package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Only the client knows which file it has authorized. Neither the model nor the
// gateway chooses a path or video_id. One reference per stateless conversation.
const (
	videoMetadataFunction = "codex2api_video_metadata"
	videoReadFunction     = "codex2api_video_read"
)

type codexClientVideo struct {
	id          string
	duration    float64
	hasAudio    bool
	invalidCall bool
}

func videoRequestError(reason string) *api.APIError {
	return api.NewAPIError(api.ErrCodeInvalidParameter, "Codex video_read: "+reason, api.ErrorTypeInvalidRequest)
}

// Run after account selection. Native Responses accounts must see the original
// video protocol, including server reads, audio, and opaque replay fields.
func prepareCodexClientVideo(account *auth.Account, raw, prepared []byte) ([]byte, *codexClientVideo, *api.APIError) {
	if !bytes.Contains(prepared, []byte(`"video_read"`)) || account.IsRelayStyle() {
		return prepared, nil, nil
	}
	tool := gjson.GetBytes(raw, `tools.#(type=="video_read")`)
	if !tool.Exists() {
		return prepared, nil, nil
	}
	if tool.Get("execution").String() != "client" {
		return nil, nil, videoRequestError("use execution=client with video_id, or a native OpenAI Responses account for server reads")
	}
	if gjson.GetBytes(raw, "tools.#").Int() != 1 || gjson.GetBytes(raw, "previous_response_id").String() != "" || gjson.GetBytes(raw, "store").Bool() {
		return nil, nil, videoRequestError("send only the video_read tool, store=false and the full input history without previous_response_id")
	}
	if choice := gjson.GetBytes(raw, "tool_choice"); choice.Exists() && choice.Type != gjson.Null && choice.String() != "auto" {
		return nil, nil, videoRequestError("tool_choice must be auto or omitted")
	}

	var body map[string]any
	if err := json.Unmarshal(prepared, &body); err != nil {
		return nil, nil, videoRequestError("invalid request")
	}
	recordSchemaKeyOrder(prepared, body).restore()
	input, _ := body["input"].([]any)
	v := &codexClientVideo{}
	for _, it := range input {
		msg, _ := it.(map[string]any)
		parts, _ := msg["content"].([]any)
		for _, p := range parts {
			part, _ := p.(map[string]any)
			if part["type"] != "input_video_reference" {
				continue
			}
			id, _ := part["video_id"].(string)
			if v.id != "" || msg["role"] != "user" || part["execution"] != "client" || strings.TrimSpace(id) == "" || part["file_id"] != nil {
				return nil, nil, videoRequestError("expected one user input_video_reference with execution=client and video_id")
			}
			v.id = id
			clear(part)
			part["type"] = "input_text"
			part["text"] = "[Attached client video. Inspect metadata and request relevant frames and, if present, the original audio with the video tools. Do not infer unheard audio.]"
		}
	}
	if v.id == "" {
		return nil, nil, videoRequestError("missing client input_video_reference")
	}
	converted, next, err := v.replay(input)
	if err != nil {
		return nil, nil, err
	}
	body["input"] = converted
	body["store"] = false
	parallel, _ := body["parallel_tool_calls"].(bool)
	read := videoReadTool(v.hasAudio, parallel)
	body["tools"] = []any{
		map[string]any{"type": "function", "name": videoMetadataFunction, "strict": true,
			"description": "Get the attached video's duration, frame dimensions, frame rate and audio availability.",
			"parameters":  map[string]any{"type": "object", "properties": map[string]any{}, "required": []string{}, "additionalProperties": false}},
		read,
	}
	if parallel && v.duration > 0 {
		// Once metadata is known, a batch can only contain independent reads.
		body["tools"] = []any{read}
		if next == videoReadFunction {
			// Require at least one read without forcing a single named call.
			body["tool_choice"] = "required"
		}
	} else if next != "" {
		body["tool_choice"] = map[string]string{"type": "function", "name": next}
	}
	// An explicitly empty include still needs encrypted reasoning for replay.
	ensureEncryptedReasoningInclude(body)
	out, marshalErr := json.Marshal(body)
	if marshalErr != nil {
		return nil, nil, videoRequestError("cannot encode video history")
	}
	return out, v, nil
}

func videoReadTool(audio, parallel bool) map[string]any {
	modes := []string{"frames"}
	description := "Read [start_seconds,end_seconds) within the video duration. For frames use 0.01 <= fps <= 60. Follow the user's requested sampling rate when specified; otherwise choose a rate suited to the temporal detail needed."
	if parallel {
		description += " Request independent time windows in parallel in the same turn, one call per window."
	}
	if audio {
		modes = append(modes, "audio")
		description += " Request frames, audio, or both together for audiovisual questions. For audio only set fps to null. Audio intervals must be 0.0125 to 1200 seconds."
	}
	return map[string]any{"type": "function", "name": videoReadFunction, "strict": true,
		"description": description,
		"parameters": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"start_seconds": map[string]string{"type": "number"},
				"end_seconds":   map[string]string{"type": "number"},
				"modalities":    map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": modes}},
				"fps":           map[string]any{"type": []string{"number", "null"}},
			},
			"required": []string{"start_seconds", "end_seconds", "modalities", "fps"}}}
}

type videoInterval struct {
	Start      float64  `json:"start_seconds"`
	End        float64  `json:"end_seconds"`
	Modalities []string `json:"modalities"`
	FPS        *float64 `json:"fps"`
	audio      bool
}

func validVideoFrameRate(fps float64) bool {
	return fps >= 0.01 && fps <= 60
}

// Apply the same limits before asking the client to read and when replaying its result.
func (v *codexClientVideo) interval(item map[string]any, fps any) (videoInterval, bool) {
	a, aOK := item["start_seconds"].(float64)
	b, bOK := item["end_seconds"].(float64)
	modes, _ := item["modalities"].([]any)
	if !aOK || !bOK || a < 0 || b <= a || b > 36000 || (v.duration > 0 && b > v.duration) || len(modes) == 0 {
		return videoInterval{}, false
	}
	w := videoInterval{Start: a, End: b}
	for _, mode := range modes {
		name, _ := mode.(string)
		switch name {
		case "frames":
			f, ok := fps.(float64)
			if w.FPS != nil || !ok || !validVideoFrameRate(f) {
				return videoInterval{}, false
			}
			w.FPS = &f
		case "audio":
			if w.audio || !v.hasAudio || b-a < 0.0125-1e-9 || b-a > 1200 {
				return videoInterval{}, false
			}
			w.audio = true
		default:
			return videoInterval{}, false
		}
		w.Modalities = append(w.Modalities, name)
	}
	return w, w.FPS != nil || fps == nil
}

func validVideoMetadata(meta map[string]any) bool {
	for _, key := range []string{"duration_seconds", "width", "height", "source_fps"} {
		if n, ok := meta[key].(float64); !ok || n <= 0 {
			return false
		}
	}
	_, ok := meta["has_audio"].(bool)
	return ok
}

// The caller sends the entire response.output plus its new results. Rebuild
// ordinary Codex tool pairs, preserving call IDs, encrypted reasoning and order.
func (v *codexClientVideo) replay(input []any) ([]any, string, *api.APIError) {
	out := make([]any, 0, len(input))
	next := videoMetadataFunction
	seen := make(map[string]bool)
	// One batch may mix metadata and reads: an upstream that parallelizes by
	// default can return both, and project has already sent them to the client.
	metadata := make(map[string]bool)
	batchHasRead := false
	// The parallel flag controls the next turn, not calls already in history.
	reads := make(map[string]videoInterval)
	var media []any
	for _, it := range input {
		item, _ := it.(map[string]any)
		kind, _ := item["type"].(string)
		switch kind {
		case "video_metadata_call", "video_read_call", "video_metadata_call_output", "video_read_call_output":
		default:
			out = append(out, it)
			continue
		}
		if status := item["status"]; status != nil && status != "completed" {
			return nil, "", videoRequestError("only completed video calls and results may be replayed")
		}
		id, _ := item["call_id"].(string)
		if strings.TrimSpace(id) == "" || item["execution"] != "client" || item["file_id"] != nil {
			return nil, "", videoRequestError("client video history requires execution=client and call_id")
		}
		if !strings.HasSuffix(kind, "_output") {
			if seen[id] || item["video_id"] != v.id {
				return nil, "", videoRequestError("expected a unique call_id and the original video_id")
			}
			if len(metadata) == 0 && len(reads) == 0 {
				batchHasRead = false
			}
			seen[id] = true
			name, args := videoMetadataFunction, "{}"
			if kind == "video_metadata_call" {
				metadata[id] = true
			} else {
				frames, _ := item["frames"].(map[string]any)
				window, ok := v.interval(item, frames["fps"])
				if !ok || (window.FPS == nil && item["frames"] != nil) {
					return nil, "", videoRequestError("invalid read interval, modalities or frame rate")
				}
				reads[id] = window
				batchHasRead = true
				b, _ := json.Marshal(window)
				name, args = videoReadFunction, string(b)
			}
			out = append(out, map[string]any{"type": "function_call", "name": name, "call_id": id, "arguments": args})
			continue
		}
		window, isRead := reads[id]
		if kind == "video_read_call_output" && isRead {
			delete(reads, id)
		} else if kind == "video_metadata_call_output" && metadata[id] {
			delete(metadata, id)
		} else {
			return nil, "", videoRequestError("video output does not match the preceding call type and call_id")
		}
		var text string
		var parts []any
		next = ""
		if diagnostic, ok := item["output"].(string); ok {
			text = diagnostic
		} else if kind == "video_metadata_call_output" {
			meta, ok := item["output"].(map[string]any)
			if !ok || !validVideoMetadata(meta) {
				return nil, "", videoRequestError("expected duration_seconds, width, height, source_fps and has_audio in the metadata output")
			}
			v.duration = meta["duration_seconds"].(float64)
			v.hasAudio = meta["has_audio"].(bool)
			b, _ := json.Marshal(meta)
			text = string(b)
			// Do not force another read when this batch already read frames.
			if !batchHasRead {
				next = videoReadFunction
			}
		} else {
			result, _ := item["output"].(map[string]any)
			var err *api.APIError
			parts, err = window.mediaParts(result)
			if err != nil {
				return nil, "", err
			}
			text = window.summary()
		}
		out = append(out, map[string]any{"type": "function_call_output", "call_id": id, "output": text})
		if len(parts) > 0 {
			media = append(media, map[string]any{"role": "user", "content": parts})
		}
		// Finish the entire tool batch before inserting any user media messages.
		if len(metadata) == 0 && len(reads) == 0 && len(media) != 0 {
			out = append(out, media...)
			media = nil
		}
	}
	if len(metadata) != 0 || len(reads) != 0 {
		return nil, "", videoRequestError("missing video call output")
	}
	return out, next, nil
}

func (window videoInterval) summary() string {
	return fmt.Sprintf("Video segment [%g, %g) seconds follows: %s.", window.Start, window.End, strings.Join(window.Modalities, " and "))
}

func (window videoInterval) mediaParts(result map[string]any) ([]any, *api.APIError) {
	var parts []any
	frames, _ := result["frames"].([]any)
	if window.FPS != nil {
		if len(frames) == 0 {
			return nil, videoRequestError("expected at least one frame")
		}
	} else if result["frames"] != nil {
		return nil, videoRequestError("unexpected frames for audio-only read")
	}
	last := -1.0
	for _, frame := range frames {
		f, _ := frame.(map[string]any)
		stamp, ok := f["timestamp_seconds"].(float64)
		url, _ := f["image_url"].(string)
		prefix, data, _ := strings.Cut(url, ",")
		if !ok || stamp <= last || stamp < window.Start || stamp >= window.End || (prefix != "data:image/jpeg;base64" && prefix != "data:image/png;base64") || !validInlineMediaBase64(data) {
			return nil, videoRequestError("expected inline JPEG/PNG frames in increasing timestamp order within the read interval")
		}
		last = stamp
		parts = append(parts, map[string]any{"type": "input_text", "text": fmt.Sprintf("Video frame at %g seconds:", stamp)}, map[string]any{"type": "input_image", "image_url": url})
	}
	if window.audio {
		audio, _ := result["audio"].(map[string]any)
		start, ok := audio["start_seconds"].(float64)
		url, _ := audio["audio_url"].(string)
		prefix, data, _ := strings.Cut(url, ",")
		if !ok || start != window.Start || len(url) > maxInlineAudioURLBytes || (prefix != "data:audio/wav;base64" && prefix != "data:audio/mp4;base64") || !validInlineMediaBase64(data) {
			return nil, videoRequestError("expected inline WAV/M4A audio starting at the requested start_seconds (maximum 50 MiB)")
		}
		parts = append(parts, map[string]any{"type": "input_text", "text": fmt.Sprintf("Original video audio starting at %g seconds:", start)}, map[string]any{"type": "input_audio", "audio_url": url})
	} else if result["audio"] != nil {
		return nil, videoRequestError("unexpected audio for frame-only read")
	}
	return parts, nil
}

// project translates complete items as well as the nested terminal output.
// Function argument fragments are private to this single-tool bridge. An
// invalid call is never sent to the client for execution.
func (v *codexClientVideo) project(event string, data []byte) []byte {
	if v == nil {
		return data
	}
	typ := normalizedUpstreamSSEEventType(event, data)
	switch typ {
	case "response.function_call_arguments.delta", "response.function_call_arguments.done":
		return nil
	case "response.output_item.added", "response.output_item.done":
		item := gjson.GetBytes(data, "item")
		if item.Get("type").String() == "function_call" {
			call := v.clientCall(item, typ == "response.output_item.added")
			if call == nil {
				if typ == "response.output_item.done" {
					v.invalidCall = true
				}
				return nil
			}
			data, _ = sjson.SetBytes(data, "item", call)
		}
		return data
	}
	response := gjson.GetBytes(data, "response")
	if !response.IsObject() || typ == "response.failed" || typ == "error" {
		return data
	}
	if response.Get("tools").Exists() {
		data, _ = sjson.SetRawBytes(data, "response.tools", []byte(`[{"type":"video_read","execution":"client"}]`))
	}
	if response.Get("tool_choice").Exists() {
		data, _ = sjson.SetBytes(data, "response.tool_choice", "auto")
	}
	for i, item := range response.Get("output").Array() {
		if item.Get("type").String() != "function_call" {
			continue
		}
		call := v.clientCall(item, !isResponsesSuccessTerminalEvent(typ))
		if call == nil {
			v.invalidCall = true
			break
		}
		data, _ = sjson.SetBytes(data, fmt.Sprintf("response.output.%d", i), call)
	}
	if v.invalidCall && isResponsesSuccessTerminalEvent(typ) {
		data, _ = sjson.SetBytes(data, "type", "response.failed")
		data, _ = sjson.SetBytes(data, "response.status", "failed")
		data, _ = sjson.SetRawBytes(data, "response.output", []byte("[]"))
		data, _ = sjson.SetRawBytes(data, "response.error", []byte(`{"code":"server_error","message":"Invalid upstream video tool call"}`))
	}
	return data
}

func (v *codexClientVideo) clientCall(item gjson.Result, added bool) map[string]any {
	id := item.Get("call_id").String()
	if item.Get("call_id").Type != gjson.String || strings.TrimSpace(id) == "" {
		return nil
	}
	call := map[string]any{"call_id": id, "execution": "client", "video_id": v.id}
	switch item.Get("name").String() {
	case videoMetadataFunction:
		if !added && (!gjson.Valid(item.Get("arguments").String()) || !gjson.Parse(item.Get("arguments").String()).IsObject()) {
			return nil
		}
		call["type"] = "video_metadata_call"
		call["id"] = "vmc_" + id
	case videoReadFunction:
		call["type"] = "video_read_call"
		call["id"] = "vrc_" + id
		if added {
			call["status"] = "in_progress"
			return call
		}
		var args map[string]any
		if (item.Get("status").Exists() && item.Get("status").Str != "completed") || json.Unmarshal([]byte(item.Get("arguments").Str), &args) != nil {
			return nil
		}
		w, ok := v.interval(args, args["fps"])
		if !ok {
			return nil
		}
		call["status"] = "completed"
		call["start_seconds"], call["end_seconds"], call["modalities"] = w.Start, w.End, w.Modalities
		if w.FPS != nil {
			call["frames"] = map[string]float64{"fps": *w.FPS}
		}
	default:
		return nil
	}
	return call
}
