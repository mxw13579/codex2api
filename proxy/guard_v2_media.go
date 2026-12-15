package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image/jpeg"
	"image/png"
	"strings"
)

// Bound concurrent scratch space as well as per-request work. At eight blocks
// the parser can validate at most 16 MiPixels per body. Never queue large bodies.
var guardV2MediaSlots = make(chan struct{}, 2)

func guardV2DecodeImageBlock(block map[string]any, endpoint string, remainingBytes int) ([]byte, bool) {
	mime, data := guardV2ImagePayload(block, endpoint)
	budget := min(remainingBytes, 4<<20)
	if budget <= 0 || (mime != "image/png" && mime != "image/jpeg") || len(data) == 0 ||
		len(data)%4 != 0 || len(data) > base64.StdEncoding.EncodedLen(budget) {
		return nil, false
	}
	select {
	case guardV2MediaSlots <- struct{}{}:
		defer func() { <-guardV2MediaSlots }()
	default:
		return nil, false
	}
	// Strict checks unused padding bits but still ignores newlines.
	if strings.ContainsAny(data, "\r\n") {
		return nil, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil || len(raw) > budget || !guardV2ValidRaster(raw, mime) {
		return nil, false
	}
	return raw, true
}

func guardV2ImagePayload(block map[string]any, endpoint string) (string, string) {
	var url string
	switch endpoint {
	case "/v1/responses":
		if block["type"] != "input_image" || !guardV2ImageDetail(block, 2) {
			return "", ""
		}
		url, _ = block["image_url"].(string)
	case "/v1/chat/completions":
		image, _ := block["image_url"].(map[string]any)
		if len(block) != 2 || block["type"] != "image_url" || !guardV2ImageDetail(image, 1) {
			return "", ""
		}
		url, _ = image["url"].(string)
	case "/v1/messages":
		source, _ := block["source"].(map[string]any)
		if len(block) != 2 || block["type"] != "image" || len(source) != 3 || source["type"] != "base64" {
			return "", ""
		}
		mime, _ := source["media_type"].(string)
		data, _ := source["data"].(string)
		return mime, data
	default:
		return "", ""
	}
	if data, ok := strings.CutPrefix(url, "data:image/png;base64,"); ok {
		return "image/png", data
	}
	if data, ok := strings.CutPrefix(url, "data:image/jpeg;base64,"); ok {
		return "image/jpeg", data
	}
	return "", ""
}

func guardV2ImageDetail(fields map[string]any, required int) bool {
	detail, present := fields["detail"]
	if !present {
		return len(fields) == required
	}
	return len(fields) == required+1 && (detail == "auto" || detail == "low" || detail == "high")
}

func guardV2ValidRaster(raw []byte, mime string) bool {
	config, decode := png.DecodeConfig, png.Decode
	if mime == "image/jpeg" {
		config, decode = jpeg.DecodeConfig, jpeg.Decode
	}
	cfg, err := config(bytes.NewReader(raw))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 4096 || cfg.Height > 4096 || cfg.Width*cfg.Height > 2<<20 {
		return false
	}
	if mime == "image/jpeg" {
		// JPEG may read ahead past EOI. Reject ambiguous streams (including
		// embedded JPEG thumbnails) rather than validating only a prefix.
		if bytes.Index(raw, []byte{0xff, 0xd9}) != len(raw)-2 {
			return false
		}
	} else if !guardV2StaticPNG(raw) {
		return false
	}
	r := bytes.NewReader(raw)
	_, err = decode(r)
	return err == nil && r.Len() == 0
}

// The standard PNG decoder ignores animation chunks and reads just one frame.
func guardV2StaticPNG(raw []byte) bool {
	for chunks := raw[8:]; len(chunks) >= 12; {
		n := binary.BigEndian.Uint32(chunks)
		if n > uint32(len(chunks)-12) {
			return false
		}
		switch string(chunks[4:8]) {
		case "acTL", "fcTL", "fdAT":
			return false
		case "IEND":
			return n == 0 && len(chunks) == 12
		}
		chunks = chunks[12+n:]
	}
	return false
}
