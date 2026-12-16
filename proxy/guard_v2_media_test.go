package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func guardV2MediaFixture(t *testing.T, mime string) []byte {
	t.Helper()
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 3, 2))
	var err error
	if mime == "image/jpeg" {
		err = jpeg.Encode(&buf, img, nil)
	} else {
		err = png.Encode(&buf, img)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func guardV2MediaResponse(mime, data string) map[string]any {
	return map[string]any{"type": "input_image", "image_url": "data:" + mime + ";base64," + data}
}

func TestGuardV2MediaProtocols(t *testing.T) {
	for _, mime := range []string{"image/png", "image/jpeg"} {
		raw := guardV2MediaFixture(t, mime)
		data := base64.StdEncoding.EncodeToString(raw)
		response := guardV2MediaResponse(mime, data)
		url := response["image_url"]
		for endpoint, block := range map[string]map[string]any{
			"/v1/responses":        response,
			"/v1/chat/completions": {"type": "image_url", "image_url": map[string]any{"url": url, "detail": "high"}},
			"/v1/messages":         {"type": "image", "source": map[string]any{"type": "base64", "media_type": mime, "data": data}},
		} {
			got, ok := guardV2DecodeImageBlock(block, endpoint, len(raw))
			if !ok || !bytes.Equal(raw, got) {
				t.Fatalf("%s %s: original bytes not preserved", endpoint, mime)
			}
			for _, budget := range []int{-1, 0, len(raw) - 1} {
				if got, ok := guardV2DecodeImageBlock(block, endpoint, budget); ok || got != nil {
					t.Fatal("accepted over budget")
				}
			}
		}
		response["detail"] = "auto"
		if _, ok := guardV2DecodeImageBlock(response, "/v1/responses", len(raw)); !ok {
			t.Fatal("rejected optional detail")
		}
	}
}

func TestGuardV2MediaRejectShapes(t *testing.T) {
	const responses, chat, messages = "/v1/responses", "/v1/chat/completions", "/v1/messages"
	data := base64.StdEncoding.EncodeToString(guardV2MediaFixture(t, "image/png"))
	valid := guardV2MediaResponse("image/png", data)
	url := valid["image_url"]
	for i, tc := range []struct {
		endpoint string
		block    map[string]any
	}{
		{responses, nil}, {chat, valid}, {messages, valid}, {responses + "/compact", valid}, {responses + "/", valid},
		{responses, map[string]any{"type": "input_image", "image_url": "https://example.invalid/fixture"}},
		{responses, map[string]any{"type": "input_image", "image_url": url, "file_id": nil}},
		{responses, map[string]any{"type": "input_image", "image_url": url, "detail": "other"}},
		{responses, map[string]any{"type": "input_image", "image_url": url, "detail": []any{}}},
		{responses, guardV2MediaResponse("image/gif", data)},
		{responses, guardV2MediaResponse("image/jpeg", data)},
		{responses, guardV2MediaResponse("image/png;charset=utf-8", data)},
		{chat, map[string]any{"type": "image_url", "image_url": url}},
		{chat, map[string]any{"type": "image_url", "image_url": map[string]any{"url": url, "extra": true}}},
		{messages, map[string]any{"type": "image", "source": map[string]any{"type": "url", "url": url}}},
		{messages, map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": url}}},
		{messages, map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": data, "url": url}}},
	} {
		if got, ok := guardV2DecodeImageBlock(tc.block, tc.endpoint, 4<<20); ok || got != nil {
			t.Errorf("accepted shape %d", i)
		}
	}
}

// Insert a CRC-valid chunk after IHDR without changing the pixel data.
func guardV2MediaChunk(raw []byte, name string, size int) []byte {
	chunk := make([]byte, size+12)
	binary.BigEndian.PutUint32(chunk, uint32(size))
	copy(chunk[4:8], name)
	binary.BigEndian.PutUint32(chunk[8+size:], crc32.ChecksumIEEE(chunk[4:8+size]))
	return bytes.Join([][]byte{raw[:33], chunk, raw[33:]}, nil)
}

func TestGuardV2MediaLimits(t *testing.T) {
	raw := guardV2MediaFixture(t, "image/png")
	for _, size := range []int{4 << 20, 4<<20 + 1} {
		padded := guardV2MediaChunk(raw, "vpAg", size-len(raw)-12)
		block := guardV2MediaResponse("image/png", base64.StdEncoding.EncodeToString(padded))
		if _, ok := guardV2DecodeImageBlock(block, "/v1/responses", size); ok != (size == 4<<20) {
			t.Fatalf("wrong hard limit at %d", size)
		}
	}
	for _, dims := range [][2]int{{4097, 1}, {1, 4097}, {2048, 1025}} {
		var buf bytes.Buffer
		if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, dims[0], dims[1]))); err != nil {
			t.Fatal(err)
		}
		if guardV2ValidRaster(buf.Bytes(), "image/png") {
			t.Fatal("accepted oversized raster")
		}
	}
}

func TestGuardV2MediaMalformed(t *testing.T) {
	for _, mime := range []string{"image/png", "image/jpeg"} {
		raw := guardV2MediaFixture(t, mime)
		for _, bad := range [][]byte{raw[:5], raw[:len(raw)-1], bytes.Repeat(raw, 2), append(bytes.Clone(raw), 0)} {
			if guardV2ValidRaster(bad, mime) {
				t.Fatal("accepted incomplete or trailing stream")
			}
		}
	}
	raw := guardV2MediaFixture(t, "image/png")
	corrupt := bytes.Clone(raw)
	corrupt[len(raw)-13] ^= 1 // corrupt IDAT checksum, not the header or IEND
	if guardV2ValidRaster(corrupt, "image/png") || guardV2ValidRaster(guardV2MediaChunk(raw, "acTL", 8), "image/png") {
		t.Fatal("accepted bad checksum or animation")
	}
	padded := guardV2MediaChunk(raw, "vpAg", (4-len(raw)%3)%3)
	data := base64.StdEncoding.EncodeToString(padded)
	// Force nonzero unused bits in the last quartet without changing the bytes.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := len(data) - 3
	noncanonical := data[:i] + string(alphabet[strings.IndexByte(alphabet, data[i])+1]) + "=="
	// JPEG's SOI always produces a slash in standard Base64.
	urlData := base64.URLEncoding.EncodeToString(guardV2MediaFixture(t, "image/jpeg"))
	if _, ok := guardV2DecodeImageBlock(guardV2MediaResponse("image/jpeg", urlData), "/v1/responses", 4<<20); ok {
		t.Fatal("accepted URL-safe base64")
	}
	for _, bad := range []string{"", noncanonical, data[:i+1], data + "\r\n\r\n", "    " + data} {
		if got, ok := guardV2DecodeImageBlock(guardV2MediaResponse("image/png", bad), "/v1/responses", 4<<20); ok || got != nil {
			t.Fatal("accepted invalid base64")
		}
	}
}
