package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func BenchmarkGuardV2Media(b *testing.B) {
	const endpoint = "/v1/responses"
	// Encode deterministic textured rasters outside both measurement loops.
	encode := func(w, h, phase int, format string) string {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := range h {
			for x := range w {
				img.SetRGBA(x, y, color.RGBA{R: byte(x + phase), G: byte(y), B: byte(x*y/64 + phase), A: 255})
			}
		}
		var buf bytes.Buffer
		var err error
		if format == "jpeg" {
			err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85})
		} else {
			err = png.Encode(&buf, img)
		}
		if err != nil {
			b.Fatal(err)
		}
		return `{"type":"input_image","image_url":"data:image/` + format + `;base64,` + base64.StdEncoding.EncodeToString(buf.Bytes()) + `"}`
	}
	first := encode(512, 512, 0, "png")
	second := encode(512, 512, 73, "png")
	wide := encode(1280, 720, 0, "jpeg")
	text := strings.Repeat("Plan a trip for Monday. ", 10) + "List three stops"
	if len(text) != 256 {
		b.Fatal("invalid text fixture size")
	}
	block := `{"type":"input_text","text":"` + text + `"}`
	wantText := []guardV2Segment{{Source: "current_user", Text: text}}
	for _, tc := range []struct {
		name, content string
		segments      []guardV2Segment
		images        int
	}{
		{"Text256B", block, wantText, 0},
		{"PNG512x512", first, nil, 1},
		{"JPEG1280x720", wide, nil, 1},
		{"TwoPNG512x512Text", block + "," + first + "," + second, wantText, 2},
	} {
		body := []byte(`{"model":"fixture","input":[{"role":"user","content":[` + tc.content + `]}]}`)
		matches := func(segments []guardV2Segment, images [][]byte) bool {
			return len(images) == tc.images && slices.Equal(segments, tc.segments)
		}
		b.Run(tc.name+"/Parser", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				in, ok := guardV2InputFromBody("fixture-1", body, endpoint)
				if !ok || !matches(in.Segments, in.Images) {
					b.Fatal("incomplete parser projection")
				}
			}
		})
		b.Run(tc.name+"/Executor", func(b *testing.B) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			setIngressRequestBodyIfAbsent(c, body)
			var cfg promptfilter.Config
			calls := 0
			exec := guardV2Executor{
				policy: guardV2Policy{Version: "local-v2-1", Timeout: time.Second},
				check: func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
					calls++
					if !matches(req.Segments, req.Images) {
						b.Fatal("incomplete check projection")
					}
					coverage := guardV2Coverage{ImagesCovered: len(req.Images)}
					if len(req.Images) > 0 {
						coverage.Images = guardV2Pass
					}
					if len(req.Segments) > 0 {
						coverage.Text = guardV2Pass
					}
					return guardV2Reply{Header: req.Header, Coverage: coverage}, nil
				},
			}
			b.ReportAllocs()
			for b.Loop() {
				calls = 0
				got := exec.body(c, &cfg, body, endpoint)
				if calls != 1 || !got.Decision.Enabled || got.Decision.Action != promptfilter.ActionAllow {
					b.Fatal("expected one completed check and allow")
				}
			}
		})
	}
}
