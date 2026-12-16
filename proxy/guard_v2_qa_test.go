package proxy

import (
	"strings"
	"testing"
)

func TestGuardV2TotalTextBytes(t *testing.T) {
	for _, endpoint := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/responses/compact"} {
		key := "messages"
		if strings.HasPrefix(endpoint, "/v1/responses") {
			key = "input"
		}
		image, images := "", 0
		if endpoint != "/v1/responses/compact" {
			images = 1
			image = "," + guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 1))
		}
		for _, extra := range []int{0, 1} {
			history := strings.Repeat("x", (1<<20)-4+extra)
			body := `{"` + key + `":[{"role":"user","content":"` + history + `"},{"role":"assistant","content":"a"},{"role":"user","content":[{"type":"text","text":"日"}` + image + `]}]}`
			in, ok := guardV2InputFromBody("fixture", []byte(body), endpoint)
			if !ok || len(in.Segments) != 1 || in.Segments[0] != (guardV2Segment{"current_user", "日"}) || len(in.Images) != images {
				t.Errorf("%s extra=%d accepted=%v", endpoint, extra, ok)
			}
			current := strings.Repeat("x", (1<<20)-3+extra) + "日"
			in, ok = guardV2InputFromBody("fixture", []byte(strings.Replace(body, "日", current, 1)), endpoint)
			if ok != (extra == 0) || ok && (len(in.Segments) != 1 || in.Segments[0].Text != current || len(in.Images) != images) || !ok && len(in.Images)+len(in.Segments) != 0 {
				t.Errorf("%s current extra=%d accepted=%v", endpoint, extra, ok)
			}
		}
	}
}
