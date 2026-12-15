package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os/exec"
	"strings"
	"testing"
	"time"
)

var guardV2LoopbackPython = flag.String("guard-v2-python", "", "opt in to the V2 loopback test with a prepared Python interpreter")

// Run from the repository root, keeping uv's temporary interpreter alive:
//
//	uv run --offline --no-project --python 3.13 --with 'fastapi>=0.115,<1' --with 'pydantic>=2.7,<3' --with 'httpx>=0.27,<1' sh -c 'GOPROXY=off go test -p 3 -count=1 ./proxy -run "^TestGuardV2Loopback$" -v -args -guard-v2-python="$(command -v python)"'
func TestGuardV2Loopback(t *testing.T) {
	if *guardV2LoopbackPython == "" {
		t.Skip("requires -args -guard-v2-python=/path/to/python")
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(nonce[:])
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, *guardV2LoopbackPython, "-I", "-B", "../sidecar/guard-sidecar/tests/v2_loopback_fixture.py")
	cmd.Env = []string{}
	// Supply independent pre-parser expectations to the mock over stdin.
	var pics [2]string
	for i, pixel := range []color.Gray{{Y: 17}, {Y: 203}} {
		img := image.NewGray(image.Rect(0, 0, 1, 1))
		img.SetGray(0, 0, pixel)
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		pics[i] = base64.StdEncoding.EncodeToString(buf.Bytes())
	}
	cmd.Stdin = strings.NewReader(token + "\n" + strings.Join(pics[:], "\n") + "\n")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	reader := bufio.NewReader(out)
	var port int
	if _, err := fmt.Fscan(reader, &port); err != nil || port < 1 || port > 65535 {
		t.Fatal("V2 fixture failed to start; check Python dependencies and sidecar v2 lifespan")
	}
	check := newGuardV2HTTPCheck(fmt.Sprintf("http://127.0.0.1:%d", port), token)
	policy := guardV2Policy{Version: "local-v2-1", Timeout: 3 * time.Second, Business: guardV2Observe}
	images := [][]byte{{0, 255}, {128, 1}}
	for _, tc := range []struct {
		id       string
		images   [][]byte
		action   guardV2Action
		coverage guardV2Coverage
	}{
		{"absent", nil, guardV2Degraded, guardV2Coverage{}},
		{"pass", nil, guardV2Allow, guardV2Coverage{Text: guardV2Pass}},
		{"flag", nil, guardV2Block, guardV2Coverage{Text: guardV2Violation}},
		{"mixed", images, guardV2Allow, guardV2Coverage{Text: guardV2Pass, Images: guardV2Pass, ImagesCovered: 2}},
		{"partial", images, guardV2Incomplete, guardV2Coverage{Text: guardV2Pass, ImagesCovered: 1}},
		{"image-flag", images, guardV2Block, guardV2Coverage{Text: guardV2Pass, Images: guardV2Violation, ImagesCovered: 1}},
		{"slot-pass", nil, guardV2Allow, guardV2Coverage{Text: guardV2Pass}},
		{"slot-429", nil, guardV2Degraded, guardV2Coverage{}},
		{"slot-cooldown", nil, guardV2Degraded, guardV2Coverage{}},
	} {
		in := guardV2Input{RequestID: "fixture-" + tc.id, Images: tc.images,
			Segments: []guardV2Segment{{Source: "current_user", Text: "日历示例 " + tc.id}}}
		want := guardV2Result{Action: tc.action, Coverage: tc.coverage}
		if tc.action == guardV2Incomplete {
			want.Failure = "missing_coverage"
		} else if tc.action == guardV2Degraded {
			want.Failure = "unavailable"
		}
		if got := runGuardV2(ctx, policy, in, check); got != want {
			t.Fatalf("%s: got %+v, want %+v", tc.id, got, want)
		}
	}
	const responses = `{"input":[{"role":"user","content":[{"type":"input_text","text":"图文 %s"},{"type":"input_image","image_url":"data:image/png;base64,%s"},{"type":"input_image","image_url":"data:image/png;base64,%s"}]}]}`
	const chat = `{"messages":[{"role":"user","content":[{"type":"text","text":"图文 %s"},{"type":"image_url","image_url":{"url":"data:image/png;base64,%s"}},{"type":"image_url","image_url":{"url":"data:image/png;base64,%s"}}]}]}`
	const messages = `{"messages":[{"role":"user","content":[{"type":"text","text":"图文 %s"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}]}]}`
	for _, tc := range []struct{ id, endpoint, raw string }{
		{"png-responses", "/v1/responses", responses},
		{"png-chat", "/v1/chat/completions", chat},
		{"png-messages", "/v1/messages", messages},
		{"png-short", "/v1/responses", responses},
	} {
		body := []byte(fmt.Sprintf(tc.raw, tc.id, pics[0], pics[1]))
		in, ok := guardV2InputFromBody("fixture-"+tc.id, body, tc.endpoint)
		if !ok {
			t.Fatalf("%s: rejected valid PNG body", tc.id)
		}
		want := guardV2Result{Action: guardV2Allow, Coverage: guardV2Coverage{Text: guardV2Pass, Images: guardV2Pass, ImagesCovered: 2}}
		if tc.id == "png-short" {
			want = guardV2Result{Action: guardV2Incomplete, Failure: "missing_coverage"}
		}
		if got := runGuardV2(ctx, policy, in, check); got != want {
			t.Fatalf("%s: got %+v, want %+v", tc.id, got, want)
		}
	}
	var requests, calls, chainRequests, sends, mediaRequests, mediaSends int
	if _, err := fmt.Fscan(reader, &requests, &calls, &chainRequests, &sends, &mediaRequests, &mediaSends); err != nil {
		t.Fatal("fixture did not confirm shutdown and model isolation")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if requests != 6 || calls != 5 {
		t.Fatalf("unexpected counts: HTTP=%d moderation=%d", requests, calls)
	}
	if chainRequests != 3 || sends != 2 {
		t.Fatalf("unexpected slot counts: checks=%d sends=%d", chainRequests, sends)
	}
	if mediaRequests != 4 || mediaSends != 4 {
		t.Fatalf("unexpected PNG counts: checks=%d sends=%d", mediaRequests, mediaSends)
	}
	t.Logf("HTTP checks=%d moderation=%d slot checks=%d mock sends=%d PNG checks=%d PNG sends=%d Qwen imports=0",
		requests+chainRequests+mediaRequests, calls+sends+mediaSends, chainRequests, sends, mediaRequests, mediaSends)
}
