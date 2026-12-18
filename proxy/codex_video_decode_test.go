package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"image/jpeg"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func videoDecoderFixture(t *testing.T, source string, audio bool) []byte {
	t.Helper()
	for _, tool := range []string{"ffmpeg", "ffprobe"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	path := filepath.Join(t.TempDir(), "fixture.mp4")
	args := []string{"-nostdin", "-v", "error", "-f", "lavfi", "-i", source}
	if audio {
		args = append(args, "-f", "lavfi", "-i", "sine=frequency=440:duration=2", "-c:a", "aac")
	}
	args = append(args, "-c:v", "mpeg4", "-threads", "1", path)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		t.Fatalf("generate MP4 fixture: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func videoDecoderBytes(t *testing.T, value any, prefix string) []byte {
	t.Helper()
	data, ok := strings.CutPrefix(value.(string), prefix)
	if !ok {
		t.Fatalf("expected %s data URL", prefix)
	}
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestVideoDecoderSegment(t *testing.T) {
	mp4 := videoDecoderFixture(t, "color=red:s=96x64:r=8:d=2,drawbox=color=blue:t=fill:enable='gte(t,1)'", true)
	d, err := openVideoDecoder(t.Context(), mp4)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if !d.hasAudio || d.width != 96 || d.height != 64 || d.fps != 8 || d.duration != 2 {
		t.Fatal("unexpected video metadata")
	}
	fps := 4.0
	w := videoInterval{Start: 0.75, End: 1.75, FPS: &fps, audio: true}
	out, err := d.read(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	frames := out["frames"].([]any)
	if len(frames) != 4 {
		t.Fatalf("got %d frames", len(frames))
	}
	for i, item := range frames {
		f := item.(map[string]any)
		if f["timestamp_seconds"] != w.Start+float64(i)/fps {
			t.Fatalf("wrong timestamp for frame %d", i)
		}
		img, err := jpeg.Decode(bytes.NewReader(videoDecoderBytes(t, f["image_url"], "data:image/jpeg;base64,")))
		if err != nil {
			t.Fatal(err)
		}
		r, _, b, _ := img.At(32, 32).RGBA()
		if (i == 0 && r <= b) || (i > 0 && b <= r) {
			t.Fatalf("frame %d is not from the requested segment", i)
		}
	}
	a := out["audio"].(map[string]any)
	if a["start_seconds"] != w.Start {
		t.Fatal("wrong audio start")
	}
	wav := videoDecoderBytes(t, a["audio_url"], "data:audio/wav;base64,")
	if len(wav) != 32044 || string(wav[:4]) != "RIFF" || string(wav[8:12]) != "WAVE" ||
		binary.LittleEndian.Uint32(wav[4:]) != uint32(len(wav)-8) || binary.LittleEndian.Uint32(wav[40:]) != 32000 ||
		bytes.Count(wav[44:], []byte{0}) == 32000 {
		t.Fatalf("invalid or silent one-second PCM WAV (%d bytes)", len(wav))
	}
	w.FPS = nil
	out, err = d.read(t.Context(), w)
	if err != nil || len(out) != 1 || out["audio"] == nil {
		t.Fatalf("audio-only read: %v", err)
	}
	fps = 6
	out, err = d.read(t.Context(), videoInterval{End: 2, FPS: &fps})
	if err != nil || len(out["frames"].([]any)) != videoFrameLimit {
		t.Fatalf("full 12-frame read: %v", err)
	}
}

func TestVideoDecoderShortSilent(t *testing.T) {
	mp4 := videoDecoderFixture(t, "color=yellow:s=64x48:r=25:d=0.04", false)
	d, err := openVideoDecoder(t.Context(), mp4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.close)
	if d.hasAudio || math.Abs(d.duration-0.04) > 1e-6 {
		t.Fatal("expected one silent frame")
	}
	info, err := os.Stat(d.path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		t.Fatal("private input file missing or accessible by other users")
	}
	fps := 1.0
	for _, start := range []float64{0, 0.03} {
		out, err := d.read(t.Context(), videoInterval{Start: start, End: d.duration, FPS: &fps})
		if err != nil {
			t.Fatal(err)
		}
		frames := out["frames"].([]any)
		if len(out) != 1 || len(frames) != 1 || frames[0].(map[string]any)["timestamp_seconds"] != start {
			t.Fatal("expected one frame without audio")
		}
	}
	d.close()
	if _, err := os.Stat(d.path); !os.IsNotExist(err) {
		t.Fatal("temporary video not removed")
	}
}

func TestVideoDecoderRejectAndCleanUp(t *testing.T) {
	wide := videoDecoderFixture(t, "color=red:s=4224x32:r=1:d=1", false)
	dir := t.TempDir()
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, dir)
	}
	for _, data := range [][]byte{[]byte("not an MP4"), wide} {
		if d, err := openVideoDecoder(t.Context(), data); err == nil {
			d.close()
			t.Fatal("accepted invalid or oversized video")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openVideoDecoder(ctx, wide); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("failed probe left temporary files behind")
	}
}
