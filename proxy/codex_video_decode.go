package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	videoDecodePixels = 4096 * 2304
	videoReadURLBytes = 16 << 20
)

type videoDecoder struct {
	path          string
	duration      float64
	hasAudio      bool
	width, height int
	fps           float64
	remaining     int // cumulative inline media budget for every read of this request
}

func openVideoDecoder(ctx context.Context, mp4 []byte) (*videoDecoder, error) {
	f, err := os.CreateTemp("", "codex-video-*.mp4")
	if err != nil {
		return nil, errors.New("cannot create temporary video")
	}
	d := &videoDecoder{path: f.Name(), remaining: videoReadURLBytes}
	_, err = f.Write(mp4)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		d.close()
		return nil, errors.New("cannot save temporary video")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := d.probe(ctx); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

func (d *videoDecoder) close() {
	_ = os.Remove(d.path)
}

// Both tools must open only the private file, never auto-detect another demuxer
// or follow external MOV track references. Do not inherit FFREPORT or emit stderr.
func (d *videoDecoder) run(ctx context.Context, tool string, limit int, before []string, after ...string) ([]byte, error) {
	args := []string{"-v", "error", "-max_alloc", "67108864", "-threads", "1",
		"-max_pixels", strconv.Itoa(videoDecodePixels), "-max_streams", "8",
		"-protocol_whitelist", "file", "-f", "mov", "-enable_drefs", "0", "-use_absolute_path", "0"}
	args = append(args, before...)
	args = append(args, "-i", "file:"+d.path)
	cmd := exec.CommandContext(ctx, tool, append(args, after...)...)
	cmd.Env = []string{}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("cannot open video decoder output")
	}
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cannot start video decoder")
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, int64(limit)+1))
	stdout.Close()
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(data) > limit {
		return nil, errors.New("video decoder output too large")
	}
	if readErr != nil || err != nil {
		return nil, errors.New("cannot decode MP4")
	}
	return data, nil
}

func (d *videoDecoder) probe(ctx context.Context) error {
	data, err := d.run(ctx, "ffprobe", 64<<10, nil, "-of", "json", "-show_entries",
		"format=duration:stream=codec_type,width,height,avg_frame_rate,r_frame_rate,duration:stream_disposition=attached_pic")
	if err != nil {
		return err
	}
	var info struct {
		Format  struct{ Duration string }
		Streams []struct {
			Type          string `json:"codec_type"`
			Width, Height int
			AvgRate       string `json:"avg_frame_rate"`
			Rate          string `json:"r_frame_rate"`
			Duration      string
			Disposition   struct {
				Attached int `json:"attached_pic"`
			}
		}
	}
	if json.Unmarshal(data, &info) != nil {
		return errors.New("invalid MP4 metadata")
	}
	for _, s := range info.Streams {
		if s.Type == "audio" {
			d.hasAudio = true
		}
		if s.Type != "video" || s.Disposition.Attached != 0 || d.width != 0 {
			continue
		}
		d.width, d.height = s.Width, s.Height
		d.duration, _ = strconv.ParseFloat(s.Duration, 64)
		if d.duration == 0 {
			d.duration, _ = strconv.ParseFloat(info.Format.Duration, 64)
		}
		for _, rate := range []string{s.AvgRate, s.Rate} {
			n, den, _ := strings.Cut(rate, "/")
			a, _ := strconv.Atoi(n)
			b, _ := strconv.Atoi(den)
			if a > 0 && b > 0 {
				d.fps = float64(a) / float64(b)
				break
			}
		}
	}
	if d.width <= 0 || d.height <= 0 || d.width > 4096 || d.height > 4096 || d.width*d.height > videoDecodePixels ||
		!(d.duration > 0 && d.duration <= 36000) || d.fps <= 0 || d.fps > 240 {
		return errors.New("missing video or unsupported MP4 dimensions, duration or frame rate")
	}
	return nil
}

func (d *videoDecoder) read(ctx context.Context, w videoInterval) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	remaining := d.remaining
	inline := func(prefix string, data []byte) (string, error) {
		remaining -= len(prefix) + base64.StdEncoding.EncodedLen(len(data))
		if remaining < 0 {
			return "", errors.New("video read exceeds 16 MiB")
		}
		return prefix + base64.StdEncoding.EncodeToString(data), nil
	}
	start := strconv.FormatFloat(w.Start, 'f', 6, 64)
	out := make(map[string]any)
	if w.FPS != nil {
		fps := *w.FPS
		count := min(videoFrameLimit, max(1, int(math.Ceil((w.End-w.Start)*fps-1e-9))))
		// Keep the preceding keyframe through the seek. Rounding source PTS up
		// samples the frame displayed at start+i/fps, even for a sub-frame clip.
		filter := "fps=" + strconv.FormatFloat(fps, 'f', -1, 64) + ":start_time=0:round=up:eof_action=pass," +
			"scale='min(1280,iw)':'min(1280,ih)':force_original_aspect_ratio=decrease"
		data, err := d.run(ctx, "ffmpeg", remaining*3/4,
			[]string{"-nostdin", "-filter_threads", "1", "-ss", start, "-noaccurate_seek"},
			"-map", "0:V:0", "-map_metadata", "-1", "-vf", filter, "-frames:v", strconv.Itoa(count), "-threads", "1",
			"-c:v", "mjpeg", "-q:v", "4", "-f", "image2pipe", "pipe:1")
		if err != nil {
			return nil, err
		}
		frames := make([]any, 0, count)
		for len(data) > 0 {
			end := bytes.Index(data, []byte{0xff, 0xd9})
			if end < 0 || len(frames) >= count {
				return nil, errors.New("invalid video frame output")
			}
			url, err := inline("data:image/jpeg;base64,", data[:end+2])
			if err != nil {
				return nil, err
			}
			stamp := w.Start + float64(len(frames))/fps
			frames = append(frames, map[string]any{"timestamp_seconds": stamp, "image_url": url})
			data = data[end+2:]
		}
		if len(frames) == 0 {
			return nil, errors.New("no video frames in interval")
		}
		out["frames"] = frames
	}
	if w.audio {
		length := strconv.FormatFloat(w.End-w.Start, 'f', 6, 64)
		wav, err := d.run(ctx, "ffmpeg", remaining*3/4,
			[]string{"-nostdin", "-filter_threads", "1", "-ss", start},
			"-map", "0:a:0", "-map_metadata", "-1", "-map_chapters", "-1", "-t", length, "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le",
			"-bitexact", "-f", "wav", "pipe:1")
		if err != nil {
			return nil, err
		}
		// A non-seekable WAV has placeholder sizes. Bitexact mono PCM has no LIST chunk.
		if len(wav) <= 44 || string(wav[36:40]) != "data" {
			return nil, errors.New("no audio in interval")
		}
		binary.LittleEndian.PutUint32(wav[4:], uint32(len(wav)-8))
		binary.LittleEndian.PutUint32(wav[40:], uint32(len(wav)-44))
		url, err := inline("data:audio/wav;base64,", wav)
		if err != nil {
			return nil, err
		}
		out["audio"] = map[string]any{"start_seconds": w.Start, "audio_url": url}
	}
	d.remaining = remaining
	return out, nil
}
