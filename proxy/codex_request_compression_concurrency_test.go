package proxy

import (
	"bytes"
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// compressionFixtureBodies 生成一批确定性的请求体：小包、>128 KB、>1 MB 各至少一个。
// 内容混合重复的 JSON 结构和伪随机文本，既有长匹配也有不可压缩片段。
func compressionFixtureBodies() [][]byte {
	rng := rand.New(rand.NewSource(20261205))
	makeBody := func(target int) []byte {
		var buf bytes.Buffer
		buf.WriteString(`{"model":"gpt-5","stream":true,"input":[`)
		for i := 0; buf.Len() < target; i++ {
			if i > 0 {
				buf.WriteByte(',')
			}
			fmt.Fprintf(&buf, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d `, i)
			n := 64 + rng.Intn(512)
			for j := 0; j < n; j++ {
				buf.WriteByte(byte('a' + rng.Intn(26)))
				if rng.Intn(9) == 0 {
					buf.WriteByte(' ')
				}
			}
			buf.WriteString(`"}]}`)
		}
		buf.WriteString(`]}`)
		return buf.Bytes()
	}
	return [][]byte{
		makeBody(512),
		makeBody(16 << 10),
		makeBody(200 << 10),  // > 128 KB
		makeBody(1300 << 10), // > 1 MB
	}
}

// 显式设置编码器并发度后，输出必须与旧配置（仅 SpeedDefault）逐字节一致：
// 压缩后的字节是上游请求指纹的一部分。
func TestCodexRequestZstdEncoderOutputMatchesLegacyConfig(t *testing.T) {
	legacy, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	defer legacy.Close()

	shared := codexRequestZstdEncoder()
	if shared == nil {
		t.Fatal("共享编码器为 nil")
	}
	bodies := compressionFixtureBodies()
	if len(bodies[2]) <= 128<<10 || len(bodies[3]) <= 1<<20 {
		t.Fatalf("测试数据尺寸不符合预期: %d, %d", len(bodies[2]), len(bodies[3]))
	}
	// 跑两轮，让共享池里的编码器复用过一次（带历史缓冲）后再比对。
	for round := 0; round < 2; round++ {
		for i, body := range bodies {
			want := legacy.EncodeAll(body, nil)
			got := shared.EncodeAll(body, nil)
			if !bytes.Equal(got, want) {
				t.Fatalf("round %d body %d (%d 字节): 输出与旧配置不一致 (got %d 字节, want %d 字节)",
					round, i, len(body), len(got), len(want))
			}
		}
	}
}

// 并发度 8 下 32 个协程同时压缩：不死锁、每个结果都能解压回原文。
func TestCompressCodexRequestBodyConcurrent(t *testing.T) {
	withCompressionSetting(t, true)
	t.Setenv("CODEX_REQUEST_COMPRESSION", "")

	bodies := compressionFixtureBodies()
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			decoder, err := zstd.NewReader(nil)
			if err != nil {
				errs <- fmt.Errorf("worker %d: zstd.NewReader: %w", w, err)
				return
			}
			defer decoder.Close()
			for k := 0; k < len(bodies); k++ {
				body := bodies[(w+k)%len(bodies)]
				out, encoding := CompressCodexRequestBody(body)
				if encoding != "zstd" {
					errs <- fmt.Errorf("worker %d: Content-Encoding = %q, want zstd", w, encoding)
					return
				}
				plain, err := decoder.DecodeAll(out, nil)
				if err != nil {
					errs <- fmt.Errorf("worker %d: 解压失败: %w", w, err)
					return
				}
				if !bytes.Equal(plain, body) {
					errs <- fmt.Errorf("worker %d: 解压结果与原文不一致", w)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
