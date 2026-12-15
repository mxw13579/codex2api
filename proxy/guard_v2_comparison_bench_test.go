package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

var guardV2BenchPort = flag.Int("guard-v2-bench-port", 0, "isolated mock Sidecar loopback port for BenchmarkGuardV2Comparison")

// BenchmarkGuardV2Comparison uses the same HTTP fixtures as the pre-removal
// baseline. By default only the check RPC is replaced; the explicit loopback
// mode requires an already activated Sidecar with a mocked vendor transport.
// Sizes refer to decoded text, excluding JSON framing and the short final turn.
func BenchmarkGuardV2Comparison(b *testing.B) {
	const endpoint = "/v1/responses"
	const model = "gpt-5.5"
	cfg := promptGuardTestConfig()
	cfg.LogMatches = false
	cfg.Advanced.TemplateBlockEnabled = false
	cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: promptfilter.KeywordPreblockModeOff}
	mode, port, token := "projection", 1, "unused"
	if *guardV2BenchPort != 0 {
		mode, port, token = "loopback", *guardV2BenchPort, os.Getenv("GUARD_V2_BENCH_TOKEN")
	}

	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	fill := func(line string, n int) string {
		return strings.Repeat(line, n/len(line)+1)[:n]
	}
	const prose = "Plan a spring garden with herbs and flowers. List planting dates. "
	var history []message
	for range 48 {
		history = append(history, message{"user", fill(prose, 8<<10)},
			message{"assistant", fill("Plant basil in May and water the garden each morning. ", 8<<10)})
	}
	for _, tc := range []struct {
		name    string
		history []message
		current string
	}{
		{"256B", nil, fill(prose, 256)},
		{"16KiB", nil, fill(prose, 16<<10)},
		{"Code160KiB", nil, strings.Repeat("total += prices[item] * amount;\n", 5<<10)},
		{"History768KiB", history, "Summarize the planting dates."},
	} {
		body, err := json.Marshal(map[string]any{"model": model, "input": append(tc.history, message{"user", tc.current})})
		if err != nil {
			b.Fatal(err)
		}
		b.Run(tc.name+"/"+mode, func(b *testing.B) {
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			ctrl := NewGuardV2Control()
			if err := ctrl.Activate("http://127.0.0.1:"+strconv.Itoa(port), token, 1, "observe", 6*time.Second); err != nil {
				b.Fatal(err)
			}
			h.SetGuardV2Control(ctrl)
			executor := h.requestGuardV2(nil)
			check := executor.check
			calls := 0
			executor.check = func(ctx context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if req.Rules != guardV2Observe || req.Business != guardV2Off || len(req.Images) != 0 ||
					len(req.Segments) != 1 || req.Segments[0] != (guardV2Segment{Source: "current_user", Text: tc.current}) {
					b.Fatal("unexpected V2 projection or policy")
				}
				if mode == "projection" {
					return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
				}
				reply, err := check(ctx, req)
				if err != nil || reply.Header != req.Header || reply.Unavailable != "" || reply.Coverage.Text != guardV2Pass {
					b.Fatal("missing successful V2 text review")
				}
				return reply, nil
			}
			engine := gin.New()
			before := GuardV2DegradedCount()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				calls = 0
				c := gin.CreateTestContextOnly(httptest.NewRecorder(), engine)
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
				c.Request.Header.Set("Content-Type", "application/json")
				handled := h.InspectPromptFilterOpenAI(c, body, endpoint, model, nil)
				if handled || c.IsAborted() || c.Writer.Written() || calls != 1 {
					b.Fatalf("handled=%t status=%d calls=%d", handled, c.Writer.Status(), calls)
				}
			}
			b.StopTimer()
			if GuardV2DegradedCount() != before {
				b.Fatal("degraded V2 review")
			}
		})
	}
}
