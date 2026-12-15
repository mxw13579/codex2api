package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const guardLocalKeyword = "orchid poster demo"

type guardLocalSample struct {
	name    string
	body    []byte
	current int
	digests int
}

// Both trees run the same fixtures and timed loop. local_smoke.py substitutes
// only the version-specific adapter below when building the old benchmark.
func BenchmarkGuardLocal(b *testing.B) {
	gin.SetMode(gin.TestMode)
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
	const marker = "synthetic-private-marker"
	candidate := marker + strings.Repeat("x", 3348-len(marker))
	for _, tc := range []struct {
		name    string
		prior   []message
		current string
		digests int
	}{
		{"256B", nil, fill(prose, 256), 0},
		{"16KiB", nil, fill(prose, 16<<10), 1},
		{"Code160KiB", nil, fill("total += prices[item] * amount;\n", 160<<10), 0},
		{"History768KiB", history, "Summarize the planting dates.", 0},
		{"OneByteMiss", nil, candidate[:3347] + "y", 1},
		{"TemplateSample", nil, candidate, 1},
		{"KeywordSample", nil, guardLocalKeyword + " " + fill(prose, 4095-len(guardLocalKeyword)), 1},
	} {
		body, err := json.Marshal(map[string]any{"model": "gpt-5.5", "input": append(tc.prior, message{"user", tc.current})})
		if err != nil {
			b.Fatal(err)
		}
		// Eligibility is not evidence of a live template check. The new adapter
		// also asserts the exact matcher and keyword counter deltas after timing.
		if n := len(promptfilter.TemplateDigests(gjson.ParseBytes(body))); n != tc.digests {
			b.Fatalf("%s: %d candidate digests, want %d", tc.name, n, tc.digests)
		}
		benchmarkGuardLocalModes(b, guardLocalSample{tc.name, body, len(tc.current), tc.digests})
	}
}

func (s guardLocalSample) measure(b *testing.B, h *Handler, block bool, legacyEnvelopes int) {
	const endpoint = "/v1/responses"
	engine := gin.New()
	inspect := func() *gin.Context {
		c := gin.CreateTestContextOnly(httptest.NewRecorder(), engine)
		c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(s.body))
		c.Request.Header.Set("Content-Type", "application/json")
		stopped := h.InspectPromptFilterOpenAI(c, s.body, endpoint, "gpt-5.5", nil)
		if stopped != block || c.Writer.Written() != block || (block && c.Writer.Status() != 400) || (!block && c.IsAborted()) {
			b.Fatalf("expected block=%t, got stopped=%t status=%d", block, stopped, c.Writer.Status())
		}
		return c
	}
	// Warm prepared snapshots and verify the live path outside timing.
	if got := promptRequestEnvelopeBuildCount(inspect()); got != legacyEnvelopes {
		b.Fatalf("built %d legacy envelopes, want %d", got, legacyEnvelopes)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		inspect()
	}
	b.StopTimer()
	b.ReportMetric(float64(s.current), "current-B")
	b.ReportMetric(float64(len(s.body)), "json-B")
	b.ReportMetric(float64(s.digests), "eligible/op")
}

// Version-specific adapter.
func benchmarkGuardLocalModes(b *testing.B, s guardLocalSample) {
	phrases := []string{guardLocalKeyword}
	for i := 1; i < 256; i++ {
		phrases = append(phrases, fmt.Sprintf("synthetic flower %03d", i))
	}
	for _, mode := range []string{"AC", "TemplateAC"} {
		b.Run(fmt.Sprintf("%s/%s", s.name, mode), func(b *testing.B) {
			cfg := promptGuardTestConfig()
			cfg.LogMatches = false
			cfg.Advanced.TemplateBlockEnabled = mode == "TemplateAC"
			cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: promptfilter.KeywordPreblockModeBlock, Phrases: phrases}
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			live := h.store.GetPromptFilterConfigSnapshot()
			if live.Advanced.TemplateBlockEnabled != cfg.Advanced.TemplateBlockEnabled || !promptfilter.KeywordPreblockEnabled(live) ||
				len(live.Advanced.KeywordPreblock.Phrases) != len(phrases) || h.requestGuardV2(nil) != nil {
				b.Fatal("unexpected template, keyword or external review configuration")
			}
			// Only the test overlay gives this sample a matching fingerprint.
			check := mode == "TemplateAC" && s.digests != 0
			templateHit := check && s.name == "TemplateSample" && promptfilter.MatchBlockedTemplates(promptfilter.TemplateDigests(gjson.ParseBytes(s.body)))
			keywordHit := s.name == "KeywordSample"
			before := promptfilter.LocalTemplateStats()
			ac := promptfilter.KeywordPreblockStatsSnapshot()
			degraded := GuardV2DegradedCount()
			s.measure(b, h, templateHit || keywordHit, 0)
			after := promptfilter.LocalTemplateStats()
			end := promptfilter.KeywordPreblockStatsSnapshot()
			report := func(label string, delta uint64, expected bool) {
				var want uint64
				if expected {
					want = uint64(b.N) + 1 // includes the untimed warm-up
				}
				if delta != want {
					b.Fatalf("%s delta %d, want %d", label, delta, want)
				}
				b.ReportMetric(float64(delta)/float64(b.N+1), label+"/op")
			}
			report("digests", after.Checks-before.Checks, check) // all eligible samples have one
			report("template-blocks", after.Blocks-before.Blocks, templateHit)
			report("ac-checks", end.Checks-ac.Checks, !templateHit)
			report("ac-blocks", end.Blocks-ac.Blocks, keywordHit)
			b.ReportMetric(float64(len(phrases)), "ac-phrases")
			if !after.Ready || GuardV2DegradedCount() != degraded {
				b.Fatal("missing local templates or degraded review")
			}
		})
	}
}
