package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// 提示词防护 v2 基准：按线上层模式配置，对 64KB / 512KB / 1.6MB / 5MB 四档合成
// Codex 多轮请求，测同步检查（evaluatePromptGuardWithConfig）的单请求耗时与内存
// 分配。默认跳过；设置 PROMPT_GUARD_V2_BENCH=1 运行，结果以 JSON 行写到
// PROMPT_GUARD_V2_BENCH_OUT（未设置时只打印到测试日志）。同一文件可原样拷到
// d482b408 的临时导出中运行，得到改前数字。

func promptGuardV2ProductionLayerConfig() promptfilter.Config {
	cfg := promptfilter.RecommendedConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeMonitor
	cfg.LogMatches = true
	cfg.Advanced.Guard.Mode = promptfilter.GuardModeEnforce
	cfg.Advanced.Guard.Layers = promptfilter.GuardLayerConfig{
		CurrentUser:       promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeEnforce},
		History:           promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		System:            promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		Developer:         promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		Instructions:      promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		ToolOutput:        promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		ToolArguments:     promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		SessionContext:    promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow},
		AttachmentRefs:    promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeOff},
		AttachmentContent: promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeOff},
	}
	cfg.Advanced.Guard.Performance.AsyncShadowAuxiliaryEnabled = false
	// 会话锁与本基准无关，关闭以免本地拦截后的锁定影响后续样本。
	cfg.Advanced.Enforcement.ConversationLockEnabled = false
	return promptfilter.NormalizeConfig(cfg)
}

type promptGuardV2BenchResult struct {
	Tier             string  `json:"tier"`
	Scenario         string  `json:"scenario"`
	Samples          int     `json:"samples"`
	RequestBytes     int     `json:"request_bytes_avg"`
	P50Millis        float64 `json:"p50_ms"`
	P99Millis        float64 `json:"p99_ms"`
	MeanMillis       float64 `json:"mean_ms"`
	AllocBytesPerReq uint64  `json:"alloc_bytes_per_req"`
	AllocsPerReq     uint64  `json:"allocs_per_req"`
	BlockedSamples   int     `json:"blocked_samples"`
}

func newPromptGuardV2BenchHandler(t *testing.T) *Handler {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "codex2api.db"))
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	cfg := promptGuardV2ProductionLayerConfig()
	if profile := os.Getenv("PROMPT_GUARD_V2_BENCH_PROFILE"); profile != "" {
		cfg = promptfilter.NormalizeConfig(promptGuardV2BenchApplyProfile(t, cfg, profile))
	}
	store.SetPromptFilterConfig(cfg)
	return NewHandler(store, db, nil, nil)
}

func promptGuardV2Evaluate(h *Handler, body []byte) promptGuardEvaluation {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	cfg := h.promptFilterConfigForRequest(c)
	return h.evaluatePromptGuardWithConfig(c, cfg, body, nil, "/v1/responses", "gpt-5.5", promptfilter.TransportHTTP)
}

type promptGuardV2Sample struct {
	elapsed    time.Duration
	allocBytes uint64
	allocs     uint64
	bytes      int
	blocked    bool
}

func promptGuardV2Measure(h *Handler, body []byte) promptGuardV2Sample {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	evaluation := promptGuardV2Evaluate(h, body)
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	return promptGuardV2Sample{
		elapsed:    elapsed,
		allocBytes: after.TotalAlloc - before.TotalAlloc,
		allocs:     after.Mallocs - before.Mallocs,
		bytes:      len(body),
		blocked:    evaluation.Decision.Action == promptfilter.ActionBlock,
	}
}

func summarizePromptGuardV2Samples(tier string, scenario string, samples []promptGuardV2Sample) promptGuardV2BenchResult {
	durations := make([]time.Duration, len(samples))
	var totalAlloc, totalAllocs uint64
	var totalBytes int
	var totalElapsed time.Duration
	blocked := 0
	for index, sample := range samples {
		durations[index] = sample.elapsed
		totalAlloc += sample.allocBytes
		totalAllocs += sample.allocs
		totalBytes += sample.bytes
		totalElapsed += sample.elapsed
		if sample.blocked {
			blocked++
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	percentile := func(p float64) float64 {
		if len(durations) == 0 {
			return 0
		}
		index := int(p*float64(len(durations)-1) + 0.5)
		return float64(durations[index]) / float64(time.Millisecond)
	}
	count := max(1, len(samples))
	return promptGuardV2BenchResult{
		Tier:             tier,
		Scenario:         scenario,
		Samples:          len(samples),
		RequestBytes:     totalBytes / count,
		P50Millis:        percentile(0.50),
		P99Millis:        percentile(0.99),
		MeanMillis:       float64(totalElapsed) / float64(count) / float64(time.Millisecond),
		AllocBytesPerReq: totalAlloc / uint64(count),
		AllocsPerReq:     totalAllocs / uint64(count),
		BlockedSamples:   blocked,
	}
}

var promptGuardV2Tiers = []struct {
	name    string
	bytes   int
	samples int
}{
	{name: "64KB", bytes: 64 * 1024, samples: 60},
	{name: "512KB", bytes: 512 * 1024, samples: 40},
	{name: "1.6MB", bytes: 1600 * 1024, samples: 30},
	{name: "5MB", bytes: 5 * 1024 * 1024, samples: 20},
}

func TestPromptGuardV2SyncCheckBenchmark(t *testing.T) {
	if os.Getenv("PROMPT_GUARD_V2_BENCH") != "1" {
		t.Skip("set PROMPT_GUARD_V2_BENCH=1 to run the prompt guard v2 benchmark")
	}
	gin.SetMode(gin.TestMode)
	h := newPromptGuardV2BenchHandler(t)
	// 预热：编译引擎等一次性成本不计入样本。
	_ = promptGuardV2Evaluate(h, newPromptGuardSyntheticConversation(1, 64*1024).requestAtTurn(1))

	var results []promptGuardV2BenchResult
	for tierIndex, tier := range promptGuardV2Tiers {
		cold := make([]promptGuardV2Sample, 0, tier.samples)
		warm := make([]promptGuardV2Sample, 0, tier.samples)
		for sample := 0; sample < tier.samples; sample++ {
			seed := uint64(1000*(tierIndex+1) + sample)
			conversation := newPromptGuardSyntheticConversation(seed, tier.bytes)
			last := len(conversation.turns)
			// 冷：全新会话的最终请求，所有段都未缓存。
			cold = append(cold, promptGuardV2Measure(h, conversation.requestAtTurn(last)))
			// 多轮：同一会话的下一轮（新增一轮工具调用与新的用户输入）。先发上一轮
			// 预热段缓存，再测本轮。为避免与冷样本共享缓存，这里换一个种子。
			next := newPromptGuardSyntheticConversation(seed+500000, tier.bytes)
			nextLast := len(next.turns)
			_ = promptGuardV2Evaluate(h, next.requestAtTurn(nextLast-1))
			warm = append(warm, promptGuardV2Measure(h, next.requestAtTurn(nextLast)))
		}
		results = append(results,
			summarizePromptGuardV2Samples(tier.name, "cold", cold),
			summarizePromptGuardV2Samples(tier.name, "multi_turn_next", warm),
		)
	}
	var encoded []byte
	for _, result := range results {
		line, _ := json.Marshal(result)
		t.Log(string(line))
		encoded = append(encoded, line...)
		encoded = append(encoded, '\n')
	}
	if path := os.Getenv("PROMPT_GUARD_V2_BENCH_OUT"); path != "" {
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatalf("write benchmark output: %v", err)
		}
	}
	fmt.Fprint(os.Stderr, string(encoded))
}
