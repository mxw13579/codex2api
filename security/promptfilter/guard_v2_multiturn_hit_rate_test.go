package promptfilter

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// 多轮段缓存命中率基准：按线上层模式配置，在请求结构提取 + 判定管线上回放合成
// Codex 会话，统计段级精确缓存的命中/未命中。默认跳过；PROMPT_GUARD_V2_BENCH=1
// 运行，结果写到 PROMPT_GUARD_V2_HIT_RATE_OUT。d482b408 上运行时用同名的
// guardV2BenchSegmentCacheCounters 计数垫片（只加计数，不改逻辑）。

func guardV2BenchProductionConfig() Config {
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.Mode = ModeMonitor
	cfg.LogMatches = true
	cfg.Advanced.Guard.Mode = GuardModeEnforce
	cfg.Advanced.Guard.Layers = GuardLayerConfig{
		CurrentUser:       GuardLayerModeConfig{Mode: GuardModeEnforce},
		History:           GuardLayerModeConfig{Mode: GuardModeShadow},
		System:            GuardLayerModeConfig{Mode: GuardModeShadow},
		Developer:         GuardLayerModeConfig{Mode: GuardModeShadow},
		Instructions:      GuardLayerModeConfig{Mode: GuardModeShadow},
		ToolOutput:        GuardLayerModeConfig{Mode: GuardModeShadow},
		ToolArguments:     GuardLayerModeConfig{Mode: GuardModeShadow},
		SessionContext:    GuardLayerModeConfig{Mode: GuardModeShadow},
		AttachmentRefs:    GuardLayerModeConfig{Mode: GuardModeOff},
		AttachmentContent: GuardLayerModeConfig{Mode: GuardModeOff},
	}
	cfg.Advanced.Guard.Performance.AsyncShadowAuxiliaryEnabled = false
	cfg.Advanced.Enforcement.ConversationLockEnabled = false
	return NormalizeConfig(cfg)
}

type guardV2HitRateResult struct {
	Scenario      string  `json:"scenario"`
	Tier          string  `json:"tier"`
	Conversations int     `json:"conversations"`
	Turns         int     `json:"turns"`
	Requests      int     `json:"requests"`
	Hits          uint64  `json:"hits"`
	Misses        uint64  `json:"misses"`
	HitRate       float64 `json:"hit_rate_percent"`
	CacheEntries  int     `json:"cache_entries_after"`
}

func guardV2EvaluateBody(pipeline *Pipeline, cfg Config, body []byte) Decision {
	envelope := BuildEnvelopeWithModelsAndConfig(body, "/v1/responses", "gpt-5.5", "gpt-5.5", TransportHTTP, cfg)
	return pipeline.Evaluate(context.Background(), GuardRequest{Envelope: envelope, Config: cfg})
}

// guardV2ReplayConversations 以轮询方式推进多个会话：第 r 轮把每个会话推进到
// 第 (start+r) 轮。只统计 measureFrom 之后的请求。
func guardV2ReplayConversations(t *testing.T, scenario string, tier string, conversations []promptGuardSyntheticConversation, turns int, measureFrom int) guardV2HitRateResult {
	t.Helper()
	sharedExactGuardSegmentCache = newExactGuardSegmentCache()
	pipeline := NewGuardPipeline()
	cfg := guardV2BenchProductionConfig()
	if profile := os.Getenv("PROMPT_GUARD_V2_BENCH_PROFILE"); profile != "" {
		cfg = NormalizeConfig(guardV2BenchApplyProfile(t, cfg, profile))
	}
	var hits, misses uint64
	requests := 0
	for round := 1; round <= turns; round++ {
		for _, conversation := range conversations {
			turn := len(conversation.turns) - turns + round
			if turn < 1 {
				turn = 1
			}
			beforeHits, beforeMisses := guardV2BenchSegmentCacheCounters()
			_ = guardV2EvaluateBody(pipeline, cfg, conversation.requestAtTurn(turn))
			afterHits, afterMisses := guardV2BenchSegmentCacheCounters()
			if round >= measureFrom {
				hits += afterHits - beforeHits
				misses += afterMisses - beforeMisses
				requests++
			}
		}
	}
	rate := 0.0
	if hits+misses > 0 {
		rate = float64(hits) * 100 / float64(hits+misses)
	}
	return guardV2HitRateResult{
		Scenario:      scenario,
		Tier:          tier,
		Conversations: len(conversations),
		Turns:         turns,
		Requests:      requests,
		Hits:          hits,
		Misses:        misses,
		HitRate:       rate,
		CacheEntries:  sharedExactGuardSegmentCache.lru.Len(),
	}
}

func TestGuardV2MultiTurnSegmentCacheHitRate(t *testing.T) {
	if os.Getenv("PROMPT_GUARD_V2_BENCH") != "1" {
		t.Skip("set PROMPT_GUARD_V2_BENCH=1 to run the prompt guard v2 hit-rate benchmark")
	}
	previous := sharedExactGuardSegmentCache
	t.Cleanup(func() { sharedExactGuardSegmentCache = previous })

	tiers := []struct {
		name  string
		bytes int
	}{
		{name: "64KB", bytes: 64 * 1024},
		{name: "512KB", bytes: 512 * 1024},
		{name: "1.6MB", bytes: 1600 * 1024},
		{name: "5MB", bytes: 5 * 1024 * 1024},
	}
	var results []guardV2HitRateResult
	for index, tier := range tiers {
		// 单会话连续 8 轮：第 1 轮预热，统计第 2–8 轮。
		conversation := newPromptGuardSyntheticConversation(uint64(7000+index), tier.bytes)
		turns := min(8, len(conversation.turns))
		results = append(results, guardV2ReplayConversations(t, "single_conversation", tier.name, []promptGuardSyntheticConversation{conversation}, turns, 2))
	}
	// 多会话交错：256 个 512KB 会话轮询推进 6 轮，考察条目上限与淘汰对命中率的影响。
	interleaved := make([]promptGuardSyntheticConversation, 0, 256)
	for index := 0; index < 256; index++ {
		interleaved = append(interleaved, newPromptGuardSyntheticConversation(uint64(90000+index), 512*1024))
	}
	results = append(results, guardV2ReplayConversations(t, "interleaved_256_conversations", "512KB", interleaved, 6, 2))
	// 更多并发会话：1024 个 64KB 会话轮询推进 3 轮，活跃条目超过旧默认上限 4096。
	crowded := make([]promptGuardSyntheticConversation, 0, 1024)
	for index := 0; index < 1024; index++ {
		crowded = append(crowded, newPromptGuardSyntheticConversation(uint64(200000+index), 64*1024))
	}
	results = append(results, guardV2ReplayConversations(t, "interleaved_1024_conversations", "64KB", crowded, 3, 2))

	var encoded []byte
	for _, result := range results {
		line, _ := json.Marshal(result)
		t.Log(string(line))
		encoded = append(encoded, line...)
		encoded = append(encoded, '\n')
	}
	if path := os.Getenv("PROMPT_GUARD_V2_HIT_RATE_OUT"); path != "" {
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatalf("write hit-rate output: %v", err)
		}
	}
	fmt.Fprint(os.Stderr, string(encoded))
}
