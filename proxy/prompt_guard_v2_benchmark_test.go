package proxy

import (
	"testing"

	"github.com/codex2api/security/promptfilter"
)

// Historical layer settings are still consumed by evidence rebuild tests.
// They do not select a request-time reviewer.
func promptGuardV2ProductionLayerConfig() promptfilter.Config {
	cfg := promptfilter.RecommendedConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeMonitor
	cfg.LogMatches = true
	cfg.Advanced.Guard.Mode = promptfilter.GuardModeEnforce
	shadow := promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeShadow}
	off := promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeOff}
	cfg.Advanced.Guard.Layers = promptfilter.GuardLayerConfig{
		CurrentUser: promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeEnforce},
		History:     shadow, System: shadow, Developer: shadow, Instructions: shadow,
		ToolOutput: shadow, ToolArguments: shadow, SessionContext: shadow,
		AttachmentRefs: off, AttachmentContent: off,
	}
	cfg.Advanced.Guard.Performance.AsyncShadowAuxiliaryEnabled = false
	cfg.Advanced.Enforcement.ConversationLockEnabled = false
	return promptfilter.NormalizeConfig(cfg)
}

// Measure the local keyword path on long synthetic conversations. This does
// not include template matching or a provider and is not the release comparison.
func BenchmarkPromptGuardKeywordPrecheck(b *testing.B) {
	for _, tier := range []struct {
		name string
		size int
	}{{"64KiB", 64 << 10}, {"512KiB", 512 << 10}, {"1600KiB", 1600 << 10}, {"5MiB", 5 << 20}} {
		b.Run(tier.name, func(b *testing.B) {
			conversation := newPromptGuardSyntheticConversation(1, tier.size)
			body := conversation.requestAtTurn(len(conversation.turns))
			cfg := keywordGatewayConfig()
			cfg.Advanced.KeywordPreblock.Phrases = []string{"synthetic coding assistant"}
			h := newPromptGuardTestHandler(cfg)
			defer h.store.Stop()
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := evaluatePromptGuardTestBody(h, body); got.Decision.ReasonCode != promptKeywordBlockReasonCode {
					b.Fatalf("missing instructions hit: %+v", got.Decision)
				}
			}
		})
	}
}
