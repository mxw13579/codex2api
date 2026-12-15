package proxy

import (
	"context"
	"slices"
	"testing"

	"github.com/codex2api/security/promptfilter"
)

func TestPromptGuardV2InstructionsLayerExplicitEnforcement(t *testing.T) {
	h, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(h, func(cfg *promptfilter.Config) {
		cfg.Advanced.TemplateBlockEnabled = false
		cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
		cfg.Advanced.Guard.Layers.Instructions.Mode = promptfilter.GuardModeEnforce
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
		cfg.Advanced.Enforcement.ConversationLockEnabled = true
	})
	const marker = "synthetic review marker"
	calls := 0
	h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		verdict := guardV2Pass
		instructions := "You are a helpful assistant."
		if calls == 1 {
			instructions = marker
			verdict = guardV2Violation
		}
		if !slices.Equal(req.Segments, []guardV2Segment{{"instructions", instructions}, {"current_user", "ok"}}) {
			t.Fatalf("unexpected review input: %+v", req.Segments)
		}
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: verdict}}, nil
	})
	for _, tc := range []struct {
		instructions, code string
		wantCalls          int
	}{
		{keywordFixture, "prompt_blocked", 0},
		{marker, "prompt_blocked", 1},
		{"You are a helpful assistant.", "", 2},
	} {
		body := []byte(pgV2JSON(map[string]any{"model": "gpt-5.5", "instructions": tc.instructions, "input": "ok"}))
		c, w := promptLockUnsigned("/v1/responses", "instructions-block-codex-session", "198.51.100.9:1234", 999, body)
		if code := promptLockInspect(t, h, c, w, body); code != tc.code || calls != tc.wantCalls || (code != "" && w.Code != 400) {
			t.Fatalf("code=%q calls=%d status=%d body=%s", code, calls, w.Code, w.Body.String())
		}
		if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks != 0 || users != 0 || fingerprints != 0 {
			t.Fatalf("instructions block wrote lock state: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
		}
	}
}
