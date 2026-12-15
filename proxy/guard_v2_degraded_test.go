package proxy

import (
	"context"
	"slices"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2DegradedRoutingOnly(t *testing.T) {
	cfg := keywordGatewayConfig()
	c := &gin.Context{}
	before := GuardV2DegradedCount()
	e := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		return guardV2Reply{Header: req.Header, Unavailable: "provider"}, nil
	})
	check := func(count uint64) {
		t.Helper()
		got := e.text(c, &cfg, "calendar", "/v1/responses", nil)
		if got.Decision.ReasonCode != "guard_v2_degraded" || got.Decision.Enabled || got.Decision.StrikeEligible || got.Decision.Action != "" || got.Verdict.Enabled || got.Verdict.Reviewed || got.Verdict.Action != promptfilter.ActionAllow {
			t.Fatal("degradation must route without a successful or punitive decision")
		}
		if n := GuardV2DegradedCount() - before; n != count {
			t.Fatalf("degraded = %d, want %d", n, count)
		}
	}
	check(1)
	RecordGuardV2Degraded(c)
	resetPromptRequestSecurityFrame(c)
	RecordGuardV2Degraded(c) // earlier external failure in the same frame
	check(2)
	resetPromptRequestSecurityFrame(c)
	RecordGuardV2Degraded(c)
	e.check = func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
	}
	check(3) // a later pass cannot hide the earlier failure
	resetPromptRequestSecurityFrame(c)
	if got := e.text(c, &cfg, "calendar", "/v1/responses", nil); !got.Decision.Enabled || !got.Verdict.Enabled || got.Decision.Action != promptfilter.ActionAllow || GuardV2DegradedCount()-before != 3 {
		t.Fatal("degradation leaked into a new frame")
	}
}

func TestGuardV2CheckImagePrompt(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Enabled = true
	ctrl := NewGuardV2Control()
	calls := 0
	before := GuardV2DegradedCount()
	var reply guardV2Reply
	executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		if req.Header.RequestID == "" || !slices.Equal(req.Segments, []guardV2Segment{{"prompt", "calendar"}, {"style", "blue"}}) || len(req.Images) != 0 {
			t.Fatal("unexpected image studio input")
		}
		reply.Header = req.Header
		return reply, nil
	})
	executor.policy.Rules = guardV2Required
	check := func(prompt, style string, blocked, incomplete bool, want int) {
		t.Helper()
		b, i := ctrl.CheckImagePrompt(&gin.Context{}, cfg, prompt, style)
		if b != blocked || i != incomplete || calls != want {
			t.Fatalf("blocked=%t incomplete=%t calls=%d; want %t %t %d", b, i, calls, blocked, incomplete, want)
		}
	}
	check("calendar", "blue", false, false, 0)
	ctrl.current.Store(&guardV2Selection{executor: *executor})
	cfg.Enabled = false
	check("calendar", "blue", false, false, 0)
	cfg.Enabled = true
	check(" ", "blue", false, true, 0)
	check("calendar", "data:image/png;base64,AAAA", false, true, 0)
	check("calendar", "blue", false, true, 1)
	reply.Coverage = guardV2Coverage{Rules: guardV2Pass, Text: guardV2Pass}
	check("calendar", "blue", false, false, 2)
	reply = guardV2Reply{Unavailable: "provider", Coverage: guardV2Coverage{Rules: guardV2Violation}}
	check("calendar", "blue", true, false, 3)
	reply.Coverage.Rules = guardV2Pass
	check("calendar", "blue", false, false, 4)
	if GuardV2DegradedCount()-before != 1 {
		t.Fatal("unexpected image studio degradation count")
	}
}
