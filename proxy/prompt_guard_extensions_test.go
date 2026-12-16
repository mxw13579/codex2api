package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/codex2api/cache"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// Retired data may still exist for rollback. Even a QUEUE_BUDGET record
// must not be read, overwritten, or cleared by the replacement pipeline.
type retiredPromptCacheProbe struct {
	cache.TokenCache
	t *testing.T
}

const promptSessionCorrelationNamespace = "prompt-filter-session-correlation"

func (p *retiredPromptCacheProbe) check(op, namespace string) {
	p.t.Helper()
	switch namespace {
	case "prompt-filter-sidecar-cache", "prompt-filter-risk", "prompt-filter-extension-breaker",
		"prompt-filter-attachment-cache", promptSessionCorrelationNamespace:
		p.t.Errorf("unexpected %s in retired namespace %s", op, namespace)
	}
}

func (p *retiredPromptCacheProbe) GetRuntime(ctx context.Context, namespace, key string) (json.RawMessage, bool, error) {
	p.check("read", namespace)
	if namespace == "prompt-filter-sidecar-cache" {
		return json.RawMessage(`{"action":"warn","score":60,"tier":" queue_budget "}`), true, nil
	}
	return p.TokenCache.GetRuntime(ctx, namespace, key)
}

func (p *retiredPromptCacheProbe) SetRuntime(ctx context.Context, namespace, key string, value json.RawMessage, ttl time.Duration) error {
	p.check("write", namespace)
	return p.TokenCache.SetRuntime(ctx, namespace, key, value, ttl)
}

func (p *retiredPromptCacheProbe) DeleteRuntime(ctx context.Context, namespace, key string) error {
	p.check("delete", namespace)
	return p.TokenCache.DeleteRuntime(ctx, namespace, key)
}

func (p *retiredPromptCacheProbe) AcquireLease(ctx context.Context, namespace, key, owner string, ttl time.Duration) (bool, error) {
	p.check("lease", namespace)
	return p.TokenCache.AcquireLease(ctx, namespace, key, owner, ttl)
}

func TestSidecarQueueBudgetAndLegacyScoringNeverUsed(t *testing.T) {
	cfg := promptSessionTestConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	// Simulate an existing installation with all legacy sampling enabled.
	sc := &cfg.Advanced.Sidecar
	sc.Enabled, sc.ScanCleanEnabled, sc.SamplePercent, sc.CacheTTLSeconds = true, true, 100, 300
	sc.BaseURL = templateNoOutbound(t)
	cfg.Advanced.Risk.Enabled = true
	h := newPromptGuardTestHandler(promptfilter.NormalizeConfig(cfg))
	defer h.store.Stop()
	h.SetRuntimeCache(&retiredPromptCacheProbe{TokenCache: h.cache, t: t})
	calls := 0
	executor := fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
		calls++
		return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
	})
	body := templateMissBody()
	before := promptfilter.LocalTemplateStats()
	for i, active := range []*guardV2Executor{nil, executor, executor, nil} {
		h.guardV2 = active
		c, _ := signedNewAPIPolicyContext(t, "fixture-"+strconv.Itoa(i), newAPIIdentity{UserID: "42", ClientIP: "203.0.113.8"}, "/v1/responses", body)
		addSignedNewAPIPolicyMeta(t, c, newAPIPolicyMeta{
			Profile: promptfilter.GuardProfileBalanced, Mode: promptfilter.GuardModeEnforce, Provider: string(promptfilter.ModelFamilyOpenAI),
			Protocol: string(promptfilter.ProtocolResponses), SessionFingerprint: promptSessionTestFingerprint("fixture-session"),
		}, true)
		if h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
			t.Fatalf("request %d unexpectedly blocked", i)
		}
		if want := []int{0, 1, 2, 2}[i]; calls != want {
			t.Fatalf("request %d: V2 calls=%d, want %d", i, calls, want)
		}
	}
	assertTemplateDelta(t, before, 4, 0)
}

func TestPromptSessionWebSocketEventIDSeparatesLogicalTurns(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	for _, id := range []string{"responses:7", "responses:8"} {
		c.Set(promptGuardPolicyEventIDContextKey, id)
		if got := promptGuardPolicyEventID(c); got != id {
			t.Fatalf("logical WebSocket event = %q, want %q", got, id)
		}
	}
	c.Set(promptGuardPolicyEventIDContextKey, "invalid event")
	if promptGuardPolicyEventID(c) != "" {
		t.Fatal("invalid event ID accepted")
	}
}

func promptSessionTestConfig() promptfilter.Config {
	cfg := promptGuardTestConfig()
	cfg.Advanced.NewAPI.Enabled = true
	cfg.Advanced.NewAPI.MaxClockSkewSeconds = 300
	cfg.Advanced.Session.Enabled = true
	cfg.Advanced.Session.RequireSignedIdentity = true
	cfg.Advanced.Session.CombineShortFragments = false
	cfg.Advanced.Session.WindowSeconds = 300
	cfg.Advanced.Session.MaxFragments = 3
	cfg.Advanced.Session.MaxTextLength = 4096
	return promptfilter.NormalizeConfig(cfg)
}

func promptSessionTestFingerprint(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:16])
}
