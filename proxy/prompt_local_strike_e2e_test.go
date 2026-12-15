package proxy

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
)

// 兼容旧配置时，关键词只拒绝本次请求；只有明确的上游拒绝才触发处罚和会话锁。
func TestKeywordBlockNeverEmitsLocalStrikeBeforeSignedUpstreamRefusal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name    string
		enabled bool
	}{
		{"legacy_strike_enabled", true},
		{"legacy_strike_disabled", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, db := newPromptConversationLockTestHandler(t)
			enableLockTestKeyword(handler)
			cfg := handler.store.GetPromptFilterConfig()
			cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = tc.enabled
			handler.store.SetPromptFilterConfig(cfg)

			hit := promptRequestBody(t, keywordFixture)
			for _, id := range []string{"local-strike-first", "local-strike-repeat"} {
				c, w := promptLockSigned(t, id, promptLockSessionA, hit)
				if !handler.inspectPromptFilterOpenAI(c, hit, "/v1/responses", "gpt-5.5") {
					t.Fatalf("%s: keyword hit forwarded", id)
				}
				meta := policyDecisionMetadataFromHeaders(w.Header())
				if w.Code != http.StatusBadRequest || meta.ReasonCode != promptKeywordBlockReasonCode || meta.StrikeEligible {
					t.Fatalf("%s: status=%d metadata=%+v", id, w.Code, meta)
				}
				assertNoPromptInputLocks(t, handler)
			}

			clean := promptRequestBody(t, "ordinary follow-up")
			c, w := promptLockSigned(t, "local-strike-clean", promptLockSessionA, clean)
			if handler.inspectPromptFilterOpenAI(c, clean, "/v1/responses", "gpt-5.5") {
				t.Fatal("keyword rejection restricted a normal follow-up")
			}
			identity, ok := handler.resolvePromptConversationLockIdentity(c, handler.promptFilterConfigForRequest(c), clean)
			if !ok || identity.SessionFingerprint != promptLockSessionA {
				t.Fatalf("missing signed session identity: %+v", identity)
			}
			recordLockTestRefusal(t, handler, c)
			meta := policyDecisionMetadataFromHeaders(w.Header())
			if meta.ReasonCode != newAPIUpstreamCyberPolicyReasonCode || !meta.StrikeEligible {
				t.Fatalf("explicit upstream refusal did not emit a strike: %+v", meta)
			}

			retry, w := promptLockSigned(t, "local-strike-locked", promptLockSessionA, clean)
			if !handler.inspectPromptFilterOpenAI(retry, clean, "/v1/responses", "gpt-5.5") {
				t.Fatal("locked session forwarded after upstream refusal")
			}
			repeat := policyDecisionMetadataFromHeaders(w.Header())
			if repeat.ReasonCode != promptConversationLockedReasonCode || repeat.StrikeEligible {
				t.Fatalf("locked retry metadata=%+v", repeat)
			}
			lock, err := db.GetActivePromptConversationLock(t.Context(), identity.LockKey)
			if err != nil || lock == nil || lock.TriggerCount != 1 || lock.DecisionID != meta.DecisionID {
				t.Fatalf("expected exactly one upstream trigger: lock=%+v err=%v", lock, err)
			}
		})
	}
}
