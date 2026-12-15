package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
)

func TestPromptAdapterUnclassifiedNonPunitiveWithoutBody(t *testing.T) {
	for _, tc := range []struct {
		name            string
		enabled, active bool
	}{
		{"prechecks_only", true, false},
		{"incomplete_v2_input", true, true},
		{"master_off", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db := newPromptConversationLockTestHandler(t)
			defer h.store.Stop()
			setPromptLockConfig(h, func(cfg *promptfilter.Config) {
				cfg.Enabled = tc.enabled
				cfg.LogMatches = true
				cfg.Advanced.TemplateBlockEnabled = false
				cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
			})
			calls := bindPromptTestUnavailableLoopback(t, h)
			if !tc.active {
				h.guardV2Control.Deactivate()
			}
			body := []byte(`{"input":[{"type":"future_replay_item","text":"private synthetic marker"}]}`)
			c, w := promptLockSigned(t, "adapter-"+tc.name, promptLockSessionA, body)
			stopped := h.InspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5", nil)
			if tc.enabled && tc.active {
				// An unknown input shape is missing coverage, not a service outage.
				if !stopped || w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
					t.Fatalf("expected incomplete review: stopped=%t status=%d", stopped, w.Code)
				}
			} else if stopped || c.Writer.Written() {
				t.Fatalf("inactive review stopped business: status=%d", w.Code)
			}
			if calls.Load() != 0 || promptRequestSecurityState(c).guardV2Degraded {
				t.Fatalf("unclassified input dispatched or degraded: calls=%d", calls.Load())
			}
			assertNoPromptPolicyPenaltyHeaders(t, w.Header())
			if strings.Contains(w.Body.String(), "private synthetic marker") || strings.Contains(w.Body.String(), "future_replay_item") {
				t.Fatal("response disclosed unclassified input")
			}
			if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks != 0 || users != 0 || fingerprints != 0 {
				t.Fatal("unclassified input created restrictions")
			}
			waitPromptFilterAuditIdle(t, db)
			if logs, err := db.ListPromptFilterLogs(t.Context(), 10); err != nil || len(logs) != 0 {
				t.Fatalf("unclassified input persisted in prompt logs: rows=%d err=%v", len(logs), err)
			}
			if _, total, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{Page: 1, PageSize: 10}); err != nil || total != 0 {
				t.Fatalf("unclassified input generated risk profiles: %d err=%v", total, err)
			}
		})
	}
}
