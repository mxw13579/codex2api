package proxy

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
)

// Unlike the old scored previews, request-only decisions sign and persist no
// prompt evidence, even with logging enabled and a verified original body.
func TestPromptGuardPrecheckPriorityAndRedactedAudit(t *testing.T) {
	for _, tc := range []struct {
		name, reason, source string
		body                 []byte
		checks, blocks       uint64
	}{
		{"template-first", promptTemplateBlockReasonCode, "template_block", templateOverlapBody(templateTestText()), 1, 1},
		{"keyword-next", promptKeywordBlockReasonCode, "keyword_block", templateOverlapBody(templateMissText()), 1, 0},
		{"keyword-only", promptKeywordBlockReasonCode, "keyword_block", templateOverlapBody(templateTestText()), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db := newPromptConversationLockTestHandler(t)
			h.matchTemplates = matchTemplateFixture
			url := templateNoOutbound(t)
			setPromptLockConfig(h, func(cfg *promptfilter.Config) {
				cfg.LogMatches = true
				cfg.Advanced.TemplateBlockEnabled = tc.checks > 0
				cfg.Advanced.Sidecar.BaseURL = url
				cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{templateTestMarker}}
			})
			h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
				t.Fatal("precheck block dispatched for review")
				return guardV2Reply{}, nil
			})
			body := tc.body
			templates := promptfilter.LocalTemplateStats()
			c, w := promptLockSigned(t, "precheck-"+tc.name, promptLockSessionA, body)
			before := GuardV2DegradedCount()
			checks := promptfilter.KeywordPreblockStatsSnapshot().Checks
			if !h.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") || w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), templateTestMarker) {
				t.Fatalf("unexpected response: %d %s", w.Code, w.Body.String())
			}
			wantChecks := uint64(1)
			if tc.reason == promptTemplateBlockReasonCode {
				wantChecks = 0
			}
			assertTemplateDelta(t, templates, tc.checks, tc.blocks)
			if GuardV2DegradedCount() != before || promptfilter.KeywordPreblockStatsSnapshot().Checks-checks != wantChecks {
				t.Fatal("wrong precheck order or degradation count")
			}
			m := policyDecisionMetadataFromHeaders(w.Header())
			if m.DecisionID == "" || m.ReasonCode != tc.reason || m.StrikeEligible {
				t.Fatalf("invalid signed block: %+v", m)
			}
			waitPromptFilterAuditIdle(t, db)
			logs, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 10})
			if err != nil || total != 1 || len(logs) != 1 {
				t.Fatalf("audit total=%d len=%d err=%v", total, len(logs), err)
			}
			row := logs[0]
			if row.Source != tc.source || row.NewAPIDecisionID != m.DecisionID || row.Action != promptfilter.ActionBlock || row.ReasonCode != tc.reason || row.StrikeEligible || row.TextPreview != "" || row.MatchContext != "" || row.FullText != "" {
				t.Fatal("audit mismatch or retained prompt evidence")
			}
		})
	}
}
