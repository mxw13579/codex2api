package proxy

import (
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestPromptPolicyEvidenceRoutingAllowIsNotCompleted(t *testing.T) {
	h := NewHandler(auth.NewStore(nil, nil, &database.SystemSettings{PromptFilterEnabled: true}), nil, nil, nil)
	for _, tc := range []struct {
		name, state, reason string
	}{
		{"not_run", database.PromptPolicyEvaluationNotRun, ""},
		{"degraded", database.PromptPolicyEvaluationUnavailable, guardV2DegradedReasonCode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const endpoint = "/v1/responses"
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", endpoint, nil)
			c.Set("raw_body", []byte(`{"input":"synthetic evidence"}`))
			promptRequestSecurityState(c).guardV2Degraded = tc.reason != ""
			h.capturePromptRuleLearningEvidence(c, endpoint, "fixture", promptGuardEvaluation{
				Decision: promptfilter.Decision{ReasonCode: tc.reason},
				Verdict:  promptfilter.Verdict{Action: promptfilter.ActionAllow},
			})
			if promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatal("routing allow extracted an evidence envelope before an upstream failure")
			}
			got, available := h.promptRuleLearningEvidenceForUpstreamFailure(c, endpoint, "fixture")
			if !available || got.Text != "synthetic evidence" || got.EvaluationState != tc.state || got.ReasonCode != tc.reason || got.Action != "" || promptPolicyLocalComparison(got, available) != database.PromptPolicyComparisonNotComparable {
				t.Fatalf("incorrect upstream evidence: available=%v evidence=%+v", available, got)
			}
		})
	}
}
