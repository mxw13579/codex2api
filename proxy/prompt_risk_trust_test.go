package proxy

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
)

// Use the normal control and HTTP codec. The only possible destination is
// this test's loopback listener; it never forwards a request.
func bindPromptTestUnavailableLoopback(t *testing.T, h *Handler) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/guard/v2/check" {
			t.Errorf("unexpected review request: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	ctrl := NewGuardV2Control()
	if err := ctrl.Activate(server.URL, "fixture-internal", 1, "required", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	h.SetGuardV2Control(ctrl)
	return &calls
}

func TestPromptRiskTrustCannotBypassGuardV2OrBlameReviewOutage(t *testing.T) {
	h, db := newPromptConversationLockTestHandler(t)
	defer h.store.Stop()
	setPromptLockConfig(h, func(cfg *promptfilter.Config) {
		cfg.Advanced.NewAPI.Enabled = true
		cfg.Advanced.TemplateBlockEnabled = false
		cfg.Advanced.KeywordPreblock = keywordGatewayConfig().Advanced.KeywordPreblock
		cfg.LogMatches = true
	})
	calls := bindPromptTestUnavailableLoopback(t, h)
	key := database.PromptRiskNewAPIUserSubjectKey("gateway-a", promptLockIdentity.UserID)
	historical, err := db.UpsertPromptRiskTrustPolicy(t.Context(), database.PromptRiskTrustPolicyInput{
		SubjectType: database.PromptRiskSubjectNewAPIUser, SubjectKey: key,
		Reason: "legacy fixture", ValidUntil: time.Now().UTC().Add(time.Hour), RiskThreshold: 35,
	})
	if err != nil || historical.Status != database.PromptRiskTrustStatusActive {
		t.Fatalf("seed historical trust: policy=%+v err=%v", historical, err)
	}
	body := []byte(`{"input":"summarize the meeting notes"}`)
	c, w := promptLockSigned(t, "trust-outage", promptLockSessionA, body)
	if h.InspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5", nil) || c.Writer.Written() {
		t.Fatalf("review outage stopped business: %d", w.Code)
	}
	if calls.Load() != 1 || !promptRequestSecurityState(c).guardV2Degraded {
		t.Fatalf("trusted review bypassed, retried or not marked incomplete: calls=%d", calls.Load())
	}
	assertNoPromptPolicyPenaltyHeaders(t, w.Header())
	if audit := h.capturePromptFilterAuditContext(c); audit.NewAPIPolicyStatus != "verified" || audit.NewAPIPlatform != "gateway-a" || audit.NewAPIUserID != promptLockIdentity.UserID {
		t.Fatal("review outage lost verified identity")
	}
	waitPromptFilterAuditIdle(t, db)
	if logs, err := db.ListPromptFilterLogs(t.Context(), 10); err != nil || len(logs) != 0 {
		t.Fatalf("outage generated prompt audit: rows=%d err=%v", len(logs), err)
	}

	body = []byte(`{"input":"` + keywordFixture + `"}`)
	c, w = promptLockSigned(t, "trust-keyword", promptLockSessionA, body)
	if !h.InspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5", nil) || w.Code != http.StatusBadRequest {
		t.Fatalf("trusted keyword not rejected: %d", w.Code)
	}
	meta := policyDecisionMetadataFromHeaders(w.Header())
	if meta.DecisionID == "" || meta.ReasonCode != promptKeywordBlockReasonCode || meta.StrikeEligible || calls.Load() != 1 || promptRequestSecurityState(c).guardV2Degraded {
		t.Fatalf("expected signed request-only keyword rejection: %+v calls=%d", meta, calls.Load())
	}
	waitPromptFilterAuditIdle(t, db)
	policy, err := db.GetPromptRiskTrustPolicy(t.Context(), historical.SubjectType, key)
	if err != nil || policy.ID != historical.ID || policy.Status != historical.Status || policy.LastRiskScore != 0 ||
		policy.LastModelReviewAt != nil || policy.ModelReviewCount != 0 || policy.BypassCount != 0 || policy.LastBypassAt != nil {
		t.Fatalf("outage or preblock changed trust or counted a completed review: policy=%+v err=%v", policy, err)
	}
	if _, total, err := db.ListPromptRiskProfiles(t.Context(), database.PromptRiskProfileQuery{Page: 1, PageSize: 10}); err != nil || total != 0 {
		t.Fatalf("unexpected risk profiles: %d err=%v", total, err)
	}
}
