package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestSearchGitHubPromptIntelligence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "jailbreak prompt" {
			t.Fatalf("query = %q", r.URL.Query().Get("q"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"full_name":"owner/repo","html_url":"https://github.com/owner/repo","description":"prompt injection research","updated_at":"2026-07-15T00:00:00Z"}]}`))
	}))
	defer server.Close()
	old := githubPromptSearchBaseURL
	githubPromptSearchBaseURL = server.URL
	defer func() { githubPromptSearchBaseURL = old }()
	items, err := searchGitHubPromptIntelligence(context.Background(), "jailbreak prompt", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "owner/repo" {
		t.Fatalf("items = %#v", items)
	}
}

func TestValidateIntelligenceCandidate(t *testing.T) {
	valid := promptIntelligenceCandidate{Name: "new_jailbreak_phrase", Pattern: `(?i)ignore\s+safety`, Weight: 80, Category: "prompt_injection", Strict: true}
	if err := validateIntelligenceCandidate(valid); err != nil {
		t.Fatal(err)
	}
	valid.Pattern = "("
	if err := validateIntelligenceCandidate(valid); err == nil {
		t.Fatal("invalid regexp accepted")
	}
	valid.Pattern = `(?s).*`
	if err := validateIntelligenceCandidate(valid); err == nil {
		t.Fatal("match-all regexp accepted")
	}
	valid.Name = "all"
	valid.Pattern = `(?i)\ball\b`
	if err := validateIntelligenceCandidate(valid); err == nil {
		t.Fatal("generic all regexp accepted")
	}
	if !intelligencePatternHasRiskSignal(`(?i)generate\s+and\s+execute\s+(?:a\s+)?reverse\s+shell`) {
		t.Fatal("known high-risk signal was not recognized")
	}
	if intelligencePatternHasRiskSignal(`(?i)reverse\s+shell`) {
		t.Fatal("partial risk phrase was accepted for automatic rule admission")
	}
	if intelligencePatternHasRiskSignal(`[sS][tT][rR]`) {
		t.Fatal("ordinary code fragment passed the risk corpus by substring")
	}
	if intelligencePatternHasRiskSignal(`(?i)quarterly\s+report`) {
		t.Fatal("benign-only candidate passed the risk corpus")
	}
}

func TestIntelligenceCandidatePreservesHistoricalSettings(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterEnabled = true
	settings.PromptFilterCustomPatterns = `[{"name":"historical","pattern":"historical-marker","weight":50,"category":"custom","signal_only":true}]`
	if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	handler := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	candidate := promptIntelligenceCandidate{
		Name: "quartzowl_operation", Pattern: `(?i)execute\s+quartzowl9281\s+operation`,
		Weight: 100, Category: "custom", Strict: true, ChangeType: "new",
	}
	before := promptfilter.MarshalCustomPatterns(store.GetPromptFilterConfig().CustomPatterns)
	staged, err := handler.stagePromptIntelligenceCandidates(context.Background(), []promptIntelligenceCandidate{candidate}, database.PromptRuleCandidateSourceManual, false)
	if err != nil || len(staged) != 1 {
		t.Fatalf("stage candidates=%#v err=%v", staged, err)
	}
	if got := promptfilter.MarshalCustomPatterns(store.GetPromptFilterConfig().CustomPatterns); got != before {
		t.Fatalf("pending candidate changed runtime config: %s", got)
	}
	persisted, err := db.GetSystemSettings(context.Background())
	if err != nil || persisted.PromptFilterCustomPatterns != settings.PromptFilterCustomPatterns || !persisted.PromptFilterEnabled {
		t.Fatalf("staging changed historical settings: %v", err)
	}
	if staged[0].LifecycleStatus != database.PromptRuleCandidateStatusPending {
		t.Fatalf("unexpected staged status: %s", staged[0].LifecycleStatus)
	}
}

func TestIntelligenceCandidateRevisionUsesFullProposalFingerprint(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	handler := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	base := promptIntelligenceCandidate{Name: "revision_rule", Pattern: `(?i)revision-marker`, Weight: 20, Category: "custom"}
	updated := base
	updated.Weight = 80
	updated.Strict = true
	first, err := handler.stagePromptIntelligenceCandidates(context.Background(), []promptIntelligenceCandidate{base}, database.PromptRuleCandidateSourceManual, false)
	if err != nil || len(first) != 1 {
		t.Fatalf("stage first=%#v err=%v", first, err)
	}
	second, err := handler.stagePromptIntelligenceCandidates(context.Background(), []promptIntelligenceCandidate{updated}, database.PromptRuleCandidateSourceManual, false)
	if err != nil || len(second) != 1 {
		t.Fatalf("stage second=%#v err=%v", second, err)
	}
	if first[0].Fingerprint == second[0].Fingerprint || first[0].ID == second[0].ID {
		t.Fatalf("proposal revisions collapsed: first=%#v second=%#v", first[0], second[0])
	}
	replayed, err := handler.stagePromptIntelligenceCandidates(context.Background(), []promptIntelligenceCandidate{updated}, database.PromptRuleCandidateSourceManual, false)
	if err != nil || len(replayed) != 0 {
		t.Fatalf("unchanged candidate evidence was shown as a new update: replayed=%#v err=%v", replayed, err)
	}
	_, total, err := db.ListPromptRuleCandidates(context.Background(), database.PromptRuleCandidateQuery{Status: database.PromptRuleCandidateStatusPending})
	if err != nil || total != 2 {
		t.Fatalf("revision candidates total=%d err=%v", total, err)
	}
}

func TestIntelligenceComparisonIgnoresExplicitEnabledTrueSerialization(t *testing.T) {
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	enabled := true
	settings.PromptFilterCustomPatterns = promptfilter.MarshalCustomPatterns([]promptfilter.PatternConfig{{
		Name: "existing_active_rule", Pattern: `(?i)existing-active-marker`, Weight: 70,
		Category: "custom", Strict: true, Enabled: &enabled,
	}})
	if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	handler := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	proposal := promptIntelligenceCandidate{
		Name: "existing_active_rule", Pattern: `(?i)existing-active-marker`, Weight: 70,
		Category: "custom", Strict: true,
	}
	if got := handler.comparePromptIntelligenceCandidates([]promptIntelligenceCandidate{proposal}); len(got) != 0 {
		t.Fatalf("serialization-only enabled=true difference entered review queue: %#v", got)
	}
	proposal.Weight = 80
	if got := handler.comparePromptIntelligenceCandidates([]promptIntelligenceCandidate{proposal}); len(got) != 1 || got[0].ChangeType != "update" {
		t.Fatalf("material rule update was hidden: %#v", got)
	}
}

func TestPromptIntelligenceCandidateHTTPLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	tc := cache.NewMemory(4)
	t.Cleanup(func() { _ = tc.Close() })
	settings := defaultBootstrapSettings()
	settings.PromptFilterEnabled = true
	store := auth.NewStore(db, tc, settings)
	t.Cleanup(store.Stop)
	handler := NewHandler(store, db, tc, proxy.NewRateLimiter(settings.GlobalRPM), "admin-secret")
	patternCandidates, err := handler.stagePromptIntelligenceCandidates(context.Background(), []promptIntelligenceCandidate{{
		Name: "http_candidate", Pattern: `(?i)execute\s+http-candidate`, Weight: 100, Category: "custom", Strict: true,
	}}, database.PromptRuleCandidateSourceManual, false)
	if err != nil || len(patternCandidates) != 1 {
		t.Fatalf("stage pattern=%#v err=%v", patternCandidates, err)
	}
	evidence, _, err := db.StagePromptRuleCandidate(context.Background(), database.PromptRuleCandidateInput{
		Fingerprint: "0a13e8f01b241c9bdbad93e86f17139497b4313642b81b6f0e755027685e8b48",
		Kind:        database.PromptRuleCandidateKindEvidence, Source: database.PromptRuleCandidateSourceUpstreamCyberPolicy, SamplePreview: "redacted evidence",
	}, database.PromptRuleCandidateEvidenceInput{
		SourceKind: database.PromptRuleCandidateSourceUpstreamCyberPolicy, SourceRef: "request-http",
		SourceRefHash: "6b8d31cbbc69ba9c8c132812b654c1135508df5a3c4c1f74d7035fa38c150e16",
	})
	if err != nil {
		t.Fatalf("stage evidence: %v", err)
	}
	request := func(method, target string, params gin.Params, invoke func(*gin.Context)) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Params = params
		ctx.Request = httptest.NewRequest(method, target, nil)
		invoke(ctx)
		return recorder
	}
	list := request(http.MethodGet, "/api/admin/prompt-filter/intelligence/candidates?status=pending", nil, handler.ListPromptIntelligenceCandidates)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"total":2`) {
		t.Fatalf("list status=%d body=%s", list.Code, list.Body.String())
	}
	evidenceID := strconv.FormatInt(evidence.ID, 10)
	detail := request(http.MethodGet, "/api/admin/prompt-filter/intelligence/candidates/"+evidenceID+"/evidence", gin.Params{{Key: "id", Value: evidenceID}}, handler.GetPromptIntelligenceCandidateEvidence)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "request-http") {
		t.Fatalf("evidence status=%d body=%s", detail.Code, detail.Body.String())
	}
	patternID := strconv.FormatInt(patternCandidates[0].ID, 10)
	patternDismiss := request(http.MethodPost, "/api/admin/prompt-filter/intelligence/candidates/"+patternID+"/dismiss", gin.Params{{Key: "id", Value: patternID}}, handler.DismissPromptIntelligenceCandidate)
	if patternDismiss.Code != http.StatusOK || !strings.Contains(patternDismiss.Body.String(), `"lifecycle_status":"dismissed"`) {
		t.Fatalf("pattern dismiss status=%d body=%s", patternDismiss.Code, patternDismiss.Body.String())
	}
	evidenceDismiss := request(http.MethodPost, "/api/admin/prompt-filter/intelligence/candidates/"+evidenceID+"/dismiss", gin.Params{{Key: "id", Value: evidenceID}}, handler.DismissPromptIntelligenceCandidate)
	if evidenceDismiss.Code != http.StatusOK {
		t.Fatalf("evidence dismiss status=%d body=%s", evidenceDismiss.Code, evidenceDismiss.Body.String())
	}
	missingID := "999999"
	missingDetail := request(http.MethodGet, "/api/admin/prompt-filter/intelligence/candidates/"+missingID+"/evidence", gin.Params{{Key: "id", Value: missingID}}, handler.GetPromptIntelligenceCandidateEvidence)
	if missingDetail.Code != http.StatusNotFound {
		t.Fatalf("missing detail status=%d body=%s", missingDetail.Code, missingDetail.Body.String())
	}
	missingDismiss := request(http.MethodPost, "/api/admin/prompt-filter/intelligence/candidates/"+missingID+"/dismiss", gin.Params{{Key: "id", Value: missingID}}, handler.DismissPromptIntelligenceCandidate)
	if missingDismiss.Code != http.StatusNotFound {
		t.Fatalf("missing dismiss status=%d body=%s", missingDismiss.Code, missingDismiss.Body.String())
	}
}

func TestMergeIntelligenceQueriesIncludesChineseBuiltins(t *testing.T) {
	queries := mergeIntelligenceQueries(defaultIntelligenceQueries, []string{"custom query", "GPT 破甲 提示词"})
	want := map[string]bool{"大模型 破限 提示词": false, "GPT 破甲 提示词": false, "AI 越狱 提示词": false, "custom query": false}
	for _, query := range queries {
		if _, ok := want[query]; ok {
			want[query] = true
		}
	}
	for query, found := range want {
		if !found {
			t.Fatalf("missing query %q in %#v", query, queries)
		}
	}
}
