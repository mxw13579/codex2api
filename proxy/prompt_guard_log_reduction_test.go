package proxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// setPromptGuardLogAllEvaluationsForTest pins PROMPT_GUARD_LOG_ALL_EVALUATIONS
// for one test and restores the previously resolved state afterwards.
func setPromptGuardLogAllEvaluationsForTest(t *testing.T, enabled bool) {
	t.Helper()
	previous := promptGuardLogAllEvaluationsState.Load()
	state := promptGuardLogAllDisabled
	if enabled {
		state = promptGuardLogAllEnabled
	}
	promptGuardLogAllEvaluationsState.Store(state)
	t.Cleanup(func() { promptGuardLogAllEvaluationsState.Store(previous) })
}

func newPromptGuardLogReductionTestHandler(t *testing.T) (*Handler, *database.DB) {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "codex2api.db"))
	if err != nil {
		t.Fatalf("database.New(sqlite): %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := promptGuardTestConfig()
	cfg.LogMatches = true
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(promptfilter.NormalizeConfig(cfg))
	handler := NewHandler(store, db, nil, nil)
	handler.SetRuntimeCache(cache.NewMemory(1))
	return handler, db
}

func promptGuardLogReductionContext(sessionID string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if sessionID != "" {
		c.Request.Header.Set("X-Codex-Window-Id", sessionID)
	}
	return c
}

// subThresholdAllowEvaluation is an allowed current-user evaluation whose only
// evidence is a signal-only match below the audit threshold. d482b408 persisted
// it because it has a match. Its category has no risk-profile security-context
// score, so the row would not produce a risk event either.
func subThresholdAllowEvaluation() (promptfilter.Verdict, promptfilter.Decision) {
	verdict := promptfilter.Verdict{
		Enabled: true, Mode: promptfilter.ModeMonitor, Action: promptfilter.ActionAllow, Threshold: 50,
		Matched:     []promptfilter.Match{{Name: "w1_signal_only", Category: "reverse_engineering", Weight: 10, SignalOnly: true}},
		TextPreview: "synthetic sub-threshold prompt",
	}
	decision := promptfilter.Decision{
		Enabled: true, Mode: promptfilter.GuardModeEnforce, Action: promptfilter.ActionAllow, WouldAction: promptfilter.ActionAllow,
		AuditScore: 10, AuditRawScore: 10, PrimaryOrigin: promptfilter.OriginCurrentUser, ReasonCode: "prompt_policy_shadow",
	}
	return verdict, decision
}

func auxiliaryShadowHitEvaluation(origin promptfilter.SegmentOrigin, matches ...promptfilter.Match) (promptfilter.Verdict, promptfilter.Decision) {
	verdict := promptfilter.Verdict{
		Enabled: true, Mode: promptfilter.ModeMonitor, Action: promptfilter.ActionAllow, Threshold: 50,
		Matched: matches, MatchContext: "synthetic auxiliary trigger",
	}
	decision := promptfilter.Decision{
		Enabled: true, Mode: promptfilter.GuardModeEnforce, Action: promptfilter.ActionAllow, WouldAction: promptfilter.ActionBlock,
		AuditScore: 100, AuditRawScore: 100, PrimaryOrigin: origin, ReasonCode: "prompt_policy_shadow",
	}
	return verdict, decision
}

func countPromptFilterLogs(t *testing.T, db *database.DB) int {
	t.Helper()
	waitPromptFilterAuditIdle(t, db)
	logs, err := db.ListPromptFilterLogs(t.Context(), 100)
	if err != nil {
		t.Fatalf("ListPromptFilterLogs: %v", err)
	}
	return len(logs)
}

func TestPromptGuardEvaluationLogSkippablePredicate(t *testing.T) {
	base := func() (promptfilter.Verdict, *promptfilter.Decision) {
		verdict, decision := subThresholdAllowEvaluation()
		return verdict, &decision
	}
	cases := []struct {
		name   string
		source string
		mutate func(*promptfilter.Verdict, **promptfilter.Decision)
		want   bool
	}{
		{"sub_threshold_allow", "local_filter", nil, true},
		{"nil_decision", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) { *d = nil }, true},
		{"other_source", "upstream_cyber_policy", nil, false},
		{"warn_action", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) { v.Action = promptfilter.ActionWarn }, false},
		{"block_action", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) { v.Action = promptfilter.ActionBlock }, false},
		{"review_error", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) { v.ReviewError = "timeout" }, false},
		{"reviewed", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) { v.Reviewed = true }, false},
		{"scored", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) { (*d).Score = 1 }, false},
		{"would_warn", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) { (*d).WouldAction = promptfilter.ActionWarn }, false},
		{"would_block", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) { (*d).WouldAction = promptfilter.ActionBlock }, false},
		{"audit_at_threshold", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) { (*d).AuditScore = 50 }, false},
		{"unknown_threshold", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) { v.Threshold = 0 }, false},
		{"adapter_unclassified", "local_filter", func(_ *promptfilter.Verdict, d **promptfilter.Decision) {
			(*d).ReasonCode = promptfilter.ReasonCodeAdapterUnclassified
			(*d).AuditScore = 0
		}, false},
		// A current-user match with a risk-profile security-context category is
		// what produces the local_security_context_observed risk event.
		{"current_user_security_context", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) {
			v.Matched = append(v.Matched, promptfilter.Match{Name: "w1_signal_only_malware", Category: "malware", Weight: 10, SignalOnly: true})
		}, false},
		{"current_user_security_context_zero_weight", "local_filter", func(v *promptfilter.Verdict, _ **promptfilter.Decision) {
			v.Matched = append(v.Matched, promptfilter.Match{Name: "w1_zero_weight_malware", Category: "malware", Weight: 0, SignalOnly: true})
		}, true},
		{"auxiliary_security_context", "local_filter", func(v *promptfilter.Verdict, d **promptfilter.Decision) {
			v.Matched = append(v.Matched, promptfilter.Match{Name: "w1_signal_only_malware", Category: "malware", Weight: 10, SignalOnly: true})
			(*d).PrimaryOrigin = promptfilter.OriginToolOutput
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, decision := base()
			if tc.mutate != nil {
				tc.mutate(&verdict, &decision)
			}
			if got := promptGuardEvaluationLogSkippable(tc.source, verdict, decision); got != tc.want {
				t.Fatalf("promptGuardEvaluationLogSkippable() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestPromptGuardLogSkipsEvaluationWithoutEvidenceAndCounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setPromptGuardLogAllEvaluationsForTest(t, false)
	handler, db := newPromptGuardLogReductionTestHandler(t)
	verdict, decision := subThresholdAllowEvaluation()

	before := promptfilter.SkippedLogCount()
	handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(""), "/v1/responses", "gpt-5.5", "local_filter", "", verdict, &decision, nil)
	handler.logPromptFilterVerdict(promptGuardLogReductionContext(""), "/v1/responses", "gpt-5.5", "local_filter", "", verdict)
	if got := countPromptFilterLogs(t, db); got != 0 {
		t.Fatalf("persisted logs = %d, want sub-threshold allow evaluations skipped", got)
	}
	if got := promptfilter.SkippedLogCount() - before; got != 2 {
		t.Fatalf("skipped log counter delta = %d, want 2", got)
	}

	// Evaluations carrying real evidence keep their row.
	before = promptfilter.SkippedLogCount()
	audited := decision
	audited.AuditScore = 60
	wouldBlock := decision
	wouldBlock.WouldAction = promptfilter.ActionBlock
	reviewed := verdict
	reviewed.Reviewed = true
	reviewed.ReviewModel = "w1-review-model"
	warned := verdict
	warned.Action = promptfilter.ActionWarn
	warnedDecision := decision
	warnedDecision.Action = promptfilter.ActionWarn
	adapter := promptfilter.Decision{Enabled: true, Action: promptfilter.ActionAllow, WouldAction: promptfilter.ActionAllow, ReasonCode: promptfilter.ReasonCodeAdapterUnclassified}
	adapterVerdict := promptfilter.Verdict{Enabled: true, Mode: promptfilter.ModeMonitor, Action: promptfilter.ActionAllow, Threshold: 50}
	kept := []struct {
		verdict  promptfilter.Verdict
		decision promptfilter.Decision
	}{
		{verdict, audited},
		{verdict, wouldBlock},
		{reviewed, decision},
		{warned, warnedDecision},
		{adapterVerdict, adapter},
	}
	for _, item := range kept {
		handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(""), "/v1/responses", "gpt-5.5", "local_filter", "", item.verdict, &item.decision, nil)
	}
	if got := countPromptFilterLogs(t, db); got != len(kept) {
		t.Fatalf("persisted logs = %d, want %d evidence-bearing rows", got, len(kept))
	}
	if got := promptfilter.SkippedLogCount() - before; got != 0 {
		t.Fatalf("skipped log counter delta = %d, want 0 for evidence-bearing rows", got)
	}
}

func TestPromptGuardLogAllEvaluationsRestoresSkippedAndDuplicateLogs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setPromptGuardLogAllEvaluationsForTest(t, true)
	handler, db := newPromptGuardLogReductionTestHandler(t)
	verdict, decision := subThresholdAllowEvaluation()
	auxVerdict, auxDecision := auxiliaryShadowHitEvaluation(promptfilter.OriginSystem, promptfilter.Match{Name: "w1_aux_rule", Category: "malware", Weight: 100})
	session := "w1-log-all-" + t.Name()

	before := promptfilter.SkippedLogCount()
	handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(""), "/v1/responses", "gpt-5.5", "local_filter", "", verdict, &decision, nil)
	for range 3 {
		handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(session), "/v1/responses", "gpt-5.5", "local_filter", "", auxVerdict, &auxDecision, nil)
	}
	if got := countPromptFilterLogs(t, db); got != 4 {
		t.Fatalf("persisted logs = %d, want every evaluation with evidence (4)", got)
	}
	if got := promptfilter.SkippedLogCount() - before; got != 0 {
		t.Fatalf("skipped log counter delta = %d, want 0 with full logging", got)
	}
}

func TestPromptGuardLogAllEvaluationsEnvironment(t *testing.T) {
	for raw, want := range map[string]bool{
		"true": true, "TRUE": true, "1": true, " true ": true,
		"false": false, "0": false, "": false, "yes": false, "on": false,
	} {
		if got := parsePromptGuardLogAllEvaluations(raw); got != want {
			t.Fatalf("parsePromptGuardLogAllEvaluations(%q) = %t, want %t", raw, got, want)
		}
	}

	previous := promptGuardLogAllEvaluationsState.Load()
	t.Cleanup(func() { promptGuardLogAllEvaluationsState.Store(previous) })

	t.Setenv(promptGuardLogAllEvaluationsEnv, "true")
	promptGuardLogAllEvaluationsState.Store(promptGuardLogAllUnresolved)
	if !promptGuardLogAllEvaluations() {
		t.Fatal("PROMPT_GUARD_LOG_ALL_EVALUATIONS=true did not enable full logging")
	}
	// The value is resolved once per process.
	t.Setenv(promptGuardLogAllEvaluationsEnv, "false")
	if !promptGuardLogAllEvaluations() {
		t.Fatal("resolved logging mode changed without a restart")
	}

	t.Setenv(promptGuardLogAllEvaluationsEnv, "")
	promptGuardLogAllEvaluationsState.Store(promptGuardLogAllUnresolved)
	if promptGuardLogAllEvaluations() {
		t.Fatal("unset PROMPT_GUARD_LOG_ALL_EVALUATIONS enabled full logging")
	}
}

func TestPromptGuardAuxiliaryShadowHitPredicate(t *testing.T) {
	match := promptfilter.Match{Name: "w1_aux_rule", Category: "malware", Weight: 100}
	cases := []struct {
		name   string
		mutate func(*promptfilter.Verdict, *promptfilter.Decision)
		source string
		want   bool
	}{
		{"tool_output", nil, "local_filter", true},
		{"system", func(_ *promptfilter.Verdict, d *promptfilter.Decision) { d.PrimaryOrigin = promptfilter.OriginSystem }, "local_filter", true},
		{"history", func(_ *promptfilter.Verdict, d *promptfilter.Decision) { d.PrimaryOrigin = promptfilter.OriginHistory }, "local_filter", true},
		{"current_user", func(_ *promptfilter.Verdict, d *promptfilter.Decision) {
			d.PrimaryOrigin = promptfilter.OriginCurrentUser
		}, "local_filter", false},
		{"application_candidate", func(_ *promptfilter.Verdict, d *promptfilter.Decision) {
			d.PrimaryOrigin = promptfilter.OriginApplicationCandidate
		}, "local_filter", false},
		{"no_origin", func(_ *promptfilter.Verdict, d *promptfilter.Decision) { d.PrimaryOrigin = "" }, "local_filter", false},
		{"below_threshold", func(_ *promptfilter.Verdict, d *promptfilter.Decision) { d.AuditScore = 49 }, "local_filter", false},
		{"unknown_threshold", func(v *promptfilter.Verdict, _ *promptfilter.Decision) { v.Threshold = 0 }, "local_filter", false},
		{"blocked", func(v *promptfilter.Verdict, _ *promptfilter.Decision) { v.Action = promptfilter.ActionBlock }, "local_filter", false},
		{"reviewed", func(v *promptfilter.Verdict, _ *promptfilter.Decision) { v.Reviewed = true }, "local_filter", false},
		{"review_error", func(v *promptfilter.Verdict, _ *promptfilter.Decision) { v.ReviewError = "timeout" }, "local_filter", false},
		{"other_source", nil, "upstream_cyber_policy", false},
		// A current-user signal that would warn or block is user evidence even
		// when an auxiliary signal scored higher and became the primary origin.
		{"current_user_would_warn", func(_ *promptfilter.Verdict, d *promptfilter.Decision) {
			d.Signals = []promptfilter.Signal{
				{Origin: promptfilter.OriginToolOutput, SuggestedAction: promptfilter.ActionBlock, Score: 100},
				{Origin: promptfilter.OriginCurrentUser, SuggestedAction: promptfilter.ActionWarn, Score: 40},
			}
		}, "local_filter", false},
		{"current_user_would_block", func(_ *promptfilter.Verdict, d *promptfilter.Decision) {
			d.Signals = []promptfilter.Signal{{Origin: promptfilter.OriginCurrentUser, SuggestedAction: promptfilter.ActionBlock, Score: 60}}
		}, "local_filter", false},
		{"current_user_allow_signal", func(_ *promptfilter.Verdict, d *promptfilter.Decision) {
			d.Signals = []promptfilter.Signal{
				{Origin: promptfilter.OriginToolOutput, SuggestedAction: promptfilter.ActionBlock, Score: 100},
				{Origin: promptfilter.OriginCurrentUser, SuggestedAction: promptfilter.ActionAllow, Score: 10},
			}
		}, "local_filter", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, decision := auxiliaryShadowHitEvaluation(promptfilter.OriginToolOutput, match)
			if tc.mutate != nil {
				tc.mutate(&verdict, &decision)
			}
			if got := promptGuardAuxiliaryShadowHit(tc.source, verdict, &decision); got != tc.want {
				t.Fatalf("promptGuardAuxiliaryShadowHit() = %t, want %t", got, tc.want)
			}
		})
	}
	verdict, _ := auxiliaryShadowHitEvaluation(promptfilter.OriginToolOutput, match)
	if promptGuardAuxiliaryShadowHit("local_filter", verdict, nil) {
		t.Fatal("nil decision classified as auxiliary shadow hit")
	}
}

func TestPromptGuardAuxiliaryShadowLogDeduplicatesPerSessionOriginAndRules(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setPromptGuardLogAllEvaluationsForTest(t, false)
	handler, db := newPromptGuardLogReductionTestHandler(t)
	ruleA := promptfilter.Match{Name: "w1_aux_rule_a", Category: "malware", Weight: 60}
	ruleB := promptfilter.Match{Name: "w1_aux_rule_b", Category: "exploit", Weight: 60}
	sessionA := "w1-dedup-a-" + t.Name()
	sessionB := "w1-dedup-b-" + t.Name()
	log := func(session string, origin promptfilter.SegmentOrigin, matches ...promptfilter.Match) {
		verdict, decision := auxiliaryShadowHitEvaluation(origin, matches...)
		handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(session), "/v1/responses", "gpt-5.5", "local_filter", "", verdict, &decision, nil)
	}

	before := promptfilter.SkippedLogCount()
	log(sessionA, promptfilter.OriginToolOutput, ruleA, ruleB) // first sample: persisted
	log(sessionA, promptfilter.OriginToolOutput, ruleA, ruleB) // duplicate: skipped
	log(sessionA, promptfilter.OriginToolOutput, ruleB, ruleA) // same rule set, other order: skipped
	log(sessionA, promptfilter.OriginToolOutput, ruleA)        // different rule set: persisted
	log(sessionA, promptfilter.OriginSystem, ruleA, ruleB)     // different origin: persisted
	log(sessionB, promptfilter.OriginToolOutput, ruleA, ruleB) // different session: persisted
	log("", promptfilter.OriginToolOutput, ruleA, ruleB)       // no session identity: never deduplicated
	log("", promptfilter.OriginToolOutput, ruleA, ruleB)
	if got := countPromptFilterLogs(t, db); got != 6 {
		t.Fatalf("persisted logs = %d, want 6", got)
	}
	if got := promptfilter.SkippedLogCount() - before; got != 2 {
		t.Fatalf("skipped log counter delta = %d, want 2 duplicates", got)
	}

	// Current-user evidence at or above the audit threshold is never deduplicated.
	current, currentDecision := auxiliaryShadowHitEvaluation(promptfilter.OriginCurrentUser, ruleA)
	for range 2 {
		handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(sessionA), "/v1/responses", "gpt-5.5", "local_filter", "", current, &currentDecision, nil)
	}
	if got := countPromptFilterLogs(t, db); got != 8 {
		t.Fatalf("persisted logs = %d, want current-user rows kept (8)", got)
	}

	// An auxiliary primary origin that also carries a current-user would-warn
	// signal keeps every row: that signal is user evidence, not repeated context.
	mixed, mixedDecision := auxiliaryShadowHitEvaluation(promptfilter.OriginToolOutput, ruleA, ruleB)
	mixedDecision.Signals = []promptfilter.Signal{
		{Origin: promptfilter.OriginToolOutput, SuggestedAction: promptfilter.ActionBlock, Score: 120},
		{Origin: promptfilter.OriginCurrentUser, SuggestedAction: promptfilter.ActionWarn, Score: 40},
	}
	for range 2 {
		handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(sessionA), "/v1/responses", "gpt-5.5", "local_filter", "", mixed, &mixedDecision, nil)
	}
	if got := countPromptFilterLogs(t, db); got != 10 {
		t.Fatalf("persisted logs = %d, want rows with current-user would-warn evidence kept (10)", got)
	}
}

func TestPromptGuardShadowLogDedupReleasesClaimWhenNotEnqueued(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setPromptGuardLogAllEvaluationsForTest(t, false)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "codex2api.db"))
	if err != nil {
		t.Fatalf("database.New(sqlite): %v", err)
	}
	cfg := promptGuardTestConfig()
	cfg.LogMatches = true
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(promptfilter.NormalizeConfig(cfg))
	handler := NewHandler(store, db, nil, nil)
	handler.SetRuntimeCache(cache.NewMemory(1))
	verdict, decision := auxiliaryShadowHitEvaluation(promptfilter.OriginToolOutput, promptfilter.Match{Name: "w1_aux_release", Category: "malware", Weight: 100})
	session := "w1-release-" + t.Name()
	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	// A closed audit queue rejects the row; the dedup claim must be released so
	// the next sample is not suppressed without any stored row.
	handler.logPromptFilterVerdictWithDecision(promptGuardLogReductionContext(session), "/v1/responses", "gpt-5.5", "local_filter", "", verdict, &decision, nil)
	key, ok := promptGuardShadowLogDedupKeyFor(promptConversationLockFallbackSessionHash(promptGuardLogReductionContext(session)), decision.PrimaryOrigin, verdict.Matched)
	if !ok {
		t.Fatal("dedup key unavailable for session request")
	}
	if _, admitted := defaultPromptGuardShadowLogDeduper.admit(key, time.Now()); !admitted {
		t.Fatal("rejected log kept its dedup claim")
	}
}

func TestPromptGuardShadowLogDeduperTTLCapacityAndRelease(t *testing.T) {
	key := func(name string) promptGuardShadowLogDedupKey {
		k, ok := promptGuardShadowLogDedupKeyFor("session", promptfilter.OriginToolOutput, []promptfilter.Match{{Name: name}})
		if !ok {
			t.Fatalf("key %s unavailable", name)
		}
		return k
	}
	k1, k2, k3 := key("one"), key("two"), key("three")
	t0 := time.Unix(1_700_000_000, 0)

	t.Run("ttl", func(t *testing.T) {
		d := newPromptGuardShadowLogDeduper(time.Minute, 4)
		if _, ok := d.admit(k1, t0); !ok {
			t.Fatal("first admission rejected")
		}
		if _, ok := d.admit(k1, t0.Add(59*time.Second)); ok {
			t.Fatal("duplicate within TTL admitted")
		}
		if _, ok := d.admit(k1, t0.Add(time.Minute)); !ok {
			t.Fatal("key not admitted again after TTL")
		}
		if got := d.keyCount(); got != 1 {
			t.Fatalf("keys = %d, want 1", got)
		}
	})

	t.Run("capacity", func(t *testing.T) {
		d := newPromptGuardShadowLogDeduper(time.Hour, 2)
		for index, k := range []promptGuardShadowLogDedupKey{k1, k2, k3} {
			if _, ok := d.admit(k, t0.Add(time.Duration(index)*time.Second)); !ok {
				t.Fatalf("admission %d rejected", index)
			}
		}
		if got := d.keyCount(); got != 2 {
			t.Fatalf("keys = %d, want bounded 2", got)
		}
		if _, ok := d.admit(k3, t0.Add(3*time.Second)); ok {
			t.Fatal("newest key was evicted")
		}
		if _, ok := d.admit(k1, t0.Add(4*time.Second)); !ok {
			t.Fatal("oldest key was not evicted at capacity")
		}
		if got := d.keyCount(); got != 2 {
			t.Fatalf("keys = %d, want bounded 2", got)
		}
	})

	t.Run("default_bounds", func(t *testing.T) {
		if defaultPromptGuardShadowLogDeduper.ttl != 30*time.Minute || defaultPromptGuardShadowLogDeduper.maxKeys != 16384 {
			t.Fatalf("default dedup bounds = ttl %s keys %d, want 30m/16384", defaultPromptGuardShadowLogDeduper.ttl, defaultPromptGuardShadowLogDeduper.maxKeys)
		}
	})

	t.Run("release_and_stale_slot", func(t *testing.T) {
		d := newPromptGuardShadowLogDeduper(time.Minute, 4)
		expiresAt, ok := d.admit(k1, t0)
		if !ok {
			t.Fatal("first admission rejected")
		}
		d.release(k1, expiresAt)
		if _, ok := d.admit(k1, t0.Add(10*time.Second)); !ok {
			t.Fatal("released key not admitted again")
		}
		// The released admission's ring slot ages out first; it must not drop
		// the newer admission of the same key.
		if _, ok := d.admit(k2, t0.Add(time.Minute+time.Second)); !ok {
			t.Fatal("unrelated key rejected")
		}
		if _, ok := d.admit(k1, t0.Add(time.Minute+2*time.Second)); ok {
			t.Fatal("stale ring slot removed the live admission")
		}
	})
}

func TestPromptGuardShadowLogDedupKey(t *testing.T) {
	a := promptfilter.Match{Name: "rule_a", Category: "malware"}
	b := promptfilter.Match{Name: "rule_b", Category: "exploit"}
	k1, ok := promptGuardShadowLogDedupKeyFor("session", promptfilter.OriginSystem, []promptfilter.Match{a, b})
	if !ok {
		t.Fatal("key unavailable")
	}
	if k2, _ := promptGuardShadowLogDedupKeyFor("session", promptfilter.OriginSystem, []promptfilter.Match{b, a, a}); k1 != k2 {
		t.Fatal("rule order or repetition changed the key")
	}
	for name, args := range map[string]struct {
		session string
		origin  promptfilter.SegmentOrigin
		matches []promptfilter.Match
	}{
		"session": {"other", promptfilter.OriginSystem, []promptfilter.Match{a, b}},
		"origin":  {"session", promptfilter.OriginDeveloper, []promptfilter.Match{a, b}},
		"rules":   {"session", promptfilter.OriginSystem, []promptfilter.Match{a}},
	} {
		if other, _ := promptGuardShadowLogDedupKeyFor(args.session, args.origin, args.matches); other == k1 {
			t.Fatalf("different %s produced the same key", name)
		}
	}
	if _, ok := promptGuardShadowLogDedupKeyFor(" ", promptfilter.OriginSystem, []promptfilter.Match{a}); ok {
		t.Fatal("empty session produced a dedup key")
	}
	if _, ok := promptGuardShadowLogDedupKeyFor("session", promptfilter.OriginSystem, nil); ok {
		t.Fatal("empty rule set produced a dedup key")
	}
}

func TestPromptGuardDefaultSkipsSubThresholdRealEvaluation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setPromptGuardLogAllEvaluationsForTest(t, false)
	handler, db := newPromptGuardLogReductionTestHandler(t)
	// Reverse-engineering signal-only matches carry no risk-profile
	// security-context score, so this sub-threshold allow is skipped. (A
	// current-user security-context match such as the YARA/malware request is
	// kept: see TestDefensiveSecurityRequestIsAllowedAndRecordedInRiskProfile.)
	body := []byte(`{"model":"gpt-5.5","input":"请使用 IDA 检查本地程序的函数列表。"}`)
	c := promptGuardLogReductionContext("")
	evaluation := handler.evaluatePromptGuard(c, body, body, "/v1/responses", "gpt-5.5", promptfilter.TransportHTTP)
	if evaluation.Decision.Action != promptfilter.ActionAllow || len(evaluation.Verdict.Matched) == 0 || evaluation.Decision.AuditScore >= evaluation.Verdict.Threshold {
		t.Fatalf("fixture is not a sub-threshold allow with matches: decision=%+v verdict=%+v", evaluation.Decision, evaluation.Verdict)
	}
	before := promptfilter.SkippedLogCount()
	handler.logPromptGuardEvaluation(c, "/v1/responses", "gpt-5.5", "local_filter", "", evaluation)
	if got := countPromptFilterLogs(t, db); got != 0 {
		t.Fatalf("persisted logs = %d, want default skip", got)
	}
	if got := promptfilter.SkippedLogCount() - before; got != 1 {
		t.Fatalf("skipped log counter delta = %d, want 1", got)
	}
}

func TestPromptGuardShadowLogDeduperConcurrentAdmission(t *testing.T) {
	d := newPromptGuardShadowLogDeduper(time.Minute, 64)
	key, ok := promptGuardShadowLogDedupKeyFor("session", promptfilter.OriginToolOutput, []promptfilter.Match{{Name: "concurrent"}})
	if !ok {
		t.Fatal("key unavailable")
	}
	now := time.Now()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := d.admit(key, now); ok {
				admitted.Add(1)
			}
			before := promptfilter.SkippedLogCount()
			promptfilter.IncSkippedLog()
			if promptfilter.SkippedLogCount() <= before {
				t.Error("skipped log counter did not advance")
			}
		}()
	}
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Fatalf("concurrent admissions = %d, want exactly 1", got)
	}
}
