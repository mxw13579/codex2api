package database

import (
	"context"
	"strconv"
	"testing"
)

func TestInsertPromptFilterLogWritesRiskSourceOnlyForRiskSignals(t *testing.T) {
	db := newPromptRetentionTestDB(t)
	ctx := context.Background()
	latestLogID := func(t *testing.T) string {
		t.Helper()
		var id int64
		if err := db.conn.QueryRowContext(ctx, `SELECT MAX(id) FROM prompt_filter_logs`).Scan(&id); err != nil {
			t.Fatalf("latest log id: %v", err)
		}
		return strconv.FormatInt(id, 10)
	}
	countSources := func(t *testing.T, sourceID string) int {
		t.Helper()
		return db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1 AND source_id=$2`, promptRiskSourceLog, sourceID)
	}
	countEvents := func(t *testing.T, sourceID string) int {
		t.Helper()
		return db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_events WHERE source_type=$1 AND source_id=$2`, promptRiskSourceLog, sourceID)
	}

	noSignal := []struct {
		name  string
		input PromptFilterLogInput
	}{
		{"upstream_source", PromptFilterLogInput{
			Source: "upstream_cyber_policy", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "block",
			ErrorCode: "cyber_policy", APIKeyID: 7, ClientIP: "198.51.100.7", ClientIPHash: "w1-ip-hash", SessionHash: "w1-session",
		}},
		{"async_shadow", PromptFilterLogInput{
			Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "allow", Mode: "monitor",
			AuditScore: 80, Threshold: 50, ReasonCode: "prompt_policy_shadow_async", PrimaryOrigin: "tool_output",
			MatchedPatterns: `[{"name":"w1_rule","category":"malware","weight":80}]`, APIKeyID: 7, SessionHash: "w1-session",
		}},
		{"auxiliary_origin", PromptFilterLogInput{
			Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "allow", Mode: "monitor",
			AuditScore: 80, Threshold: 50, ReasonCode: "prompt_policy_shadow", PrimaryOrigin: "system",
			MatchedPatterns: `[{"name":"w1_rule","category":"malware","weight":80}]`, APIKeyID: 7, SessionHash: "w1-session",
		}},
		{"allow_without_security_context", PromptFilterLogInput{
			Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "allow", Mode: "monitor",
			ReasonCode: promptfilterAdapterUnclassifiedForTest, APIKeyID: 7, SessionHash: "w1-session",
		}},
		{"sidecar_shadow", PromptFilterLogInput{
			Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "allow", Mode: "monitor",
			Score: 95, Threshold: 50, ReasonCode: "prompt_policy_sidecar_shadow", PrimaryOrigin: "current_user",
			ReviewModel: "semantic-sidecar", ReviewFlagged: true, APIKeyID: 7, SessionHash: "w1-session",
		}},
	}
	for _, tc := range noSignal {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input
			if _, ok := promptRiskSignalForLog(PromptFilterLog{Source: input.Source, Action: input.Action, ReasonCode: input.ReasonCode, PrimaryOrigin: input.PrimaryOrigin, MatchedPatterns: input.MatchedPatterns, ReviewModel: input.ReviewModel, ReviewFlagged: input.ReviewFlagged}); ok {
				t.Fatalf("fixture unexpectedly produces a risk signal: %+v", input)
			}
			if err := db.InsertPromptFilterLog(ctx, &input); err != nil {
				t.Fatalf("InsertPromptFilterLog: %v", err)
			}
			id := latestLogID(t)
			if got := countSources(t, id); got != 0 {
				t.Fatalf("prompt_risk_event_sources rows for signal-less log = %d, want 0", got)
			}
			if got := countEvents(t, id); got != 0 {
				t.Fatalf("prompt_risk_events rows for signal-less log = %d, want 0", got)
			}
		})
	}

	t.Run("risk_signal_still_recorded", func(t *testing.T) {
		input := PromptFilterLogInput{
			Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "block", Mode: "block",
			Score: 100, Threshold: 50, ReasonCode: "terminal_policy_match", PrimaryOrigin: "current_user", StrikeEligible: true,
			MatchedPatterns: `[{"name":"w1_rule","category":"malware","weight":100}]`, TextPreview: "synthetic blocked prompt",
			APIKeyID: 7, ClientIP: "198.51.100.7", ClientIPHash: "w1-ip-hash", SessionHash: "w1-session",
		}
		if err := db.InsertPromptFilterLog(ctx, &input); err != nil {
			t.Fatalf("InsertPromptFilterLog: %v", err)
		}
		id := latestLogID(t)
		if got := countSources(t, id); got != 1 {
			t.Fatalf("prompt_risk_event_sources rows for risk log = %d, want 1", got)
		}
		if got := countEvents(t, id); got == 0 {
			t.Fatal("risk log produced no prompt_risk_events rows")
		}
	})
}

// promptfilterAdapterUnclassifiedForTest mirrors the adapter-unclassified
// reason code without importing the promptfilter package into database tests.
const promptfilterAdapterUnclassifiedForTest = "adapter_unclassified"
