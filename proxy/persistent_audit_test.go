package proxy

import (
	"path/filepath"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

func TestPersistentAuditUsage(t *testing.T) {
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1})
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 1})
	store.AddAccount(&auth.Account{
		DBID: 2, UpstreamType: auth.UpstreamOpenAIResponses,
		BaseURL: "https://relay.invalid", APIKey: "synthetic",
	})

	const target = "gpt-6.3-astra"
	for _, tc := range []struct {
		name                   string
		accountID              int64
		model, effective, want string
	}{
		{"native", 1, target, "", "persistent"},
		{"mapped to target", 1, "alias", target, "persistent"},
		{"mapped away from target", 1, target, "gpt-5.5", "disabled"},
		{"responses relay", 2, target, "", "disabled"},
		{"other model", 1, "gpt-5.5", "", "disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := database.New("sqlite", filepath.Join(t.TempDir(), "usage.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			h := &Handler{store: store, db: db}
			h.logUsage(&database.UsageLogInput{
				AccountID: tc.accountID, Endpoint: "/v1/responses", StatusCode: 200,
				Model: tc.model, EffectiveModel: tc.effective, ReasoningEffort: "disabled",
			})
			db.FlushUsageLogs()
			logs, err := db.ListRecentUsageLogs(t.Context(), 2)
			if err != nil {
				t.Fatal(err)
			}
			if len(logs) != 1 {
				t.Fatalf("usage rows = %d, want 1", len(logs))
			}
			if got := logs[0].ReasoningEffort; got != tc.want {
				t.Errorf("stored reasoning_effort = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPersistentAuditUpstreamDiagnostics(t *testing.T) {
	for effort, want := range map[string]string{"disabled": "disabled", "unknown": ""} {
		summary := summarizeUpstreamRequest([]byte(`{"reasoning":{"effort":"` + effort + `"}}`))
		if summary.ReasoningEffort != want {
			t.Errorf("summary effort for %q = %q, want %q", effort, summary.ReasoningEffort, want)
		}
	}
}
