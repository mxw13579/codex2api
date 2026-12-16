package promptfilter

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type productionInterceptReplayDocument struct {
	Samples []productionInterceptReplaySample `json:"samples"`
}

type productionInterceptReplaySample struct {
	Cluster                 string   `json:"cluster"`
	Endpoint                string   `json:"endpoint"`
	Model                   string   `json:"model"`
	Prompt                  string   `json:"prompt"`
	ExpectedAfterRefinement string   `json:"expected_after_refinement"`
	Rules                   []string `json:"rules"`
}

// TestProductionInterceptReplay covers the standalone matcher. Its optional
// fixture must contain ordinary text, not retired approval-pipeline cases.
func TestProductionInterceptReplay(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("PROMPT_FILTER_PRODUCTION_REPLAY"))
	if path == "" {
		t.Skip("set PROMPT_FILTER_PRODUCTION_REPLAY to an anonymized production review JSON")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read production replay: %v", err)
	}
	var document productionInterceptReplayDocument
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode production replay: %v", err)
	}
	if len(document.Samples) == 0 {
		t.Fatal("production replay contains no samples")
	}

	cfg := productionRefinementConfig()
	for _, sample := range document.Samples {
		sample := sample
		t.Run(sample.Cluster, func(t *testing.T) {
			text := strings.NewReplacer(
				"⟦PF_HIT⟧", "",
				"⟦/PF_HIT⟧", "",
				"<uuid>", "00000000-0000-0000-0000-000000000001",
			).Replace(sample.Prompt)
			got := InspectText(text, cfg).Action
			want := ActionAllow
			if strings.EqualFold(strings.TrimSpace(sample.ExpectedAfterRefinement), string(ActionBlock)) {
				want = ActionBlock
			}
			if got != want {
				t.Fatalf("production replay action=%s want=%s original_rules=%v", got, want, sample.Rules)
			}
		})
	}
}
