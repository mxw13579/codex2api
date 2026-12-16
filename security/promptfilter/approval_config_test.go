package promptfilter

import (
	"strings"
	"testing"
)

func TestApprovalReviewModelsNormalization(t *testing.T) {
	legacy := NormalizeAdvancedConfig(AdvancedConfig{})
	if got := legacy.Enforcement.ApprovalReviewModels; len(got) != 1 || got[0] != "codex-auto-review" {
		t.Fatalf("stored config without the field = %v, want default", got)
	}
	cfg := DefaultAdvancedConfig()
	cfg.Enforcement.ApprovalReviewModels = []string{" GPT-5.6-Luna", "gpt-5.6-luna", "", "codex-auto-review"}
	if got := NormalizeAdvancedConfig(cfg).Enforcement.ApprovalReviewModels; strings.Join(got, ",") != "gpt-5.6-luna,codex-auto-review" {
		t.Fatalf("normalized models = %v", got)
	}
	cfg.Enforcement.ApprovalReviewModels = []string{}
	if got := NormalizeAdvancedConfig(cfg).Enforcement.ApprovalReviewModels; got == nil || len(got) != 0 {
		t.Fatalf("explicit empty list = %#v, want empty non-nil", got)
	}
}
