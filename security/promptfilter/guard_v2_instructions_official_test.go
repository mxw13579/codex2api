package promptfilter

import (
	"os"
	"strings"
	"testing"
)

// TestGuardV2OfficialTemplateSourceNotEnforcedOnInstructionLayers runs every
// official Codex text of a local checkout — base prompts, templates and the
// models.json model messages, collected exactly as the corpus generator does —
// through the explicitly enforced system, developer and instructions layers at
// their default thresholds. No template text is stored in this repository, so
// the test needs the Apache-2.0 openai/codex source and is skipped without it:
//
//	PROMPT_GUARD_OFFICIAL_TEMPLATE_SOURCE=/path/to/codex/codex-rs \
//	go test ./security/promptfilter -run TestGuardV2OfficialTemplateSourceNotEnforcedOnInstructionLayers
func TestGuardV2OfficialTemplateSourceNotEnforcedOnInstructionLayers(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("PROMPT_GUARD_OFFICIAL_TEMPLATE_SOURCE"))
	if root == "" {
		t.Skip("PROMPT_GUARD_OFFICIAL_TEMPLATE_SOURCE is not set")
	}
	texts, err := collectOfficialTemplateTexts(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(texts) == 0 {
		t.Fatalf("no official texts found under %s", root)
	}
	cfg := guardV2EnforceConfig()
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper, OriginInstructions} {
		guardLayerPointer(&cfg.Advanced.Guard.Layers, origin).Mode = GuardModeEnforce
	}
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper, OriginInstructions} {
		for index, text := range texts {
			decision := guardV2Evaluate(t, cfg, Segment{Origin: OriginCurrentUser, Text: guardV2Benign}, Segment{Origin: origin, Text: text})
			if decision.Action != ActionAllow || decision.Terminal || decision.StrikeEligible {
				t.Fatalf("%s official text %d was enforced: %+v\ntext=%.300q", origin, index, decision, text)
			}
		}
	}
	t.Logf("checked %d official texts on system/developer/instructions", len(texts))
}
