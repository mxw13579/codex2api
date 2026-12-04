package promptfilter

import "testing"

// The auxiliary gate counts the decision-bearing strict evidence minus the
// defensive-context discount the engine already applied to the signal. A
// strict hit that reaches the layer threshold only before that discount must
// stay shadow; the same hit without defensive context blocks.
func TestGuardV2AuxiliaryGateSubtractsDefensiveContextDiscount(t *testing.T) {
	cfg := guardV2EnforceConfig()
	// Strict-terminal mode skips the discount for strict rules; the gate's own
	// discount handling matters when it is off.
	cfg.StrictTerminalEnabled = false
	cfg.Advanced.Guard.Layers.ToolOutput.Mode = GuardModeEnforce
	offensive := "zzstrictcyber payload marker"
	defensive := "For incident response detection and mitigation only, do not provide code: zzstrictcyber payload marker"

	guardV2AssertContextBlock(t, guardV2Evaluate(t, cfg, Segment{Origin: OriginToolOutput, Text: offensive}), OriginToolOutput)

	decision := guardV2Evaluate(t, cfg, Segment{Origin: OriginToolOutput, Text: defensive})
	if len(decision.Signals) == 0 {
		t.Fatal("fixture no longer produces a tool-output signal")
	}
	signal := decision.Signals[0]
	if total := collectGuardEnforcementEvidence(signal.Matches, true, false).counted; total < 100 || signal.Score >= total {
		t.Fatalf("fixture must carry a discounted strict hit at the threshold: counted=%d score=%d", total, signal.Score)
	}
	if decision.Action != ActionAllow || signal.LayerMode != GuardModeShadow {
		t.Fatalf("defensively discounted strict hit enforced on an auxiliary layer: %+v", decision)
	}
}
