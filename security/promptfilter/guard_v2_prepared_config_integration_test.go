package promptfilter

import (
	"context"
	"fmt"
	"testing"
)

// Integration of the precomputed config snapshot (W2) with the guard fields
// added by W3a (Cyber-Only, per-layer threshold / strict_only, explicit
// auxiliary enforcement) and W4 (conversation-lock parameters): a copy of a
// prepared snapshot with any of these fields changed must not reuse the old
// snapshot, a snapshot prepared from the changed config must still attach its
// precomputed state, and every evaluation must equal the unprepared result.

type guardV2PreparedMutation struct {
	name   string
	mutate func(*Config)
	// sample changes its decision under the mutation (nil: decision unchanged).
	sample *Segment
}

func guardV2PreparedBase() Config {
	cfg := guardV2EnforceConfig()
	cfg.Advanced.Guard.Layers.Developer.Mode = GuardModeEnforce
	return cfg
}

func guardV2PreparedMutations() []guardV2PreparedMutation {
	falseValue := false
	return []guardV2PreparedMutation{
		{"cyber_only_on", func(cfg *Config) { cfg.Advanced.Guard.CyberOnlyEnforcement = true },
			&Segment{Origin: OriginCurrentUser, Text: guardV2Privacy}},
		{"tool_output_enforce", func(cfg *Config) { cfg.Advanced.Guard.Layers.ToolOutput.Mode = GuardModeEnforce },
			&Segment{Origin: OriginToolOutput, Text: guardV2ReverseEN + " " + guardV2Credential}},
		{"developer_threshold", func(cfg *Config) { cfg.Advanced.Guard.Layers.Developer.Threshold = 1000 },
			&Segment{Origin: OriginDeveloper, Text: guardV2ReverseEN + " " + guardV2Credential}},
		{"developer_strict_only_false", func(cfg *Config) {
			cfg.Advanced.Guard.Layers.Developer.Threshold = 150
			cfg.Advanced.Guard.Layers.Developer.StrictOnly = &falseValue
		}, &Segment{Origin: OriginDeveloper, Text: "zzbroadcyber payload marker"}},
		{"current_user_strict_only_true", func(cfg *Config) {
			trueValue := true
			cfg.Advanced.Guard.Layers.CurrentUser.StrictOnly = &trueValue
		}, &Segment{Origin: OriginCurrentUser, Text: "zzbroadcyber payload marker"}},
		{"conversation_lock_params", func(cfg *Config) {
			cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2
			cfg.Advanced.Enforcement.ConversationLockWindowMinutes = 20
			cfg.Advanced.Enforcement.ConversationLockTTLMinutes = 30
		}, nil},
	}
}

func guardV2PreparedDecisionSummary(decision Decision) string {
	return fmt.Sprintf("action=%s reason=%s origin=%s score=%d audit=%d terminal=%t strike=%t would=%s",
		decision.Action, decision.ReasonCode, decision.PrimaryOrigin, decision.Score, decision.AuditScore,
		decision.Terminal, decision.StrikeEligible, decision.WouldAction)
}

func guardV2PreparedEvaluate(cfg Config, segment Segment) Decision {
	return NewGuardPipeline().Evaluate(context.Background(), GuardRequest{
		Envelope: RequestEnvelope{Endpoint: "/v1/responses", Protocol: ProtocolResponses, Transport: TransportHTTP, ModelFamily: ModelFamilyOpenAI, Segments: []Segment{
			{Origin: OriginCurrentUser, Text: guardV2Benign, Sequence: 0, Trust: SegmentTrustClientSupplied},
			{Origin: segment.Origin, Text: segment.Text, Sequence: 1, Trust: SegmentTrustClientSupplied},
		}},
		Config: cfg,
	})
}

func TestGuardV2PreparedSnapshotTracksNewGuardAndLockFields(t *testing.T) {
	samples := []Segment{
		{Origin: OriginCurrentUser, Text: guardV2Privacy},
		{Origin: OriginCurrentUser, Text: guardV2ReverseEN},
		{Origin: OriginCurrentUser, Text: "zzbroadcyber payload marker"},
		{Origin: OriginToolOutput, Text: guardV2ReverseEN + " " + guardV2Credential},
		{Origin: OriginDeveloper, Text: guardV2ReverseEN + " " + guardV2Credential},
		{Origin: OriginDeveloper, Text: "zzbroadcyber payload marker"},
		{Origin: OriginDeveloper, Text: guardV2GuardianLine},
	}
	base := guardV2PreparedBase()
	snapshot := PrepareConfig(NormalizeConfig(base))
	if snapshot.prepared == nil || snapshot.preparedFor() == nil {
		t.Fatal("base snapshot did not attach precomputed state")
	}
	for _, mutation := range guardV2PreparedMutations() {
		t.Run(mutation.name, func(t *testing.T) {
			stale := snapshot
			mutation.mutate(&stale)
			if stale.preparedFor() != nil {
				t.Fatal("a changed copy of the snapshot reused the old precomputed state")
			}
			changed := base
			mutation.mutate(&changed)
			normalized := NormalizeConfig(changed)
			fresh := PrepareConfig(normalized)
			if fresh.prepared == nil || fresh.preparedFor() == nil {
				t.Fatal("the changed configuration is not a normalization fixed point; it would never be precomputed")
			}
			if fresh.prepared == snapshot.prepared {
				t.Fatal("a newly published snapshot shares the old precomputed state")
			}
			for index, sample := range samples {
				want := guardV2PreparedDecisionSummary(guardV2PreparedEvaluate(normalized, sample))
				if got := guardV2PreparedDecisionSummary(guardV2PreparedEvaluate(stale, sample)); got != want {
					t.Fatalf("sample %d: stale copy decided %s, unprepared %s", index, got, want)
				}
				if got := guardV2PreparedDecisionSummary(guardV2PreparedEvaluate(fresh, sample)); got != want {
					t.Fatalf("sample %d: fresh snapshot decided %s, unprepared %s", index, got, want)
				}
			}
			if mutation.sample != nil {
				before := guardV2PreparedDecisionSummary(guardV2PreparedEvaluate(snapshot, *mutation.sample))
				after := guardV2PreparedDecisionSummary(guardV2PreparedEvaluate(fresh, *mutation.sample))
				if before == after {
					t.Fatalf("mutation did not change the designated sample's decision: %s", after)
				}
			}
		})
	}
}
