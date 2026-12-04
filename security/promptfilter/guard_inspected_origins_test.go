package promptfilter

import (
	"context"
	"testing"
)

func TestGuardOriginSetIgnoresUnknownOrigins(t *testing.T) {
	set := GuardOriginSet(0).With(OriginToolOutput).With(SegmentOrigin("synthetic_unknown"))
	if !set.Has(OriginToolOutput) || set.Has(OriginToolArguments) || set.Has(SegmentOrigin("synthetic_unknown")) {
		t.Fatalf("set = %b", set)
	}
	for _, origin := range []SegmentOrigin{
		OriginCurrentUser, OriginHistory, OriginSystem, OriginDeveloper, OriginInstructions, OriginToolOutput,
		OriginToolArguments, OriginAttachmentRefs, OriginSessionContext, OriginApplicationCandidate, OriginAttachmentContent,
	} {
		if !GuardOriginSet(0).With(origin).Has(origin) {
			t.Fatalf("origin %q has no set bit", origin)
		}
	}
}

// inspectedOriginsProductionConfig mirrors the production layer modes: monitor outer
// mode, guard enforce, current user enforce, auxiliary layers shadow,
// attachments off and the async shadow audit off.
func inspectedOriginsProductionConfig() Config {
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.Mode = ModeMonitor
	cfg.Advanced.Guard.Mode = GuardModeEnforce
	shadow := GuardLayerModeConfig{Mode: GuardModeShadow}
	cfg.Advanced.Guard.Layers = GuardLayerConfig{
		CurrentUser:       GuardLayerModeConfig{Mode: GuardModeEnforce},
		History:           shadow,
		System:            shadow,
		Developer:         shadow,
		Instructions:      shadow,
		ToolOutput:        shadow,
		ToolArguments:     shadow,
		SessionContext:    shadow,
		AttachmentRefs:    GuardLayerModeConfig{Mode: GuardModeOff},
		AttachmentContent: GuardLayerModeConfig{Mode: GuardModeOff},
	}
	cfg.Advanced.Guard.Performance.AsyncShadowAuxiliaryEnabled = false
	return NormalizeConfig(cfg)
}

func TestDecisionRecordsSynchronouslyInspectedOrigins(t *testing.T) {
	toolTurn := []byte(`{"model":"gpt-5.5","input":[` +
		`{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{\"cmd\":\"cat report.txt\"}"},` +
		`{"type":"function_call_output","call_id":"call_1","output":"synthetic tool output alpha"}]}`)
	userTurn := []byte(`{"model":"gpt-5.5","input":[` +
		`{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{\"cmd\":\"go test ./...\"}"},` +
		`{"type":"function_call_output","call_id":"call_1","output":"ok synthetic"},` +
		`{"type":"message","role":"user","content":[{"type":"input_text","text":"please summarize the test run"}]}]}`)

	balanced := DefaultConfig()
	balanced.Enabled = true
	balanced.Mode = ModeBlock
	balanced = NormalizeConfig(balanced)

	asyncShadow := inspectedOriginsProductionConfig()
	asyncShadow.Advanced.Guard.Performance.AsyncShadowAuxiliaryEnabled = true
	asyncShadow = NormalizeConfig(asyncShadow)

	legacyOff := inspectedOriginsProductionConfig()
	legacyOff.Advanced.Guard.Mode = GuardModeOff
	legacyOff = NormalizeConfig(legacyOff)

	cases := []struct {
		name         string
		cfg          Config
		body         []byte
		want         []SegmentOrigin
		absent       []SegmentOrigin
		wantDeferred bool
	}{
		{"production_tool_turn", inspectedOriginsProductionConfig(), toolTurn, []SegmentOrigin{OriginToolArguments, OriginToolOutput}, []SegmentOrigin{OriginCurrentUser}, false},
		{"production_user_turn", inspectedOriginsProductionConfig(), userTurn, []SegmentOrigin{OriginCurrentUser, OriginToolArguments, OriginToolOutput}, nil, false},
		{"balanced_inherit_tool_turn", balanced, toolTurn, nil, []SegmentOrigin{OriginToolArguments, OriginToolOutput, OriginCurrentUser}, false},
		{"balanced_inherit_user_turn", balanced, userTurn, []SegmentOrigin{OriginCurrentUser}, []SegmentOrigin{OriginToolArguments, OriginToolOutput}, false},
		{"async_shadow_tool_turn", asyncShadow, toolTurn, nil, []SegmentOrigin{OriginToolArguments, OriginToolOutput}, true},
		{"guard_off_tool_turn", legacyOff, toolTurn, nil, []SegmentOrigin{OriginToolArguments, OriginToolOutput, OriginCurrentUser}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			envelope := BuildEnvelopeWithModelsAndConfig(tc.body, "/v1/responses", "gpt-5.5", "gpt-5.5", TransportHTTP, tc.cfg)
			decision := NewGuardPipeline().Evaluate(context.Background(), GuardRequest{Envelope: envelope, Config: tc.cfg})
			for _, origin := range tc.want {
				if !decision.SyncInspectedOrigins.Has(origin) {
					t.Fatalf("origin %q missing from synchronously inspected set %b", origin, decision.SyncInspectedOrigins)
				}
			}
			for _, origin := range tc.absent {
				if decision.SyncInspectedOrigins.Has(origin) {
					t.Fatalf("origin %q unexpectedly in synchronously inspected set %b", origin, decision.SyncInspectedOrigins)
				}
			}
			if _, deferred := decision.DeferredAudit(); deferred != tc.wantDeferred {
				t.Fatalf("deferred audit = %t, want %t", deferred, tc.wantDeferred)
			}
		})
	}
}
