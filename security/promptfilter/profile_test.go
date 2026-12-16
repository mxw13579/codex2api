package promptfilter

import (
	"testing"
)

func TestBuiltinProfileResolverUsesProviderOverrides(t *testing.T) {
	cfg := DefaultGuardConfig()
	cfg.ProviderProfiles[string(ModelFamilyAnthropic)] = GuardProfileResearch
	cfg.ProviderProfiles[string(ModelFamilyXAI)] = GuardProfileStrict
	resolver := BuiltinProfileResolver{}

	if got := resolver.Resolve(RequestEnvelope{ModelFamily: ModelFamilyAnthropic}, cfg).Name; got != GuardProfileResearch {
		t.Fatalf("anthropic profile = %q, want research", got)
	}
	if got := resolver.Resolve(RequestEnvelope{ModelFamily: ModelFamilyXAI}, cfg).Name; got != GuardProfileStrict {
		t.Fatalf("xai profile = %q, want strict", got)
	}
	if got := resolver.Resolve(RequestEnvelope{ModelFamily: ModelFamilyUnknown}, cfg).Name; got != GuardProfileBalanced {
		t.Fatalf("unknown profile = %q, want balanced", got)
	}
}

func TestDefaultProfileAppliesWhenProviderHasNoOverride(t *testing.T) {
	cfg := DefaultGuardConfig()
	cfg.DefaultProfile = GuardProfileResearch
	got := (BuiltinProfileResolver{}).Resolve(RequestEnvelope{ModelFamily: ModelFamilyOpenAI}, cfg)
	if got.Name != GuardProfileResearch {
		t.Fatalf("profile = %q, want research default", got.Name)
	}
}

func TestBuiltinProfilesHaveLowFalsePositiveLayerDefaults(t *testing.T) {
	balanced := BuiltinGuardProfile(GuardProfileBalanced)
	if balanced.LayerModes[OriginCurrentUser] != GuardModeInherit || balanced.LayerModes[OriginInstructions] != GuardModeOff {
		t.Fatalf("unexpected balanced layer defaults: %+v", balanced.LayerModes)
	}
	strict := BuiltinGuardProfile(GuardProfileStrict)
	if strict.LayerModes[OriginInstructions] != GuardModeShadow || strict.LayerModes[OriginToolArguments] != GuardModeShadow {
		t.Fatalf("unexpected strict layer defaults: %+v", strict.LayerModes)
	}
	research := BuiltinGuardProfile(GuardProfileResearch)
	if research.LayerModes[OriginHistory] != GuardModeOff || research.LayerModes[OriginToolOutput] != GuardModeShadow {
		t.Fatalf("unexpected research layer defaults: %+v", research.LayerModes)
	}
}
