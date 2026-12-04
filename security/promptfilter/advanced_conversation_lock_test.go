package promptfilter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestConversationLockPolicyResolvesOptionalFields(t *testing.T) {
	defaults := DefaultAdvancedConfig().Enforcement.ConversationLockPolicy()
	if defaults.TriggerCount != 1 || defaults.Window != 30*time.Minute || defaults.TTL != 168*time.Hour || defaults.UserCooldown != 30*time.Minute {
		t.Fatalf("default policy = %+v", defaults)
	}
	for _, test := range []struct {
		name    string
		mutate  func(*EnforcementConfig)
		ttl     time.Duration
		trigger int
		window  time.Duration
	}{
		{name: "minutes take precedence", mutate: func(e *EnforcementConfig) { e.ConversationLockTTLHours = 168; e.ConversationLockTTLMinutes = 30 }, ttl: 30 * time.Minute, trigger: 1, window: 30 * time.Minute},
		{name: "zero minutes fall back to hours", mutate: func(e *EnforcementConfig) { e.ConversationLockTTLHours = 2 }, ttl: 2 * time.Hour, trigger: 1, window: 30 * time.Minute},
		{name: "negative values are unset", mutate: func(e *EnforcementConfig) {
			e.ConversationLockTTLHours = 3
			e.ConversationLockTTLMinutes = -5
			e.ConversationLockTriggerCount = -1
			e.ConversationLockWindowMinutes = -9
		}, ttl: 3 * time.Hour, trigger: 1, window: 30 * time.Minute},
		{name: "oversized values are clamped", mutate: func(e *EnforcementConfig) {
			e.ConversationLockTTLMinutes = 999999
			e.ConversationLockTriggerCount = 99
			e.ConversationLockWindowMinutes = 99999
		}, ttl: time.Duration(MaxConversationLockTTLMinutes) * time.Minute, trigger: MaxConversationLockTriggerCount, window: time.Duration(MaxConversationLockWindowMinutes) * time.Minute},
		{name: "explicit trigger count and window", mutate: func(e *EnforcementConfig) {
			e.ConversationLockTriggerCount = 2
			e.ConversationLockWindowMinutes = 15
		}, ttl: 168 * time.Hour, trigger: 2, window: 15 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			enforcement := DefaultAdvancedConfig().Enforcement
			test.mutate(&enforcement)
			policy := enforcement.ConversationLockPolicy()
			if policy.TTL != test.ttl || policy.TriggerCount != test.trigger || policy.Window != test.window {
				t.Fatalf("policy = %+v, want ttl=%s trigger=%d window=%s", policy, test.ttl, test.trigger, test.window)
			}
			normalized := NormalizeAdvancedConfig(AdvancedConfig{Enforcement: enforcement}).Enforcement.ConversationLockPolicy()
			if normalized != policy {
				t.Fatalf("normalized policy %+v differs from direct policy %+v", normalized, policy)
			}
		})
	}
	if MaxConversationLockTTLMinutes != 43200 || MaxConversationLockWindowMinutes != 1440 || MaxConversationLockTriggerCount != 10 {
		t.Fatalf("limits changed: ttl=%d window=%d trigger=%d", MaxConversationLockTTLMinutes, MaxConversationLockWindowMinutes, MaxConversationLockTriggerCount)
	}
}

func promptLockEnforcementObject(t *testing.T, raw string) map[string]json.RawMessage {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		t.Fatal(err)
	}
	var enforcement map[string]json.RawMessage
	if err := json.Unmarshal(root["enforcement"], &enforcement); err != nil {
		t.Fatal(err)
	}
	return enforcement
}

// 设置接口按 JSON merge patch 合并：未设置的可选字段不会被规范化补出，
// null 会删除文档里的键，删除后也不会被补回 0 或默认值。
func TestConversationLockOptionalFieldsStayOutOfPersistedDocument(t *testing.T) {
	optional := []string{"conversation_lock_trigger_count", "conversation_lock_window_minutes", "conversation_lock_ttl_minutes"}
	defaults, err := json.Marshal(NormalizeAdvancedConfig(DefaultAdvancedConfig()))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range optional {
		if strings.Contains(string(defaults), `"`+key+`"`) {
			t.Fatalf("normalized default config serialized %s: %s", key, defaults)
		}
	}
	legacy, err := ParseAdvancedConfigDocument(`{"enforcement":{"conversation_lock_enabled":true,"conversation_lock_ttl_hours":168}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range optional {
		if _, ok := promptLockEnforcementObject(t, legacy.Raw)[key]; ok {
			t.Fatalf("legacy document gained %s: %s", key, legacy.Raw)
		}
	}

	set, err := MergeAdvancedConfigDocument(legacy.Raw, `{"enforcement":{"conversation_lock_trigger_count":2,"conversation_lock_window_minutes":20,"conversation_lock_ttl_minutes":30}}`)
	if err != nil {
		t.Fatal(err)
	}
	enforcement := promptLockEnforcementObject(t, set.Raw)
	if string(enforcement["conversation_lock_trigger_count"]) != "2" || string(enforcement["conversation_lock_window_minutes"]) != "20" || string(enforcement["conversation_lock_ttl_minutes"]) != "30" {
		t.Fatalf("set document = %s", set.Raw)
	}
	if policy := set.Effective.Enforcement.ConversationLockPolicy(); policy.TriggerCount != 2 || policy.Window != 20*time.Minute || policy.TTL != 30*time.Minute {
		t.Fatalf("set policy = %+v", policy)
	}

	cleared, err := MergeAdvancedConfigDocument(set.Raw, `{"enforcement":{"conversation_lock_trigger_count":null,"conversation_lock_window_minutes":null,"conversation_lock_ttl_minutes":null}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range optional {
		if value, ok := promptLockEnforcementObject(t, cleared.Raw)[key]; ok {
			t.Fatalf("null did not remove %s (value %s): %s", key, value, cleared.Raw)
		}
	}
	if policy := cleared.Effective.Enforcement.ConversationLockPolicy(); policy.TriggerCount != 1 || policy.Window != 30*time.Minute || policy.TTL != 168*time.Hour {
		t.Fatalf("cleared policy = %+v", policy)
	}
	reparsed, err := ParseAdvancedConfigDocument(cleared.Raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range optional {
		if _, ok := promptLockEnforcementObject(t, reparsed.Raw)[key]; ok {
			t.Fatalf("re-normalization restored %s: %s", key, reparsed.Raw)
		}
	}

	clamped, err := MergeAdvancedConfigDocument(legacy.Raw, `{"enforcement":{"conversation_lock_trigger_count":50,"conversation_lock_window_minutes":5000,"conversation_lock_ttl_minutes":-3}}`)
	if err != nil {
		t.Fatal(err)
	}
	enforcement = promptLockEnforcementObject(t, clamped.Raw)
	if string(enforcement["conversation_lock_trigger_count"]) != "10" || string(enforcement["conversation_lock_window_minutes"]) != "1440" {
		t.Fatalf("clamped document = %s", clamped.Raw)
	}
	// A raw value that normalizes to "unset" is retained verbatim by the
	// forward-compatible document merge, but never takes effect.
	if policy := clamped.Effective.Enforcement.ConversationLockPolicy(); policy.TTL != 168*time.Hour || clamped.Effective.Enforcement.ConversationLockTTLMinutes != 0 {
		t.Fatalf("negative minute TTL took effect: %+v", policy)
	}
}
