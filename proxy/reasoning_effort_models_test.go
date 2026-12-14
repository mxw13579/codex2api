package proxy

import "testing"

func TestPersistentReasoningEffortModelAlias(t *testing.T) {
	const model = "gpt-6.3-astra"
	const alias = "gpt-6.3-astra(persistent)"
	supported := []string{model}
	saved, err := NormalizeReasoningEffortModelsJSON(
		`[{"model":"GPT-6.3-ASTRA","effort":" Persistent "},{"model":"gpt-6.3-astra","effort":"persistent"}]`, supported)
	if err != nil {
		t.Fatal(err)
	}
	if saved != `[{"model":"gpt-6.3-astra","effort":"persistent"}]` {
		t.Fatalf("saved = %s", saved)
	}
	items := appendReasoningEffortModelInfos([]ModelInfo{{ID: model, Enabled: true}}, saved)
	if ids := enabledModelIDs(items, false); len(ids) != 2 || ids[1] != alias {
		t.Fatalf("listed models = %v", ids)
	}
	entry, ok := resolveReasoningEffortModelAlias(alias, saved, supported)
	if !ok || entry.Model != model || entry.Effort != "persistent" {
		t.Fatalf("resolved = %+v, ok = %v", entry, ok)
	}
}

func TestPersistentReasoningEffortModelAliasRejectsInvalidConfig(t *testing.T) {
	for _, tc := range []struct{ model, effort string }{
		{"gpt-6-astra", "persistent"},
		{"gpt-6.3-astra", "disabled"},
	} {
		config := `[{"model":"` + tc.model + `","effort":"` + tc.effort + `"}]`
		if _, err := NormalizeReasoningEffortModelsJSON(config, []string{tc.model}); err == nil {
			t.Errorf("accepted %s", config)
		}
		if items := appendReasoningEffortModelInfos(nil, config); len(items) != 0 {
			t.Errorf("listed invalid config %s: %+v", config, items)
		}
		if alias := ReasoningEffortModelAlias(tc.model, tc.effort); alias != "" {
			t.Errorf("unexpected alias %q", alias)
		}
	}
}

// 设置里的思考强度别名同样按模型放行 max:5.6+ 保留,旧模型钳到 xhigh。
func TestParseReasoningEffortModelEntries_MaxGatedByModel(t *testing.T) {
	supported := []string{"gpt-5.6-sol", "gpt-5.4"}
	entries, err := parseReasoningEffortModelEntries(
		`[{"model":"gpt-5.6-sol","effort":"max"},{"model":"gpt-5.4","effort":"max"}]`,
		supported, true)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Effort != "max" {
		t.Fatalf("gpt-5.6-sol effort = %q, want max", entries[0].Effort)
	}
	if entries[1].Effort != "xhigh" {
		t.Fatalf("gpt-5.4 effort = %q, want xhigh", entries[1].Effort)
	}
}
