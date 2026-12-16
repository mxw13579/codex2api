package promptfilter

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestKeywordPreblockDocumentLifecycle(t *testing.T) {
	defaults := DefaultAdvancedConfig()
	if defaults.KeywordPreblock.Mode != "off" || strings.Contains(MarshalAdvancedConfig(defaults), "keyword_preblock") {
		t.Fatal("legacy runtime JSON must not gain a default rule")
	}
	base := `{"future":true,"template_block_enabled":true,"keyword_preblock":{"future_flag":42,"mode":" SHADOW ","phrases":["  Blue  Sky ","blue sky"," ","海报"],"groups":[{"id":" g ","all":["Sun","SUN","moon"],"group_extension":true}]}}`
	doc, err := ParseAdvancedConfigDocument(base)
	if err != nil {
		t.Fatal(err)
	}
	want := KeywordPreblockConfig{Mode: "shadow", Phrases: []string{"blue sky", "海报"}, Groups: []KeywordPreblockGroup{{ID: "g", All: []string{"sun", "moon"}}}}
	if !reflect.DeepEqual(doc.Effective.KeywordPreblock, want) {
		t.Fatal("normalization or order mismatch")
	}
	for _, mode := range []string{"off", "block"} {
		doc, err = MergeAdvancedConfigDocument(doc.Raw, `{"keyword_preblock":{"mode":"`+mode+`"}}`)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(doc.Raw, `"group_extension":true`) {
			t.Fatal("mode patch dropped unknown group field")
		}
		want.Mode = mode
		parsed, err := ParseAdvancedConfig(MarshalAdvancedConfig(doc.Effective))
		if err != nil || !reflect.DeepEqual(parsed.KeywordPreblock, want) {
			t.Fatal("toggle changed rules")
		}
	}
	legacy, err := MergeAdvancedConfigDocument(doc.Raw, `{"template_block_enabled":false,"normalization":{"max_decode_runs":2}}`)
	if err != nil || legacy.Effective.TemplateBlockEnabled || !reflect.DeepEqual(legacy.Effective.KeywordPreblock, want) || !strings.Contains(legacy.Raw, `"group_extension":true`) {
		t.Fatal("legacy patch changed keyword rules or extensions")
	}
	empty, err := MergeAdvancedConfigDocument(legacy.Raw, `{"keyword_preblock":{"phrases":[],"groups":[]}}`)
	if err != nil || empty.Effective.KeywordPreblock.Mode != "block" || empty.Effective.KeywordPreblock.active() || strings.Contains(empty.Raw, `"group_extension"`) {
		t.Fatal("clearing both lists retained rules or changed mode")
	}
	cleared, err := MergeAdvancedConfigDocument(doc.Raw, `{"keyword_preblock":{"phrases":[]}}`)
	if err != nil || len(cleared.Effective.KeywordPreblock.Phrases) != 0 || len(cleared.Effective.KeywordPreblock.Groups) != 1 {
		t.Fatal("partial clear failed")
	}
	cfg := doc.Effective
	cfg.KeywordPreblock = KeywordPreblockConfig{}
	raw, err := MarshalAdvancedConfigDocument(doc.Raw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"future":true`, `"future_flag":42`, `"template_block_enabled":true`, `"groups":[]`, `"phrases":[]`} {
		if !strings.Contains(raw, field) {
			t.Fatalf("missing %s", field)
		}
	}
	parsed, err := ParseAdvancedConfig(raw)
	if err != nil || !reflect.DeepEqual(parsed.KeywordPreblock, defaults.KeywordPreblock) {
		t.Fatal("old rules restored after clear")
	}
}

func TestKeywordPreblockValidation(t *testing.T) {
	group := KeywordPreblockGroup{ID: "a", All: []string{"sun", "moon"}}
	cases := []struct {
		c     KeywordPreblockConfig
		field string
	}{
		{KeywordPreblockConfig{Mode: "other"}, "mode"},
		{KeywordPreblockConfig{Phrases: []string{strings.Repeat("蓝", 201)}}, "phrases[0]"},
		{KeywordPreblockConfig{Groups: []KeywordPreblockGroup{{ID: " "}}}, "groups[0].id"},
		{KeywordPreblockConfig{Groups: []KeywordPreblockGroup{group, {ID: " a ", All: group.All}}}, "groups[1].id"},
		{KeywordPreblockConfig{Groups: []KeywordPreblockGroup{{ID: "a"}}}, "groups[0].all"},
		{KeywordPreblockConfig{Groups: []KeywordPreblockGroup{{ID: "a", All: []string{"Sun", " sun ", " "}}}}, "groups[0].all"},
		{KeywordPreblockConfig{Groups: []KeywordPreblockGroup{{ID: "a", All: strings.Fields("a b c d e f g h i")}}}, "groups[0].all"},
	}
	for _, tc := range cases {
		cfg := DefaultAdvancedConfig()
		cfg.KeywordPreblock = tc.c
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, parseErr := ParseAdvancedConfig(string(data))
		_, mergeErr := MergeAdvancedConfigDocument(`{"keyword_preblock":{"mode":"block"}}`, string(data))
		_, marshalErr := MarshalAdvancedConfigDocument(`{}`, cfg)
		_, draftErr := TestKeywordPreblock(tc.c, "sample")
		for _, err := range []error{parseErr, mergeErr, marshalErr, draftErr} {
			if err == nil || !strings.Contains(err.Error(), "keyword_preblock."+tc.field) {
				t.Fatalf("expected field error for %s, got %v", tc.field, err)
			}
		}
	}
	c := KeywordPreblockConfig{Phrases: []string{strings.Repeat("蓝", 200)}, Groups: []KeywordPreblockGroup{group}}
	for i := 1; i < 998; i++ {
		c.Phrases = append(c.Phrases, fmt.Sprint(i))
	}
	if _, err := NormalizeKeywordPreblockConfig(c); err != nil {
		t.Fatal(err)
	}
	c.Phrases = append(c.Phrases, "extra")
	if _, err := NormalizeKeywordPreblockConfig(c); err == nil || !strings.Contains(err.Error(), "1000") {
		t.Fatal("combined budget not enforced")
	}
}
