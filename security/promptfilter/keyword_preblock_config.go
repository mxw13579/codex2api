package promptfilter

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	KeywordPreblockModeOff    = "off"
	KeywordPreblockModeShadow = "shadow"
	KeywordPreblockModeBlock  = "block"
)

type KeywordPreblockConfig struct {
	Mode    string                 `json:"mode"`
	Phrases []string               `json:"phrases"`
	Groups  []KeywordPreblockGroup `json:"groups"`
}

type KeywordPreblockGroup struct {
	ID  string   `json:"id"`
	All []string `json:"all"`
}

// Arrays are replaced by merge patches. Carry extensions from the already
// patched document by group ID, never by position or from a removed group.
func keywordPreblockOverlay(raw json.RawMessage, c KeywordPreblockConfig) (json.RawMessage, error) {
	var previous struct {
		Groups []map[string]json.RawMessage `json:"groups"`
	}
	if len(c.Groups) == 0 || len(raw) == 0 || json.Unmarshal(raw, &previous) != nil {
		return json.Marshal(c)
	}
	byID := make(map[string]map[string]json.RawMessage, len(previous.Groups))
	for _, group := range previous.Groups {
		var id string
		if json.Unmarshal(group["id"], &id) == nil {
			byID[strings.TrimSpace(id)] = group
		}
	}
	groups := make([]map[string]any, len(c.Groups))
	for i, group := range c.Groups {
		fields := map[string]any{"id": group.ID, "all": group.All}
		for key, value := range byID[group.ID] {
			if !strings.EqualFold(key, "id") && !strings.EqualFold(key, "all") {
				fields[key] = value
			}
		}
		groups[i] = fields
	}
	return json.Marshal(map[string]any{"mode": c.Mode, "phrases": c.Phrases, "groups": groups})
}

// IsZero keeps the runtime digest unchanged for deployments without rules.
func (c KeywordPreblockConfig) IsZero() bool {
	return (c.Mode == "" || c.Mode == KeywordPreblockModeOff) && len(c.Phrases) == 0 && len(c.Groups) == 0
}

func keywordPreblockMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return KeywordPreblockModeOff
	}
	return mode
}

// NormalizeKeywordPreblockConfig returns an independent snapshot. The budget
// counts distinct entries per list, including members shared by several groups.
func NormalizeKeywordPreblockConfig(c KeywordPreblockConfig) (KeywordPreblockConfig, error) {
	out := KeywordPreblockConfig{Mode: keywordPreblockMode(c.Mode), Groups: []KeywordPreblockGroup{}}
	switch out.Mode {
	case KeywordPreblockModeOff, KeywordPreblockModeShadow, KeywordPreblockModeBlock:
	default:
		return KeywordPreblockConfig{}, fmt.Errorf("keyword_preblock.mode: expected off, shadow or block")
	}
	total := 0
	normalize := func(values []string, path string) ([]string, error) {
		words := []string{}
		seen := map[string]bool{}
		for i, raw := range values {
			word := normalizeForScan(raw)
			if word == "" || seen[word] {
				continue
			}
			if utf8.RuneCountInString(word) > 200 {
				return nil, fmt.Errorf("keyword_preblock.%s[%d]: maximum 200 characters", path, i)
			}
			total++
			if total > 1000 {
				return nil, fmt.Errorf("keyword_preblock.%s[%d]: maximum 1000 entries in total", path, i)
			}
			seen[word] = true
			words = append(words, word)
		}
		return words, nil
	}
	var err error
	out.Phrases, err = normalize(c.Phrases, "phrases")
	if err != nil {
		return KeywordPreblockConfig{}, err
	}
	ids := map[string]bool{}
	for i, g := range c.Groups {
		id := strings.TrimSpace(g.ID)
		if id == "" || ids[id] {
			return KeywordPreblockConfig{}, fmt.Errorf("keyword_preblock.groups[%d].id: required and must be unique", i)
		}
		ids[id] = true
		all, err := normalize(g.All, fmt.Sprintf("groups[%d].all", i))
		if err != nil {
			return KeywordPreblockConfig{}, err
		}
		if len(all) < 2 || len(all) > 8 {
			return KeywordPreblockConfig{}, fmt.Errorf("keyword_preblock.groups[%d].all: expected 2 to 8 distinct phrases", i)
		}
		out.Groups = append(out.Groups, KeywordPreblockGroup{ID: id, All: all})
	}
	return out, nil
}
