package promptfilter

type KeywordPreblockSegment struct {
	Source string `json:"source"`
	Text   string `json:"text"`
}

type KeywordPreblockHit struct {
	Matched     bool   `json:"matched"`
	Mode        string `json:"mode"`
	Source      string `json:"source,omitempty"`
	PhraseIndex int    `json:"phrase_index,omitempty"`
	GroupID     string `json:"group_id,omitempty"`
}

func (c KeywordPreblockConfig) active() bool {
	if len(c.Phrases) == 0 && len(c.Groups) == 0 {
		return false
	}
	mode := keywordPreblockMode(c.Mode)
	return mode == KeywordPreblockModeShadow || mode == KeywordPreblockModeBlock
}

func KeywordPreblockEnabled(cfg Config) bool {
	return cfg.Enabled && cfg.Advanced.KeywordPreblock.active()
}

type keywordPreblockMatcher struct {
	config KeywordPreblockConfig
	index  *decodedSafetyHintAutomaton
}

func compileKeywordPreblock(c KeywordPreblockConfig) *keywordPreblockMatcher {
	words := make(map[string]struct{}, len(c.Phrases))
	for _, word := range c.Phrases {
		words[word] = struct{}{}
	}
	for _, group := range c.Groups {
		for _, word := range group.All {
			words[word] = struct{}{}
		}
	}
	return &keywordPreblockMatcher{config: c, index: newDecodedSafetyHintAutomaton(words)}
}

// Prepared snapshots are immutable. Compare just the backing arrays and
// lengths, without walking the lists or allocating reflection values.
func sameKeywordList[T any](a, b []T) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func (c KeywordPreblockConfig) sameSnapshot(other KeywordPreblockConfig) bool {
	return c.Mode == other.Mode && sameKeywordList(c.Phrases, other.Phrases) && sameKeywordList(c.Groups, other.Groups)
}

// MatchKeywordPreblock is side-effect free. Only the keyword snapshot must
// match: unrelated request overrides do not invalidate its immutable index.
func MatchKeywordPreblock(cfg Config, segments []KeywordPreblockSegment) KeywordPreblockHit {
	c := cfg.Advanced.KeywordPreblock
	if !cfg.Enabled {
		return KeywordPreblockHit{Mode: KeywordPreblockModeOff}
	}
	if !c.active() || len(segments) == 0 {
		return KeywordPreblockHit{Mode: keywordPreblockMode(c.Mode)}
	}
	if p := cfg.prepared; p != nil && c.sameSnapshot(p.source) {
		return p.keywordMatcher().match(segments)
	}
	hit, _ := matchKeywordDraft(c, segments)
	return hit
}

func TestKeywordPreblock(c KeywordPreblockConfig, text string) (KeywordPreblockHit, error) {
	return matchKeywordDraft(c, []KeywordPreblockSegment{{Source: "current_user", Text: text}})
}

func matchKeywordDraft(c KeywordPreblockConfig, segments []KeywordPreblockSegment) (KeywordPreblockHit, error) {
	normalized, err := NormalizeKeywordPreblockConfig(c)
	if err != nil {
		return KeywordPreblockHit{Mode: KeywordPreblockModeOff}, err
	}
	if !normalized.active() {
		return KeywordPreblockHit{Mode: normalized.Mode}, nil
	}
	return compileKeywordPreblock(normalized).match(segments), nil
}

func (m *keywordPreblockMatcher) match(segments []KeywordPreblockSegment) KeywordPreblockHit {
	c := m.config
	hit := KeywordPreblockHit{Mode: c.Mode}
	// Rule order wins over segment order. Later segments can improve a hit
	// only by matching an earlier rule; equal ranks keep the first source.
	best := len(c.Phrases) + len(c.Groups)
	for _, segment := range segments {
		candidates := m.index.matchNormalizedSource(segment.Text)
		if len(candidates) == 0 {
			continue
		}
		text := normalizeForScan(segment.Text)
		matches := func(word string) bool {
			_, found := candidates[word]
			return found && sensitiveWordMatchIndex(text, nil, word) != nil
		}
		for i, word := range c.Phrases {
			if i >= best {
				break
			}
			if matches(word) {
				hit = KeywordPreblockHit{Matched: true, Mode: c.Mode, Source: segment.Source, PhraseIndex: i + 1}
				if i == 0 {
					return hit
				}
				best = i
				break
			}
		}
	groups:
		for i, group := range c.Groups {
			rank := len(c.Phrases) + i
			if rank >= best {
				break
			}
			for _, word := range group.All {
				if !matches(word) {
					continue groups
				}
			}
			hit = KeywordPreblockHit{Matched: true, Mode: c.Mode, Source: segment.Source, GroupID: group.ID}
			best = rank
			break
		}
	}
	return hit
}
