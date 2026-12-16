package promptfilter

import (
	"reflect"
	"sync"
)

// Only keyword data belongs to the immutable preblock snapshot. In particular,
// it must not retain an entire Config or initialize an output rules engine.
type preparedConfig struct {
	source         KeywordPreblockConfig
	keywordMatcher func() *keywordPreblockMatcher
}

// PrepareConfig is called when publishing a normalized configuration. A draft
// with noncanonical keywords must still go through the draft validation path.
func PrepareConfig(cfg Config) Config {
	cfg.prepared = nil
	keyword := cfg.Advanced.KeywordPreblock
	if !keyword.active() {
		return cfg
	}
	normalized, err := NormalizeKeywordPreblockConfig(keyword)
	if err != nil || !reflect.DeepEqual(keyword, normalized) {
		return cfg
	}
	matcher := sync.OnceValue(func() *keywordPreblockMatcher {
		return compileKeywordPreblock(keyword)
	})
	if cfg.Enabled {
		matcher()
	}
	cfg.prepared = &preparedConfig{source: keyword, keywordMatcher: matcher}
	return cfg
}
