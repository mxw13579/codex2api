package promptfilter

import "sync/atomic"

type KeywordPreblockStats struct {
	Checks     uint64 `json:"checks"`
	ShadowHits uint64 `json:"shadow_hits"`
	Blocks     uint64 `json:"blocks"`
}

var keywordPreblockCounters struct {
	checks, shadowHits, blocks atomic.Uint64
}

// RecordKeywordPreblock is called once per live check, never by the matcher.
func RecordKeywordPreblock(hit KeywordPreblockHit) {
	if hit.Mode != KeywordPreblockModeShadow && hit.Mode != KeywordPreblockModeBlock {
		return
	}
	keywordPreblockCounters.checks.Add(1)
	if !hit.Matched {
		return
	}
	if hit.Mode == KeywordPreblockModeShadow {
		keywordPreblockCounters.shadowHits.Add(1)
	} else {
		keywordPreblockCounters.blocks.Add(1)
	}
}

func KeywordPreblockStatsSnapshot() KeywordPreblockStats {
	return KeywordPreblockStats{
		ShadowHits: keywordPreblockCounters.shadowHits.Load(),
		Blocks:     keywordPreblockCounters.blocks.Load(),
		Checks:     keywordPreblockCounters.checks.Load(),
	}
}
