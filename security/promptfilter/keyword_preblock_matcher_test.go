package promptfilter

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestKeywordPreblockSegmentsAndPriority(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeMonitor
	cfg.Advanced.KeywordPreblock = KeywordPreblockConfig{Mode: "block", Phrases: []string{"Blue Sky", "海报", "a.b"}, Groups: []KeywordPreblockGroup{
		{ID: "first", All: []string{"sun", "moon"}}, {ID: "second", All: []string{"sun", "star"}},
	}}
	cfg = PrepareConfig(NormalizeConfig(cfg))
	if !KeywordPreblockEnabled(cfg) || cfg.prepared == nil || cfg.prepared.keywordMatcher() == nil {
		t.Fatal("missing prepared matcher")
	}
	for _, tc := range []struct {
		segments []KeywordPreblockSegment
		source   string
		index    int
		group    string
	}{
		{[]KeywordPreblockSegment{{"current_user", "sun"}, {"current_user", "moon"}, {"system", "star"}}, "", 0, ""},
		{[]KeywordPreblockSegment{{"prompt", "blue sky_2 sun moonlight aXb"}}, "", 0, ""},
		{[]KeywordPreblockSegment{{"prompt", "a.b"}}, "prompt", 3, ""},
		{[]KeywordPreblockSegment{{"system", "star sun"}, {"developer", "Moon / Sun"}}, "developer", 0, "first"},
		{[]KeywordPreblockSegment{{"system", "star sun"}, {"prompt", "制作海报样张"}, {"instructions", "blue sky_ BLUE\t```sky!"}}, "instructions", 1, ""},
		{[]KeywordPreblockSegment{{"style", strings.Repeat("x", 180000) + "海报样张"}}, "style", 2, ""},
		{[]KeywordPreblockSegment{{"system", "moon sun"}, {"prompt", "moon sun"}}, "system", 0, "first"},
	} {
		hit := MatchKeywordPreblock(cfg, tc.segments)
		if hit.Matched != (tc.source != "") || hit.Mode != "block" || hit.Source != tc.source || hit.PhraseIndex != tc.index || hit.GroupID != tc.group {
			t.Fatalf("unexpected hit: %+v", hit)
		}
	}
}

func TestKeywordPreblockACBoundaryParity(t *testing.T) {
	// A suffix candidate can outrank its longer parent, but only at a valid boundary.
	c := KeywordPreblockConfig{Mode: "shadow", Phrases: []string{"sky", "blue sky", "bluesky", "天空"}}
	matcher := compileKeywordPreblock(c)
	for i, text := range []string{"Blue\u3000SKY", "bluesky", "sky_2", "9sky", "sky_2 SKY!", "画天空图", "BLUE\x00SKY"} {
		want := 0
		for j, word := range c.Phrases {
			if sensitiveWordMatchIndex(normalizeForScan(text), nil, word) != nil {
				want = j + 1
				break
			}
		}
		got := matcher.match([]KeywordPreblockSegment{{"prompt", text}})
		if got.Matched != (want != 0) || got.PhraseIndex != want {
			t.Fatalf("case %d: AC rank %d, literal rank %d", i, got.PhraseIndex, want)
		}
	}
}

func TestKeywordPreblockConcurrentSnapshot(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = false
	cfg.Advanced.KeywordPreblock = KeywordPreblockConfig{Mode: "block", Groups: []KeywordPreblockGroup{{ID: "pair", All: []string{"sun", "moon"}}}}
	old := PrepareConfig(NormalizeConfig(cfg))
	cfg.Advanced.KeywordPreblock.Groups[0].All[1] = "star"
	fresh := PrepareConfig(NormalizeConfig(cfg))
	old.Enabled, fresh.Enabled = true, true
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			segments := []KeywordPreblockSegment{{"prompt", "sun moon"}}
			if MatchKeywordPreblock(old, segments).GroupID != "pair" || MatchKeywordPreblock(fresh, segments).Matched {
				t.Fatal("lazy matcher shared state across group revisions")
			}
		})
	}
}

func TestKeywordPreblockSnapshotUpdates(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SensitiveWords = "sun"
	cfg.Enabled = true
	segments := []KeywordPreblockSegment{{"current_user", "sun"}}
	for _, c := range []KeywordPreblockConfig{{}, {Mode: "off", Phrases: []string{"sun"}}, {Mode: "block"}} {
		cfg.Advanced.KeywordPreblock = c
		snapshot := PrepareConfig(NormalizeConfig(cfg))
		if snapshot.prepared != nil || KeywordPreblockEnabled(snapshot) || MatchKeywordPreblock(snapshot, segments).Matched {
			t.Fatal("inactive list or legacy sensitive words activated matcher")
		}
	}
	cfg.Enabled = false
	cfg.Advanced.KeywordPreblock = KeywordPreblockConfig{Mode: "shadow", Phrases: []string{"sun"}}
	old := PrepareConfig(NormalizeConfig(cfg))
	if KeywordPreblockEnabled(old) || MatchKeywordPreblock(old, segments).Matched {
		t.Fatal("global switch ignored")
	}
	old.Enabled = true
	if hit := MatchKeywordPreblock(old, segments); !hit.Matched || hit.Mode != "shadow" {
		t.Fatal("request override not applied")
	}
	changed := old
	changed.Advanced.KeywordPreblock.Phrases = []string{"moon"}
	if changed.Advanced.KeywordPreblock.sameSnapshot(changed.prepared.source) || MatchKeywordPreblock(changed, segments).Matched {
		t.Fatal("stale keyword index reused")
	}
	changed.Advanced.KeywordPreblock.Mode = "block"
	fresh := PrepareConfig(NormalizeConfig(changed))
	if hit := MatchKeywordPreblock(fresh, []KeywordPreblockSegment{{"prompt", "moon"}}); !hit.Matched || hit.Mode != "block" {
		t.Fatal("new snapshot not published")
	}
	if !MatchKeywordPreblock(old, segments).Matched || engineCacheKey(old) != engineCacheKey(fresh) {
		t.Fatal("changed previous snapshot or regex cache key")
	}
}

func TestKeywordPreblockDraftAndStats(t *testing.T) {
	before := KeywordPreblockStatsSnapshot()
	cfg := KeywordPreblockConfig{Mode: "shadow", Phrases: []string{"sun"}}
	shadow, err := TestKeywordPreblock(cfg, "SUN in sky")
	if err != nil || !shadow.Matched || shadow.PhraseIndex != 1 || shadow.Source != "current_user" {
		t.Fatal("draft mismatch")
	}
	data, err := json.Marshal(shadow)
	if err != nil || strings.Contains(strings.ToLower(string(data)), "sun") || !strings.Contains(string(data), `"phrase_index":1`) {
		t.Fatal("unexpected public result")
	}
	cfg.Mode = "block"
	block, _ := TestKeywordPreblock(cfg, "sun")
	miss, _ := TestKeywordPreblock(cfg, "moon")
	cfg.Mode = "off"
	off, _ := TestKeywordPreblock(cfg, "sun")
	if off.Matched || miss.Matched || KeywordPreblockStatsSnapshot() != before {
		t.Fatal("draft changed business stats or matched inactive rule")
	}
	for _, hit := range []KeywordPreblockHit{shadow, block, miss, off} {
		RecordKeywordPreblock(hit)
	}
	after := KeywordPreblockStatsSnapshot()
	if after.Checks-before.Checks != 3 || after.ShadowHits-before.ShadowHits != 1 || after.Blocks-before.Blocks != 1 {
		t.Fatal("incorrect process counter deltas")
	}
}

func BenchmarkKeywordPreblock(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		cfg := DefaultConfig()
		cfg.Enabled = true
		c := KeywordPreblockConfig{Mode: "block"}
		for i := 0; i < n; i++ {
			c.Phrases = append(c.Phrases, fmt.Sprintf("poster%04d", i))
		}
		cfg.Advanced.KeywordPreblock = c
		cfg = PrepareConfig(NormalizeConfig(cfg))
		b.Run(fmt.Sprintf("%d/compile", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				compileKeywordPreblock(c)
			}
		})
		for _, size := range []int{32, 160 << 10} {
			for _, scenario := range []string{"off", "miss", "hit"} {
				b.Run(fmt.Sprintf("%d/%d/%s", n, size, scenario), func(b *testing.B) {
					current := cfg
					text := strings.Repeat("sky ", size/4)
					if scenario == "off" {
						current.Advanced.KeywordPreblock.Mode = "off"
					}
					if scenario == "hit" {
						text += c.Phrases[n-1]
					}
					segments := []KeywordPreblockSegment{{"prompt", text}}
					b.ReportAllocs()
					for b.Loop() {
						MatchKeywordPreblock(current, segments)
					}
				})
			}
		}
	}
}
