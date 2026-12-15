package promptfilter

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/security/promptfilter/internal/templategen"
)

func readTemplateSource(t *testing.T) []byte {
	t.Helper()
	source, err := os.ReadFile(templategen.Source)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestBlockedTemplateGeneratedIndex(t *testing.T) {
	source := readTemplateSource(t)
	want, err := templategen.Generate(source)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(templategen.Output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("compiled template source drifted; run go generate ./security/promptfilter")
	}
}

func TestBlockedTemplateMappingAndNearMisses(t *testing.T) {
	entries, err := templategen.Parse(readTemplateSource(t))
	if err != nil {
		t.Fatal(err)
	}
	before := LocalTemplateStats()
	groups, misses := map[string]bool{}, map[string]bool{}
	for i, entry := range entries {
		groups[entry.Group] = true
		if blockedTemplateGroup(entry.Digest) != entry.Group || !MatchBlockedTemplates([]string{entry.Digest}) {
			t.Errorf("wrong mapping or missing block at entry %d", i)
		}
		// Flip the low bit of the last hex digit, preserving digest length.
		const digits = "0123456789abcdef"
		last := strings.IndexByte(digits, entry.Digest[63])
		miss := entry.Digest[:63] + string(digits[last^1])
		misses[miss] = true
		if MatchBlockedTemplates([]string{miss}) {
			t.Errorf("blocked near miss at entry %d", i)
		}
	}
	after := LocalTemplateStats()
	if len(groups) != 38 || len(entries) != 55 || len(misses) != 55 || !after.Ready || after.Groups != len(groups) || after.Fingerprints != len(entries) {
		t.Fatalf("unexpected template coverage: %+v, groups=%d entries=%d controls=%d", after, len(groups), len(entries), len(misses))
	}
	if after.Checks-before.Checks != 110 || after.Blocks-before.Blocks != 55 {
		t.Fatalf("incorrect batch totals: before=%+v after=%+v", before, after)
	}
}

func TestBlockedTemplateRejectsInvalidManifest(t *testing.T) {
	source := string(readTemplateSource(t))
	entries, err := templategen.Parse([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	first := entries[0].Digest
	for name, input := range map[string]string{
		"missing":            "",
		"empty":              "_TEMPLATES = {\n}",
		"truncated":          strings.SplitN(source, "}", 2)[0],
		"redefined":          source + "\n_TEMPLATES = {}",
		"duplicate digest":   strings.Replace(source, first, entries[1].Digest, 1),
		"short digest":       strings.Replace(source, first, first[1:], 1),
		"non-hex":            strings.Replace(source, first, "z"+first[1:], 1),
		"changed digest":     strings.Replace(source, first, strings.Repeat("0", 64), 1),
		"invalid group":      strings.Replace(source, `"T01"`, `"T39"`, 1),
		"missing group":      strings.ReplaceAll(source, `"T01"`, `"T02"`),
		"reassigned variant": strings.Replace(source, `"T01"`, `"T02"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if output, err := templategen.Generate([]byte(input)); err == nil || output != nil {
				t.Fatal("generated an index from invalid input")
			}
		})
	}
}

func TestBlockedTemplateBatchStats(t *testing.T) {
	before := LocalTemplateStats()
	if MatchBlockedTemplates(nil) || MatchBlockedTemplates([]string{}) || LocalTemplateStats() != before {
		t.Fatal("empty batches must not block or increment counters")
	}
	const hit = blockedTemplateProbe
	if MatchBlockedTemplates([]string{"", hit[:63], hit[1:], hit + "0", " " + hit, strings.ToUpper(hit)}) {
		t.Fatal("malformed digests must not match")
	}
	if !MatchBlockedTemplates([]string{"", hit, hit}) {
		t.Fatal("missed a complete digest following a miss")
	}
	if after := LocalTemplateStats(); after.Checks-before.Checks != 2 || after.Blocks-before.Blocks != 1 {
		t.Fatalf("expected one check per non-empty batch: before=%+v after=%+v", before, after)
	}
}

func TestBlockedTemplateConcurrentStats(t *testing.T) {
	before := LocalTemplateStats()
	const workers = 32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			MatchBlockedTemplates([]string{blockedTemplateProbe})
			MatchBlockedTemplates([]string{strings.Repeat("0", 64)})
			if stats := LocalTemplateStats(); !stats.Ready || stats.Blocks > stats.Checks {
				t.Errorf("inconsistent snapshot: %+v", stats)
			}
		})
	}
	wg.Wait()
	if after := LocalTemplateStats(); after.Checks-before.Checks != 2*workers || after.Blocks-before.Blocks != workers {
		t.Fatalf("lost concurrent updates: before=%+v after=%+v", before, after)
	}
}
