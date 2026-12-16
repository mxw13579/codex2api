package promptfilter

import "sync/atomic"

//go:generate go run gen_blocked_templates.go

// TemplateStats contains process-local totals only, independent of policy switches.
type TemplateStats struct {
	Ready                bool
	Groups, Fingerprints int
	Checks, Blocks       uint64
}

var templateCounters struct {
	checks, blocks atomic.Uint64
}

// MatchBlockedTemplates counts one check per non-empty batch. Callers apply
// policy and key scope first; only an exact, complete digest can match.
func MatchBlockedTemplates(digests []string) bool {
	if len(digests) == 0 {
		return false
	}
	templateCounters.checks.Add(1)
	for _, digest := range digests {
		if blockedTemplateGroup(digest) != "" {
			templateCounters.blocks.Add(1)
			return true
		}
	}
	return false
}

// LocalTemplateStats reports the compiled index even when blocking is disabled.
func LocalTemplateStats() TemplateStats {
	// Exercise the actual switch without counting a status query as a check.
	ready := blockedTemplateGroups > 0 && blockedTemplateFingerprints >= blockedTemplateGroups &&
		blockedTemplateGroup(blockedTemplateProbe) != ""
	return TemplateStats{
		Ready:        ready,
		Groups:       blockedTemplateGroups,
		Fingerprints: blockedTemplateFingerprints,
		// Load blocks first so concurrent checks cannot make blocks exceed checks.
		Blocks: templateCounters.blocks.Load(),
		Checks: templateCounters.checks.Load(),
	}
}
