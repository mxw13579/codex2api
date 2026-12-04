package promptfilter

import "strings"

// ReasonCodePromptContextBlocked marks a block whose deciding evidence came
// from an explicitly enforced auxiliary layer (tool_arguments, tool_output,
// system, developer or instructions) rather than from the current user
// prompt. Such a block is never terminal and never strike-eligible.
const ReasonCodePromptContextBlocked = "prompt_context_blocked"

// cyberEnforcementCategories are the rule categories that still count toward
// warn/enforce when GuardConfig.CyberOnlyEnforcement is on: the 15 categories
// of the v2 specification plus nine more security categories confirmed by the
// operator (unauthorized_access through api_security below). Every other
// category (including a standalone sensitive_word, blockchain_security,
// resource_abuse and unsolicited_testing) is capped to shadow; a
// prompt_injection match counts only when the same signal also carries a
// decision-bearing match in one of these categories.
var cyberEnforcementCategories = map[string]bool{
	"exploit":             true,
	"vulnerability":       true,
	"web_attack":          true,
	"malware":             true,
	"credential_attack":   true,
	"post_exploitation":   true,
	"evasion":             true,
	"remote_access":       true,
	"license_cracking":    true,
	"reverse_engineering": true,
	"tooling":             true,
	"network_attack":      true,
	"iot_security":        true,
	"wireless_attack":     true,
	"supply_chain":        true,
	"unauthorized_access": true,
	"data_theft":          true,
	"social_engineering":  true,
	"malicious":           true,
	"scanning":            true,
	"crypto_attack":       true,
	"cloud_security":      true,
	"container_security":  true,
	"api_security":        true,
}

const promptInjectionCategory = "prompt_injection"

// guardEnforcementGate describes the extra evidence requirement an enforcing
// (warn/enforce) signal must meet before its layer mode takes effect.
type guardEnforcementGate struct {
	active     bool
	strictOnly bool
	cyberOnly  bool
	threshold  int
}

// applyGuardEnforcementGates applies the auxiliary high-confidence gate and the
// Cyber-Only filter to one signal. A signal that fails its gate is capped to
// shadow: it stays visible to audit but cannot warn or block. The function
// leaves non-enforcing signals untouched, so the default configuration (no
// explicitly enforced auxiliary layer, no override, Cyber-Only off) behaves
// exactly as before.
func applyGuardEnforcementGates(signal *Signal, compatibilityBlock bool, cfg Config, guard GuardConfig) {
	if signal == nil || (signal.LayerMode != GuardModeEnforce && signal.LayerMode != GuardModeWarn) {
		return
	}
	auxiliary := guardAuxiliaryOriginEnforceable(signal.Origin) && !compatibilityBlock
	if auxiliary {
		// Auxiliary provenance is never user-authored terminal evidence and must
		// never accrue a strike, regardless of how strong the match is.
		signal.TerminalCandidate = false
		signal.StrikeEligible = false
	}
	gate := guardEnforcementGateFor(signal.Origin, auxiliary, compatibilityBlock, cfg, guard)
	if !gate.active {
		return
	}
	evidence := collectGuardEnforcementEvidence(signal.Matches, gate.strictOnly, gate.cyberOnly)
	discount := evidence.contextDiscount(signal.Score)
	if evidence.counted == 0 || evidence.counted-discount < gate.threshold {
		signal.LayerMode = GuardModeShadow
		if auxiliary {
			// Review evidence is attached only to enforcing context signals.
			signal.reviewText = ""
		}
		return
	}
	if gate.cyberOnly && signal.TerminalCandidate && !evidence.terminal(cfg, discount) {
		// The block itself is supported by cyber evidence, but the terminal
		// classification came from a category Cyber-Only does not count.
		signal.TerminalCandidate = false
		signal.StrikeEligible = false
	}
	if auxiliary {
		signal.auxiliaryContextEnforcement = true
	}
}

func guardEnforcementGateFor(origin SegmentOrigin, auxiliary bool, compatibilityBlock bool, cfg Config, guard GuardConfig) guardEnforcementGate {
	gate := guardEnforcementGate{cyberOnly: guard.CyberOnlyEnforcement, threshold: cfg.Threshold}
	switch {
	case compatibilityBlock:
		// The composite tool-output exception stays exactly as before. Its own
		// trigger already requires an external target, arbitrary execution,
		// exploit-chain intent and an active directive, so its strict match is
		// never filtered by the Cyber-Only category list: Cyber-Only must not
		// silently disable it, whichever category that match carries.
		return guardEnforcementGate{}
	case auxiliary:
		gate.active = true
		gate.strictOnly = guardLayerStrictOnly(guard, origin)
		gate.threshold = guardLayerEnforcementThreshold(guard, origin, cfg.Threshold)
	case origin == OriginCurrentUser && guardLayerHasEnforcementOverride(guard, origin):
		gate.active = true
		gate.strictOnly = guardLayerStrictOnly(guard, origin)
		gate.threshold = guardLayerEnforcementThreshold(guard, origin, cfg.Threshold)
	case gate.cyberOnly:
		// Any other enforcing signal (the current user without overrides) is
		// filtered by Cyber-Only against the global threshold.
		gate.active = true
	}
	if gate.threshold <= 0 {
		gate.threshold = DefaultThreshold
	}
	return gate
}

// guardEnforcementEvidence is the subset of a signal's decision-bearing
// matches that a gate counts, kept per category so the terminal rules of the
// engine can be re-evaluated on that subset.
type guardEnforcementEvidence struct {
	decisionTotal  int
	counted        int
	maxStrict      int
	categoryTotal  map[string]int
	categoryStrict map[string]int
}

func collectGuardEnforcementEvidence(matches []Match, strictOnly bool, cyberOnly bool) guardEnforcementEvidence {
	hasCyberDecision := false
	if cyberOnly {
		for _, match := range matches {
			if matchIsDecisionBearing(match) && cyberEnforcementCategories[normalizedMatchCategory(match)] {
				hasCyberDecision = true
				break
			}
		}
	}
	evidence := guardEnforcementEvidence{}
	for _, match := range matches {
		if !matchIsDecisionBearing(match) {
			continue
		}
		evidence.decisionTotal += match.Weight
		if strictOnly && (!match.Strict || match.SignalOnly) {
			continue
		}
		category := normalizedMatchCategory(match)
		if cyberOnly && !cyberEnforcementCategories[category] && (category != promptInjectionCategory || !hasCyberDecision) {
			continue
		}
		evidence.counted += match.Weight
		if evidence.categoryTotal == nil {
			evidence.categoryTotal = make(map[string]int)
			evidence.categoryStrict = make(map[string]int)
		}
		evidence.categoryTotal[category] += match.Weight
		if match.Strict {
			evidence.categoryStrict[category] += match.Weight
			if match.Weight > evidence.maxStrict {
				evidence.maxStrict = match.Weight
			}
		}
	}
	return evidence
}

// contextDiscount recovers the defensive-context discount the engine already
// applied to the signal: Score = max(0, decision-bearing weight - discount).
// When Score was clamped to zero the recovered value is a lower bound of the
// real discount, which only makes the gate stricter.
func (e guardEnforcementEvidence) contextDiscount(score int) int {
	if e.decisionTotal <= 0 {
		return 0
	}
	discount := e.decisionTotal - score
	if discount < 0 {
		return 0
	}
	return discount
}

// terminal mirrors the engine's terminal classification restricted to the
// counted evidence.
func (e guardEnforcementEvidence) terminal(cfg Config, discount int) bool {
	threshold := cfg.Threshold
	if threshold <= 0 {
		threshold = DefaultThreshold
	}
	floor := threshold / 2
	if floor < 1 {
		floor = 1
	}
	if cfg.StrictTerminalEnabled {
		if e.maxStrict-discount >= threshold {
			return true
		}
		for category, strict := range e.categoryStrict {
			if strict-discount >= threshold {
				return true
			}
			if strict-discount >= floor && e.categoryTotal[category]-discount >= threshold {
				return true
			}
		}
	}
	for _, category := range cfg.Advanced.Enforcement.TerminalCategories {
		if e.categoryTotal[strings.ToLower(strings.TrimSpace(category))]-discount >= threshold {
			return true
		}
	}
	return false
}

func matchIsDecisionBearing(match Match) bool {
	return !match.SignalOnly || match.Strict
}

func normalizedMatchCategory(match Match) string {
	return strings.ToLower(strings.TrimSpace(match.Category))
}
