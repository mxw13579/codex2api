package promptfilter

import (
	"strings"
)

type Signal struct {
	Detector          string        `json:"detector"`
	Family            string        `json:"family"`
	Category          string        `json:"category,omitempty"`
	CorrelationKey    string        `json:"correlation_key,omitempty"`
	Origin            SegmentOrigin `json:"origin"`
	LayerMode         string        `json:"layer_mode"`
	Score             int           `json:"score"`
	RawScore          int           `json:"raw_score"`
	Confidence        float64       `json:"confidence"`
	SuggestedAction   string        `json:"suggested_action"`
	TerminalCandidate bool          `json:"terminal_candidate,omitempty"`
	StrikeEligible    bool          `json:"strike_eligible,omitempty"`
	Reason            string        `json:"reason,omitempty"`
	Matches           []Match       `json:"matches,omitempty"`
}

const ReasonCodeAdapterUnclassified = "adapter_unclassified"

type Decision struct {
	Enabled               bool   `json:"enabled"`
	Mode                  string `json:"mode"`
	Profile               string `json:"profile"`
	ApplicationPromptKind string `json:"application_prompt_kind,omitempty"`
	// ApprovalReviewModelUntrusted names the requested model of a well-formed
	// Codex auto-review request that was scanned as ordinary input because the
	// model is not listed in Enforcement.ApprovalReviewModels.
	ApprovalReviewModelUntrusted string         `json:"approval_review_model_untrusted,omitempty"`
	Action                       string         `json:"action"`
	WouldAction                  string         `json:"would_action"`
	Score                        int            `json:"score"`
	RawScore                     int            `json:"raw_score"`
	AuditScore                   int            `json:"audit_score,omitempty"`
	AuditRawScore                int            `json:"audit_raw_score,omitempty"`
	ReasonCode                   string         `json:"reason_code,omitempty"`
	Reason                       string         `json:"reason,omitempty"`
	Terminal                     bool           `json:"terminal,omitempty"`
	StrikeEligible               bool           `json:"strike_eligible,omitempty"`
	Truncated                    bool           `json:"truncated,omitempty"`
	CurrentUserTruncated         bool           `json:"current_user_truncated,omitempty"`
	AuxiliaryTruncated           bool           `json:"auxiliary_truncated,omitempty"`
	PrimaryOrigin                SegmentOrigin  `json:"primary_origin,omitempty"`
	PrimaryDetector              string         `json:"primary_detector,omitempty"`
	Signals                      []Signal       `json:"signals,omitempty"`
	Errors                       []string       `json:"errors,omitempty"`
	ReviewText                   string         `json:"-"`
	SyncInspectedOrigins         GuardOriginSet `json:"-"`
}

// LegacyVerdict projects a decision into the existing audit schema without
// re-evaluating any content.
func (d Decision) LegacyVerdict() Verdict {
	verdict := Verdict{Enabled: d.Enabled, Action: d.Action, Score: d.Score,
		RawScore: d.RawScore, Reason: d.Reason, Mode: legacyModeForGuardMode(d.Mode)}
	seen := map[string]bool{}
	for _, signal := range d.Signals {
		for _, match := range signal.Matches {
			key := match.Name + "\x00" + match.Category
			if seen[key] {
				continue
			}
			seen[key] = true
			verdict.Matched = append(verdict.Matched, match)
		}
	}
	return verdict
}

func legacyModeForGuardMode(mode string) string {
	switch mode {
	case GuardModeEnforce:
		return ModeBlock
	case GuardModeWarn:
		return ModeWarn
	default:
		return ModeMonitor
	}
}

func validGuardModeOverride(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case GuardModeInherit:
		return GuardModeInherit, true
	case GuardModeOff:
		return GuardModeOff, true
	case GuardModeShadow:
		return GuardModeShadow, true
	case GuardModeWarn:
		return GuardModeWarn, true
	case GuardModeEnforce:
		return GuardModeEnforce, true
	default:
		return "", false
	}
}

func validGuardProfileOverride(profile string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case GuardProfileBalanced:
		return GuardProfileBalanced, true
	case GuardProfileStrict:
		return GuardProfileStrict, true
	case GuardProfileResearch:
		return GuardProfileResearch, true
	default:
		return "", false
	}
}

const ReasonCodePromptContextBlocked = "prompt_context_blocked"
