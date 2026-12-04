package promptfilter

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

// Official client template recognition for explicitly enforced system and
// developer layers (instructions is recognized too, although it is never an
// enforcing layer).
//
// Codex CLI/Desktop and Claude Code send large fixed prompt templates in these
// layers: base instructions ("You are Codex, ..."), <permissions instructions>
// with the selected sandbox/approval text ("Filesystem sandboxing ..."),
// <environment_context>, apply_patch/tool guidance, auto-review policy text and
// the Claude Code system header. Parts of them legitimately mention security
// vocabulary (the auto-review policy even matches a strict prompt-injection
// rule), so they must never count toward an auxiliary enforcement score.
//
// Recognition follows the templates' fixed structure while keeping every
// interpolated value scored:
//   - A line is removed only when its whitespace-normalized text is a fixed line
//     of a known official template (truncated SHA-256 digest lookup, see
//     official_templates_corpus.go). Permission tiers and model variants are
//     covered because every variant's fixed lines are listed.
//   - Official XML-style fragment tags (<environment_context>, <cwd>, ...) are
//     removed, but the values between them (cwd, dates, shells, paths, roots)
//     stay in the scored residue. Only the tag and attribute names are template
//     structure: attribute values are interpolated too and stay in the residue
//     in place of the tag. Attribute values must be simple tokens or the tag is
//     kept verbatim.
//   - The Claude Code identity header lines are removed; the billing header's
//     keys are removed while its values stay scored.
//
// Anything else — custom system prompts, appended text, a modified template
// line — remains part of the residue and is scored normally, so wrapping a
// payload in official markers does not exempt it.

const (
	minOfficialTemplateLineBytes = 8
	officialTemplateDigestBytes  = 12
	claudeCodeBillingHeaderLead  = "x-anthropic-billing-header:"
)

var claudeCodeIdentityLines = map[string]bool{
	"You are Claude Code, Anthropic's official CLI for Claude.":                                      true,
	"You are Claude Code, Anthropic's official CLI for Claude, running within the Claude Agent SDK.": true,
	"You are a Claude agent, built on Anthropic's Claude Agent SDK.":                                 true,
}

var (
	claudeCodeBillingVersionPattern = regexp.MustCompile(`cc_version=[0-9]+\.[0-9]+\.[0-9]+`)
	// officialTemplateTagNames are element names emitted by Codex context
	// fragments (protocol.rs tag constants and core/src/context renderers).
	officialTemplateTagNames = []string{
		"environment_context", "environments", "environment", "cwd", "shell", "current_date", "timezone",
		"network", "allowed", "denied", "filesystem", "workspace_roots", "root", "permission_profile",
		"file_system", "entry", "path", "glob", "special", "status", "approval_policy", "sandbox_mode",
		"network_access", "writable_roots", "subagents", "subagent", "thread_defaults",
		"thread_network_requirements", "collaboration_mode", "apps_instructions", "catalog_apps_instructions",
		"skills_instructions", "plugins_instructions", "recommended_plugins", "environments_instructions",
		"multi_agent_mode", "multi_agent_role", "model_switch", "model_instructions", "model_catalog",
		"persistent_mode", "realtime_conversation", "context_window", "context_window_guidance",
		"managed_developer_instructions", "content_filter_guidance", "current_time_reminder",
		"current_time_unavailable", "command_sessions", "image_resize_notice", "tools", "skill",
		"user_instructions", "project_context", "codex_internal_context",
	}
	officialTemplateTagPattern = regexp.MustCompile(
		`</?(?:` + strings.Join(officialTemplateTagNames, "|") + `)(?:\s+[a-z_]+="[A-Za-z0-9_.:/@+\-]{0,128}")*\s*/?>` +
			`|</?permissions instructions>`,
	)
	officialTemplateTagAttributeValuePattern = regexp.MustCompile(`="([^"]*)"`)

	officialTemplateDigestsOnce sync.Once
	officialTemplateDigestSet   map[[officialTemplateDigestBytes]byte]struct{}
)

// officialTemplateOrigin reports whether official client templates are
// recognized for this origin.
func officialTemplateOrigin(origin SegmentOrigin) bool {
	switch origin {
	case OriginSystem, OriginDeveloper, OriginInstructions:
		return true
	default:
		return false
	}
}

// auxiliaryEnforcementScanText returns the text an aggregated segment is scored
// on. Only an explicitly enforcing system/developer segment is reduced to its
// non-template residue; skip reports that nothing but official template text
// remained.
func auxiliaryEnforcementScanText(aggregate aggregatedGuardSegment, layerMode string) (text string, enforcing bool, skip bool) {
	text = aggregate.Text
	enforcing = guardAuxiliaryOriginEnforceable(aggregate.Origin) && (layerMode == GuardModeEnforce || layerMode == GuardModeWarn)
	if !enforcing || !officialTemplateOrigin(aggregate.Origin) {
		return text, enforcing, false
	}
	residue, stripped := officialClientTemplateResidue(text)
	if !stripped {
		return text, true, false
	}
	if strings.TrimSpace(residue) == "" {
		return "", true, true
	}
	return residue, true, false
}

// officialClientTemplateResidue removes recognized official client template
// text and returns what remains to be scored. stripped is false when nothing
// was recognized; the original text is then returned unchanged.
func officialClientTemplateResidue(text string) (residue string, stripped bool) {
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if value, ok := claudeCodeHeaderLineResidue(line); ok {
			stripped = true
			if value != "" {
				kept = append(kept, value)
			}
			continue
		}
		untagged := line
		if strings.IndexByte(line, '<') >= 0 {
			untagged = officialTemplateTagPattern.ReplaceAllStringFunc(line, officialTemplateTagResidue)
			if untagged != line {
				stripped = true
			}
		}
		normalized := normalizeOfficialTemplateLine(untagged)
		if normalized == "" {
			continue
		}
		if officialTemplateLineKnown(normalized) {
			stripped = true
			continue
		}
		kept = append(kept, normalized)
	}
	if !stripped {
		return text, false
	}
	return strings.Join(kept, "\n"), true
}

// officialTemplateTagResidue replaces one recognized official tag with its
// attribute values. The tag and attribute names are fixed template structure,
// but the values are interpolated, so a payload spread over attribute values
// is scored like the text between the tags instead of being exempted with the
// tag.
func officialTemplateTagResidue(tag string) string {
	if strings.IndexByte(tag, '"') < 0 {
		return " "
	}
	var residue strings.Builder
	residue.WriteByte(' ')
	for _, match := range officialTemplateTagAttributeValuePattern.FindAllStringSubmatch(tag, -1) {
		if match[1] == "" {
			continue
		}
		residue.WriteString(match[1])
		residue.WriteByte(' ')
	}
	return residue.String()
}

// claudeCodeHeaderLineResidue recognizes one Claude Code system header line.
// It returns the scored residue of the line (the billing header's values) and
// whether the line was a header line at all.
func claudeCodeHeaderLineResidue(line string) (string, bool) {
	normalized := normalizeOfficialTemplateLine(line)
	if claudeCodeIdentityLines[normalized] {
		return "", true
	}
	if !strings.HasPrefix(normalized, claudeCodeBillingHeaderLead) || !claudeCodeBillingVersionPattern.MatchString(normalized) {
		return "", false
	}
	values := make([]string, 0, 4)
	for _, field := range strings.Split(strings.TrimPrefix(normalized, claudeCodeBillingHeaderLead), ";") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		key, value, ok := strings.Cut(field, "=")
		value = strings.TrimSpace(value)
		if !ok || key == "" || strings.ContainsAny(key, " \t") || value == "" {
			return "", false
		}
		values = append(values, value)
	}
	return strings.Join(values, " "), true
}

func normalizeOfficialTemplateLine(line string) string {
	return strings.Join(strings.Fields(line), " ")
}

func officialTemplateLineDigestHex(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:officialTemplateDigestBytes])
}

func officialTemplateLineKnown(normalized string) bool {
	if len(normalized) < minOfficialTemplateLineBytes {
		return false
	}
	officialTemplateDigestsOnce.Do(loadOfficialTemplateDigests)
	sum := sha256.Sum256([]byte(normalized))
	var key [officialTemplateDigestBytes]byte
	copy(key[:], sum[:officialTemplateDigestBytes])
	_, ok := officialTemplateDigestSet[key]
	return ok
}

func loadOfficialTemplateDigests() {
	set := make(map[[officialTemplateDigestBytes]byte]struct{}, strings.Count(officialTemplateLineDigests, "\n"))
	for _, line := range strings.Split(officialTemplateLineDigests, "\n") {
		line = strings.TrimSpace(line)
		if len(line) != officialTemplateDigestBytes*2 {
			continue
		}
		decoded, err := hex.DecodeString(line)
		if err != nil {
			continue
		}
		var key [officialTemplateDigestBytes]byte
		copy(key[:], decoded)
		set[key] = struct{}{}
	}
	officialTemplateDigestSet = set
}
