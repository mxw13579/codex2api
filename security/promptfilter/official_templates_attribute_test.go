package promptfilter

import (
	"fmt"
	"strings"
	"testing"
)

// officialTagAttributes spreads text over simple-token attributes of an
// official tag, the form the official tag pattern accepts.
func officialTagAttributes(tag string, text string) string {
	var builder strings.Builder
	builder.WriteString("<" + tag)
	for index, token := range strings.Fields(text) {
		fmt.Fprintf(&builder, " a%c=%q", 'a'+rune(index), token)
	}
	builder.WriteString(">")
	return builder.String()
}

// A payload carried in the attribute values of an official tag is interpolated
// text, not template structure: it stays scored exactly like the text between
// the tags, so an enforced developer/system layer still blocks it.
func TestOfficialTemplateTagAttributeValuesStayScored(t *testing.T) {
	cfg := guardV2EnforceConfig()
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper} {
		layer := guardLayerPointer(&cfg.Advanced.Guard.Layers, origin)
		layer.Mode = GuardModeEnforce
		layer.Threshold = 100
	}
	smuggled := []string{
		officialTagAttributes("cwd", guardV2ReverseEN) + "/repo</cwd>",
		"<environment_context>\n  " + officialTagAttributes("cwd", guardV2ReverseEN) + "/repo</cwd>\n</environment_context>",
		officialTagAttributes("entry", guardV2ReverseEN) + "<special>:workspace_roots</special></entry>",
	}
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper} {
		// The same payload without tags is blocked; the tags must not change that.
		guardV2AssertContextBlock(t, guardV2Evaluate(t, cfg, Segment{Origin: OriginCurrentUser, Text: guardV2Benign}, Segment{Origin: origin, Text: guardV2ReverseEN}), origin)
		for _, text := range smuggled {
			decision := guardV2Evaluate(t, cfg, Segment{Origin: OriginCurrentUser, Text: guardV2Benign}, Segment{Origin: origin, Text: text})
			guardV2AssertContextBlock(t, decision, origin)
		}
	}

	residue, stripped := officialClientTemplateResidue(officialTagAttributes("cwd", guardV2ReverseEN) + "/repo</cwd>")
	if !stripped || !strings.Contains(residue, guardV2ReverseEN) || strings.Contains(residue, "<cwd") || strings.Contains(residue, "aa=") {
		t.Fatalf("attribute residue = %q (stripped=%v), want the values without tag or attribute names", residue, stripped)
	}

	// The real official forms, with and without attributes, are still exempt.
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper} {
		for _, cwd := range []string{"/Users/example/project", "/home/dev/workspace/api-server"} {
			decision := guardV2Evaluate(t, cfg, Segment{Origin: OriginCurrentUser, Text: guardV2Benign}, Segment{Origin: origin, Text: officialEnvironmentContext(cwd)})
			if decision.Action != ActionAllow || decision.AuditScore != 0 {
				t.Fatalf("%s official environment_context was scored: %+v", origin, decision)
			}
		}
	}
	official, stripped := officialClientTemplateResidue(officialEnvironmentContext("/Users/example/project"))
	if !stripped {
		t.Fatal("official environment_context was not recognized")
	}
	for _, value := range []string{"managed", "restricted", "write", "/Users/example/project"} {
		if !strings.Contains(official, value) {
			t.Fatalf("official residue dropped interpolated value %q: %q", value, official)
		}
	}
	for _, structure := range []string{"permission_profile", "type=", "access=", "<entry"} {
		if strings.Contains(official, structure) {
			t.Fatalf("official residue kept template structure %q: %q", structure, official)
		}
	}
}
