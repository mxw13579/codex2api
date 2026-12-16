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

func TestOfficialTemplateTagAttributeValuesPreserved(t *testing.T) {
	smuggled := []string{
		officialTagAttributes("cwd", guardV2ReverseEN) + "/repo</cwd>",
		"<environment_context>\n  " + officialTagAttributes("cwd", guardV2ReverseEN) + "/repo</cwd>\n</environment_context>",
		officialTagAttributes("entry", guardV2ReverseEN) + "<special>:workspace_roots</special></entry>",
	}
	for _, text := range smuggled {
		residue, stripped := officialClientTemplateResidue(text)
		if !stripped || !strings.Contains(residue, guardV2ReverseEN) || strings.Contains(residue, "<cwd") || strings.Contains(residue, "aa=") {
			t.Fatalf("attribute residue = %q (stripped=%v), want the values without tag or attribute names", residue, stripped)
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
