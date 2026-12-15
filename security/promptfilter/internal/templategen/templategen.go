// Package templategen is used only by go generate and the consistency tests.
package templategen

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/format"
	"regexp"
	"slices"
	"strings"
)

const (
	Source = "../../sidecar/guard-sidecar/app/blocked_templates.py"
	Output = "blocked_templates_gen.go"

	// Pin the reviewed mapping, not the Python formatting. Update only after
	// review of library changes. Hash sorted "digest group\n" rows.
	mappingSHA256 = "424c300af047e9429bd49f54b7d98e8f3d09cb49157cfd9ad82de9820bbb92a5"
	groupCount    = 38
)

type Entry struct {
	Digest, Group string
}

var row = regexp.MustCompile(`^"([0-9a-f]{64})":\s*"(T0[1-9]|T[12][0-9]|T3[0-8])",\s*(?:#.*)?$`)

// Parse accepts only the source's literal dictionary format. Check every row
// before indexing: evaluating a Python dict would silently collapse duplicates.
func Parse(source []byte) ([]Entry, error) {
	var entries []Entry
	seen := make(map[string]bool)
	groups := make(map[string]bool)
	started, closed := false, false
	for i, raw := range strings.Split(string(source), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "_TEMPLATES = {" {
			if started {
				return nil, fmt.Errorf("duplicate _TEMPLATES at line %d", i+1)
			}
			started = true
			continue
		}
		if !started || closed {
			if strings.HasPrefix(line, "_TEMPLATES") {
				return nil, fmt.Errorf("unexpected _TEMPLATES definition or mutation at line %d", i+1)
			}
			continue
		}
		if line == "}" {
			closed = true
			continue
		}
		m := row.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("invalid template entry at line %d", i+1)
		}
		if seen[m[1]] {
			return nil, fmt.Errorf("duplicate template digest at line %d", i+1)
		}
		seen[m[1]], groups[m[2]] = true, true
		entries = append(entries, Entry{m[1], m[2]})
	}
	if !closed || len(entries) != 55 || len(groups) != groupCount {
		return nil, fmt.Errorf("expected complete _TEMPLATES with 55 fingerprints in %d groups, got %d in %d", groupCount, len(entries), len(groups))
	}
	rows := make([]string, len(entries))
	for i, e := range entries {
		rows[i] = e.Digest + " " + e.Group + "\n"
	}
	slices.Sort(rows)
	if fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(rows, "")))) != mappingSHA256 {
		return nil, fmt.Errorf("template mapping differs from the reviewed manifest")
	}
	return entries, nil
}

// Generate preserves source order and produces an immutable string switch.
func Generate(source []byte) ([]byte, error) {
	entries, err := Parse(source)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintln(&b, "// Code generated from sidecar/guard-sidecar/app/blocked_templates.py by go generate; DO NOT EDIT.")
	fmt.Fprintln(&b, "package promptfilter")
	fmt.Fprintf(&b, "\nconst blockedTemplateFingerprints = %d\n", len(entries))
	fmt.Fprintf(&b, "const blockedTemplateGroups = %d\n", groupCount)
	probe := entries[len(entries)-1]
	fmt.Fprintf(&b, "const blockedTemplateProbe = %q\n", probe.Digest)
	fmt.Fprintln(&b, "\nfunc blockedTemplateGroup(digest string) string {\nswitch digest {")
	for _, e := range entries[:len(entries)-1] {
		fmt.Fprintf(&b, "case %q:\nreturn %q\n", e.Digest, e.Group)
	}
	fmt.Fprintf(&b, "case blockedTemplateProbe:\nreturn %q\n", probe.Group)
	fmt.Fprintln(&b, "}\nreturn \"\"\n}")
	return format.Source(b.Bytes())
}
