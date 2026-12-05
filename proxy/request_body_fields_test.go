package proxy

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestRequestBodyNoInPlaceSJSONRewrites enforces the invariant documented on
// requestBodyFieldsKey: request bodies are never rewritten in place, because
// the per-request jsonbody.Fields snapshot is keyed by body slice identity and
// aliases the body's memory. sjson only rewrites in place through
// sjson.Options (ReplaceInPlace, or Optimistic via the *Options setters), so
// neither may appear in non-test Go sources of proxy/, security/, internal/,
// api/ or the repository's root package. The last two hold the entry
// middlewares: the entry's validity record seeds the snapshot of raw_body, so
// the rule applies from the moment the body is cached.
func TestRequestBodyNoInPlaceSJSONRewrites(t *testing.T) {
	forbidden := regexp.MustCompile(`ReplaceInPlace|sjson\.Options\b|sjson\.(SetOptions|SetBytesOptions|SetRawOptions|SetRawBytesOptions)\b`)
	scanned := 0
	scanFile := func(path string) error {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for i, line := range strings.Split(string(src), "\n") {
			// Line comments may name the forbidden options to document the rule.
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if loc := forbidden.FindString(line); loc != "" {
				t.Errorf("%s:%d uses %s; request bodies must not be rewritten in place (see requestBodyFieldsKey)", path, i+1, loc)
			}
		}
		return nil
	}
	for _, root := range []string{".", "../security", "../internal", "../api"} {
		if _, err := os.Stat(root); err != nil {
			t.Fatalf("scan root %s: %v", root, err)
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if name := d.Name(); path != root && (name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".")) {
					return filepath.SkipDir
				}
				return nil
			}
			return scanFile(path)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The root package only, not the whole repository below it.
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	rootFiles := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		before := scanned
		if err := scanFile(filepath.Join("..", entry.Name())); err != nil {
			t.Fatal(err)
		}
		rootFiles += scanned - before
	}
	if rootFiles == 0 {
		t.Fatal("scanned no root package Go files; the root scan is wrong")
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d Go files; scan roots are wrong", scanned)
	}
}
