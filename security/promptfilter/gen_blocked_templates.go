//go:build ignore

// Run with go generate ./security/promptfilter from the repository root.
package main

import (
	"log"
	"os"

	"github.com/codex2api/security/promptfilter/internal/templategen"
)

func main() {
	source, err := os.ReadFile(templategen.Source)
	if err != nil {
		log.Fatal(err)
	}
	generated, err := templategen.Generate(source)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(templategen.Output, generated, 0644); err != nil {
		log.Fatal(err)
	}
}
