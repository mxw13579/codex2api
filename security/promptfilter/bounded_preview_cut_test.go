package promptfilter

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// The sample cut of BoundedRedactedPreview must never change the visible
// preview. The divergence only shows when the text before the cut collapses to
// fewer runes than the preview limit, so these cases pad with whitespace (which
// the preview collapses) and move the cut through every byte of a redaction
// construct.
func TestBoundedRedactedPreviewCutInsideRedactionConstructs(t *testing.T) {
	// The reviewer's trigger: the cut lands inside a Cookie value.
	sampleBytes := max(boundedRedactedPreviewMinSampleBytes, 10*8)
	cookie := "a" + strings.Repeat(" ", sampleBytes-len("a")-len("Cookie: ")-3) + "Cookie: " + strings.Repeat("v", 6000)
	if got, want := BoundedRedactedPreview(cookie, 10), RedactedPreview(cookie, 10); got != want {
		t.Fatalf("cookie cut preview = %q, want %q", got, want)
	}

	rng := rand.New(rand.NewPCG(20261204, 11))
	token := func(n int) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
		var builder strings.Builder
		for range n {
			builder.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		return builder.String()
	}
	constructs := []func() string{
		func() string { return "Cookie: " + token(40) },
		func() string { return "cookie=" + token(40) + "; theme=dark value" },
		func() string { return "Cookie:\t" + token(12) + " " + token(12) },
		func() string { return "Authorization: Bearer " + token(48) },
		func() string { return "authorization = basic " + token(32) + "==" },
		func() string { return "password = " + token(24) },
		func() string { return `"api_key": "` + token(30) + `"` },
		func() string { return "session_id: " + token(32) },
		func() string { return "sk-" + token(40) },
		func() string { return "ghp_" + token(36) },
		func() string { return "AKIA" + strings.ToUpper(token(16)) },
		func() string { return "someone.name+tag@example" + ".co.uk" },
		func() string { return "eyJ" + token(20) + "." + token(20) + "." + token(20) },
		func() string { return "中文 Cookie： " + token(20) },
	}
	whitespace := []string{" ", "\n", "\t", "　"}
	for _, maxRunes := range []int{6, 10, 24, 64} {
		sampleBytes := max(boundedRedactedPreviewMinSampleBytes, maxRunes*8)
		for constructIndex, construct := range constructs {
			for round := 0; round < 2; round++ {
				head := []string{"a", "x Cookie: ", "note:", "前缀"}[rng.IntN(4)]
				body := construct()
				tail := strings.Repeat(" tail words", 20)
				for offset := 0; offset <= len(body)+2; offset++ {
					padding := sampleBytes - len(head) - offset
					if padding < 1 {
						continue
					}
					var pad strings.Builder
					for pad.Len() < padding {
						next := whitespace[rng.IntN(len(whitespace))]
						if pad.Len()+len(next) > padding {
							next = " "
						}
						pad.WriteString(next)
					}
					text := head + pad.String() + body + tail
					if got, want := BoundedRedactedPreview(text, maxRunes), RedactedPreview(text, maxRunes); got != want {
						t.Fatalf("maxRunes=%d construct=%d offset=%d: bounded preview differs\n got=%q\nwant=%q\nbody=%q", maxRunes, constructIndex, offset, got, want, body)
					}
				}
			}
		}
	}
}

func TestBoundedRedactedPreviewRandomCutsMatchFullRedaction(t *testing.T) {
	fragments := []string{
		"Cookie: ", "cookie=", "Authorization: Bearer ", "password: ", "token = ", "sk-", "ghp_",
		"abcdefghijklmnop", "0123456789", "=", ":", ";", ",", "\"", " ", "  ", "\n", "\t", "　", "中文",
		"user@example.com", "eyJabcdefghijk.lmnopqrstuv.wxyz0123456",
	}
	rng := rand.New(rand.NewPCG(20261204, 23))
	for iteration := 0; iteration < 3000; iteration++ {
		maxRunes := []int{4, 8, 16, 32}[rng.IntN(4)]
		sampleBytes := max(boundedRedactedPreviewMinSampleBytes, maxRunes*8)
		var builder strings.Builder
		builder.WriteString([]string{"a ", "x Cookie: ", ""}[rng.IntN(3)])
		// Mostly whitespace up to near the cut, then dense constructs across it.
		for builder.Len() < sampleBytes-40-rng.IntN(40) {
			builder.WriteString([]string{" ", "\n", "\t"}[rng.IntN(3)])
		}
		for builder.Len() < sampleBytes+200 {
			builder.WriteString(fragments[rng.IntN(len(fragments))])
		}
		text := builder.String()
		if got, want := BoundedRedactedPreview(text, maxRunes), RedactedPreview(text, maxRunes); got != want {
			t.Fatalf("iteration %d maxRunes=%d: bounded preview differs\n got=%q\nwant=%q\ntail=%q", iteration, maxRunes, got, want, fmt.Sprintf("%.200s", strings.TrimLeft(text, " \n\t")))
		}
	}
}
