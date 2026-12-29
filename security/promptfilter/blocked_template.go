package promptfilter

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codex2api/internal/jsonitems"
	"github.com/tidwall/gjson"
)

// The local index compares full SHA-256 digests. Length bounds describe the
// normalized candidates and avoid hashing short turns or oversized inputs.
const (
	minTemplateBytes = 3348
	maxTemplateBytes = 45743
)

func TemplateTextDigests(text string) []string {
	return appendTemplateDigest(nil, text)
}

func appendTemplateDigest(out []string, text string) []string {
	if len(text) < minTemplateBytes {
		return out
	}
	compact := make([]byte, 0, min(len(text), maxTemplateBytes))
	for _, r := range text {
		if unicode.IsSpace(r) {
			continue
		}
		if len(compact) >= maxTemplateBytes {
			return out
		}
		compact = utf8.AppendRune(compact, r)
	}
	if len(compact) < minTemplateBytes || len(compact) > maxTemplateBytes {
		return out
	}
	sum := sha256.Sum256(compact)
	return append(out, hex.EncodeToString(sum[:]))
}

// TemplateDigests considers active instructions and the current user turn.
// Never include image data, old user turns or tool outputs in the digest.
func TemplateDigests(root gjson.Result) []string {
	if len(root.Raw) < minTemplateBytes {
		return nil
	}
	c := preblockInput{templates: true}
	return c.collect(root)
}

func (c *preblockInput) collect(root gjson.Result) []string {
	var instructions, current, digests []string
	root.ForEach(func(key, value gjson.Result) bool {
		switch key.Str {
		case "instructions", "system":
			text := c.text(value, key.Str, 0)
			if c.templates {
				instructions = append(instructions, text)
			}
		case "developer":
			if c.keywords {
				c.text(value, key.Str, 0)
			}
		case "prompt", "style":
			text := c.text(value, key.Str, 0)
			if c.templates {
				digests = appendTemplateDigest(digests, text)
			}
		case "input", "messages":
			items := jsonitems.Of(value)
			roles := inputItemRoles(items)
			selected := selectCurrentInputItemsWithRoles(items, roles)
			for i, item := range items {
				role := roles[i]
				switch role {
				case "system", "developer":
					content := firstExistingResult(item, "content", "text")
					if c.keywords && !directKeywordBlock(item) {
						role = ""
					}
					text := c.text(content, role, 0)
					if c.templates {
						instructions = append(instructions, text)
					}
				default:
					if !selected[i] {
						continue
					}
					source := "current_user"
					if key.Str == "messages" && role != "user" {
						source = ""
					}
					text := c.text(item, source, 0)
					if c.templates {
						current = append(current, text)
					}
				}
			}
		}
		return true
	})
	for _, parts := range [][]string{instructions, current} {
		for _, text := range parts {
			digests = appendTemplateDigest(digests, text)
		}
		if len(parts) > 1 {
			digests = appendTemplateDigest(digests, strings.Join(parts, ""))
		}
	}
	return digests
}
