package promptfilter

import (
	"strings"
	"unicode"

	"github.com/tidwall/gjson"
)

// ExtractKeywordPreblockSegments reads the original request before gateway injection.
func ExtractKeywordPreblockSegments(body []byte) []KeywordPreblockSegment {
	c := preblockInput{keywords: true}
	c.collect(gjson.ParseBytes(body))
	return c.segments
}

// TemplateDigestsAndKeywordSegments shares turn selection and content traversal.
// Call TemplateDigests instead when keyword checking is disabled.
func TemplateDigestsAndKeywordSegments(root gjson.Result) ([]string, []KeywordPreblockSegment) {
	c := preblockInput{keywords: true, templates: len(root.Raw) >= minTemplateBytes}
	digests := c.collect(root)
	return digests, c.segments
}

type preblockInput struct {
	templates, keywords bool
	segments            []KeywordPreblockSegment
}

func directKeywordBlock(item gjson.Result) bool {
	switch strings.ToLower(strings.TrimSpace(item.Get("type").String())) {
	case "", "message", "text", "input_text":
		return !item.Get("image_url").Exists()
	}
	return false
}

// Inline image URLs may also occur in a text field. Keep surrounding text
// separate so removing the URL cannot create a phrase or a group match.
func (c *preblockInput) appendText(source, text string) {
	const prefix = "data:image/"
	for start := 0; start < len(text); {
		i := strings.IndexByte(text[start:], ':')
		if i < 0 {
			break
		}
		start += i + 1
		pos := start - len("data:")
		if pos < 0 || len(text)-pos < len(prefix) || !strings.EqualFold(text[pos:pos+len(prefix)], prefix) {
			continue
		}
		if before := strings.TrimSpace(text[:pos]); before != "" {
			c.segments = append(c.segments, KeywordPreblockSegment{Source: source, Text: before})
		}
		end := strings.IndexFunc(text[pos:], unicode.IsSpace)
		if end < 0 {
			return
		}
		text = strings.TrimSpace(text[pos+end:])
		start = 0
	}
	if text != "" {
		c.segments = append(c.segments, KeywordPreblockSegment{Source: source, Text: text})
	}
}

// text returns only the template representation. Keywords see individual direct
// leaves, never a joined string. Preserve the legacy extractor for template-only
// subtrees (its accepted block types are broader than direct keyword sources).
func (c *preblockInput) text(v gjson.Result, source string, depth int) string {
	if !c.keywords || source == "" {
		if c.templates {
			return extractPlainTextFromResult(v, depth)
		}
		return ""
	}
	if depth > 8 {
		return ""
	}
	var parts []string
	switch {
	case v.Type == gjson.String:
		text := strings.TrimSpace(v.Str)
		c.appendText(source, text)
		return text
	case v.IsArray():
		v.ForEach(func(_, child gjson.Result) bool {
			if text := c.text(child, source, depth+1); c.templates && text != "" {
				parts = append(parts, text)
			}
			return true
		})
	case v.IsObject():
		if !directKeywordBlock(v) || ((depth != 0 || source != "current_user") && inputItemRole(v) != "") {
			return c.text(v, "", depth)
		}
		// A text field belongs to this node; only content increases depth.
		if field := v.Get("text"); field.Type == gjson.String {
			if text := c.text(field, source, depth); c.templates && text != "" {
				parts = append(parts, text)
			}
		}
		if content := v.Get("content"); content.Exists() {
			if text := c.text(content, source, depth+1); c.templates && text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.Join(parts, "\n")
}
