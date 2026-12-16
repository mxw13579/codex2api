package promptfilter

import "strings"

// Exercise the independent text matcher on historical protocol fixtures.
// Production request adapters never feed envelopes into the output scanner.
func Inspect(body []byte, endpoint string, cfg Config) Verdict {
	text := ExtractText(body, endpoint, NormalizeConfig(cfg).MaxTextLength)
	return InspectText(text, cfg)
}

func ExtractText(body []byte, endpoint string, maxLen int) string {
	envelope := BuildEnvelope(body, endpoint, "", TransportHTTP, maxLen)
	parts := make([]string, 0, 2)
	for _, segment := range envelope.Segments {
		if segment.Origin != OriginCurrentUser && !(segment.Origin == OriginHistory && segment.Linked) {
			continue
		}
		if text := strings.TrimSpace(segment.Text); text != "" {
			parts = append(parts, text)
		}
	}
	return limitScanText(strings.Join(parts, "\n"), maxLen)
}
