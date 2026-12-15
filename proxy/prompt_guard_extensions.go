package proxy

import (
	"strings"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const promptGuardPolicyEventIDContextKey = "prompt_filter_policy_event_id"

func promptGuardPolicyEventID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value, _ := c.Get(promptGuardPolicyEventIDContextKey)
	eventID, _ := value.(string)
	return normalizeNewAPIPolicyWebSocketEventID(eventID)
}

func envelopeDirectCurrentUserText(envelope promptfilter.RequestEnvelope) string {
	parts := make([]string, 0, 2)
	for _, segment := range envelope.Segments {
		if segment.Origin != promptfilter.OriginCurrentUser {
			continue
		}
		if text := strings.TrimSpace(segment.Text); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}
