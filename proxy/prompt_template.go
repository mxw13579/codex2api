package proxy

import (
	"context"
	"slices"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// CheckPromptTemplates keeps the old caller signature. The compiled local
// index needs neither a service binding nor a live request context.
func CheckPromptTemplates(_ context.Context, _ promptfilter.SidecarConfig, digests []string) (bool, error) {
	return promptfilter.MatchBlockedTemplates(digests), nil
}

func (h *Handler) evaluatePromptTemplateDigests(c *gin.Context, cfg *promptfilter.Config, digests []string, extraction time.Duration) *promptGuardEvaluation {
	if len(digests) == 0 {
		return nil
	}
	// A Messages rewrite can change active instructions. Reuse only an
	// identical batch of misses, never a blanket pass for the request.
	state := promptRequestSecurityState(c)
	if state != nil && state.sessionBodyMessages && slices.Equal(state.templateMiss, digests) {
		return nil
	}
	match := promptfilter.MatchBlockedTemplates
	if h != nil && h.matchTemplates != nil {
		match = h.matchTemplates
	}
	started := time.Now()
	if match(digests) {
		return promptRequestOnlyBlock(cfg, promptTemplateBlockReasonCode, extraction+time.Since(started))
	}
	if state != nil && state.sessionBodyMessages {
		state.templateMiss = digests
	}
	return nil
}
