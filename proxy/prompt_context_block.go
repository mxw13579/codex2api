package proxy

import (
	"github.com/codex2api/api"
	"github.com/codex2api/security/promptfilter"
)

const (
	promptBlockedErrorCode        = api.ErrorCode("prompt_blocked")
	promptContextBlockedErrorCode = api.ErrorCode(promptfilter.ReasonCodePromptContextBlocked)
)

// promptLocalBlockErrorCode returns the client-visible error code for a local
// prompt-filter block. A block decided by an explicitly enforced auxiliary
// layer (tool arguments/output, system, developer or instructions context)
// reports prompt_context_blocked so clients can tell it apart from a block of
// their own prompt; every other local block keeps prompt_blocked. Both use the
// same invalid_request_error envelope and HTTP 400.
func promptLocalBlockErrorCode(decision promptfilter.Decision) api.ErrorCode {
	if promptContextBlockDecision(decision) {
		return promptContextBlockedErrorCode
	}
	return promptBlockedErrorCode
}

// promptContextBlockDecision reports whether a block was decided by an
// explicitly enforced auxiliary layer. Such a decision is never terminal or
// strike-eligible.
func promptContextBlockDecision(decision promptfilter.Decision) bool {
	return decision.Action == promptfilter.ActionBlock && decision.ReasonCode == promptfilter.ReasonCodePromptContextBlocked
}
