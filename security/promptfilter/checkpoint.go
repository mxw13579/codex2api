package promptfilter

import (
	"strings"
)

const (
	checkpointPrompt = "You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary for another LLM that will resume the task.\n\nInclude:\n- Current progress and key decisions made\n- Important context, constraints, or user preferences\n- What remains to be done (clear next steps)\n- Any critical data, examples, or references needed to continue\n\nBe concise, structured, and focused on helping the next LLM seamlessly continue the work."
)

// IsCodexCheckpointPrompt matches the fixed text emitted for a Codex checkpoint.
func IsCodexCheckpointPrompt(text string) bool {
	return strings.TrimSpace(text) == checkpointPrompt
}
