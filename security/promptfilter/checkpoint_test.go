package promptfilter

import (
	"strings"
	"testing"
)

func TestContextCheckpointRequiresCompleteFixedTemplate(t *testing.T) {
	if !IsCodexCheckpointPrompt("\n" + checkpointPrompt + "\n") {
		t.Fatal("complete checkpoint not recognized for task history")
	}
	for _, text := range []string{
		checkpointPrompt + "\nadditional content",
		strings.Replace(checkpointPrompt, "Be concise", "Be very concise", 1),
		strings.SplitN(checkpointPrompt, "\n", 2)[0],
	} {
		if IsCodexCheckpointPrompt(text) {
			t.Fatal("non-template text misclassified as a checkpoint")
		}
	}
}
