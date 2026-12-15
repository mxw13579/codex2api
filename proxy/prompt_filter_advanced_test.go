package proxy

import (
	"context"
	"testing"

	"github.com/codex2api/security/promptfilter"
)

func TestPromptTemplateCompatibilityIsLocal(t *testing.T) {
	url := templateNoOutbound(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	before := promptfilter.LocalTemplateStats()
	for _, base := range []string{url, "", "invalid://legacy"} {
		cfg := promptfilter.SidecarConfig{Enabled: true, BaseURL: base, FailClosed: true}
		for _, tc := range []struct {
			digests []string
			block   bool
		}{
			{nil, false},
			{promptfilter.TemplateTextDigests(templateTestText()), false},
			{[]string{templateTestDigest}, true},
		} {
			if blocked, err := CheckPromptTemplates(ctx, cfg, tc.digests); blocked != tc.block || err != nil {
				t.Fatalf("blocked=%v err=%v", blocked, err)
			}
		}
	}
	assertTemplateDelta(t, before, 6, 3)
}
