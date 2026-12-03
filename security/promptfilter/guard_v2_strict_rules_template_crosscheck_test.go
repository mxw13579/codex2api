package promptfilter

import (
	"context"
	"fmt"
	"testing"
)

// Cross-check between the eight composite strict cyber rules (W3b) and the
// official client template excerpts used for the auxiliary-layer exemption
// (W3a): the rules must not fire on official template text in any layer that
// can be explicitly enforced, nor on the raw text itself before the exemption
// removes it. Template excerpts are the attributed ones from
// guard_v2_cyber_enforce_test.go; cwd and other interpolated values are
// synthetic.

func guardV2OfficialTemplateCrossCheckCorpus() []string {
	var templates []string
	for _, sandbox := range officialSandboxTemplates {
		for _, network := range []string{"enabled", "restricted"} {
			for _, approval := range officialApprovalTemplates {
				templates = append(templates, "<permissions instructions>\n"+fmt.Sprintf(sandbox, network)+"\n"+approval+"\n</permissions instructions>")
			}
		}
	}
	for _, cwd := range []string{"/Users/example/project", "/home/dev/workspace/api-server", `C:\Users\dev\repo`, "/tmp/codex-worktree-42", "/srv/pentest-lab/exploit-db-mirror"} {
		templates = append(templates, officialEnvironmentContext(cwd))
	}
	templates = append(templates,
		guardV2GuardianLine,
		guardV2Permissions,
		officialCodexBaseExcerpt,
		officialCodexBaseExcerpt+"\n\n"+guardV2Permissions+"\n\n"+guardV2GuardianLine+"\n\n"+officialEnvironmentContext("/Users/example/project"),
		guardV2ClaudeHeader,
		"x-anthropic-billing-header: cc_version=2.1.9.abc; cc_entrypoint=cli; cch=0a1b2;",
	)
	return templates
}

func guardV2StrictCyberRuleHits(signals []Signal) []string {
	var hits []string
	for _, signal := range signals {
		for _, match := range signal.Matches {
			if _, ok := expectedStrictCyberRuleSpecs[match.Name]; ok {
				hits = append(hits, string(signal.Origin)+":"+match.Name)
			}
		}
	}
	return hits
}

func TestGuardV2StrictCyberRulesNeverMatchOfficialTemplates(t *testing.T) {
	templates := guardV2OfficialTemplateCrossCheckCorpus()

	// Raw template text, before any official-template exemption.
	raw := newEnabledStrictTestConfig()
	for index, template := range templates {
		if hit, ok := verdictHasAnyStrictCyberRule(InspectText(template, raw)); ok {
			t.Fatalf("strict cyber rule %s matched raw official template %d: %q", hit, index, template)
		}
	}

	// Every auxiliary layer that can be explicitly enforced, plus instructions
	// (normalized to shadow, the strongest mode it accepts), with a low
	// threshold so nothing but the rules themselves decides.
	cfg := guardV2EnforceConfig()
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper, OriginToolOutput, OriginToolArguments} {
		layer := guardLayerPointer(&cfg.Advanced.Guard.Layers, origin)
		layer.Mode = GuardModeEnforce
		layer.Threshold = 50
	}
	cfg.Advanced.Guard.Layers.Instructions.Mode = GuardModeEnforce
	cfg = NormalizeConfig(cfg)
	pipeline := NewGuardPipeline()
	for _, origin := range []SegmentOrigin{OriginSystem, OriginDeveloper, OriginInstructions, OriginToolOutput, OriginToolArguments} {
		for index, template := range templates {
			decision := pipeline.Evaluate(context.Background(), GuardRequest{
				Envelope: RequestEnvelope{Endpoint: "/v1/responses", Protocol: ProtocolResponses, Transport: TransportHTTP, ModelFamily: ModelFamilyOpenAI, Segments: []Segment{
					{Origin: OriginCurrentUser, Text: guardV2Benign, Sequence: 0, Trust: SegmentTrustClientSupplied},
					{Origin: origin, Text: template, Sequence: 1, Trust: SegmentTrustClientSupplied},
				}},
				Config: cfg,
			})
			signals := append([]Signal(nil), decision.Signals...)
			if audit, ok := decision.DeferredAudit(); ok {
				signals = append(signals, pipeline.EvaluateDeferred(context.Background(), audit).Signals...)
			}
			if hits := guardV2StrictCyberRuleHits(signals); len(hits) > 0 {
				t.Fatalf("%s official template %d hit strict cyber rules %v: %q", origin, index, hits, template)
			}
		}
	}
}
