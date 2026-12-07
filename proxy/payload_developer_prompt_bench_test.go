package proxy

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/codex2api/proxy/internal/jsonbody"
)

// developerPromptBenchBody 构造约 3 MB、240 条 input 的第三方请求体（占位文本）。
func developerPromptBenchBody() []byte {
	const items = 240
	const target = 3 << 20
	filler := strings.Repeat("lorem ipsum dolor sit amet ", (target/items)/27)
	var b strings.Builder
	b.WriteString(`{"model":"gpt-6.2-sol","stream":true,"store":false,"input":[`)
	for i := 0; i < items; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		role, part := "user", "input_text"
		if i%2 == 1 {
			role, part = "assistant", "output_text"
		}
		fmt.Fprintf(&b, `{"type":"message","role":%q,"content":[{"type":%q,"text":"turn %d %s"}]}`, role, part, i, filler)
	}
	b.WriteString(`],"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}],"reasoning":{"effort":"high"}}`)
	return []byte(b.String())
}

// developerPromptRulesStep 与 ExecuteRequest 里规则这一步相同：规则改写、ultrafast
// 归一、service_tier 净化（后两步在命中时要对新请求体重新建快照，一并计入）。
func developerPromptRulesStep(fields *jsonbody.Fields, body []byte, headers http.Header, ctx context.Context) []byte {
	out := applyPayloadRulesToBodyWithOptions(fields, body, fields.Get(body, "model").String(), headers, nil,
		payloadRuleApplyOptions{developerPrompt: true, ctx: ctx})
	out, _, _ = normalizeUltrafastBodyWith(out, fields)
	return sanitizeServiceTierForUpstreamWith(fields, out)
}

func BenchmarkDeveloperPromptRulesStep(b *testing.B) {
	body := developerPromptBenchBody()
	headers := http.Header{"User-Agent": {"third-party-chat/2.1"}}
	ctx := context.Background()
	prompt := "You are Codex, a benchmark placeholder prompt.\n" + strings.Repeat("Guideline text for the benchmark. ", 160)
	promptJSON := fmt.Sprintf("%q", prompt)
	variants := []struct{ name, rules string }{
		{"not-configured", ""},
		{"configured-model-miss", `{"developer_prompt":[{"models":["gpt-5.5"],"params":{"text":` + promptJSON + `}}]}`},
		{"configured-hit", `{"developer_prompt":[{"models":["gpt-6.2-*"],"params":{"text":` + promptJSON + `}}]}`},
	}
	previous := CurrentPayloadRules()
	b.Cleanup(func() { currentPayloadRuleSet.Store(previous) })
	for _, v := range variants {
		b.Run(v.name, func(b *testing.B) {
			if err := SetPayloadRulesJSON(v.rules); err != nil {
				b.Fatal(err)
			}
			check := developerPromptRulesStep(nil, body, headers, ctx)
			if injected := len(check) != len(body); injected != (v.name == "configured-hit") {
				b.Fatalf("%s: injected=%v", v.name, injected)
			}
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// ExecuteRequest 走到规则这一步时，这份请求体的快照已经由前面的步骤建好。
				b.StopTimer()
				fields := &jsonbody.Fields{}
				fields.Valid(body)
				b.StartTimer()
				_ = developerPromptRulesStep(fields, body, headers, ctx)
			}
		})
	}
}

// BenchmarkDeveloperPromptApplyOnly 只计规则改写本身（不含其后对新请求体的重新扫描）。
func BenchmarkDeveloperPromptApplyOnly(b *testing.B) {
	body := developerPromptBenchBody()
	headers := http.Header{"User-Agent": {"third-party-chat/2.1"}}
	ctx := context.Background()
	prompt := "You are Codex, a benchmark placeholder prompt.\n" + strings.Repeat("Guideline text for the benchmark. ", 160)
	promptJSON := fmt.Sprintf("%q", prompt)
	previous := CurrentPayloadRules()
	b.Cleanup(func() { currentPayloadRuleSet.Store(previous) })
	for _, v := range []struct{ name, rules string }{
		{"not-configured", ""},
		{"configured-hit", `{"developer_prompt":[{"models":["gpt-6.2-*"],"params":{"text":` + promptJSON + `}}]}`},
	} {
		b.Run(v.name, func(b *testing.B) {
			if err := SetPayloadRulesJSON(v.rules); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				fields := &jsonbody.Fields{}
				fields.Valid(body)
				b.StartTimer()
				_ = applyPayloadRulesToBodyWithOptions(fields, body, "gpt-6.2-sol", headers, nil, payloadRuleApplyOptions{developerPrompt: true, ctx: ctx})
			}
		})
	}
}
