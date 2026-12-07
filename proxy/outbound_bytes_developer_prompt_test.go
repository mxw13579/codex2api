package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// developer_prompt 分组的出站字节基线变体（outbound_bytes_baseline_test.go 的同一套
// 用例、同一个 harness，只换 "rules" 变体的规则 JSON；原摘要表一个都不改）。
//
//   - 变体一：现有规则 + 一条模型不匹配的 developer_prompt，摘要必须等于现有摘要表。
//   - 变体一 b：现有规则 + 一条命中的 developer_prompt（codex_user_agent_is_codex 缺省
//     true）。这里的下游头是 codex_cli_rs UA，请求算 Codex 请求，摘要也必须等于现有表。
//   - 变体二：现有规则 + 一条命中的 developer_prompt，codex_user_agent_is_codex=false，
//     数组 input 且没有其它 Codex 信号的用例会加，摘要记在独立的表里。
//
// 重新生成变体二的表（只在有意改变出站时）：
// DEVELOPER_PROMPT_BASELINE_PRINT=1 go test ./proxy -run TestOutboundRequestBytesDeveloperPromptHitBaseline -v

const outboundDeveloperPromptText = "You are Codex, a placeholder prompt for the outbound baseline.\nUse <tools> & keep \"quotes\"."

// outboundRulesWithDeveloperPrompt 把一条 developer_prompt 规则加进现有规则 JSON。
func outboundRulesWithDeveloperPrompt(t *testing.T, base string, models []string, extraParams map[string]any) string {
	t.Helper()
	var groups map[string]json.RawMessage
	if err := json.Unmarshal([]byte(base), &groups); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"text": outboundDeveloperPromptText}
	for key, value := range extraParams {
		params[key] = value
	}
	rule, err := json.Marshal([]map[string]any{{"models": models, "params": params}})
	if err != nil {
		t.Fatal(err)
	}
	groups["developer_prompt"] = rule
	merged, err := json.Marshal(groups)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePayloadRulesJSON(string(merged)); err != nil {
		t.Fatal(err)
	}
	return string(merged)
}

func TestOutboundRequestBytesDeveloperPromptUnmatchedEqualsBaseline(t *testing.T) {
	rules := outboundRulesWithDeveloperPrompt(t, outboundBaselinePayloadRules, []string{"gpt-6.2-sol", "gpt-6.2-astra"}, nil)
	got, order := runOutboundRequestBaseline(t, outboundBaselineRun{payloadRules: rules})
	checkOutboundBaselineDigests(t, got, order)
}

func TestOutboundRequestBytesDeveloperPromptCodexUAEqualsBaseline(t *testing.T) {
	rules := outboundRulesWithDeveloperPrompt(t, outboundBaselinePayloadRules, []string{"gpt-5.5"}, nil)
	got, order := runOutboundRequestBaseline(t, outboundBaselineRun{payloadRules: rules})
	checkOutboundBaselineDigests(t, got, order)
}

func TestOutboundRequestBytesDeveloperPromptHitBaseline(t *testing.T) {
	rules := outboundRulesWithDeveloperPrompt(t, outboundBaselinePayloadRules, []string{"gpt-5.5"}, map[string]any{"codex_user_agent_is_codex": false})
	got, order := runOutboundRequestBaseline(t, outboundBaselineRun{payloadRules: rules})
	if os.Getenv("DEVELOPER_PROMPT_BASELINE_PRINT") != "" {
		var b strings.Builder
		for _, key := range order {
			if strings.Contains(key, "/rules/") {
				fmt.Fprintf(&b, "\t%q: %q,\n", key, got[key])
			}
		}
		t.Logf("digests:\n%s", b.String())
		return
	}
	var injected []string
	for _, key := range order {
		if !strings.Contains(key, "/rules/") {
			// "no-rules" 变体与现有表一致。
			if got[key] != outboundBaselineDigests[key] {
				t.Errorf("%s: digest %s, baseline %s", key, got[key], outboundBaselineDigests[key])
			}
			continue
		}
		want, ok := outboundDeveloperPromptHitDigests[key]
		if !ok {
			t.Errorf("%s: no developer_prompt digest recorded", key)
			continue
		}
		if got[key] != want {
			t.Errorf("%s: outbound request changed: digest %s, recorded %s", key, got[key], want)
		}
		if want != outboundBaselineDigests[key] {
			injected = append(injected, key)
		}
	}
	// handler 会把字符串 input 规范成数组再交给 ExecuteRequest，所以字符串 input 的用例
	// 同样会加；不加的只有带其它 Codex 信号的（metadata 带 client_metadata
	// x-codex-installation-id、lite-signal 请求了 Responses Lite）和客户端自带
	// instructions 的（escaped-keys）。
	for _, key := range injected {
		switch key[strings.LastIndex(key, "/")+1:] {
		case "metadata", "lite-signal", "escaped-keys":
			t.Errorf("%s: unexpected outbound change", key)
		}
	}
	if want := 2 * 2 * (len(outboundBaselineCases()) - 3); len(injected) != want {
		t.Errorf("changed cases = %d, want %d: %v", len(injected), want, injected)
	}
}

// 变体二的摘要：codex_user_agent_is_codex=false 时命中的 developer_prompt。
var outboundDeveloperPromptHitDigests = map[string]string{
	"plain/rules/http/plain":                                  "e88a63ab6ee0b066edd2a4c3",
	"plain/rules/ws/plain":                                    "e6d5b2e3bb898eb295413d5d",
	"plain/rules/http/large-input-tier-after":                 "3e3508c8b9bcdf30b506d6e6",
	"plain/rules/ws/large-input-tier-after":                   "3e3508c8b9bcdf30b506d6e6",
	"plain/rules/http/camel-tier-before-input":                "fe23e557d5a7da6fda985d75",
	"plain/rules/ws/camel-tier-before-input":                  "af5ab31a143d1f533e16076b",
	"plain/rules/http/both-tiers":                             "e40d69947ff022f31e985956",
	"plain/rules/ws/both-tiers":                               "91d234b7c3532a5cfe405875",
	"plain/rules/http/default-tier-and-strip-fields":          "e40d69947ff022f31e985956",
	"plain/rules/ws/default-tier-and-strip-fields":            "91d234b7c3532a5cfe405875",
	"plain/rules/http/image-and-search-tools":                 "56be7703dd6087dab8b2cd77",
	"plain/rules/ws/image-and-search-tools":                   "9426a3a1f419c804b84acae1",
	"plain/rules/http/metadata":                               "456cbab25e34c6610c0edea9",
	"plain/rules/ws/metadata":                                 "d12beaecae4da51cd8576ef7",
	"plain/rules/http/reasoning-and-schema":                   "520ec552c22053796df2cafa",
	"plain/rules/ws/reasoning-and-schema":                     "6562379ca16ee3fa7a6fb328",
	"plain/rules/http/duplicate-members":                      "ca1f0b391112c2bcaccfbe22",
	"plain/rules/ws/duplicate-members":                        "b6e7d350e339281667076b82",
	"plain/rules/http/lite-signal":                            "ac9596d0ea0b990743b1cd1d",
	"plain/rules/ws/lite-signal":                              "6c71c98466d731d3471f74d7",
	"plain/rules/http/escaped-keys":                           "0e7bf2de2a70b41cf0e803d6",
	"plain/rules/ws/escaped-keys":                             "14c3495660b07d30104adfc0",
	"single-machine/rules/http/plain":                         "d758b10e0a50261d3cc39661",
	"single-machine/rules/ws/plain":                           "f72d93b04326c676c5935f89",
	"single-machine/rules/http/large-input-tier-after":        "4ca2c26b2969d69aa435e2cd",
	"single-machine/rules/ws/large-input-tier-after":          "4ca2c26b2969d69aa435e2cd",
	"single-machine/rules/http/camel-tier-before-input":       "9919aa63303cbeabda14d6d2",
	"single-machine/rules/ws/camel-tier-before-input":         "23f4e7fcb3579adea69962d9",
	"single-machine/rules/http/both-tiers":                    "a5f3b1d223304c4ea47afe6b",
	"single-machine/rules/ws/both-tiers":                      "cae09c0a069f9b7455757c1b",
	"single-machine/rules/http/default-tier-and-strip-fields": "a5f3b1d223304c4ea47afe6b",
	"single-machine/rules/ws/default-tier-and-strip-fields":   "cae09c0a069f9b7455757c1b",
	"single-machine/rules/http/image-and-search-tools":        "9b3389b7e77f7bde6625ad8d",
	"single-machine/rules/ws/image-and-search-tools":          "d069215c10dd37f1e4e4dacf",
	"single-machine/rules/http/metadata":                      "900fa720d11869ea531ae6d9",
	"single-machine/rules/ws/metadata":                        "36d642aff322e6430a2283ab",
	"single-machine/rules/http/reasoning-and-schema":          "585214b5004ffa94c03b2f66",
	"single-machine/rules/ws/reasoning-and-schema":            "13c8c860726f0e452d63d7d3",
	"single-machine/rules/http/duplicate-members":             "bb04d444370afc9608388e0c",
	"single-machine/rules/ws/duplicate-members":               "020fa896ef6cd653131e8b25",
	"single-machine/rules/http/lite-signal":                   "8c3c76bd0992f734fc403507",
	"single-machine/rules/ws/lite-signal":                     "52cd8715532f12340f01c99e",
	"single-machine/rules/http/escaped-keys":                  "8242c92d60cdbd0391ec7c96",
	"single-machine/rules/ws/escaped-keys":                    "d21de5e29023089dbde18711",
}
