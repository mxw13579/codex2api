package proxy

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

const effortNoneAstraMessage = "Unsupported value: 'none' is not supported with the 'gpt-6.2-astra' model. Supported values are: 'low', 'medium', 'high', 'xhigh', and 'max'."

func effortNoneUsageSummary(message string) string {
	return "unsupported_value · invalid_request_error · " + message
}

type effortNoneTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *effortNoneTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *effortNoneTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newEffortNoneTestClock() *effortNoneTestClock {
	return &effortNoneTestClock{now: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
}

func TestUnsupportedNoneEffortFromUsageMessage(t *testing.T) {
	cases := []struct {
		name      string
		summary   string
		wantOK    bool
		wantModel string
	}{
		{"上游原文", effortNoneUsageSummary(effortNoneAstraMessage), true, "gpt-6.2-astra"},
		{"流内 response.failed 摘要", "unsupported_value · response.failed · " + effortNoneAstraMessage, true, "gpt-6.2-astra"},
		{"只有错误码没有类型", "unsupported_value · Unsupported value: 'none' is not supported with the 'gpt-6.1-sol' model.", true, "gpt-6.1-sol"},
		{"模型名大小写原样取出", effortNoneUsageSummary("Unsupported value: 'none' is not supported with the 'GPT-6-Astra' model."), true, "GPT-6-Astra"},
		{"其他值 ultra 不记", effortNoneUsageSummary("Unsupported value: 'ultra' is not supported with the 'gpt-6.2-astra' model."), false, ""},
		{"其他值 minimal 不记", effortNoneUsageSummary("Unsupported value: 'minimal' is not supported with the 'gpt-6.2-astra' model."), false, ""},
		{"错误码不是 unsupported_value", "invalid_value · invalid_request_error · " + effortNoneAstraMessage, false, ""},
		{"没有错误码", "invalid_request_error · " + effortNoneAstraMessage, false, ""},
		{"句式不在报文开头", effortNoneUsageSummary("note: " + effortNoneAstraMessage), false, ""},
		{"句式藏在被拒的值里", "unsupported_value · invalid_request_error · Unsupported value: 'x · Unsupported value: 'none' is not supported with the 'gpt-6-luna' model' is not supported with the 'gpt-6.2-astra' model.", false, ""},
		{"类型之后又隔一段", "unsupported_value · invalid_request_error · Bad thing · Unsupported value: 'none' is not supported with the 'gpt-6-luna' model.", false, ""},
		{"类型字段含 ·", "unsupported_value · a·b · " + effortNoneAstraMessage, false, ""},
		{"空类型字段", "unsupported_value ·  · " + effortNoneAstraMessage, false, ""},
		{"缺少 model 结尾", effortNoneUsageSummary("Unsupported value: 'none' is not supported with the 'gpt-6.2-astra'"), false, ""},
		{"空模型名", effortNoneUsageSummary("Unsupported value: 'none' is not supported with the '' model."), false, ""},
		{"空摘要", "", false, ""},
		{"网关诊断", "HTTP 400", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model, message, ok := unsupportedNoneEffortFromUsageMessage(tc.summary)
			if ok != tc.wantOK || model != tc.wantModel {
				t.Fatalf("got (%q, %q, %v), want model %q ok %v", model, message, ok, tc.wantModel, tc.wantOK)
			}
			if ok && message[:len(unsupportedNoneEffortMarker)] != unsupportedNoneEffortMarker {
				t.Fatalf("message must start with the upstream sentence: %q", message)
			}
		})
	}
	if _, message, _ := unsupportedNoneEffortFromUsageMessage(effortNoneUsageSummary(effortNoneAstraMessage)); message != effortNoneAstraMessage {
		t.Fatalf("message = %q, want the upstream text verbatim", message)
	}
}

func TestUnsupportedNoneEffortMemoRememberAndExpire(t *testing.T) {
	clock := newEffortNoneTestClock()
	memo := &unsupportedNoneEffortMemo{now: clock.Now}
	if _, ok := memo.lookup("gpt-6.2-astra"); ok {
		t.Fatal("zero-value memo must be empty")
	}
	if !memo.remember("GPT-6.2-Astra ", effortNoneAstraMessage) {
		t.Fatal("first remember must report a fresh entry")
	}
	if memo.remember("gpt-6.2-astra", effortNoneAstraMessage) {
		t.Fatal("remembering an active model again must not report a fresh entry")
	}
	for _, model := range []string{"gpt-6.2-astra", "GPT-6.2-ASTRA", " gpt-6.2-astra "} {
		if message, ok := memo.lookup(model); !ok || message != effortNoneAstraMessage {
			t.Fatalf("lookup(%q) = (%q, %v), want remembered message", model, message, ok)
		}
	}
	if _, ok := memo.lookup("gpt-6-luna"); ok {
		t.Fatal("other models must not be remembered")
	}

	clock.Advance(unsupportedNoneEffortTTL - time.Second)
	if _, ok := memo.lookup("gpt-6.2-astra"); !ok {
		t.Fatal("entry must stay valid inside the TTL")
	}
	clock.Advance(time.Second)
	if _, ok := memo.lookup("gpt-6.2-astra"); ok {
		t.Fatal("entry must expire after the TTL")
	}
	if !memo.remember("gpt-6.2-astra", effortNoneAstraMessage) {
		t.Fatal("remembering after expiry must report a fresh entry")
	}
	if _, ok := memo.lookup("gpt-6.2-astra"); !ok {
		t.Fatal("re-remembered entry must be valid again")
	}
	if memo.remember("", effortNoneAstraMessage) || memo.remember("gpt-6-astra", " ") {
		t.Fatal("empty model or message must not be remembered")
	}
}

func TestUnsupportedNoneEffortMemoCapacity(t *testing.T) {
	clock := newEffortNoneTestClock()
	memo := &unsupportedNoneEffortMemo{now: clock.Now}
	for i := 0; i < unsupportedNoneEffortMaxEntries; i++ {
		memo.remember(fmt.Sprintf("model-%03d", i), "rejected")
		clock.Advance(time.Millisecond)
	}
	if got := memo.size(); got != unsupportedNoneEffortMaxEntries {
		t.Fatalf("size = %d, want %d", got, unsupportedNoneEffortMaxEntries)
	}
	// 满额时再记新模型：淘汰最早到期的一条，总数不超上限。
	memo.remember("model-new", "rejected")
	if got := memo.size(); got != unsupportedNoneEffortMaxEntries {
		t.Fatalf("size after overflow = %d, want %d", got, unsupportedNoneEffortMaxEntries)
	}
	if _, ok := memo.lookup("model-000"); ok {
		t.Fatal("the earliest-expiring entry must be evicted")
	}
	if _, ok := memo.lookup("model-new"); !ok {
		t.Fatal("the new entry must be kept")
	}
	// 更新已有模型不淘汰任何条目。
	memo.remember("model-001", "rejected again")
	if _, ok := memo.lookup("model-002"); !ok || memo.size() != unsupportedNoneEffortMaxEntries {
		t.Fatal("refreshing an existing model must not evict others")
	}
	// 已过期的条目先被清掉。
	clock.Advance(unsupportedNoneEffortTTL)
	memo.remember("model-after-expiry", "rejected")
	if got := memo.size(); got >= unsupportedNoneEffortMaxEntries {
		t.Fatalf("expired entries must be purged before eviction, size = %d", got)
	}
}

func TestUnsupportedNoneEffortMemoConcurrent(t *testing.T) {
	memo := &unsupportedNoneEffortMemo{}
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				model := fmt.Sprintf("model-%d", (worker*500+i)%400)
				memo.remember(model, "rejected")
				memo.lookup(model)
				memo.lookup("gpt-6.2-astra")
			}
		}(worker)
	}
	wg.Wait()
	if got := memo.size(); got > unsupportedNoneEffortMaxEntries {
		t.Fatalf("size = %d exceeds cap %d", got, unsupportedNoneEffortMaxEntries)
	}
}

func TestKnownUnsupportedNoneEffortBody(t *testing.T) {
	useEffortNonePayloadRules(t, ``)
	h := &Handler{}
	h.unsupportedNoneEfforts.remember("gpt-6.2-astra", effortNoneAstraMessage)
	noneBody := []byte(`{"model":"gpt-6.2-astra","reasoning":{"effort":"none"}}`)

	for _, effort := range []string{"none", "None", " NONE "} {
		body, ok := h.knownUnsupportedNoneEffortBody(effort, "gpt-6.2-astra", noneBody)
		if !ok {
			t.Fatalf("effort %q must be rejected", effort)
		}
		if got := gjson.GetBytes(body, "error.message").String(); got != effortNoneAstraMessage {
			t.Fatalf("error.message = %q, want upstream text", got)
		}
		if gjson.GetBytes(body, "error.code").String() != "unsupported_value" || gjson.GetBytes(body, "error.type").String() != "invalid_request_error" {
			t.Fatalf("error body = %s", body)
		}
		if got := usageLogErrorMessage(http.StatusBadRequest, body); got != effortNoneUsageSummary(effortNoneAstraMessage) {
			t.Fatalf("client message = %q", got)
		}
	}
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "GPT-6.2-Astra", noneBody); !ok {
		t.Fatal("model lookup must be case-insensitive")
	}
	for _, effort := range []string{"", "low", "minimal", "ultra", "nonee"} {
		if _, ok := h.knownUnsupportedNoneEffortBody(effort, "gpt-6.2-astra", noneBody); ok {
			t.Fatalf("effort %q must not be rejected", effort)
		}
	}
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "gpt-6-luna", noneBody); ok {
		t.Fatal("models without a remembered rejection must pass")
	}
	// 发往上游的请求体里强度不是 none（例如被改写）时放行。
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "gpt-6.2-astra", []byte(`{"model":"gpt-6.2-astra","reasoning":{"effort":"high"}}`)); ok {
		t.Fatal("upstream body without effort none must pass")
	}
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "gpt-6.2-astra", nil); ok {
		t.Fatal("missing upstream body must pass")
	}
	// 有规则可能改写 reasoning 时放行；规则只写 instructions 时照常拦截。
	useEffortNonePayloadRules(t, `{"override":[{"headers":{"X-Effort-Rewrite":"on"},"params":{"reasoning.effort":"low"}}]}`)
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "gpt-6.2-astra", noneBody); ok {
		t.Fatal("a rule that may rewrite reasoning must disable the local rejection")
	}
	useEffortNonePayloadRules(t, `{"default":[{"params":{"instructions":"house style"}}]}`)
	if _, ok := h.knownUnsupportedNoneEffortBody("none", "gpt-6.2-astra", noneBody); !ok {
		t.Fatal("instructions-only rules must keep the local rejection")
	}
}

func TestLogUsageRemembersUnsupportedNoneEffortWithoutDB(t *testing.T) {
	h := &Handler{}
	h.logUsage(nil)
	// 非 400、其他值、其他错误码、这次请求的强度不是 none，都不记。
	h.logUsage(&database.UsageLogInput{StatusCode: http.StatusInternalServerError, ReasoningEffort: "none", ErrorMessage: effortNoneUsageSummary(effortNoneAstraMessage)})
	h.logUsage(&database.UsageLogInput{StatusCode: http.StatusBadRequest, ReasoningEffort: "none", ErrorMessage: effortNoneUsageSummary("Unsupported value: 'ultra' is not supported with the 'gpt-6.2-astra' model.")})
	h.logUsage(&database.UsageLogInput{StatusCode: http.StatusBadRequest, ReasoningEffort: "none", ErrorMessage: "invalid_value · invalid_request_error · " + effortNoneAstraMessage})
	for _, effort := range []string{"", "high", "minimal", "ultra"} {
		h.logUsage(&database.UsageLogInput{StatusCode: http.StatusBadRequest, ReasoningEffort: effort, ErrorMessage: effortNoneUsageSummary(effortNoneAstraMessage)})
	}
	if h.unsupportedNoneEfforts.size() != 0 {
		t.Fatal("only 400 unsupported_value rejections of 'none' on a none request may be remembered")
	}
	h.logUsage(&database.UsageLogInput{StatusCode: http.StatusBadRequest, ReasoningEffort: " None ", ErrorMessage: effortNoneUsageSummary(effortNoneAstraMessage)})
	if message, ok := h.unsupportedNoneEfforts.lookup("gpt-6.2-astra"); !ok || message != effortNoneAstraMessage {
		t.Fatalf("lookup = (%q, %v), want remembered upstream text", message, ok)
	}
}

// useEffortNonePayloadRules 热更新改写规则，用例结束时恢复原规则集。
func useEffortNonePayloadRules(t *testing.T, raw string) {
	t.Helper()
	previous := CurrentPayloadRules()
	t.Cleanup(func() { currentPayloadRuleSet.Store(previous) })
	if err := SetPayloadRulesJSON(raw); err != nil {
		t.Fatal(err)
	}
}

func TestPayloadRulesRewriteReasoningFlag(t *testing.T) {
	cases := []struct {
		name  string
		rules string
		want  bool
	}{
		{"没有规则", ``, false},
		{"只写 instructions（线上现状）", `{"default":[{"models":["gpt-*"],"params":{"instructions":"house style"}}]}`, false},
		{"default 写 reasoning.summary", `{"default":[{"params":{"reasoning.summary":"auto"}}]}`, false},
		{"default 写 reasoning.effort", `{"default":[{"params":{"reasoning.effort":"low"}}]}`, true},
		{"default 写 reasoning 整体", `{"default":[{"params":{"reasoning":{"effort":"low"}}}]}`, true},
		{"default_raw 写 reasoning 整体", `{"default_raw":[{"params":{"reasoning":"{\"effort\":\"low\"}"}}]}`, true},
		{"default_raw 写 reasoning.summary", `{"default_raw":[{"params":{"reasoning.summary":"\"auto\""}}]}`, false},
		{"override 写 reasoning.effort", `{"override":[{"models":["gpt-6.2-astra"],"params":{"reasoning.effort":"low"}}]}`, true},
		{"override 写 reasoning 下其他字段", `{"override":[{"params":{"reasoning.summary":"auto"}}]}`, true},
		{"override_raw 写 reasoning", `{"override_raw":[{"params":{"reasoning":"{\"effort\":\"low\"}"}}]}`, true},
		{"append 写 reasoning 下字段", `{"append":[{"params":{"reasoning.summary":"x"}}]}`, true},
		{"filter 删 reasoning.effort", `{"filter":[{"params":["reasoning.effort"]}]}`, true},
		{"filter 删其他字段", `{"filter":[{"params":["text.verbosity"]}]}`, false},
		{"override 写 service_tier", `{"override":[{"params":{"service_tier":"priority"}}]}`, false},
		{"developer_prompt 不写 reasoning", devPromptChainRules, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs, err := ParsePayloadRulesJSON(tc.rules)
			if err != nil {
				t.Fatal(err)
			}
			if got := rs.rewritesReasoning(); got != tc.want {
				t.Fatalf("rewritesReasoning = %v, want %v", got, tc.want)
			}
		})
	}
	var nilRules *PayloadRuleSet
	if nilRules.rewritesReasoning() {
		t.Fatal("nil rule set must not report reasoning rewrites")
	}

	// 标志随规则热更新一起变。
	useEffortNonePayloadRules(t, `{"override":[{"params":{"reasoning.effort":"low"}}]}`)
	if !CurrentPayloadRules().rewritesReasoning() {
		t.Fatal("hot-updated reasoning override must set the flag")
	}
	useEffortNonePayloadRules(t, `{"default":[{"params":{"instructions":"house style"}}]}`)
	if CurrentPayloadRules().rewritesReasoning() {
		t.Fatal("hot-updating to instructions-only rules must clear the flag")
	}
	// 解析失败保持原规则集，标志不变。
	if err := SetPayloadRulesJSON(`{"override":[{"params":{"model":"x"}}]}`); err == nil {
		t.Fatal("protected path must be rejected")
	}
	if CurrentPayloadRules().rewritesReasoning() {
		t.Fatal("a rejected update must keep the previous flag")
	}
	// 规范化输出不带这个标志。
	normalized, err := NormalizePayloadRulesJSON(`{"override":[{"params":{"reasoning.effort":"low"}}]}`)
	if err != nil || normalized != `{"override":[{"params":{"reasoning.effort":"low"}}]}` {
		t.Fatalf("normalized = %q, %v", normalized, err)
	}
}
