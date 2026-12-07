package proxy

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// 上游对部分模型拒绝 reasoning.effort=none（错误码 unsupported_value）。哪些模型
// 不支持由上游决定（同代的 gpt-6-luna 带 none 能成功），这里不写死名单：上游拒绝过
// 一次，就在进程内记住该模型 1 小时，期间同模型带 none 的请求不选号、不发上游，
// 直接按上游原文返回 400。过期后放行请求去上游重新确认，仍被拒就重新记住。
// 只认 none，其他值（ultra、minimal 等）一律不记。进程重启后记忆清空。
const (
	unsupportedNoneEffortTTL        = time.Hour
	unsupportedNoneEffortMaxEntries = 256
	unsupportedNoneEffortCode       = "unsupported_value"
	unsupportedNoneEffortMarker     = "Unsupported value: 'none' is not supported with the '"
)

var unsupportedNoneEffortPattern = regexp.MustCompile(`^Unsupported value: 'none' is not supported with the '([^'\s]+)' model`)

type unsupportedNoneEffortEntry struct {
	message   string
	expiresAt time.Time
}

// unsupportedNoneEffortMemo 是上游拒绝 none 的模型记忆，零值可用、并发安全。
type unsupportedNoneEffortMemo struct {
	mu      sync.RWMutex
	entries map[string]unsupportedNoneEffortEntry
	// now 仅供测试注入时钟；nil 时用 time.Now。
	now func() time.Time
}

func (m *unsupportedNoneEffortMemo) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func unsupportedNoneEffortModelKey(model string) string {
	return strings.ToLower(strings.TrimSpace(model))
}

// remember 记住 model 的上游拒绝原文，有效期从现在起算。model 此前没有有效记忆
// （从未记过或已过期）时返回 true，供调用方只在首次记住时打日志。
func (m *unsupportedNoneEffortMemo) remember(model, message string) bool {
	key := unsupportedNoneEffortModelKey(model)
	message = strings.TrimSpace(message)
	if key == "" || message == "" {
		return false
	}
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = make(map[string]unsupportedNoneEffortEntry)
	}
	previous, existed := m.entries[key]
	if !existed && len(m.entries) >= unsupportedNoneEffortMaxEntries {
		m.evictLocked(now)
	}
	m.entries[key] = unsupportedNoneEffortEntry{message: message, expiresAt: now.Add(unsupportedNoneEffortTTL)}
	return !existed || !now.Before(previous.expiresAt)
}

// evictLocked 先清掉已过期的条目；仍然满额时淘汰最早到期的一条。
func (m *unsupportedNoneEffortMemo) evictLocked(now time.Time) {
	for key, entry := range m.entries {
		if !now.Before(entry.expiresAt) {
			delete(m.entries, key)
		}
	}
	if len(m.entries) < unsupportedNoneEffortMaxEntries {
		return
	}
	oldestKey := ""
	var oldest time.Time
	for key, entry := range m.entries {
		if oldestKey == "" || entry.expiresAt.Before(oldest) {
			oldestKey, oldest = key, entry.expiresAt
		}
	}
	delete(m.entries, oldestKey)
}

// lookup 返回 model 仍在有效期内的上游拒绝原文。
func (m *unsupportedNoneEffortMemo) lookup(model string) (string, bool) {
	key := unsupportedNoneEffortModelKey(model)
	if key == "" {
		return "", false
	}
	now := m.clock()
	m.mu.RLock()
	entry, ok := m.entries[key]
	m.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return "", false
	}
	return entry.message, true
}

func (m *unsupportedNoneEffortMemo) size() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.entries)
}

// unsupportedNoneEffortFromUsageMessage 从 usage log 的错误摘要里认出上游对 none 的
// 拒绝。摘要由 usageLogErrorMessage 生成，形如
// "unsupported_value · invalid_request_error · Unsupported value: 'none' is not
// supported with the 'gpt-6.2-astra' model. Supported values are: …"：错误码必须是
// unsupported_value，报文必须以固定句式开头；返回报文里的模型名和上游原文。
func unsupportedNoneEffortFromUsageMessage(summary string) (model, message string, ok bool) {
	if !strings.HasPrefix(summary, unsupportedNoneEffortCode+" · ") {
		return "", "", false
	}
	index := strings.Index(summary, unsupportedNoneEffortMarker)
	if index < 0 || !strings.HasSuffix(summary[:index], " · ") {
		return "", "", false
	}
	message = strings.TrimSpace(summary[index:])
	match := unsupportedNoneEffortPattern.FindStringSubmatch(message)
	if match == nil {
		return "", "", false
	}
	return match[1], message, true
}

// rememberUnsupportedNoneEffort 挂在 usage log 的公共入口：每次上游尝试的结果都会
// 经过这里，HTTP 上游直接回 400 与流内 response.failed/error 帧都能学到。
func (h *Handler) rememberUnsupportedNoneEffort(input *database.UsageLogInput) {
	if input == nil || input.StatusCode != http.StatusBadRequest {
		return
	}
	model, message, ok := unsupportedNoneEffortFromUsageMessage(input.ErrorMessage)
	if !ok {
		return
	}
	if h.unsupportedNoneEfforts.remember(model, message) {
		log.Printf("[effort-none] 上游不支持模型 %s 的 reasoning.effort=none，%d 分钟内同模型带 none 的请求在本地直接返回 400：%s",
			unsupportedNoneEffortModelKey(model), int(unsupportedNoneEffortTTL/time.Minute), message)
	}
}

func isNoneReasoningEffort(effort string) bool {
	return strings.EqualFold(strings.TrimSpace(effort), "none")
}

// knownUnsupportedNoneEffortBody 判断本次请求是否命中已记住的拒绝。requestEffort 是
// 入口已经取出的推理强度，不是 none 时直接返回，不查记忆也不再读请求体；命中记忆后
// 再确认发往上游的请求体里 reasoning.effort 确实是 none。返回按上游错误体形状重建的
// 错误体，交给各入口现成的上游错误写法。
func (h *Handler) knownUnsupportedNoneEffortBody(requestEffort, upstreamModel string, upstreamBody []byte) ([]byte, bool) {
	if !isNoneReasoningEffort(requestEffort) {
		return nil, false
	}
	message, ok := h.unsupportedNoneEfforts.lookup(upstreamModel)
	if !ok {
		return nil, false
	}
	if !isNoneReasoningEffort(gjson.GetBytes(upstreamBody, "reasoning.effort").String()) {
		return nil, false
	}
	body, err := json.Marshal(map[string]map[string]string{
		"error": {
			"message": message,
			"type":    "invalid_request_error",
			"param":   "reasoning.effort",
			"code":    unsupportedNoneEffortCode,
		},
	})
	if err != nil {
		return nil, false
	}
	return body, true
}

// markUnsupportedNoneEffortRejection 给访问日志补上模型与推理强度标签。
func markUnsupportedNoneEffortRejection(c *gin.Context, logModel, requestEffort string) {
	c.Set("x-model", logModel)
	c.Set("x-reasoning-effort", requestEffort)
}

// rejectKnownUnsupportedNoneEffort 用于 /v1/responses 与 /v1/chat/completions：
// 出口与上游直接回 400 且不再重试时相同（sendFinalUpstreamError），流式请求也返回
// HTTP 400 JSON。调用点在选号和 SSE 保活之前，不产生 usage log。
func (h *Handler) rejectKnownUnsupportedNoneEffort(c *gin.Context, logModel, requestEffort, upstreamModel string, upstreamBody []byte) bool {
	body, ok := h.knownUnsupportedNoneEffortBody(requestEffort, upstreamModel, upstreamBody)
	if !ok {
		return false
	}
	markUnsupportedNoneEffortRejection(c, logModel, requestEffort)
	h.sendFinalUpstreamError(c, http.StatusBadRequest, body)
	return true
}

// rejectKnownUnsupportedNoneEffortAnthropic 用于 /v1/messages：与上游直接回 400 时
// 的 Anthropic 错误写法相同。
func (h *Handler) rejectKnownUnsupportedNoneEffortAnthropic(c *gin.Context, logModel, requestEffort, upstreamModel string, upstreamBody []byte) bool {
	body, ok := h.knownUnsupportedNoneEffortBody(requestEffort, upstreamModel, upstreamBody)
	if !ok {
		return false
	}
	markUnsupportedNoneEffortRejection(c, logModel, requestEffort)
	sendAnthropicError(c, http.StatusBadRequest, mapHTTPStatusToAnthropicError(http.StatusBadRequest), usageLogErrorMessage(http.StatusBadRequest, body))
	return true
}

// knownUnsupportedNoneEffortWSError 用于客户端经 WebSocket 入站的 /v1/responses：
// 返回与上游直接回 400 时相同的错误帧内容，由调用方按现有方式写出并关闭。
func (h *Handler) knownUnsupportedNoneEffortWSError(c *gin.Context, logModel, requestEffort, upstreamModel string, upstreamBody []byte) *api.APIError {
	body, ok := h.knownUnsupportedNoneEffortBody(requestEffort, upstreamModel, upstreamBody)
	if !ok {
		return nil
	}
	markUnsupportedNoneEffortRejection(c, logModel, requestEffort)
	return responsesWSUpstreamAPIError(http.StatusBadRequest, body)
}
