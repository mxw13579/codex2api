package proxy

import (
	"log"
	"net/http"
	"strings"

	"github.com/codex2api/api"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	// codexTurnRateLimitErrorCode 是上游 "Codex is at capacity" 类 429 的结构化错误码。
	// 只认这个机器码，不做文案匹配（"selected model is at capacity" 是另一种错误）。
	codexTurnRateLimitErrorCode = "turn_rate_limit_exceeded"
	// rootTurnIDRerollUsageNote 写入 usage_logs.turn_state_rewrite_note：本请求在此前
	// 某次重试前已把 client_metadata.root_turn_id 换成新值，本行对应的尝试携带的是新值。
	rootTurnIDRerollUsageNote = "root_turn_id_reroll"
	// contextRootTurnIDRerolled 标记本请求已发生过改写，供 logUsageForRequest 打标。
	contextRootTurnIDRerolled = "rootTurnIDRerolled"
)

// codexTurnRateLimitRerollEnabled 读取运行时开关（默认关闭，后台修改即时生效）。
func codexTurnRateLimitRerollEnabled() bool {
	return CurrentRuntimeSettings().CodexTurnRateLimitRerollEnabled
}

// isCodexTurnRateLimitExceeded 判断一次失败是否为错误码 turn_rate_limit_exceeded 的 429。
// payload 可以是 HTTP 错误体，也可以是流内 response.failed / error 事件。
func isCodexTurnRateLimitExceeded(statusCode int, payload []byte) bool {
	if statusCode != http.StatusTooManyRequests || len(payload) == 0 {
		return false
	}
	for _, path := range []string{"error.code", "response.error.code", "response.status_details.error.code"} {
		if strings.EqualFold(strings.TrimSpace(gjson.GetBytes(payload, path).String()), codexTurnRateLimitErrorCode) {
			return true
		}
	}
	return false
}

// rerollClientMetadataRootTurnID 把请求体中 client_metadata.root_turn_id 换成新的随机
// UUID（v4）。仅当 client_metadata 是对象且 root_turn_id 是非空字符串时改写；其余字段
// （turn_id、内嵌 x-codex-turn-metadata 等）字节不变，字段不存在时不新增。
func rerollClientMetadataRootTurnID(body []byte) ([]byte, bool) {
	if len(body) == 0 || !gjson.GetBytes(body, "client_metadata").IsObject() {
		return body, false
	}
	current := gjson.GetBytes(body, "client_metadata.root_turn_id")
	if current.Type != gjson.String || strings.TrimSpace(current.Str) == "" {
		return body, false
	}
	next, err := sjson.SetBytes(body, "client_metadata.root_turn_id", uuid.NewString())
	if err != nil {
		return body, false
	}
	return next, true
}

// maybeRerollRootTurnIDForRetry 在开关开启、上一次失败是 turn_rate_limit_exceeded 429、
// 且即将对同一请求发起下一次上游尝试时调用：返回改写后的请求体。开关关闭或不满足条件时
// 原样返回 body（同一切片，字节不变）。nextAttempt 是即将发起的尝试序号（从 1 开始）。
func maybeRerollRootTurnIDForRetry(c *gin.Context, body []byte, statusCode int, failure []byte, accountID int64, nextAttempt int, transport string) []byte {
	if !codexTurnRateLimitRerollEnabled() || !isCodexTurnRateLimitExceeded(statusCode, failure) {
		return body
	}
	next, ok := rerollClientMetadataRootTurnID(body)
	if !ok {
		return body
	}
	if c != nil {
		c.Set(contextRootTurnIDRerolled, true)
	}
	log.Printf("[turn-rate-limit] 上游 turn_rate_limit_exceeded 429，重试前已更换 client_metadata.root_turn_id (request_id=%s, account=%d, next_attempt=%d, transport=%s)",
		rootTurnRerollRequestID(c), accountID, nextAttempt, transport)
	return next
}

func rootTurnRerollTransport(useWebsocket bool) string {
	if useWebsocket {
		return "websocket"
	}
	return "http"
}

// rootTurnRerollStreamFailure 选取流内失败的原始载荷：优先首包前捕获的终止失败帧，
// 缺失时退回 outcome 记录的载荷。
func rootTurnRerollStreamFailure(terminalFailurePayload []byte, outcome streamOutcome) []byte {
	if len(terminalFailurePayload) > 0 {
		return terminalFailurePayload
	}
	return outcome.failurePayload
}

func rootTurnRerollRequestID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if c.Request != nil {
		if id := snapshotUpstreamTrace(c.Request.Context(), false).RequestID; id != "" {
			return id
		}
	}
	if requestContext := api.GetRequestContext(c); requestContext != nil {
		if id := strings.TrimSpace(requestContext.RequestID); id != "" {
			return id
		}
	}
	if c.Request == nil {
		return ""
	}
	return strings.TrimSpace(c.GetHeader("X-Request-ID"))
}

// rootTurnIDRerolled 报告本请求是否已发生过 root_turn_id 改写。
func rootTurnIDRerolled(c *gin.Context) bool {
	if c == nil {
		return false
	}
	value, exists := c.Get(contextRootTurnIDRerolled)
	if !exists {
		return false
	}
	rerolled, _ := value.(bool)
	return rerolled
}
