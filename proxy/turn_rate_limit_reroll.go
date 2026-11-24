package proxy

import (
	"context"
	"log"
	"net/http"
	"strings"

	"github.com/codex2api/api"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/jsondepth"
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
	// turnIDRerollUsageNote 写入 usage_logs.turn_state_rewrite_note：本请求在此前某次
	// 重试前已把 body 与 X-Codex-Turn-Metadata 头里的 turn_id 一致换成新值（root_turn_id 不动）。
	turnIDRerollUsageNote = "turn_id_reroll"
	// contextTurnRateLimitRerollNote 记录本请求最近一次改写对应的用量标记，供 logUsageForRequest 打标。
	contextTurnRateLimitRerollNote = "turnRateLimitRerollNote"
	// contextTurnRateLimitTurnIDOverride 保存 turn_id 改法最近一次生成的新 turn_id，
	// 后续每次尝试据此覆盖出站 X-Codex-Turn-Metadata 头里的 turn_id。
	contextTurnRateLimitTurnIDOverride = "turnRateLimitTurnIDOverride"
)

// codexTurnIDHeaderOverrideKey 是上游尝试 context 里"出站 turn metadata 头 turn_id 覆盖值"的键。
type codexTurnIDHeaderOverrideKey struct{}

// codexTurnRateLimitRerollEnabled 读取运行时总开关（默认关闭，后台修改即时生效）。
func codexTurnRateLimitRerollEnabled() bool {
	return CurrentRuntimeSettings().CodexTurnRateLimitRerollEnabled
}

// codexTurnRateLimitRerollTarget 读取改写方式；空值/未知值按 root_turn_id 处理。
func codexTurnRateLimitRerollTarget() string {
	return database.NormalizeCodexTurnRateLimitRerollTarget(CurrentRuntimeSettings().CodexTurnRateLimitRerollTarget)
}

// isCodexTurnRateLimitExceeded 判断一次失败是否为错误码 turn_rate_limit_exceeded 的 429。
// payload 可以是 HTTP 错误体，也可以是流内 response.failed / error 事件。只认机器码。
func isCodexTurnRateLimitExceeded(statusCode int, payload []byte) bool {
	if statusCode != http.StatusTooManyRequests || len(payload) == 0 {
		return false
	}
	for _, path := range []string{"error.code", "code", "detail.code", "response.error.code", "response.status_details.error.code"} {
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

// rewriteTurnMetadataTurnID 把 turn metadata JSON 字符串里的 turn_id 定点替换为 turnID。
// 仅当 raw 是合法 JSON 对象（含深度预检）且 turn_id 是非空字符串时改写；用 sjson 原地替换，
// 保持键序与其余字节，root_turn_id / parent_turn_id 等字段不动。
func rewriteTurnMetadataTurnID(raw, turnID string) (string, bool) {
	if turnID == "" || strings.TrimSpace(raw) == "" || !jsondepth.Valid(raw) {
		return raw, false
	}
	if !gjson.Parse(raw).IsObject() {
		return raw, false
	}
	current := gjson.Get(raw, "turn_id")
	if current.Type != gjson.String || strings.TrimSpace(current.Str) == "" {
		return raw, false
	}
	updated, err := sjson.Set(raw, "turn_id", turnID)
	if err != nil {
		return raw, false
	}
	return updated, true
}

// rerollClientMetadataTurnID 把请求体两处 turn_id 换成同一个 turnID：
// client_metadata.turn_id（非空字符串时）与内嵌 client_metadata.x-codex-turn-metadata
// 里的 turn_id（见 rewriteTurnMetadataTurnID）。任何位置的 root_turn_id 都不动，缺失的
// 字段不新增。两处都没改到时返回原 body 与 false。
func rerollClientMetadataTurnID(body []byte, turnID string) ([]byte, bool) {
	if len(body) == 0 || turnID == "" || !gjson.GetBytes(body, "client_metadata").IsObject() {
		return body, false
	}
	next := body
	changed := false
	if current := gjson.GetBytes(next, "client_metadata.turn_id"); current.Type == gjson.String && strings.TrimSpace(current.Str) != "" {
		if updated, err := sjson.SetBytes(next, "client_metadata.turn_id", turnID); err == nil {
			next = updated
			changed = true
		}
	}
	const embeddedPath = "client_metadata.x-codex-turn-metadata"
	if embedded := gjson.GetBytes(next, embeddedPath); embedded.Type == gjson.String {
		if rewritten, ok := rewriteTurnMetadataTurnID(embedded.Str, turnID); ok {
			if updated, err := sjson.SetBytes(next, embeddedPath, rewritten); err == nil {
				next = updated
				changed = true
			}
		}
	}
	if !changed {
		return body, false
	}
	return next, true
}

// rerolledTurnIDBodyFields 列出 turn_id 改法实际改到的请求体位置（供日志用，不含任何 ID 值）。
// 出站请求头在之后的尝试出站时才覆盖，不在此列。
func rerolledTurnIDBodyFields(before, after []byte) string {
	fields := make([]string, 0, 2)
	if gjson.GetBytes(before, "client_metadata.turn_id").Raw != gjson.GetBytes(after, "client_metadata.turn_id").Raw {
		fields = append(fields, "client_metadata.turn_id")
	}
	const embeddedPath = "client_metadata.x-codex-turn-metadata"
	if gjson.GetBytes(before, embeddedPath).Raw != gjson.GetBytes(after, embeddedPath).Raw {
		fields = append(fields, "client_metadata.x-codex-turn-metadata.turn_id")
	}
	return strings.Join(fields, " / ")
}

// maybeRerollTurnRateLimitForRetry 在总开关开启、上一次失败是 turn_rate_limit_exceeded 429、
// 且即将对同一请求发起下一次上游尝试时调用：按改写方式返回改写后的请求体。总开关关闭或
// 不满足条件时原样返回 body（同一切片，字节不变）。nextAttempt 是即将发起的尝试序号（从 1
// 开始）；failedTransport 是刚失败的那次尝试所用的上游传输（http / websocket）。
//
// turn_id 改法另把新 turn_id 记在请求上下文里，后续每次尝试由
// withCodexTurnIDHeaderOverride 带入上游 context，出站时覆盖 X-Codex-Turn-Metadata 头。
func maybeRerollTurnRateLimitForRetry(c *gin.Context, body []byte, statusCode int, failure []byte, accountID int64, nextAttempt int, failedTransport string) []byte {
	if !codexTurnRateLimitRerollEnabled() || !isCodexTurnRateLimitExceeded(statusCode, failure) {
		return body
	}
	target := codexTurnRateLimitRerollTarget()
	var next []byte
	var note, field string
	switch target {
	case database.CodexTurnRateLimitRerollTargetTurnID:
		turnID := uuid.NewString()
		rewritten, ok := rerollClientMetadataTurnID(body, turnID)
		if !ok {
			return body
		}
		next, note, field = rewritten, turnIDRerollUsageNote, rerolledTurnIDBodyFields(body, rewritten)
		if c != nil {
			c.Set(contextTurnRateLimitTurnIDOverride, turnID)
		}
	default:
		rewritten, ok := rerollClientMetadataRootTurnID(body)
		if !ok {
			return body
		}
		next, note, field = rewritten, rootTurnIDRerollUsageNote, "client_metadata.root_turn_id"
	}
	if c != nil {
		c.Set(contextTurnRateLimitRerollNote, note)
	}
	log.Printf("[turn-rate-limit] 上游 turn_rate_limit_exceeded 429，重试前已更换 %s (target=%s, request_id=%s, account=%d, next_attempt=%d, failed_attempt_transport=%s)",
		field, target, rootTurnRerollRequestID(c), accountID, nextAttempt, failedTransport)
	return next
}

// withCodexTurnIDHeaderOverride 把本请求 turn_id 改法生成的新 turn_id 带入一次上游尝试的
// context。未发生过 turn_id 改写时原样返回 ctx。
func withCodexTurnIDHeaderOverride(ctx context.Context, c *gin.Context) context.Context {
	if ctx == nil || c == nil {
		return ctx
	}
	value, exists := c.Get(contextTurnRateLimitTurnIDOverride)
	if !exists {
		return ctx
	}
	turnID, _ := value.(string)
	return WithCodexTurnIDHeaderOverride(ctx, turnID)
}

// WithCodexTurnIDHeaderOverride 返回携带出站 turn metadata 头 turn_id 覆盖值的 context，
// turnID 为空时原样返回 ctx。
func WithCodexTurnIDHeaderOverride(ctx context.Context, turnID string) context.Context {
	if ctx == nil || turnID == "" {
		return ctx
	}
	return context.WithValue(ctx, codexTurnIDHeaderOverrideKey{}, turnID)
}

// ApplyCodexTurnIDHeaderOverride 用上游尝试 context 携带的新 turn_id 覆盖出站
// X-Codex-Turn-Metadata 头 JSON 里的 turn_id（只改这一个键，其余字节与键序不变；
// 头不存在、非合法 JSON 对象或无非空字符串 turn_id 时不动）。
//
// 必须在白名单透传之后、指纹收敛（ApplyCodexFingerprintHeaders）之前调用，收敛逻辑
// 照常作用在改写后的值上。只改出站头，不碰下游入站请求头。HTTP 与 WS 握手两条路径共用。
func ApplyCodexTurnIDHeaderOverride(ctx context.Context, outbound http.Header) {
	if ctx == nil || outbound == nil {
		return
	}
	turnID, _ := ctx.Value(codexTurnIDHeaderOverrideKey{}).(string)
	if turnID == "" {
		return
	}
	if rewritten, ok := rewriteTurnMetadataTurnID(outbound.Get(codexTurnMetadataHeader), turnID); ok {
		outbound.Set(codexTurnMetadataHeader, rewritten)
	}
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

// turnRateLimitRerollNote 返回本请求已发生改写时应写入 turn_state_rewrite_note 的标记，
// 未改写时返回空串。
func turnRateLimitRerollNote(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value, exists := c.Get(contextTurnRateLimitRerollNote)
	if !exists {
		return ""
	}
	note, _ := value.(string)
	return note
}
