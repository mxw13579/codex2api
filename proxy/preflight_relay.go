package proxy

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// preflightRelay 记录一次下游请求的前置元数据下发情况，跨上游重试共享。
//
// 前置元数据透传开启时，codex.rate_limits 等元数据一到就写给下游。它不含模型产出，
// 所以“已写元数据”只意味着 HTTP 200 已提交，不意味着这次请求不能重试。旧实现用同一个
// wroteAnyBody 表示两件事，元数据一写出，紧跟着的降载/断流就只能原样甩给客户端。
//
// 约定：
//   - wroteAnyBody 只表示写过元数据以外的内容，用来判断能否重试；
//   - committed(wroteAnyBody) 表示下游已收到过字节，用来判断错误该以什么形式返回；
//   - 元数据只下发一次。之后的尝试可能换了账号，它的元数据一律丢弃，
//     避免下游看到重复或来自两个账号的额度与回合状态。
//
// 透传关闭时 sent 恒为 false，所有方法都是空操作。
type preflightRelay struct {
	sent bool
	// turnStateAccount 是元数据里带出 turn-state 的账号；换号前要补记归属。
	turnStateAccount *auth.Account
}

// committed 报告下游是否已收到过字节（元数据或正文）。
func (p *preflightRelay) committed(wroteAnyBody bool) bool {
	return wroteAnyBody || p.sent
}

// beginAttempt 在每次上游尝试前调用。上一次尝试已把老账号的 turn-state 随元数据交给
// 客户端时，先记下归属，这样换号后的尝试和下一轮请求都不会把它发给别的账号。
func (p *preflightRelay) beginAttempt(affinityKey string) {
	if p.turnStateAccount != nil {
		noteCodexTurnStateProvenance(affinityKey, p.turnStateAccount)
		p.turnStateAccount = nil
	}
}

// writeRetryError 在元数据已下发后，把本地拒绝写成流内失败终态。
func (p *preflightRelay) writeRetryError(c *gin.Context, message string) bool {
	return p.sent && writeCommittedResponsesRetryError(c, message)
}

// writeSelectionError 处理重试时选号失败；额度闸门的通用出口不认已提交的 SSE。
func (p *preflightRelay) writeSelectionError(c *gin.Context, err error) bool {
	if !p.sent {
		return false
	}
	if _, reason, ok := schedulerQuotaExhaustion(err); ok {
		return p.writeRetryError(c, schedulerQuotaExhaustedMessage(reason))
	}
	return false
}

// writeFinalFailure 在元数据已下发、重试不再继续时写唯一的失败终态。尽量保留上游
// 错误码：客户端靠它区分超长、限流和断流。
func (p *preflightRelay) writeFinalFailure(c *gin.Context, payload []byte, outcome streamOutcome) {
	frame := payload
	switch {
	case gjson.GetBytes(payload, "type").String() == "response.failed":
	case len(payload) > 0:
		upstream := gjson.GetBytes(responseFailedErrorBody(payload), "error")
		code := upstream.Get("code").String()
		if code == "" {
			code = ErrorTypeUpstreamError
		}
		kind := upstream.Get("type").String()
		if kind == "" {
			kind = ErrorTypeUpstreamError
		}
		frame, _ = json.Marshal(gin.H{"type": "response.failed", "response": gin.H{
			"status": "failed",
			"error":  gin.H{"code": code, "type": kind, "message": outcome.failureMessage},
		}})
	case outcome.logStatusCode == logStatusUpstreamStreamBreak:
		frame = responsesStreamBreakPayload(time.Now().Unix())
	default:
		writeCommittedResponsesRetryError(c, outcome.failureMessage)
		return
	}
	frame = sanitizeCapacityShedEventForClient("response.failed", frame)
	_, _ = c.Writer.WriteString("data: " + string(frame) + "\n\n")
	if flusher, ok := c.Writer.(http.Flusher); ok {
		flusher.Flush()
	}
}

// preflightAttempt 是单次上游尝试里的写入归类。
type preflightAttempt struct {
	relay *preflightRelay
	// drop 表示更早的尝试已下发过元数据，本次的元数据不再转发。
	drop bool
	// bodyQueued 表示已有元数据以外的帧交给写入器。合并刷新和输出过滤会先扣住字节，
	// 不能只凭“还没写出”就认为下游不会看到它。
	bodyQueued bool
	// metadataQueued 表示本次尝试已有元数据先于生命周期帧交给写入器。
	metadataQueued bool
	turnState      bool
}

func (p *preflightRelay) newAttempt() *preflightAttempt {
	return &preflightAttempt{relay: p, drop: p.sent}
}

// drops 报告这一帧是否为重试尝试里不再转发的元数据。
func (a *preflightAttempt) drops(eventType string) bool {
	return a.drop && isCodexPreflightSSEEvent(eventType)
}

// forwardsAlone 报告这一帧元数据是否单独立即写出；held 表示首包前缓冲里还扣着
// response.created 等生命周期帧。上游常在 created 之后再推一帧元数据，若把 created
// 一起带出去，随后的过载就不能再重试，所以让元数据越过它们。
//
// 只有元数据已经排在 created 前面时才越过：created 是第一帧时保持上游顺序，
// 因为有的客户端要求首帧就是 response.created。
func (a *preflightAttempt) forwardsAlone(eventType string, passthrough, held bool) bool {
	return passthrough && isCodexPreflightSSEEvent(eventType) && (!held || a.metadataQueued)
}

// observe 记住尚未写出的元数据是否带有 turn-state。
func (a *preflightAttempt) observe(frame []byte) {
	if !a.turnState && codexTurnStateFromFrame(frame) != "" {
		a.turnState = true
	}
}

func (a *preflightAttempt) markSent(account *auth.Account) {
	a.relay.sent = true
	if a.turnState {
		a.relay.turnStateAccount = account
	}
}

// delivered 归类一次写入，返回下游是否应视为已收到正文。metadata 表示本次只交出了
// 一帧透传的元数据；held 表示该帧仍扣在首包前缓冲里；wrote 表示确有字节写出。
// 元数据从未下发时返回值恒等于 wrote，与透传关闭时一致。
func (a *preflightAttempt) delivered(account *auth.Account, frame []byte, metadata, held, wrote bool) bool {
	if metadata && !a.bodyQueued {
		a.metadataQueued = true
		a.observe(frame)
		if wrote {
			a.markSent(account)
		}
		return false
	}
	if !held || wrote {
		a.bodyQueued = true
	}
	return wrote || (a.relay.sent && a.bodyQueued)
}

// onlyMetadata 报告本次尝试至今是否只交出过透传的元数据。
func (a *preflightAttempt) onlyMetadata(passthrough bool) bool {
	return passthrough && !a.bodyQueued
}
