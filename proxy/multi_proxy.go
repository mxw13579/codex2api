package proxy

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// The handler owns the attempt. Workers only receive the current lease, never
// the mutable holder that the next iteration will reuse.
type multiProxyAttempt struct {
	lease       *auth.MultiProxyLease
	single      *auth.MultiProxyLease
	lastProxyID int64 // survives release during backoff and WS → HTTP fallback
	sticky      *stickyProxyRetry

	movable      bool
	retryAccount int64  // consumed on the next selection, after normal backoff
	failedURL    string // non-empty once the request has used its one alternative
	unbindOnly   bool   // finite HTTP stream retries historically reselect without hard exclusion
}

type stickyProxyRetry struct {
	accountID int64
	url       string
	guard     auth.SessionAffinityGuard
}

func (p *multiProxyAttempt) rememberStickyRetry(accountID int64, url string, guard auth.SessionAffinityGuard) {
	if p.lastProxyID != 0 {
		p.sticky = &stickyProxyRetry{accountID: accountID, url: url, guard: guard}
	}
}

type multiProxyRoute struct {
	key, preferred string
	guard          *auth.SessionAffinityGuard
	pinned         bool // exact URL retained by an earlier attempt
	continuation   bool
	fixed          bool // account pin or internal route, not eligible for alternate egress
	codexBody      []byte
	apiKey         string
}

func usesMultiProxy(ctx context.Context, account *auth.Account) bool {
	if !account.MultiProxyEnabled() {
		return false
	}
	_, bound := AccountBoundEgress(ctx)
	return !bound
}

// Preferred-account selection has no session proxy. GetProxyURL is only the
// maintenance route on a multi-proxy account.
func (h *Handler) preferredAccountProxy(ctx context.Context, account *auth.Account, key string) string {
	if usesMultiProxy(ctx, account) {
		return h.store.SessionProxyForAccount(key, account.ID())
	}
	return account.GetProxyURL()
}

func (p *multiProxyAttempt) acquire(h *Handler, c *gin.Context, account *auth.Account, route multiProxyRoute) (string, bool) {
	ctx := c.Request.Context()
	p.movable = false
	// takeAlternate already reserved both slots. Never select or count it twice.
	if p.lease != nil {
		p.lastProxyID = p.lease.ProxyID
		return p.lease.URL, true
	}
	// Sticky transport retries still run account selection. Only the next
	// selection can reuse the borrowed route and its affinity guard.
	sticky := p.sticky
	p.sticky = nil
	if sticky != nil && sticky.accountID == account.ID() {
		route.preferred = sticky.url
		route.pinned = true
		if route.guard != nil && sticky.guard.PreservesExisting() {
			*route.guard = sticky.guard
		}
	}
	if !route.pinned {
		p.lastProxyID = 0
	}
	if !usesMultiProxy(ctx, account) {
		if p.lastProxyID != 0 {
			return "", false
		}
		url := h.resolveProxyForAttempt(account, route.preferred)
		if _, bound := AccountBoundEgress(ctx); bound {
			return url, true
		}
		if lease, single := account.AcquireFixedProxy(url, route.guard); single {
			p.single = lease
			return url, true
		}
		// 解析固定地址期间刚完成扩容，继续从新配置取得出口租约。
	}
	boundURL := route.preferred
	if !route.pinned && len(route.codexBody) > 0 {
		id := strings.TrimSpace(gjson.GetBytes(route.codexBody, "previous_response_id").String())
		route.continuation = route.continuation || id != ""
		if id != "" && WebsocketContinuationProxy != nil {
			if original := WebsocketContinuationProxy(id, account.ID(), route.apiKey); original != "" {
				route.preferred = original
			}
		}
	}
	if route.key == "" {
		route.guard = nil
	}
	strict := route.preferred != "" && (route.pinned || route.continuation)
	wait := max(affinityOverflowWaitForRequest(c), 250*time.Millisecond)
	if strict {
		wait = max(wait, 2*time.Second)
	}
	p.lease = account.AcquireMultiProxy(ctx, route.key, route.preferred, wait, strict, route.guard)
	if p.lease == nil || ctx.Err() != nil || (p.lastProxyID != 0 && p.lease.ProxyID != p.lastProxyID) {
		p.release()
		return "", false
	}
	p.lastProxyID = p.lease.ProxyID
	p.movable = !route.fixed && !route.pinned && !route.continuation
	// A response created on a borrowed connection must continue there without
	// moving the durable binding away from its original proxy.
	if route.guard != nil && route.continuation && boundURL != "" && boundURL != p.lease.URL {
		*route.guard = account.PreserveSessionAffinity()
	}
	return p.lease.URL, true
}

func (p *multiProxyAttempt) release() {
	p.single.Release()
	p.single = nil
	if p.lease != nil {
		p.lease.Release()
		p.lease = nil
	}
}

type multiProxyLeaseContextKey struct{}
type singleProxyWorkerContextKey struct{}

func (p *multiProxyAttempt) withLease(ctx context.Context) context.Context {
	if p.single != nil {
		return context.WithValue(ctx, singleProxyWorkerContextKey{}, p.single)
	}
	if p.lease == nil {
		return ctx
	}
	return context.WithValue(ctx, multiProxyLeaseContextKey{}, p.lease)
}

func writeMultiProxyUnavailable(c *gin.Context, protocol continuousRetryHTTPProtocol, preflight *safePreflightState) {
	if !claimContinuousRetryTerminal(c, protocol) || c.Request.Context().Err() != nil {
		return
	}
	setConcurrencySaturatedRetryAfter(c)
	if preflight != nil {
		writer := preflight.captureFinalFailure(c)
		defer func() {
			outcome := writer.finish(streamOutcome{logStatusCode: http.StatusServiceUnavailable})
			c.Set(AccessLogStatusContextKey, outcome.logStatusCode)
		}()
		preflight.prepareFailure(c, http.StatusServiceUnavailable)
	}
	switch protocol {
	case continuousRetryProtocolAnthropic:
		if !writeCommittedAnthropicRetryError(c, "overloaded_error", concurrencySaturatedMessageEN) {
			sendAnthropicError(c, http.StatusServiceUnavailable, "overloaded_error", concurrencySaturatedMessageEN)
		}
		return
	case continuousRetryProtocolChat:
		if writeCommittedChatRetryError(c, concurrencySaturatedMessageZH) {
			return
		}
	default:
		if writeCommittedResponsesRetryError(c, concurrencySaturatedMessageZH) {
			return
		}
	}
	c.JSON(http.StatusServiceUnavailable, concurrencySaturatedError())
}
