package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"syscall"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gorilla/websocket"
)

// A synthetic 598 or the generic "transport" bucket alone is not evidence of
// a broken connection. In particular a handshake rejection is not a dial failure.
func exitConnectionFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if _, _, status := continuousRetryHTTPErrorDetails(err); status {
		return false
	}
	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		return closeErr.Code == websocket.CloseAbnormalClosure && closeErr.Text == io.ErrUnexpectedEOF.Error()
	}
	var op *net.OpError
	for errors.As(err, &op) {
		if op.Op == "dial" && op.Timeout() {
			return true
		}
		err = op.Err
	}
	// Winsock returns WSAECONNRESET/WSAECONNREFUSED rather than Go's
	// synthetic POSIX errno values on Windows.
	if runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10054)) || errors.Is(err, syscall.Errno(10061))) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}

// Called only after the existing retry decision has spent a retry. Keep the
// original binding during backoff, but neither the account nor the exit slot.
func (p *multiProxyAttempt) scheduleAlternate(h *Handler, account *auth.Account, url string, err error, limit int, policy database.ContinuousRetryPolicy) bool {
	if !p.movable || p.failedURL != "" || limit <= 0 || policy.Enabled || h.store.GetTransportRetryPolicy() != "rotate" || !exitConnectionFailure(err) {
		return false
	}
	p.retryAccount, p.failedURL = account.ID(), url
	return true
}

// Try the same account under the normal admission checks. A miss falls through
// to ordinary account selection in this iteration (no 503 or extra retry).
func (p *multiProxyAttempt) takeAlternate(ctx context.Context, h *Handler, key string, apiKeyID int64, exclusions *retryAccountExclusions, filter auth.AccountFilter, policy auth.DispatchPolicy, guard *auth.SessionAffinityGuard) *auth.Account {
	id := p.retryAccount
	if id == 0 || ctx.Err() != nil {
		return nil
	}
	p.retryAccount = 0
	account := h.store.TakePreferredAccountWithDispatch(id, apiKeyID, exclusions.ForSelection(), filter, policy)
	if account != nil {
		p.lease = account.TryAcquireAlternateProxy(ctx, key, p.lastProxyID, p.failedURL, guard)
		if p.lease != nil {
			return account
		}
		h.store.Release(account)
	}
	if ctx.Err() != nil {
		return nil
	}
	h.store.UnbindSessionAffinityWithGuard(key, id, *guard)
	if !p.unbindOnly {
		exclusions.MarkHard(id)
	}
	return nil
}

// Finite stream retries normally only unbind. If the alternative also breaks,
// exclude this account rather than immediately selecting a third exit.
func (p *multiProxyAttempt) retryStream(h *Handler, exclusions *retryAccountExclusions, key string, account *auth.Account, url string, guard auth.SessionAffinityGuard, outcome streamOutcome, readErr error, capacityRetries map[int64]int, limit int, policy database.ContinuousRetryPolicy) {
	if outcome.isTransportBreak() {
		if p.scheduleAlternate(h, account, url, readErr, limit, policy) {
			p.unbindOnly = true
			return
		}
		if guard.IsProxyFailover() {
			exclusions.MarkHard(account.ID())
		}
	}
	h.unbindOrRetainAffinityForCapacityShedWithGuard(exclusions, key, account, url, guard, outcome, capacityRetries, policy)
}

func (o streamOutcome) isTransportBreak() bool {
	return o.logStatusCode == logStatusUpstreamStreamBreak && o.failureKind == "transport" && !o.terminalLocal && len(o.failurePayload) == 0
}

func shouldBindProxyResult(ctx context.Context, guard auth.SessionAffinityGuard, outcome streamOutcome, policy database.ContinuousRetryPolicy) bool {
	if guard.IsProxyFailover() {
		return ctx.Err() == nil && outcome.logStatusCode == http.StatusOK && !outcome.terminalLocal
	}
	return !continuousRetryBuffersAttempts(policy) || continuousRetryBufferedAttemptCommitted(policy, outcome)
}
