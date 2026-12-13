package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

type multiProxyResultRecorder interface {
	RecordResult(status int, failure string)
}

// The handler keeps the attempt's immutable lease even when capacity is returned
// before parsing a buffered body. A later retry gets a different lease.
func multiProxyLease(ctx context.Context) multiProxyResultRecorder {
	lease, _ := ctx.Value(multiProxyLeaseContextKey{}).(multiProxyResultRecorder)
	if lease != nil {
		return lease
	}
	fixed, _ := ctx.Value(singleProxyWorkerContextKey{}).(*auth.MultiProxyLease)
	if fixed == nil {
		return nil
	}
	return fixed
}

// ProxyObservationLease follows the exact attempt, including late transport
// callbacks. Fixed-route holds keep their separate worker context key.
func ProxyObservationLease(ctx context.Context) *auth.MultiProxyLease {
	if fixed, _ := ctx.Value(singleProxyWorkerContextKey{}).(*auth.MultiProxyLease); fixed != nil {
		return fixed
	}
	lease, _ := ctx.Value(multiProxyLeaseContextKey{}).(*auth.MultiProxyLease)
	return lease
}

func markProxyRetry(ctx context.Context, retry bool) {
	if retry {
		ProxyObservationLease(ctx).SetRetry(true)
	}
}

func recordProxyUsage(ctx context.Context, usage *UsageInfo) {
	if usage != nil && (usage.InputTokens > 0 || usage.OutputTokens > 0) {
		ProxyObservationLease(ctx).RecordUsage(usage.InputTokens, usage.OutputTokens, usage.CachedTokens)
	}
}

func proxyOverloaded(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for _, path := range []string{"response.error.code", "response.status_details.error.code", "error.code", "code"} {
		if strings.EqualFold(strings.TrimSpace(gjson.GetBytes(body, path).String()), "server_is_overloaded") {
			return true
		}
	}
	return false
}

func recordProxyHTTPError(ctx context.Context, status int, body []byte) {
	lease := multiProxyLease(ctx)
	if lease == nil || (status >= 200 && status < 300) {
		return
	}
	failure := ""
	if proxyOverloaded(body) {
		ProxyObservationLease(ctx).RecordOverloadStage(false, false)
		failure = "overloaded"
	}
	recordMultiProxyResult(ctx, lease, status, failure)
}

func recordMultiProxyStatus(ctx context.Context, status int) {
	recordMultiProxyResult(ctx, multiProxyLease(ctx), status, "")
}

func recordMultiProxyResult(ctx context.Context, lease multiProxyResultRecorder, status int, failure string) {
	if lease == nil || (status == 0 && failure == "") {
		return
	}
	if ctx.Err() != nil || status == logStatusClientClosed {
		lease.RecordResult(0, "canceled")
		return
	}
	if failure == "" && (status < 200 || status >= 300) && status != http.StatusTooManyRequests && status < 500 {
		failure = "upstream"
	}
	lease.RecordResult(status, failure)
}

// A synthetic WS 200 or SSE headers leave the lease open for the terminal event.
func recordMultiProxyDispatch(ctx context.Context, resp *http.Response, err error, guard *firstTokenTimeoutGuard) {
	lease := multiProxyLease(ctx)
	if lease == nil {
		return
	}
	if resp != nil && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		// The existing error-body reader supplies the structured error code.
		if resp.Body == nil || resp.Body == http.NoBody {
			recordMultiProxyResult(ctx, lease, resp.StatusCode, "")
		}
		return
	}
	if err == nil {
		return
	}
	if guard.TimedOut() {
		recordMultiProxyResult(ctx, lease, 0, "transport")
		return
	}
	status, failure := multiProxyRequestFailure(err)
	recordMultiProxyResult(ctx, lease, status, failure)
}

func multiProxyRequestFailure(err error) (int, string) {
	if errors.Is(err, context.Canceled) || errors.Is(err, errResponsesWSClientGone) {
		return 0, "canceled"
	}
	if errors.Is(err, errSafePreflightLocal) || apiKeyModelRequestError(err) != nil || isContinuousRetryLocalFailure(err) {
		return 0, ""
	}
	var wrapped *Error
	if errors.As(err, &wrapped) {
		if wrapped.Code == ErrorCodeUpstreamTimeout || wrapped.Code == ErrorCodeUpstreamStreamBreak {
			return 0, "transport"
		}
		if wrapped.Code == ErrorCodeUpstreamError && wrapped.HTTPStatus == 0 && wrapped.Cause != nil {
			return multiProxyRequestFailure(wrapped.Cause)
		}
	}
	var upstream continuousRetryHTTPError
	if errors.As(err, &upstream) {
		if status := upstream.UpstreamStatusCode(); status >= 400 && status < 600 {
			return status, ""
		}
	}
	kind := classifyTransportFailure(err)
	if kind == "" || kind == upstreamErrorKindWsBusyAcquire {
		return 0, ""
	}
	// Some WS handshake errors retain only the formatted dial error. Inspect it
	// locally, never pass the message, host or proxy URL to the result sink.
	var op *net.OpError
	message := strings.ToLower(err.Error())
	_, handshake, _ := strings.Cut(message, "websocket handshake failed")
	if _, code, ok := strings.Cut(handshake, "(http "); ok && len(code) >= 3 {
		if status, err := strconv.Atoi(code[:3]); err == nil && status >= 400 && status < 600 {
			return status, ""
		}
	}
	if strings.Contains(message, "waiting for account connection capacity") {
		return 0, ""
	}
	if strings.Contains(message, "context canceled") {
		return 0, "canceled"
	}
	if (errors.As(err, &op) && op.Op == "dial") || strings.Contains(message, "dial tcp") || strings.Contains(message, "tcp 连接失败") {
		if kind == "timeout" || (op != nil && op.Timeout()) {
			return 0, "dial_timeout"
		}
		return 0, "dial_failed"
	}
	return 0, "transport"
}

func recordMultiProxyLiveCreate(ctx context.Context, lease multiProxyResultRecorder, result liveCreateResult) {
	if result.local {
		return
	}
	status, failure := result.status, ""
	if result.created != nil {
		// LiveCreate returns 200 only after reading the SDP and validating the call ID.
		status = http.StatusOK
	} else if proxyOverloaded(result.body) {
		failure = "overloaded"
	} else if result.err != nil && status == 0 {
		status, failure = multiProxyRequestFailure(result.err)
	}
	recordMultiProxyResult(ctx, lease, status, failure)
}

func recordMultiProxyStream(ctx context.Context, outcome streamOutcome) {
	recordProxyStreamOutcome(ctx, outcome, false, false)
}

func recordProxyStreamOutcome(ctx context.Context, outcome streamOutcome, content, committed bool) {
	if outcome.terminalLocal {
		return
	}
	lease := multiProxyLease(ctx)
	if lease == nil {
		return
	}
	// A live downstream WS can cancel just one turn. Normalization retains the
	// canceled status in the failure event even though its default log code is 500.
	if len(outcome.failurePayload) > 0 {
		for _, path := range []string{"response.status", "status"} {
			switch responsesTerminalStatus(gjson.GetBytes(outcome.failurePayload, path)) {
			case "canceled", "cancelled":
				recordMultiProxyResult(ctx, lease, 0, "canceled")
				return
			}
		}
	}
	failure := ""
	if outcome.logStatusCode == logStatusUpstreamStreamBreak {
		failure = "transport"
	} else if proxyOverloaded(outcome.failurePayload) || ProxyObservationLease(ctx).UpstreamOverloaded() {
		ProxyObservationLease(ctx).RecordOverloadStage(content, committed)
		failure = "overloaded"
	} else if outcome.logStatusCode == http.StatusOK && isActualUpstreamStreamFailure(outcome, "") {
		failure = "upstream"
	}
	recordMultiProxyResult(ctx, lease, outcome.logStatusCode, failure)
}
