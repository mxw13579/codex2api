package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/codex2api/auth"
)

// Count every invocation so an early 200 cannot be hidden by lease deduplication.
type multiProxyResultProbe struct {
	calls   int
	status  int
	failure string
}

func (p *multiProxyResultProbe) RecordResult(status int, failure string) {
	p.calls++
	p.status, p.failure = status, failure
}

func (p *multiProxyResultProbe) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, multiProxyLeaseContextKey{}, p)
}

func (p *multiProxyResultProbe) check(t *testing.T, status int, failure string) {
	t.Helper()
	calls := 1
	if status == 0 && failure == "" {
		calls = 0
	}
	if p.calls != calls || p.status != status || p.failure != failure {
		t.Fatalf("got %d calls, status %d, failure %q", p.calls, p.status, p.failure)
	}
}

func TestMultiProxyResultHandlers(t *testing.T) {
	for _, route := range fallbackCleanupRoutes() {
		for _, status := range []int{200, 503} {
			if route.nativeWS && status == 200 {
				continue // A successful native turn needs a downstream socket.
			}
			t.Run(fmt.Sprintf("%s/%d", route.name, status), func(t *testing.T) {
				h, account := newFallbackCleanupHandler(t)
				mockFallbackCleanupHTTP(t, account, func(*http.Request) (*http.Response, error) {
					t.Error("unexpected HTTP attempt")
					return nil, ErrBadRequest("unexpected HTTP attempt")
				})
				WebsocketExecuteFunc = func(context.Context, *auth.Account, []byte, string, string, string, *DeviceProfileConfig, http.Header, string) (*http.Response, error) {
					resp := fallbackCleanupSuccessResponse()
					if status != http.StatusOK {
						resp.Body = io.NopCloser(strings.NewReader(`data: {"type":"response.failed","response":{"status_code":503}}` + "\n\n"))
					}
					return resp, nil
				}
				var result multiProxyResultProbe
				c, _ := route.request(result.context(t.Context()))
				_ = route.invoke(h, c, nil)
				result.check(t, status, "")
			})
		}
	}
}

func TestMultiProxyResultAlphaSearch(t *testing.T) {
	previousURL := codexAlphaSearchURLForTest
	codexAlphaSearchURLForTest = "test://synthetic/alpha/search"
	t.Cleanup(func() { codexAlphaSearchURLForTest = previousURL })
	account := &auth.Account{DBID: 940002, AccessToken: "synthetic", PlanType: "pro"}
	const proxyURL = "http://127.0.0.1:1"
	key := maintenanceClientKey(account, proxyURL, codexTransportModeFromEnv(), maintenancePurposeCodex)
	var result multiProxyResultProbe
	transport := fallbackCleanupRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
	})
	entry := &poolEntry{client: &http.Client{Transport: transport}}
	entry.touch()
	prev, existed := clientPool.Swap(key, entry)
	t.Cleanup(func() {
		if existed {
			clientPool.Store(key, prev)
		} else {
			clientPool.Delete(key)
		}
	})
	_, err := ForwardCodexAlphaSearch(result.context(t.Context()), account, proxyURL, []byte(`{}`), nil, nil, "")
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected synthetic read failure")
	}
	result.check(t, 0, "transport")
}

func TestMultiProxyResultTerminalAndRetry(t *testing.T) {
	headers := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	var first, retry multiProxyResultProbe
	ctx := first.context(t.Context())
	recordMultiProxyDispatch(ctx, headers, nil, nil)
	first.check(t, 0, "")
	failed := []byte(`{"type":"response.failed","response":{"error":{"code":"rate_limit_exceeded"}}}`)
	recordMultiProxyStream(ctx, classifyResponseFailedOutcome(failed))
	first.check(t, 429, "")

	ctx = retry.context(t.Context())
	recordMultiProxyDispatch(ctx, headers, nil, nil)
	retry.check(t, 0, "")
	recordMultiProxyStream(ctx, classifyStreamOutcome(nil, nil, nil, true))
	retry.check(t, 200, "")
	first.check(t, 429, "")
}

func TestMultiProxyResultDispatch(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	for _, tc := range []struct {
		name    string
		resp    *http.Response
		err     error
		status  int
		failure string
	}{
		{"http rate limit", &http.Response{StatusCode: 429}, nil, 429, ""},
		{"http server", &http.Response{StatusCode: 503}, nil, 503, ""},
		{"http rejection", &http.Response{StatusCode: 403}, nil, 403, "upstream"},
		{"http wrapped dial", nil, ErrUpstream(0, "synthetic", fmt.Errorf("proxy: %w", dial)), 0, "dial_timeout"},
		{"ws formatted timeout", nil, errors.New("websocket handshake failed: dial tcp synthetic: i/o timeout"), 0, "dial_timeout"},
		{"ws formatted refusal", nil, errors.New("websocket handshake failed: dial tcp synthetic: connection refused"), 0, "dial_failed"},
		{"ws status", nil, fmt.Errorf("wrapped: %w", ErrUpstream(429, "synthetic", nil)), 429, ""},
		{"ws formatted status", nil, errors.New("websocket handshake failed: bad handshake (HTTP 503 Unavailable)"), 503, ""},
		{"read timeout", nil, errors.New("read tcp synthetic: i/o timeout"), 0, "transport"},
		{"first token timeout", nil, firstTokenTimeoutError(0), 0, "transport"},
		{"reset", nil, io.ErrUnexpectedEOF, 0, "transport"},
		{"canceled", nil, fmt.Errorf("synthetic: %w", context.Canceled), 0, "canceled"},
		{"ws cancellation", nil, errors.New("websocket handshake failed: context canceled"), 0, "canceled"},
		{"preflight local", nil, errSafePreflightLocal, 0, ""},
		{"quota", nil, &apiKeyModelRequestQuotaError{}, 0, ""},
		{"ws capacity", nil, &UpstreamWSConnectionCapacityError{}, 0, ""},
		{"ws capacity timeout", nil, errors.New("timed out waiting for account connection capacity"), 0, ""},
		{"ws session timeout", nil, errors.New("timed out waiting for busy session"), 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result multiProxyResultProbe
			recordMultiProxyDispatch(result.context(t.Context()), tc.resp, tc.err, nil)
			result.check(t, tc.status, tc.failure)
		})
	}
}

func TestMultiProxyResultCancellationAndStreamBreak(t *testing.T) {
	var canceled, turn, write, broken, local, timeout, failed multiProxyResultProbe
	recordMultiProxyStream(failed.context(t.Context()), streamOutcome{logStatusCode: 200, failureKind: "synthetic"})
	failed.check(t, 200, "upstream")
	payload := NormalizeResponsesTerminalEvent([]byte(`{"type":"response.done","response":{"status":"cancelled"}}`))
	recordMultiProxyStream(turn.context(t.Context()), classifyResponseFailedOutcome(payload))
	turn.check(t, 0, "canceled")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	recordMultiProxyDispatch(canceled.context(ctx), nil, errors.New("dial tcp synthetic: i/o timeout"), nil)
	canceled.check(t, 0, "canceled")
	recordMultiProxyStream(write.context(t.Context()), classifyStreamOutcome(nil, nil, io.ErrClosedPipe, false))
	write.check(t, 0, "canceled")
	recordMultiProxyStream(broken.context(t.Context()), classifyStreamOutcome(nil, nil, nil, false))
	broken.check(t, logStatusUpstreamStreamBreak, "transport")
	recordMultiProxyStream(local.context(t.Context()), streamOutcome{terminalLocal: true, logStatusCode: 500})
	local.check(t, 0, "")
	guard := &firstTokenTimeoutGuard{}
	guard.fired.Store(true)
	recordMultiProxyDispatch(timeout.context(t.Context()), nil, context.Canceled, guard)
	timeout.check(t, 0, "transport")
}

func TestMultiProxyResultCompactAndImages(t *testing.T) {
	var compact, image, write multiProxyResultProbe
	frame := `{"type":"response.failed","response":{"error":{"status_code":429}}}`
	_, failed, err := collectCompactResponsesSSE(strings.NewReader("data: " + frame + "\n\n"))
	if err != nil || len(failed) == 0 {
		t.Fatal("compact did not surface the failure event")
	}
	recordMultiProxyStream(compact.context(t.Context()), classifyResponseFailedOutcome(failed))
	compact.check(t, 429, "")
	imageErr := newImageResponseFailedError([]byte(frame))
	recordMultiProxyImageFailure(image.context(t.Context()), imageErrorStatusCode(imageErr), imageErr)
	image.check(t, 429, "")
	recordMultiProxyImageFailure(write.context(t.Context()), 502, &imageStreamWriteError{cause: io.ErrClosedPipe})
	write.check(t, 0, "")
}

func TestMultiProxyResultLiveCreate(t *testing.T) {
	var ok, local, dial, invalid multiProxyResultProbe
	recordMultiProxyLiveCreate(t.Context(), &ok, liveCreateResult{created: &liveCallCreated{}, status: 200})
	ok.check(t, 200, "")
	recordMultiProxyLiveCreate(t.Context(), &local, liveCreateResult{local: true, err: errors.New("local")})
	local.check(t, 0, "")
	recordMultiProxyLiveCreate(t.Context(), &dial, liveCreateResult{err: errors.New("dial tcp synthetic: i/o timeout")})
	dial.check(t, 0, "dial_timeout")
	resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("synthetic"))}
	recordMultiProxyLiveCreate(t.Context(), &invalid, decodeLiveCreateResponse(resp, &liveCallCreated{}))
	invalid.check(t, 502, "")
}
