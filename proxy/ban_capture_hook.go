package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/bancapture"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

var globalBanCaptureManager atomic.Pointer[bancapture.Manager]

// banCaptureRecordFunc hands a finished record to the manager. Benchmarks swap
// it to measure request-goroutine work without the background worker.
var banCaptureRecordFunc = (*bancapture.Manager).Record

// SetBanCaptureManager wires the process-wide ban flight recorder into proxy paths.
func SetBanCaptureManager(mgr *bancapture.Manager) {
	globalBanCaptureManager.Store(mgr)
}

// GetBanCaptureManager returns the currently active ban flight recorder, if any.
func GetBanCaptureManager() *bancapture.Manager {
	return globalBanCaptureManager.Load()
}

type banCaptureIngressKey struct{}
type banCaptureWSOutboundKey struct{}

type banCaptureIngress struct {
	mu                sync.RWMutex
	method            string
	path              string
	rawURL            string
	headers           http.Header
	clientIP          string
	downstreamKeyHint string
	// body is a private, read-only copy of at most MaxCapturedBodyBytes of the
	// ingress body, shared by every upstream attempt's record; bodyBytes is the
	// full ingress body length.
	body      []byte
	bodyBytes int
}

type banCaptureWSOutbound struct {
	mu      sync.RWMutex
	url     string
	headers http.Header
	// body references the executor's final response.create frame (not a
	// copy); see RecordCodexWebsocketOutboundCapture. This state hangs on the
	// request ctx, which outlives the attempt (the WS read-stream goroutines
	// hold it until the stream ends), so observeUpstreamWSBanCapture always
	// clears body and headers: it hands them to the record, or drops them when
	// capture was turned off mid-request.
	body []byte
}

func attachBanCaptureIngress(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() {
		return
	}
	authHeader := downstreamAuthorizationHeader(c.Request)
	key := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	state := &banCaptureIngress{
		method:            c.Request.Method,
		path:              c.Request.URL.Path,
		rawURL:            c.Request.URL.RequestURI(),
		headers:           c.Request.Header.Clone(),
		clientIP:          c.ClientIP(),
		downstreamKeyHint: bancapture.MaskAPIKeyHint(key),
	}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), banCaptureIngressKey{}, state))
}

func setBanCaptureInboundBody(c *gin.Context, body []byte) {
	if c == nil || c.Request == nil || len(body) == 0 {
		return
	}
	state, ok := c.Request.Context().Value(banCaptureIngressKey{}).(*banCaptureIngress)
	if !ok || state == nil {
		return
	}
	state.mu.Lock()
	if state.bodyBytes == 0 {
		// The ingress body also lives in the gin context (raw_body) where dozens
		// of readers share it, and the record is consumed asynchronously, possibly
		// after the request ends. Not every holder can be proven never to rewrite
		// it in place, so keep one bounded private copy here, once per request;
		// every upstream attempt's record then shares this read-only copy.
		state.body = bancapture.CopyBody(body)
		state.bodyBytes = len(body)
	}
	state.mu.Unlock()
}

func withBanCaptureWSState(ctx context.Context) (context.Context, *banCaptureWSOutbound) {
	if ctx == nil {
		ctx = context.Background()
	}
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() {
		return ctx, nil
	}
	wsState := &banCaptureWSOutbound{}
	return context.WithValue(ctx, banCaptureWSOutboundKey{}, wsState), wsState
}

// RecordCodexWebsocketOutboundCapture is invoked by proxy/wsrelay once the
// final outbound WS handshake headers and response.create body are prepared.
//
// wsBody is retained without copying until the background worker has turned
// it into the record, so callers must not modify it afterwards. The only
// caller, wsrelay's ExecuteRequestViaWebsocket, satisfies this: its wsBody
// comes from prepareWebsocketBody, which never returns the caller's request
// body (its rewrites go through sjson/jsonbody, which return newly allocated
// slices or the input unchanged, and when none of them changed anything it
// returns a private bytes.Clone); every later rewrite goes through
// sjson/jsonbody on that private slice; after this call it is only read (gjson
// lookups and gorilla's client WriteMessage, which copies into its own masked
// write buffer), and the executor keeps no reference to it once it returns.
// Here it is kept in the WS state on ctx until observeUpstreamWSBanCapture
// clears that state, handing it to the record (or dropping it when capture
// was turned off meanwhile); from then on the queued record holds it until
// the background worker has written it.
func RecordCodexWebsocketOutboundCapture(ctx context.Context, wsURL string, headers http.Header, wsBody []byte) {
	if ctx == nil {
		return
	}
	wsState, ok := ctx.Value(banCaptureWSOutboundKey{}).(*banCaptureWSOutbound)
	if !ok || wsState == nil {
		return
	}
	wsState.mu.Lock()
	wsState.url = wsURL
	if headers != nil {
		wsState.headers = headers.Clone()
	}
	if len(wsBody) > 0 {
		wsState.body = wsBody
	}
	wsState.mu.Unlock()
}

// ObserveCodexWebsocketErrorFrame inspects mid-stream WebSocket error or
// response.failed frames so confirmed bans delivered over an open WS stream
// also freeze the account's rolling capture window.
func ObserveCodexWebsocketErrorFrame(ctx context.Context, account *auth.Account, frame []byte) {
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || account == nil || len(frame) == 0 {
		return
	}
	banCode, banDetail, banned := bancapture.ClassifyAccountBan(0, frame)
	if !banned {
		return
	}
	endpoint := "/v1/responses"
	if ctx != nil {
		if ing, ok := ctx.Value(banCaptureIngressKey{}).(*banCaptureIngress); ok && ing != nil && ing.path != "" {
			endpoint = ing.path
		}
	}
	triggerBanFreezeForAccount(mgr, account, nil, 0, banCode, banDetail, endpoint)
}

func observeUpstreamHTTPBanCapture(
	ctx context.Context,
	account *auth.Account,
	req *http.Request,
	diagnosticBody [][]byte,
	resp *http.Response,
	reqErr error,
	duration time.Duration,
) {
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || account == nil {
		return
	}
	var outBody []byte
	if len(diagnosticBody) > 0 {
		outBody = diagnosticBody[0]
	}
	var outHeaders http.Header
	var outMethod, outURL, contentEncoding string
	if req != nil {
		outHeaders = req.Header
		outMethod = req.Method
		if req.URL != nil {
			outURL = req.URL.String()
		}
		contentEncoding = req.Header.Get("Content-Encoding")
	}
	// The HTTP request body is the executor's requestBody, which may alias the
	// caller's or the ingress body when no rewrite applied (jsonbody returns its
	// input unchanged); its holders cannot all be proven never to rewrite it
	// before the asynchronous worker runs, so it is copied once (bounded).
	recordAndCheckBan(mgr, ctx, account, "http", outMethod, outURL, "", "", contentEncoding, nil, nil, outHeaders, outBody, false, resp, reqErr, duration)
}

func observeUpstreamWSBanCapture(
	ctx context.Context,
	account *auth.Account,
	wsState *banCaptureWSOutbound,
	sessionID string,
	apiKey string,
	fallbackHeaders http.Header,
	fallbackBody []byte,
	resp *http.Response,
	reqErr error,
	duration time.Duration,
) {
	var outURL string
	var outHeaders http.Header
	var outBody []byte
	if wsState != nil {
		// Take the captured headers and frame out of the state: it hangs on the
		// request ctx, which outlives this attempt, and from here on the record
		// below holds the frame. This runs before the capture checks so the
		// state is also cleared when capture was turned off mid-request (the
		// taken values are then dropped).
		wsState.mu.Lock()
		outURL = wsState.url
		outHeaders = wsState.headers
		outBody = wsState.body
		wsState.body, wsState.headers = nil, nil
		wsState.mu.Unlock()
	}
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || account == nil {
		return
	}
	if outHeaders == nil {
		outHeaders = fallbackHeaders
	}
	// The captured frame body is retained by reference (see
	// RecordCodexWebsocketOutboundCapture). The fallback is the executor's
	// rawBody, shared with its caller, so it is copied.
	outBodyStable := len(outBody) > 0
	if !outBodyStable {
		outBody = fallbackBody
	}
	recordAndCheckBan(mgr, ctx, account, "websocket", http.MethodGet, outURL, sessionID, apiKey, "", fallbackHeaders, fallbackBody, outHeaders, outBody, outBodyStable, resp, reqErr, duration)
}

// sameBanCaptureBytes reports whether a and b are the same slice.
func sameBanCaptureBytes(a, b []byte) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

func recordAndCheckBan(
	mgr *bancapture.Manager,
	ctx context.Context,
	account *auth.Account,
	transport string,
	outMethod string,
	outURL string,
	sessionID string,
	apiKey string,
	contentEncoding string,
	fallbackInHeaders http.Header,
	fallbackInBody []byte,
	outHeaders http.Header,
	outBody []byte,
	outBodyStable bool,
	resp *http.Response,
	reqErr error,
	duration time.Duration,
) {
	var inSide bancapture.PacketSide
	var endpoint, clientIP, keyHint string
	if ctx != nil {
		if ing, ok := ctx.Value(banCaptureIngressKey{}).(*banCaptureIngress); ok && ing != nil {
			ing.mu.RLock()
			inSide = bancapture.PacketSide{
				Method:    ing.method,
				URL:       ing.rawURL,
				UserAgent: ing.headers.Get("User-Agent"),
				Headers:   bancapture.SanitizeHeaders(ing.headers),
				// ing.body is a private read-only copy; share it, no new copy.
				RawBody:   ing.body,
				BodyBytes: ing.bodyBytes,
			}
			endpoint = ing.path
			clientIP = ing.clientIP
			keyHint = ing.downstreamKeyHint
			ing.mu.RUnlock()
		}
	}
	inFromFallback := false
	if inSide.BodyBytes == 0 && len(fallbackInBody) > 0 {
		// Caller-owned bytes: copy once (bounded); the worker converts them.
		inSide.RawBody = bancapture.CopyBody(fallbackInBody)
		inSide.BodyBytes = len(fallbackInBody)
		inFromFallback = true
	}
	if len(inSide.Headers) == 0 && len(fallbackInHeaders) > 0 {
		inSide.Headers = bancapture.SanitizeHeaders(fallbackInHeaders)
		inSide.UserAgent = fallbackInHeaders.Get("User-Agent")
	}
	if keyHint == "" && apiKey != "" {
		keyHint = bancapture.MaskAPIKeyHint(apiKey)
	}

	var outRaw []byte
	switch {
	case outBodyStable:
		// Handed over by reference up to MaxRetainedBodyBytes (64 MB).
		outRaw = bancapture.RetainBody(outBody)
	case inFromFallback && sameBanCaptureBytes(outBody, fallbackInBody):
		// Both sides fell back to the same caller slice: share its one copy.
		outRaw = inSide.RawBody
	default:
		outRaw = bancapture.CopyBody(outBody)
	}
	outSide := bancapture.PacketSide{
		Method:          outMethod,
		URL:             outURL,
		UserAgent:       "",
		Headers:         bancapture.SanitizeHeaders(outHeaders),
		RawBody:         outRaw,
		BodyBytes:       len(outBody),
		ContentEncoding: contentEncoding,
	}
	if outHeaders != nil {
		outSide.UserAgent = outHeaders.Get("User-Agent")
	}

	var fields *jsonbody.Fields
	if outBodyStable {
		// Only the WebSocket path: the frame is still the attempt's current body
		// and the attempt releases its snapshots right after this record.
		fields = RequestBodyFields(ctx)
	}
	model := strings.TrimSpace(fields.String(outBody, "model"))
	if model == "" && len(fallbackInBody) > 0 {
		model = strings.TrimSpace(gjson.GetBytes(fallbackInBody, "model").String())
	}
	if sessionID == "" && outHeaders != nil {
		sessionID = strings.TrimSpace(outHeaders.Get("Session_id"))
		if sessionID == "" {
			sessionID = strings.TrimSpace(outHeaders.Get("Conversation_id"))
		}
	}

	var pktResp bancapture.PacketResponse
	var errPeek []byte
	if resp != nil {
		pktResp.StatusCode = resp.StatusCode
		pktResp.Headers = bancapture.SanitizeHeaders(resp.Header)
		if resp.StatusCode >= 400 && resp.Body != nil {
			peek, _ := io.ReadAll(io.LimitReader(resp.Body, bancapture.MaxCapturedErrorBodyBytes))
			resp.Body = newBanCapturePeekedBody(peek, resp.Body)
			errPeek = peek
			errStr, _, _ := bancapture.BoundBody(peek, bancapture.MaxCapturedErrorBodyBytes)
			pktResp.ErrorBody = errStr
			if code := strings.TrimSpace(gjson.GetBytes(peek, "error.code").String()); code != "" {
				pktResp.ErrorCode = code
			} else if code := strings.TrimSpace(gjson.GetBytes(peek, "detail.code").String()); code != "" {
				pktResp.ErrorCode = code
			}
		}
	} else if reqErr != nil {
		pktResp.ErrorBody = reqErr.Error()
		errPeek = []byte(reqErr.Error())
	}

	account.Mu().RLock()
	accID := account.DBID
	accEmail := account.Email
	planType := account.PlanType
	account.Mu().RUnlock()
	workspaceID := strings.TrimSpace(account.EffectiveAccountID())

	rec := bancapture.PacketRecord{
		CapturedAt:        time.Now().UTC(),
		DurationMS:        duration.Milliseconds(),
		AccountID:         accID,
		AccountEmail:      accEmail,
		PlanType:          planType,
		WorkspaceID:       workspaceID,
		Endpoint:          endpoint,
		Model:             model,
		Transport:         transport,
		SessionID:         sessionID,
		DownstreamKeyHint: keyHint,
		ClientIP:          clientIP,
		Inbound:           inSide,
		Outbound:          outSide,
		Response:          pktResp,
	}
	banCaptureRecordFunc(mgr, rec)

	// Strictly freeze ONLY on confirmed account/workspace ban responses.
	// Plain 401 (token_expired, bare 401, etc.) returns banned=false.
	if banCode, banDetail, banned := bancapture.ClassifyAccountBan(pktResp.StatusCode, errPeek); banned {
		triggerBanFreezeForAccount(mgr, account, nil, pktResp.StatusCode, banCode, banDetail, endpoint)
	}
}

// banCapturePeekedBody replays the error bytes peeked for the capture ahead of
// the rest of the original body and forwards Close to the original body, so a
// caller's Close still releases the connection (HTTP) or the io.Pipe writer
// goroutine (WebSocket) even when the error body was not read to the end.
type banCapturePeekedBody struct {
	io.Reader
	orig io.ReadCloser
}

func newBanCapturePeekedBody(peek []byte, orig io.ReadCloser) *banCapturePeekedBody {
	return &banCapturePeekedBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), orig: orig}
}

func (b *banCapturePeekedBody) Close() error {
	return b.orig.Close()
}

// NotifyBanCaptureFromUpstreamError is a belt-and-suspenders hook called from
// proxy error classification paths; deduplicated by Manager per (account, code).
func NotifyBanCaptureFromUpstreamError(account *auth.Account, statusCode int, body []byte, endpoint string) {
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || account == nil || len(body) == 0 {
		return
	}
	if banCode, banDetail, banned := bancapture.ClassifyAccountBan(statusCode, body); banned {
		triggerBanFreezeForAccount(mgr, account, nil, statusCode, banCode, banDetail, endpoint)
	}
}

// NotifyBanCaptureFromWorkspaceDeactivation hooks auth.SetDeactivatedWorkspaceObserver
// so even out-of-band WHAM/probe workspace bans freeze the last 10m traffic of
// both the triggering seat and any same-workspace sibling seats.
func NotifyBanCaptureFromWorkspaceDeactivation(trigger *auth.Account, linked []*auth.Account, errorMsg string) {
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || trigger == nil {
		return
	}
	linkedIDs := make([]int64, 0, len(linked))
	for _, acc := range linked {
		if acc != nil && acc.DBID > 0 {
			linkedIDs = append(linkedIDs, acc.DBID)
		}
	}
	triggerBanFreezeForAccount(mgr, trigger, linkedIDs, http.StatusPaymentRequired, "deactivated_workspace", errorMsg, "")
}

func triggerBanFreezeForAccount(mgr *bancapture.Manager, account *auth.Account, linkedIDs []int64, statusCode int, banCode, banDetail, endpoint string) {
	if mgr == nil || account == nil || account.DBID <= 0 {
		return
	}
	account.Mu().RLock()
	accID := account.DBID
	accEmail := account.Email
	planType := account.PlanType
	account.Mu().RUnlock()
	mgr.TriggerBanFreeze(bancapture.BanEvent{
		TriggerAccountID: accID,
		AccountEmail:     accEmail,
		PlanType:         planType,
		WorkspaceID:      strings.TrimSpace(account.EffectiveAccountID()),
		LinkedAccountIDs: linkedIDs,
		BanCode:          banCode,
		BanMessage:       banDetail,
		StatusCode:       statusCode,
		Endpoint:         endpoint,
		OccurredAt:       time.Now().UTC(),
	})
}
