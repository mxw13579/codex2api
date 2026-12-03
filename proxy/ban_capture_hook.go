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
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

var globalBanCaptureManager atomic.Pointer[bancapture.Manager]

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
	body              []byte
}

type banCaptureWSOutbound struct {
	mu      sync.RWMutex
	url     string
	headers http.Header
	body    []byte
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
	if len(state.body) == 0 {
		state.body = bytes.Clone(body)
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
		wsState.body = bytes.Clone(wsBody)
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
	recordAndCheckBan(mgr, ctx, account, "http", outMethod, outURL, "", "", contentEncoding, nil, nil, outHeaders, outBody, resp, reqErr, duration)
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
	mgr := GetBanCaptureManager()
	if mgr == nil || !mgr.Enabled() || account == nil {
		return
	}
	var outURL string
	var outHeaders http.Header
	var outBody []byte
	if wsState != nil {
		wsState.mu.RLock()
		outURL = wsState.url
		outHeaders = wsState.headers
		outBody = wsState.body
		wsState.mu.RUnlock()
	}
	if outHeaders == nil {
		outHeaders = fallbackHeaders
	}
	if len(outBody) == 0 {
		outBody = fallbackBody
	}
	recordAndCheckBan(mgr, ctx, account, "websocket", http.MethodGet, outURL, sessionID, apiKey, "", fallbackHeaders, fallbackBody, outHeaders, outBody, resp, reqErr, duration)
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
	resp *http.Response,
	reqErr error,
	duration time.Duration,
) {
	var inSide bancapture.PacketSide
	var endpoint, clientIP, keyHint string
	if ctx != nil {
		if ing, ok := ctx.Value(banCaptureIngressKey{}).(*banCaptureIngress); ok && ing != nil {
			ing.mu.RLock()
			inBodyStr, inTotal, inTrunc := bancapture.BoundBody(ing.body, bancapture.MaxCapturedBodyBytes)
			inSide = bancapture.PacketSide{
				Method:        ing.method,
				URL:           ing.rawURL,
				UserAgent:     ing.headers.Get("User-Agent"),
				Headers:       bancapture.SanitizeHeaders(ing.headers),
				Body:          inBodyStr,
				BodyBytes:     inTotal,
				BodyTruncated: inTrunc,
			}
			endpoint = ing.path
			clientIP = ing.clientIP
			keyHint = ing.downstreamKeyHint
			ing.mu.RUnlock()
		}
	}
	if inSide.BodyBytes == 0 && len(fallbackInBody) > 0 {
		inBodyStr, inTotal, inTrunc := bancapture.BoundBody(fallbackInBody, bancapture.MaxCapturedBodyBytes)
		inSide.Body = inBodyStr
		inSide.BodyBytes = inTotal
		inSide.BodyTruncated = inTrunc
	}
	if len(inSide.Headers) == 0 && len(fallbackInHeaders) > 0 {
		inSide.Headers = bancapture.SanitizeHeaders(fallbackInHeaders)
		inSide.UserAgent = fallbackInHeaders.Get("User-Agent")
	}
	if keyHint == "" && apiKey != "" {
		keyHint = bancapture.MaskAPIKeyHint(apiKey)
	}

	outBodyStr, outTotal, outTrunc := bancapture.BoundBody(outBody, bancapture.MaxCapturedBodyBytes)
	outSide := bancapture.PacketSide{
		Method:          outMethod,
		URL:             outURL,
		UserAgent:       "",
		Headers:         bancapture.SanitizeHeaders(outHeaders),
		Body:            outBodyStr,
		BodyBytes:       outTotal,
		BodyTruncated:   outTrunc,
		ContentEncoding: contentEncoding,
	}
	if outHeaders != nil {
		outSide.UserAgent = outHeaders.Get("User-Agent")
	}

	model := strings.TrimSpace(gjson.GetBytes(outBody, "model").String())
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
			resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), resp.Body))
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
	mgr.Record(rec)

	// Strictly freeze ONLY on confirmed account/workspace ban responses.
	// Plain 401 (token_expired, bare 401, etc.) returns banned=false.
	if banCode, banDetail, banned := bancapture.ClassifyAccountBan(pktResp.StatusCode, errPeek); banned {
		triggerBanFreezeForAccount(mgr, account, nil, pktResp.StatusCode, banCode, banDetail, endpoint)
	}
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
