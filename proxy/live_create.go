package proxy

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const liveMaxCreateAttempts = 4

type liveCreateState struct {
	handler    *Handler
	client     *gin.Context
	request    *liveCallRequest
	releaseKey func()
	keyHeld    bool
	apiKey     string
	filter     func(*auth.Account) bool
	excluded   map[int64]bool
	last       liveCreateResult
}

// LiveCreate 选中账号后通过共享服务生成证明，并冻结成功建连的出站结果。
func (h *Handler) LiveCreate(c *gin.Context) {
	if !liveRequireAllowLive(c) {
		return
	}
	request, err := parseLiveCallRequest(c)
	if err != nil {
		api.SendError(c, api.NewAPIError(api.ErrCodeInvalidRequest, err.Error(), api.ErrorTypeInvalidRequest))
		return
	}
	if h.enforceAPIKeyLimitsAndReply(c, "") {
		return
	}
	releaseKey, ok := h.acquireAPIKeyConcurrency(c)
	if !ok {
		return
	}
	state := &liveCreateState{
		handler: h, client: c, request: request, releaseKey: releaseKey,
		apiKey:   strings.TrimSpace(strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")),
		filter:   applyAffinityGroupRouting(c, resolveRequestSessionIdentity(c.Request.Header, request.Session), liveAccountFilter),
		excluded: make(map[int64]bool),
	}
	defer state.releaseUnheldKey()
	state.run()
}

func (s *liveCreateState) releaseUnheldKey() {
	if !s.keyHeld && s.releaseKey != nil {
		s.releaseKey()
	}
}

func (s *liveCreateState) run() {
	ctx := s.client.Request.Context()
	for attempt := 0; attempt < liveMaxCreateAttempts; attempt++ {
		account := s.handler.store.NextExcludingWithFilter(requestAPIKeyID(s.client), s.excluded, s.filter)
		if account == nil {
			s.reply(s.last)
			return
		}
		s.excluded[account.ID()] = true
		var proxyAttempt multiProxyAttempt
		var proxyURL string
		releaseFixed := account.HoldFixedLiveCall()
		if releaseFixed == nil {
			proxyAttempt.lease = account.AcquireMultiProxy(ctx, "", "", 0, false, nil)
			if proxyAttempt.lease == nil {
				s.handler.store.Release(account)
				continue
			}
			proxyURL = proxyAttempt.lease.URL
		} else {
			proxyURL = s.handler.store.ResolveProxyForAccount(account)
			var fixed bool
			proxyAttempt.single, fixed = account.AcquireFixedProxy(proxyURL, nil)
			if !fixed {
				releaseFixed()
				s.handler.store.Release(account)
				continue
			}
		}
		releaseRoute := func() {
			proxyAttempt.release()
			if releaseFixed != nil {
				releaseFixed()
			}
		}
		attemptCtx := proxyAttempt.withLease(ctx)
		markProxyRetry(attemptCtx, attempt > 0)
		result := s.handler.createUpstreamLiveCall(attemptCtx, liveCreateInput{
			Account: account, ProxyURL: proxyURL, Request: s.request, Downstream: s.client.Request.Header, APIKey: s.apiKey,
		})
		recordMultiProxyLiveCreate(attemptCtx, ProxyObservationLease(attemptCtx), result)
		if result.created != nil {
			// 固定出口租约只用于占用和观测，持久化仍只绑定多代理线路。
			s.save(account, result.created, proxyAttempt.lease, releaseRoute)
			return
		}
		releaseRoute()
		s.handler.store.Release(account)
		if s.handleFailure(result) {
			return
		}
	}
	s.reply(s.last)
}

func (s *liveCreateState) handleFailure(result liveCreateResult) bool {
	if s.client.Request.Context().Err() != nil {
		return true
	}
	if result.local {
		status := StatusCodeFromError(result.err)
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		api.SendErrorWithStatus(s.client, api.NewAPIError(api.ErrCodeServiceUnavailable, result.err.Error(), api.ErrorTypeServer), status)
		return true
	}
	if result.status >= http.StatusBadRequest && result.status < http.StatusInternalServerError && result.status != http.StatusTooManyRequests {
		s.reply(result)
		return true
	}
	if result.status != 0 {
		s.last = result
	}
	return false
}

func (s *liveCreateState) reply(result liveCreateResult) {
	if result.status == 0 {
		api.SendError(s.client, api.ErrServiceUnavailable)
		return
	}
	contentType := result.contentType
	if contentType == "" {
		contentType = "application/json"
	}
	s.client.Data(result.status, contentType, result.body)
}

func (s *liveCreateState) save(account *auth.Account, created *liveCallCreated, lease *auth.MultiProxyLease, releaseRoute func()) {
	record := s.record(account, created)
	if lease != nil {
		record.MultiProxy = true
		record.UpstreamProxyID = lease.ProxyID
	}
	// 保存失败由 releaseUnheldKey 释放，成功后由会话 finalize 释放。
	releaseKey := s.releaseKey
	s.releaseKey = func() {
		releaseRoute()
		if releaseKey != nil {
			releaseKey()
		}
	}
	if err := s.handler.liveCalls().save(s.client.Request.Context(), record, account, s.releaseKey); err != nil {
		s.handler.store.Release(account)
		log.Printf("live: save call mapping: %v", err)
		api.SendErrorWithStatus(s.client, api.NewAPIError(api.ErrCodeServiceUnavailable, "Live call mapping unavailable", api.ErrorTypeServer), http.StatusServiceUnavailable)
		return
	}
	s.keyHeld = true
	s.client.Header("Location", liveSidebandLocation(s.client.FullPath(), created.callID))
	s.client.Data(http.StatusOK, "application/sdp", created.sdp)
}

func (s *liveCreateState) record(account *auth.Account, created *liveCallCreated) *liveCallRecord {
	now := time.Now()
	trace := snapshotUpstreamTrace(s.client.Request.Context(), false)
	return &liveCallRecord{
		RequestID: trace.RequestID, UpstreamRequestID: trace.UpstreamRequestID,
		UpstreamProxyID: trace.Proxy.ID, UpstreamProxyName: trace.Proxy.Name,
		CallID: created.callID, CallHash: hashLiveCallID(created.callID),
		AccountID: account.ID(), APIKeyID: requestAPIKeyID(s.client), LeaseID: uuid.NewString(),
		Model: liveSessionModel(s.request.Session), CreatedAt: now, ExpiresAt: now.Add(liveMaxSessionDuration),
		Controller: liveControllerPending, AttestationCiphertext: created.attestationCiphertext,
		OutboundIdentity: created.identity, UserAgent: s.client.GetHeader("User-Agent"),
		ClientIP: s.client.ClientIP(), InboundEndpoint: liveInboundEndpoint(s.client),
	}
}
