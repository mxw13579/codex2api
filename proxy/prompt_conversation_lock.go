package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/codex2api/api"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	promptConversationLockedReasonCode = "conversation_cyber_locked"
	promptFingerprintReplayReasonCode  = "fingerprint_replay_cooldown"
	promptConversationLockedMessage    = "当前对话因上游 CYB 已被锁定。本次锁定拦截不会重复累计处罚；可等待自动到期，或由管理员在「Prompt 检查 → 风险画像 → 会话详情」手动解锁。解除后再次触发 CYB 可能会停用账号。"
	promptUserCyberCooldownReasonCode  = "user_cyber_cooldown"
	promptUserCyberCooldownMessage     = "该用户因上游 CYB 现处于安全冷却期。冷却期间的新请求不会继续转发，也不会重复累计处罚；可等待自动到期，或由管理员在「Prompt 检查 → 风险画像 → 用户详情」手动解除冷却。"
	// promptUnsignedConversationLockedMessageFormat is what a client without a
	// verified NewAPI identity sees for a conversation locked after upstream
	// CYBs: remaining time, then the error code. No console path or internal
	// terms; the signed NewAPI response keeps its own text.
	promptUnsignedConversationLockedMessageFormat = "当前对话因多次触发上游安全策略已暂停，约 %s 后恢复；请稍后重试或新建对话。错误码：%s。"
)

type promptCyberRestriction struct {
	ReasonCode        string
	Message           string
	Scope             string
	LockedAt          time.Time
	ExpiresAt         time.Time
	RetryAfterSeconds int64
	IncidentID        string
	DecisionID        string
	RequestID         string
	AuditReference    string
	TriggerReasonCode string
}

type promptConversationLockIdentity struct {
	Kind               string
	LockKey            string
	Platform           string
	NewAPIUserID       string
	SessionFingerprint string
	SessionHash        string
}

func verifiedPromptUserCooldownIdentity(c *gin.Context, policyContext verifiedNewAPIPolicyContext) (promptConversationLockIdentity, bool) {
	if c == nil || !policyContext.MetaVerified {
		return promptConversationLockIdentity{}, false
	}
	platform := normalizedNewAPIPlatform(policyContext.Platform)
	userID := strings.TrimSpace(policyContext.Identity.UserID)
	if platform == "" || userID == "" {
		return promptConversationLockIdentity{}, false
	}
	return promptConversationLockIdentity{
		Kind:    database.PromptConversationLockIdentityNewAPI,
		LockKey: promptUserCooldownLockKey(platform, userID), Platform: platform, NewAPIUserID: userID,
	}, true
}

// promptUserCooldownLockKey derives the verified user-cooldown key. The memory
// and shared-cache user index recompute it from stored rows, whose platform is
// already lower-cased and whose user ID is already trimmed.
func promptUserCooldownLockKey(platform, userID string) string {
	digest := sha256.Sum256([]byte("prompt-user-cooldown-v1\x00" + platform + "\x00" + userID))
	return hex.EncodeToString(digest[:])
}

// promptConversationLockFallbackPlatform 标记降级身份来源,避免与真实 NewAPI
// 平台代码混淆。
const promptConversationLockFallbackPlatform = "codex-local"

// promptFingerprintReplayPlatform marks fingerprint replay cooldown rows; they
// bind a prompt fingerprint to a scope and never describe a person.
const promptFingerprintReplayPlatform = "codex-fingerprint"

// promptSessionFingerprint32 产出 32 位十六进制会话指纹,与 NewAPI 透传指纹的
// 长度约定一致,因此降级身份可以复用同一套存储与校验不变量。
func promptSessionFingerprint32(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("prompt-conversation-session-v1\x00" + strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:16])
}

// promptConversationSessionMinLength is the shortest client session value that
// counts as a conversation identity (after trimming). Shorter values such as
// "default" or "1" are shared by unrelated users and would merge them into one
// conversation; they are skipped and the next source is tried.
const promptConversationSessionMinLength = 16

// promptConversationSessionHeaders are the request headers that carry a
// client's own conversation identifier, in priority order. Idempotency-Key is
// deliberately absent (SDKs generate one per request), and so are installation
// identifiers (they name a machine, not a conversation).
var promptConversationSessionHeaders = [...]string{
	"X-Session-ID", "OpenAI-Session-ID", "Session-ID",
	"Session_id", "Conversation-Id", "Conversation_id", "X-Session-Affinity", "Thread-Id", "X-Claude-Code-Session-Id",
}

// promptConversationSessionValue returns value trimmed when it is long enough
// to identify one conversation, otherwise "".
func promptConversationSessionValue(value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) < promptConversationSessionMinLength {
		return ""
	}
	return value
}

// promptConversationSessionSignal returns the conversation identifier the
// client itself sent, or "" when it sent none. Sources, first match wins:
//
//  1. headers X-Session-ID, OpenAI-Session-ID, Session-ID;
//  2. headers Session_id, Conversation-Id, Conversation_id, X-Session-Affinity,
//     Thread-Id, X-Claude-Code-Session-Id;
//  3. body prompt_cache_key;
//  4. /v1/messages body metadata.user_id session_id;
//  5. body client_metadata.x-codex-window-id, then header X-Codex-Window-Id.
//
// The body sources read only the client body an entry captured through
// capturePromptConversationSessionBody; entries that capture none (images,
// alpha search, grok media) use headers only. Nothing the relay derives or
// writes (the API-key derived prompt_cache_key, content seeds, random or
// per-account session IDs) is ever read. The result is resolved once per
// request (or WebSocket frame) and reused by the lock check, the upstream-CYB
// counting/lock and the audit session_hash.
func promptConversationSessionSignal(c *gin.Context) string {
	if c == nil {
		return ""
	}
	state := promptRequestSecurityState(c)
	if state != nil && state.sessionSignalReady {
		return state.sessionSignal
	}
	var headers http.Header
	if c.Request != nil {
		headers = c.Request.Header
	}
	value := ""
	for _, name := range promptConversationSessionHeaders {
		if value = promptConversationSessionValue(headers.Get(name)); value != "" {
			break
		}
	}
	final := value != ""
	if !final && state != nil && state.sessionBodyCaptured {
		value = promptConversationBodySessionSignal(requestBodyFieldsFromGin(c), state.sessionBody, state.sessionBodyMessages)
		final = true
	}
	if value == "" {
		value = promptConversationSessionValue(headers.Get("X-Codex-Window-Id"))
	}
	// A header-only answer is cached only when a higher-priority header decided
	// it; otherwise an entry may still capture its body (none does before the
	// first lookup, but the order must not depend on that).
	if final && state != nil {
		state.sessionSignal = value
		state.sessionSignalReady = true
	}
	return value
}

// promptConversationBodySessionSignal reads the body sources of
// promptConversationSessionSignal: top-level members only, through the
// request's field snapshot when it has one, otherwise in one top-level pass.
// Only string values count. The result never aliases body.
func promptConversationBodySessionSignal(fields *jsonbody.Fields, body []byte, messages bool) string {
	if len(body) == 0 {
		return ""
	}
	var cacheKey, userID, windowID gjson.Result
	if fields != nil {
		cacheKey = fields.Get(body, "prompt_cache_key")
	} else {
		keys := []string{"prompt_cache_key", "client_metadata", "metadata"}
		if !messages {
			keys = keys[:2]
		}
		values, ok := jsonbody.TopLevel(body, keys...)
		if !ok {
			return ""
		}
		cacheKey = values[0]
		windowID = values[1].Get("x-codex-window-id")
		if messages {
			userID = values[2].Get("user_id")
		}
	}
	if cacheKey.Type == gjson.String {
		if value := promptConversationSessionValue(cacheKey.String()); value != "" {
			return strings.Clone(value)
		}
	}
	if messages {
		if fields != nil {
			userID = fields.Get(body, "metadata.user_id")
		}
		if metadata := claudeMetadataIdentityFromUserID(userID); metadata != nil {
			var raw string
			if json.Unmarshal(metadata["session_id"], &raw) == nil {
				if value := promptConversationSessionValue(raw); value != "" {
					return value
				}
			}
		}
	}
	if fields != nil {
		windowID = fields.Get(body, "client_metadata.x-codex-window-id")
	}
	if windowID.Type == gjson.String {
		if value := promptConversationSessionValue(windowID.String()); value != "" {
			return strings.Clone(value)
		}
	}
	return ""
}

// promptConversationLockFallbackSessionHash 统一 codex-local 降级身份的 session
// hash 派生。锁表和审计日志必须使用同一条信号提取与指纹链路，后台才能用审计
// 记录里的 session_hash 定位并解锁对应会话。
func promptConversationLockFallbackSessionHash(c *gin.Context) string {
	return hashRiskIdentity(promptSessionFingerprint32(promptConversationSessionSignal(c)))
}

func verifiedPromptConversationLockIdentity(c *gin.Context, policyContext verifiedNewAPIPolicyContext) (promptConversationLockIdentity, bool) {
	if c == nil || !policyContext.MetaVerified {
		return promptConversationLockIdentity{}, false
	}
	platform := normalizedNewAPIPlatform(policyContext.Platform)
	userID := strings.TrimSpace(policyContext.Identity.UserID)
	fingerprint := strings.ToLower(strings.TrimSpace(policyContext.Meta.SessionFingerprint))
	if platform == "" || userID == "" || len(fingerprint) != 32 {
		return promptConversationLockIdentity{}, false
	}
	lockMaterial := "prompt-conversation-lock-v1\x00" + platform + "\x00" + userID + "\x00" + fingerprint
	if policyContext.Meta.ChannelID > 0 {
		lockMaterial = "prompt-conversation-lock-v2\x00" + platform + "\x00" + userID + "\x00" + strconv.Itoa(policyContext.Meta.ChannelID) + "\x00" + fingerprint
	}
	digest := sha256.Sum256([]byte(lockMaterial))
	return promptConversationLockIdentity{
		Kind:    database.PromptConversationLockIdentityNewAPI,
		LockKey: hex.EncodeToString(digest[:]), Platform: platform, NewAPIUserID: userID,
		SessionFingerprint: fingerprint, SessionHash: hashRiskIdentity(fingerprint),
	}, true
}

func promptConversationLockTTL(cfg promptfilter.Config) time.Duration {
	return cfg.Advanced.Enforcement.ConversationLockPolicy().TTL
}

func promptUserCyberCooldownTTL(cfg promptfilter.Config) time.Duration {
	return cfg.Advanced.Enforcement.ConversationLockPolicy().UserCooldown
}

func promptConversationLockExpiredAt(item *database.PromptConversationLock, ttl time.Duration, now time.Time) bool {
	return item == nil || (ttl > 0 && !item.LockedAt.After(now.Add(-ttl)))
}

func promptCyberRestrictionDecision(item *database.PromptConversationLock, cfg promptfilter.Config) promptCyberRestriction {
	result := promptCyberRestriction{
		ReasonCode: promptConversationLockedReasonCode,
		Message:    promptConversationLockedMessage,
		Scope:      database.PromptConversationRestrictionScopeConversation,
	}
	ttl := promptConversationLockTTL(cfg)
	if item != nil {
		result.LockedAt = item.LockedAt.UTC()
		result.IncidentID = strings.TrimSpace(item.IncidentID)
		result.DecisionID = strings.TrimSpace(item.DecisionID)
		result.RequestID = strings.TrimSpace(item.RequestID)
		result.TriggerReasonCode = strings.TrimSpace(item.ReasonCode)
		result.AuditReference = result.IncidentID
		if result.AuditReference == "" {
			result.AuditReference = result.RequestID
		}
		// 旧版本的本地锁没有单独保存 request_id，但 decision_id 一直使用
		// local-block:<request_correlation_id>。兼容推导后，历史锁也能直接
		// 粘贴定位到原始审核日志，而不需要等待新数据产生。
		if result.AuditReference == "" && strings.HasPrefix(result.DecisionID, "local-block:") {
			result.AuditReference = strings.TrimSpace(strings.TrimPrefix(result.DecisionID, "local-block:"))
		}
		if item.ReasonCode == promptUserCyberCooldownReasonCode {
			result.ReasonCode = promptUserCyberCooldownReasonCode
			result.Scope = database.PromptConversationRestrictionScopeUserCooldown
			ttl = promptUserCyberCooldownTTL(cfg)
		} else if item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay || item.ReasonCode == promptFingerprintReplayReasonCode {
			result.ReasonCode = promptFingerprintReplayReasonCode
			result.Scope = database.PromptConversationRestrictionScopeFingerprintReplay
			ttl = promptUserCyberCooldownTTL(cfg)
		}
	}
	if !result.LockedAt.IsZero() && ttl > 0 {
		result.ExpiresAt = result.LockedAt.Add(ttl)
		remaining := time.Until(result.ExpiresAt)
		if remaining > 0 {
			result.RetryAfterSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	remainingText := promptCyberRestrictionRemainingText(result.RetryAfterSeconds)
	auditText := ""
	if result.AuditReference != "" {
		auditText = fmt.Sprintf("审计编号：%s；", result.AuditReference)
	}
	if result.Scope == database.PromptConversationRestrictionScopeUserCooldown {
		result.Message = fmt.Sprintf("该用户因上游 CYB 进入安全冷却，剩余约 %s；冷却期间所有新请求均不会转发，也不会重复累计处罚。%s管理员可在「Prompt 检查 → 风险画像 → 用户详情」解除冷却。错误码：%s。", remainingText, auditText, result.ReasonCode)
	} else if result.Scope == database.PromptConversationRestrictionScopeFingerprintReplay {
		result.Message = fmt.Sprintf("相同 Prompt 指纹近期已收到上游 CYB，当前请求进入精确重放冷却，剩余约 %s；不会封禁整个 API Key。%s管理员可在「Prompt 检查 → 风险画像 → 会话详情」手动解锁。错误码：%s。", remainingText, auditText, result.ReasonCode)
	} else if result.TriggerReasonCode != "" && result.TriggerReasonCode != newAPIUpstreamCyberPolicyReasonCode {
		result.Message = fmt.Sprintf("当前对话因本地高风险规则已锁定，剩余约 %s；后续请求不会转发或重复累计处罚。触发原因：%s；%s管理员可在「Prompt 检查 → 风险画像 → 会话详情」审核并手动解锁。错误码：%s。", remainingText, result.TriggerReasonCode, auditText, result.ReasonCode)
	} else {
		result.Message = fmt.Sprintf("当前对话因上游 CYB 已锁定，剩余约 %s；后续请求不会转发或重复累计处罚。%s管理员可在「Prompt 检查 → 风险画像 → 会话详情」手动解锁。错误码：%s。", remainingText, auditText, result.ReasonCode)
	}
	return result
}

func promptCyberRestrictionRemainingText(seconds int64) string {
	if seconds <= 0 {
		return "不到 1 分钟"
	}
	minutes := (seconds + 59) / 60
	if minutes < 60 {
		return fmt.Sprintf("%d 分钟", minutes)
	}
	hours := minutes / 60
	remainingMinutes := minutes % 60
	if remainingMinutes == 0 {
		return fmt.Sprintf("%d 小时", hours)
	}
	return fmt.Sprintf("%d 小时 %d 分钟", hours, remainingMinutes)
}

func promptCyberRestrictionDetails(restriction promptCyberRestriction, signedDetails gin.H) gin.H {
	details := gin.H{}
	for key, value := range signedDetails {
		details[key] = value
	}
	details["reason_code"] = restriction.ReasonCode
	details["restriction_scope"] = restriction.Scope
	details["retry_after_seconds"] = restriction.RetryAfterSeconds
	details["manual_unlock_path"] = "/admin/prompt-filter/profiles"
	if !restriction.LockedAt.IsZero() {
		details["locked_at"] = restriction.LockedAt.Format(time.RFC3339)
	}
	if !restriction.ExpiresAt.IsZero() {
		details["expires_at"] = restriction.ExpiresAt.Format(time.RFC3339)
	}
	if restriction.IncidentID != "" {
		details["incident_id"] = restriction.IncidentID
	}
	if restriction.DecisionID != "" {
		details["decision_id"] = restriction.DecisionID
	}
	if restriction.RequestID != "" {
		details["request_id"] = restriction.RequestID
	}
	if restriction.AuditReference != "" {
		details["audit_reference"] = restriction.AuditReference
	}
	if restriction.TriggerReasonCode != "" {
		details["trigger_reason_code"] = restriction.TriggerReasonCode
	}
	return details
}

func promptCyberRestrictionAPIError(restriction promptCyberRestriction, signedDetails gin.H) *api.APIError {
	return api.NewAPIErrorWithDetails(
		api.ErrorCode(restriction.ReasonCode), restriction.Message,
		api.ErrorTypeInvalidRequest, promptCyberRestrictionDetails(restriction, signedDetails),
	)
}

// unsignedPromptCyberRestrictionAPIError is the answer to a request without a
// verified NewAPI identity whose conversation is locked: a plain message with
// the remaining time and the error code, and details without the console path.
// The signed NewAPI answer (sendNewAPIPromptCyberRestriction) keeps its text.
func unsignedPromptCyberRestrictionAPIError(restriction promptCyberRestriction) *api.APIError {
	message := restriction.Message
	if restriction.Scope == database.PromptConversationRestrictionScopeConversation {
		message = fmt.Sprintf(promptUnsignedConversationLockedMessageFormat,
			promptCyberRestrictionRemainingText(restriction.RetryAfterSeconds), restriction.ReasonCode)
	}
	details := promptCyberRestrictionDetails(restriction, nil)
	delete(details, "manual_unlock_path")
	return api.NewAPIErrorWithDetails(api.ErrorCode(restriction.ReasonCode), message, api.ErrorTypeInvalidRequest, details)
}

func writePromptCyberRestrictionHeaders(c *gin.Context, restriction promptCyberRestriction) {
	if c == nil {
		return
	}
	c.Header("X-Codex2API-Policy-Restriction-Scope", restriction.Scope)
	if restriction.RetryAfterSeconds > 0 {
		c.Header("Retry-After", strconv.FormatInt(restriction.RetryAfterSeconds, 10))
	}
	if !restriction.ExpiresAt.IsZero() {
		c.Header("X-Codex2API-Policy-Restriction-Expires-At", restriction.ExpiresAt.Format(time.RFC3339))
	}
}

func (h *Handler) sendNewAPIPromptCyberRestriction(c *gin.Context, cfg promptfilter.Config, decision promptfilter.Decision, verdict promptfilter.Verdict, body []byte, endpoint, model string, signedBody []byte, restriction promptCyberRestriction) bool {
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody)
	if !verified {
		return false
	}
	metadata := buildNewAPIPolicyDecisionMetadataWithSecret(policyContext.Identity, decision, verdict, cfg, body, endpoint, model, "", policyContext.VerificationSecret)
	writeNewAPIPolicyDecisionHeaders(c, metadata)
	writePromptCyberRestrictionHeaders(c, restriction)
	apiErr := promptCyberRestrictionAPIError(restriction, newAPIPolicyDecisionDetails(metadata))
	if requestUsesAnthropicErrorEnvelope(c) {
		c.JSON(http.StatusBadRequest, gin.H{"type": "error", "error": gin.H{
			"type": string(apiErr.Type), "message": apiErr.Message, "details": apiErr.Details,
		}})
		return true
	}
	api.SendErrorWithStatus(c, apiErr, http.StatusBadRequest)
	return true
}

func promptCyberRestrictionLock(item *database.PromptConversationLock, exactConversation bool) *database.PromptConversationLock {
	if item == nil {
		return nil
	}
	copy := *item
	if exactConversation {
		if item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
			copy.ReasonCode = promptFingerprintReplayReasonCode
		} else {
			copy.ReasonCode = promptConversationLockedReasonCode
		}
	} else {
		copy.ReasonCode = promptUserCyberCooldownReasonCode
	}
	return &copy
}

// promptConversationLockFallbackIdentity 在没有 NewAPI 透传签名时,用下游
// API Key 加客户端自己发来的会话标识构成锁定身份。没有这条降级路径,未接 NewAPI 的
// 部署完全无法锁定会话,拦截就只能逐条命中,无法封死一个正在试探的会话。
// 没有会话标识(或标识太短)时没有身份:未签名请求不按输入内容、IP 或单独的
// 下游 Key 锁定,共用一个 Key 的全体客户才不会被一起锁住。
func promptConversationLockFallbackIdentity(c *gin.Context) (promptConversationLockIdentity, bool) {
	if c == nil {
		return promptConversationLockIdentity{}, false
	}
	apiKeyID := requestAPIKeyID(c)
	fingerprint := promptSessionFingerprint32(promptConversationSessionSignal(c))
	if apiKeyID == 0 || len(fingerprint) != 32 {
		return promptConversationLockIdentity{}, false
	}
	subject := fmt.Sprintf("apikey:%d", apiKeyID)
	digest := sha256.Sum256([]byte("prompt-conversation-lock-v1\x00" +
		database.PromptConversationLockIdentityCodexSession + "\x00" + subject + "\x00" + fingerprint))
	return promptConversationLockIdentity{
		Kind:               database.PromptConversationLockIdentityCodexSession,
		LockKey:            hex.EncodeToString(digest[:]),
		Platform:           promptConversationLockFallbackPlatform,
		NewAPIUserID:       subject,
		SessionFingerprint: fingerprint,
		SessionHash:        promptConversationLockFallbackSessionHash(c),
	}, true
}

// promptConversationEvidence loads the upstream-failure evidence for the
// current request through the same source the CYB incident uses
// (promptRuleLearningEvidenceForUpstreamFailure), seeding raw_body first so the
// capture fallback can read it before local evaluation has run.
func (h *Handler) promptConversationEvidence(c *gin.Context, signedBody []byte, endpoint, model string) (promptRuleLearningEvidence, bool) {
	if c == nil || h == nil {
		return promptRuleLearningEvidence{}, false
	}
	if _, exists := c.Get("raw_body"); !exists {
		if body := ingressRequestBody(c, signedBody); len(body) > 0 {
			setRawRequestBody(c, body)
		}
	}
	body := ingressRequestBody(c, signedBody)
	if len(body) == 0 {
		if raw, exists := c.Get("raw_body"); exists {
			body, _ = raw.([]byte)
		}
	}
	if strings.TrimSpace(endpoint) == "" {
		endpoint = "/v1/responses"
	}
	if strings.TrimSpace(model) == "" {
		model = strings.TrimSpace(gjson.GetBytes(body, "model").String())
	}
	return h.promptRuleLearningEvidenceForUpstreamFailure(c, endpoint, model)
}

// promptPolicyEvidenceFingerprintFor (prompt_rule_evidence.go) is the single
// fingerprint rule shared by the upstream-CYB incident, the first-hit
// fingerprint cooldown and the pre-forwarding cooldown check.

// promptConversationCooldownFingerprint keys the first-hit fingerprint cooldown
// of verified NewAPI requests (ConversationLockTriggerCount > 1, or session-only
// mode without a session). It does not require captured current-user text, so
// a turn whose incident fingerprint is non-public (for example tool context
// only) is cooled as well. Unsigned requests never reach it: their lock is
// keyed by the client's session identifier only.
func (h *Handler) promptConversationCooldownFingerprint(c *gin.Context, signedBody []byte, endpoint, model string) string {
	captured, _ := h.promptConversationEvidence(c, signedBody, endpoint, model)
	return promptPolicyEvidenceFingerprintFor(captured)
}

// resolvePromptConversationLockIdentity 优先使用已验证的 NewAPI 身份,缺失时
// 退化到 Codex 会话身份。NewAPI 场景的行为与升级前一致。
func (h *Handler) resolvePromptConversationLockIdentity(c *gin.Context, cfg promptfilter.Config, signedBody []byte) (promptConversationLockIdentity, bool) {
	if h == nil || c == nil {
		return promptConversationLockIdentity{}, false
	}
	if policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody); verified {
		if identity, ok := verifiedPromptConversationLockIdentity(c, policyContext); ok {
			return identity, true
		}
	}
	return promptConversationLockFallbackIdentity(c)
}

// ---------------------------------------------------------------------------
// 会话锁运行时：内存索引 + 共享缓存（Redis）+ 后台异步持久化
//
// 判锁热路径不再访问 PostgreSQL：
//   - 本进程内存维护活跃会话锁、用户冷却与指纹冷却索引（带过期清理）；
//   - 共享缓存（Redis，SharedAcrossInstances）可用时同步读写并以它为准，
//     供蓝绿双槽共享；不可用或超时时熔断几秒、降级为本进程内存，不报错、
//     不阻塞；
//   - prompt_conversation_locks 表只做后台异步持久化与恢复：首次判锁时
//     后台从表里恢复仍有效的锁，此后每分钟后台刷新一次，补回其它槽写入
//     的锁、清掉已被管理员解锁或已过期的锁；
//   - 管理员在本进程解锁时，数据库层通过 release 监听同步清掉内存与共享
//     缓存里的对应条目。
// ---------------------------------------------------------------------------

const (
	promptConversationLockSharedTimeout   = 250 * time.Millisecond
	promptConversationLockSharedBackoff   = 5 * time.Second
	promptConversationLockRefreshInterval = time.Minute
	promptConversationLockRestoreWait     = 500 * time.Millisecond
	promptConversationLockRestoreTimeout  = 10 * time.Second
	promptConversationLockPersistQueue    = 1024
	promptConversationLockPersistTimeout  = 3 * time.Second
	promptConversationLockSweepInterval   = time.Minute
	// 指纹冷却存在性闸门：回退身份需要构建完整请求 envelope(全量 body 遍历与
	// 脱敏)，而绝大多数时间全局根本没有活动的指纹冷却。本进程内存里有指纹
	// 冷却时闸门直接打开；否则至多每 10 秒查一次共享缓存里的存在性标记，跨
	// 实例的新冷却最多延迟一个闸门 TTL 才可见，对 best-effort 冷却可接受。
	promptFingerprintReplayGateTTL = 10 * time.Second

	promptConversationLockUserKeyPrefix    = "u:"
	promptConversationLockHitsKeyPrefix    = "h:"
	promptConversationLockFingerprintGate  = "fp-active"
	promptConversationLockFingerprintScope = "prompt-fingerprint-replay-lock"
)

// promptConversationLockStore is the persistence surface used by the runtime.
// *database.DB implements it; tests substitute counting or failing stubs.
type promptConversationLockStore interface {
	LockPromptConversation(context.Context, database.PromptConversationLockInput) (*database.PromptConversationLock, bool, error)
	ListActivePromptConversationLocks(context.Context, time.Time, int) ([]*database.PromptConversationLock, error)
	RunBackgroundTask(func(context.Context)) bool
}

type promptConversationLockEntry struct {
	item database.PromptConversationLock
	// ttl is the effective TTL when the entry was written; it only sizes the
	// shared-cache expiry. Validity checks always use the current policy.
	ttl time.Duration
	// sharedDirty marks an entry whose shared-cache write has not succeeded.
	// A shared-cache miss never drops a dirty entry; the write is retried.
	sharedDirty bool
	// persistedAt is when the table confirmed this decision. Zero while the
	// asynchronous write is pending or when the entry was learned from the
	// shared cache; only confirmed entries may be dropped by a table refresh.
	persistedAt time.Time
}

type promptConversationHit struct {
	At       int64  `json:"at"`
	Decision string `json:"decision"`
}

type promptConversationHitRecord struct {
	Hits []promptConversationHit `json:"hits"`
}

type promptConversationPersistJob struct {
	input database.PromptConversationLockInput
	cache cache.TokenCache
}

type promptConversationLockRuntime struct {
	store promptConversationLockStore
	// clockOffset shifts the runtime clock in tests (nanoseconds).
	clockOffset atomic.Int64

	mu               sync.RWMutex
	locks            map[string]*promptConversationLockEntry
	users            map[string]*promptConversationLockEntry
	hits             map[string]promptConversationHitRecord
	fingerprintLocks int

	lastSweep       atomic.Int64
	sharedDownUntil atomic.Int64

	gateMu     sync.Mutex
	gateAt     time.Time
	gateShared bool

	refreshing  atomic.Bool
	nextRefresh atomic.Int64
	restored    atomic.Bool
	restoreOnce sync.Once
	restoreDone chan struct{}

	persistQueue   chan promptConversationPersistJob
	persistRunning atomic.Bool
	persistPending atomic.Int64
	persistDropped atomic.Int64

	// rejectedLog rate-limits the [PromptLock] rejected line per conversation.
	rejectedLogMu sync.Mutex
	rejectedLog   map[string]promptLockRejectedLogEntry
}

func newPromptConversationLockRuntime(store promptConversationLockStore) *promptConversationLockRuntime {
	return &promptConversationLockRuntime{
		store:        store,
		locks:        make(map[string]*promptConversationLockEntry),
		users:        make(map[string]*promptConversationLockEntry),
		hits:         make(map[string]promptConversationHitRecord),
		restoreDone:  make(chan struct{}),
		persistQueue: make(chan promptConversationPersistJob, promptConversationLockPersistQueue),
	}
}

// promptConversationLocks returns the handler's lock runtime, creating it on
// first use. Callers must have checked ConversationLockEnabled and h.db, so a
// disabled feature never allocates the runtime or touches storage.
func (h *Handler) promptConversationLocks() *promptConversationLockRuntime {
	if runtime := h.promptLockRuntime.Load(); runtime != nil {
		return runtime
	}
	runtime := newPromptConversationLockRuntime(h.db)
	if !h.promptLockRuntime.CompareAndSwap(nil, runtime) {
		return h.promptLockRuntime.Load()
	}
	h.db.AddPromptConversationLockReleaseListener(func(release database.PromptConversationLockRelease) {
		runtime.release(h.cache, release)
	})
	return runtime
}

func (r *promptConversationLockRuntime) clock() time.Time {
	return time.Now().UTC().Add(time.Duration(r.clockOffset.Load()))
}

func promptConversationLockEffectiveTTL(kind string, policy promptfilter.ConversationLockPolicy) time.Duration {
	if kind == database.PromptConversationLockIdentityFingerprintReplay {
		return policy.UserCooldown
	}
	return policy.TTL
}

// promptConversationLockIndexesUser mirrors the user-cooldown predicate of
// GetActivePromptConversationRestriction: only a verified upstream CYB expands
// to the whole platform user; local rule locks stay on the exact session.
func promptConversationLockIndexesUser(item *database.PromptConversationLock) bool {
	return item != nil && item.IdentityKind == database.PromptConversationLockIdentityNewAPI &&
		item.ReasonCode == newAPIUpstreamCyberPolicyReasonCode &&
		item.Platform != "" && item.NewAPIUserID != ""
}

// ---- shared cache ----

func (r *promptConversationLockRuntime) shared(tc cache.TokenCache) cache.TokenCache {
	if tc == nil || !tc.SharedAcrossInstances() {
		return nil
	}
	if until := r.sharedDownUntil.Load(); until != 0 && time.Now().UnixNano() < until {
		return nil
	}
	return tc
}

// sharedFailed opens the circuit for a short backoff so an unreachable Redis
// costs at most one timeout per backoff window instead of one per request.
// Caller cancellations are not backend failures and leave the circuit closed.
func (r *promptConversationLockRuntime) sharedFailed(parent context.Context, op string, err error) {
	if err == nil || (parent != nil && parent.Err() != nil) {
		return
	}
	if r.sharedDownUntil.Swap(time.Now().Add(promptConversationLockSharedBackoff).UnixNano()) == 0 {
		log.Printf("prompt conversation lock shared cache %s failed; enforcing from process memory for %s: %v", op, promptConversationLockSharedBackoff, err)
	}
}

func (r *promptConversationLockRuntime) sharedSucceeded(tc cache.TokenCache) {
	if r.sharedDownUntil.Load() == 0 {
		return
	}
	if r.sharedDownUntil.Swap(0) != 0 {
		log.Printf("prompt conversation lock shared cache recovered; replaying locks written during the outage")
		go r.replayDirty(tc)
	}
}

func (r *promptConversationLockRuntime) readShared(parent context.Context, tc cache.TokenCache, keys []string) (map[string]json.RawMessage, bool) {
	tc = r.shared(tc)
	if tc == nil || len(keys) == 0 {
		return nil, false
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, promptConversationLockSharedTimeout)
	defer cancel()
	if len(keys) > 1 {
		if batch, ok := tc.(cache.RuntimeBatchReader); ok {
			values, err := batch.GetRuntimeBatch(ctx, database.PromptConversationLockCacheNamespace, keys)
			if err != nil {
				r.sharedFailed(parent, "read", err)
				return nil, false
			}
			r.sharedSucceeded(tc)
			return values, true
		}
	}
	values := make(map[string]json.RawMessage, len(keys))
	for _, key := range keys {
		raw, found, err := tc.GetRuntime(ctx, database.PromptConversationLockCacheNamespace, key)
		if err != nil {
			r.sharedFailed(parent, "read", err)
			return nil, false
		}
		if found {
			values[key] = raw
		}
	}
	r.sharedSucceeded(tc)
	return values, true
}

// writeShared stores one entry with its remaining lifetime. The context is
// detached from the request: a client that disconnects right after a CYB must
// not leave the lock unpublished to the other slot.
func (r *promptConversationLockRuntime) writeShared(parent context.Context, tc cache.TokenCache, key string, entry *promptConversationLockEntry, item database.PromptConversationLock, ttl time.Duration) bool {
	if tc == nil {
		return false
	}
	if ttl <= 0 {
		ttl = time.Duration(promptfilter.MaxConversationLockTTLMinutes) * time.Minute
	}
	remaining := item.LockedAt.Add(ttl).Sub(r.clock())
	if remaining <= 0 {
		return false
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return false
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), promptConversationLockSharedTimeout)
	defer cancel()
	if err := tc.SetRuntime(ctx, database.PromptConversationLockCacheNamespace, key, raw, remaining); err != nil {
		r.sharedFailed(nil, "write", err)
		return false
	}
	if entry != nil {
		r.mu.Lock()
		entry.sharedDirty = false
		r.mu.Unlock()
	}
	r.sharedSucceeded(tc)
	return true
}

func (r *promptConversationLockRuntime) deleteShared(tc cache.TokenCache, keys ...string) {
	tc = r.shared(tc)
	if tc == nil || len(keys) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), promptConversationLockSharedTimeout)
	defer cancel()
	for _, key := range keys {
		if err := tc.DeleteRuntime(ctx, database.PromptConversationLockCacheNamespace, key); err != nil {
			r.sharedFailed(nil, "delete", err)
			return
		}
	}
}

// replayDirty republishes entries written while the shared cache was down.
func (r *promptConversationLockRuntime) replayDirty(tc cache.TokenCache) {
	type pending struct {
		key   string
		entry *promptConversationLockEntry
		item  database.PromptConversationLock
		ttl   time.Duration
	}
	r.mu.RLock()
	items := make([]pending, 0)
	for key, entry := range r.locks {
		if entry.sharedDirty {
			items = append(items, pending{key: key, entry: entry, item: entry.item, ttl: entry.ttl})
		}
	}
	for key, entry := range r.users {
		if entry.sharedDirty {
			items = append(items, pending{key: promptConversationLockUserKeyPrefix + key, entry: entry, item: entry.item, ttl: entry.ttl})
		}
	}
	r.mu.RUnlock()
	for _, item := range items {
		if !r.writeShared(context.Background(), r.shared(tc), item.key, item.entry, item.item, item.ttl) {
			return
		}
	}
}

// ---- memory index ----

func (r *promptConversationLockRuntime) index(user bool) map[string]*promptConversationLockEntry {
	if user {
		return r.users
	}
	return r.locks
}

func (r *promptConversationLockRuntime) putLocked(key string, entry *promptConversationLockEntry) {
	if previous := r.locks[key]; previous != nil && previous.item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
		r.fingerprintLocks--
	}
	r.locks[key] = entry
	if entry.item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
		r.fingerprintLocks++
	}
}

func (r *promptConversationLockRuntime) removeLocked(key string) {
	previous := r.locks[key]
	if previous == nil {
		return
	}
	if previous.item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
		r.fingerprintLocks--
	}
	delete(r.locks, key)
}

func (r *promptConversationLockRuntime) memory(key string, ttl time.Duration, now time.Time, user bool) (*database.PromptConversationLock, *promptConversationLockEntry) {
	r.mu.RLock()
	entry := r.index(user)[key]
	var item database.PromptConversationLock
	if entry != nil {
		item = entry.item
	}
	r.mu.RUnlock()
	if entry == nil || item.Status != database.PromptConversationLockStatusActive || promptConversationLockExpiredAt(&item, ttl, now) {
		return nil, nil
	}
	return &item, entry
}

// observeShared records a lock read from the shared cache, e.g. one written by
// the other blue/green slot, so a later shared-cache outage still enforces it.
func (r *promptConversationLockRuntime) observeShared(key string, item database.PromptConversationLock, ttl time.Duration, user bool) {
	r.mu.RLock()
	current := r.index(user)[key]
	same := current != nil && current.item.DecisionID == item.DecisionID && current.item.LockedAt.Equal(item.LockedAt) && !current.sharedDirty
	r.mu.RUnlock()
	if same {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current = r.index(user)[key]
	if current != nil && current.item.DecisionID == item.DecisionID && current.item.LockedAt.Equal(item.LockedAt) {
		current.sharedDirty = false
		return
	}
	entry := &promptConversationLockEntry{item: item, ttl: ttl}
	if current != nil && current.item.DecisionID == item.DecisionID {
		entry.persistedAt = current.persistedAt
	}
	if user {
		r.users[key] = entry
		return
	}
	r.putLocked(key, entry)
}

// forgetIf drops an entry only if it is still the one the caller inspected
// and its shared write succeeded; a concurrent activation is never discarded.
func (r *promptConversationLockRuntime) forgetIf(key string, entry *promptConversationLockEntry, user bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.index(user)[key]
	if current == nil || (entry != nil && current != entry) || current.sharedDirty {
		return
	}
	if user {
		delete(r.users, key)
		return
	}
	r.removeLocked(key)
}

// resolve answers one lookup. A healthy shared cache is authoritative so that
// an unlock or expiry on the other slot is honored; process memory answers
// when the shared cache is absent or unreachable.
func (r *promptConversationLockRuntime) resolve(ctx context.Context, tc cache.TokenCache, memoryKey, sharedKey string, ttl time.Duration, values map[string]json.RawMessage, sharedOK, user bool) *database.PromptConversationLock {
	if memoryKey == "" {
		return nil
	}
	now := r.clock()
	if sharedOK {
		if raw, found := values[sharedKey]; found {
			var item database.PromptConversationLock
			if json.Unmarshal(raw, &item) == nil && item.Status == database.PromptConversationLockStatusActive && !promptConversationLockExpiredAt(&item, ttl, now) {
				r.observeShared(memoryKey, item, ttl, user)
				return &item
			}
			r.forgetIf(memoryKey, nil, user)
			r.deleteShared(tc, sharedKey)
			return nil
		}
		item, entry := r.memory(memoryKey, ttl, now, user)
		if item == nil {
			return nil
		}
		r.mu.RLock()
		dirty := entry.sharedDirty
		snapshot, entryTTL := entry.item, entry.ttl
		r.mu.RUnlock()
		if dirty {
			// This instance's own write never reached the shared cache (outage
			// or timeout). Keep enforcing it and retry the publication.
			r.writeShared(ctx, r.shared(tc), sharedKey, entry, snapshot, entryTTL)
			return item
		}
		r.forgetIf(memoryKey, entry, user)
		return nil
	}
	item, _ := r.memory(memoryKey, ttl, now, user)
	return item
}

func (r *promptConversationLockRuntime) lockFor(ctx context.Context, tc cache.TokenCache, key string, ttl time.Duration, values map[string]json.RawMessage, sharedOK bool) *database.PromptConversationLock {
	return r.resolve(ctx, tc, key, key, ttl, values, sharedOK, false)
}

func (r *promptConversationLockRuntime) userCooldownFor(ctx context.Context, tc cache.TokenCache, userKey string, ttl time.Duration, values map[string]json.RawMessage, sharedOK bool) *database.PromptConversationLock {
	return r.resolve(ctx, tc, userKey, promptConversationLockUserKeyPrefix+userKey, ttl, values, sharedOK, true)
}

// ---- fingerprint gate ----

func (r *promptConversationLockRuntime) fingerprintGateOpen(ctx context.Context, tc cache.TokenCache) bool {
	r.mu.RLock()
	local := r.fingerprintLocks > 0
	r.mu.RUnlock()
	if local {
		return true
	}
	shared := r.shared(tc)
	if shared == nil {
		return false
	}
	now := time.Now()
	r.gateMu.Lock()
	if !r.gateAt.IsZero() && now.Sub(r.gateAt) < promptFingerprintReplayGateTTL {
		open := r.gateShared
		r.gateMu.Unlock()
		return open
	}
	r.gateMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithTimeout(ctx, promptConversationLockSharedTimeout)
	defer cancel()
	_, found, err := shared.GetRuntime(readCtx, database.PromptConversationLockCacheNamespace, promptConversationLockFingerprintGate)
	if err != nil {
		r.sharedFailed(ctx, "read", err)
		return false
	}
	r.sharedSucceeded(shared)
	r.gateMu.Lock()
	r.gateAt = now
	r.gateShared = found
	r.gateMu.Unlock()
	return found
}

func (r *promptConversationLockRuntime) markFingerprintGate(ctx context.Context, tc cache.TokenCache, ttl time.Duration) {
	r.gateMu.Lock()
	r.gateAt = time.Now()
	r.gateShared = true
	r.gateMu.Unlock()
	shared := r.shared(tc)
	if shared == nil || ttl <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), promptConversationLockSharedTimeout)
	defer cancel()
	if err := shared.SetRuntime(writeCtx, database.PromptConversationLockCacheNamespace, promptConversationLockFingerprintGate, json.RawMessage(`{"active":true}`), ttl); err != nil {
		r.sharedFailed(nil, "write", err)
	}
}

// ---- activation and trigger counting ----

// activate makes a lock effective immediately in process memory and the shared
// cache, then queues the table write. Replaying the decision that is already
// active is idempotent, matching LockPromptConversation.
func (r *promptConversationLockRuntime) activate(ctx context.Context, tc cache.TokenCache, raw database.PromptConversationLockInput, policy promptfilter.ConversationLockPolicy) *database.PromptConversationLock {
	input, err := database.NormalizePromptConversationLockInput(raw)
	if err != nil {
		log.Printf("activate prompt conversation lock rejected decision=%s: %v", raw.DecisionID, err)
		return nil
	}
	r.maybeSweep(policy)
	ttl := promptConversationLockEffectiveTTL(input.IdentityKind, policy)
	now := r.clock()
	r.mu.Lock()
	current := r.locks[input.LockKey]
	if current != nil && current.item.Status == database.PromptConversationLockStatusActive && current.item.DecisionID == input.DecisionID {
		item := current.item
		r.mu.Unlock()
		return &item
	}
	item := database.PromptConversationLock{
		LockKey: input.LockKey, Status: database.PromptConversationLockStatusActive, IdentityKind: input.IdentityKind,
		Platform: input.Platform, NewAPIUserID: input.NewAPIUserID,
		SessionFingerprint: input.SessionFingerprint, SessionHash: input.SessionHash,
		IncidentID: input.IncidentID, DecisionID: input.DecisionID, RequestID: input.RequestID,
		ReasonCode: input.ReasonCode, Endpoint: input.Endpoint, Model: input.Model,
		TriggerCount: 1, LockedAt: input.LockedAt, CreatedAt: now, UpdatedAt: now,
	}
	if current != nil {
		item.ID = current.item.ID
		item.TriggerCount = current.item.TriggerCount + 1
		item.UnlockCount = current.item.UnlockCount
		if !current.item.CreatedAt.IsZero() {
			item.CreatedAt = current.item.CreatedAt
		}
	}
	entry := &promptConversationLockEntry{item: item, ttl: ttl, sharedDirty: true}
	r.putLocked(input.LockKey, entry)
	var userEntry *promptConversationLockEntry
	userKey := ""
	if !policy.SessionOnly && promptConversationLockIndexesUser(&item) {
		userKey = promptUserCooldownLockKey(item.Platform, item.NewAPIUserID)
		userEntry = &promptConversationLockEntry{item: item, ttl: policy.UserCooldown, sharedDirty: true}
		r.users[userKey] = userEntry
	}
	r.mu.Unlock()

	if shared := r.shared(tc); shared != nil {
		if r.writeShared(ctx, shared, input.LockKey, entry, item, ttl) && userEntry != nil {
			r.writeShared(ctx, shared, promptConversationLockUserKeyPrefix+userKey, userEntry, item, policy.UserCooldown)
		}
	}
	if item.IdentityKind == database.PromptConversationLockIdentityFingerprintReplay {
		r.markFingerprintGate(ctx, tc, ttl)
	}
	r.enqueuePersist(input, tc)
	return &item
}

// recordConversationHit adds one upstream CYB decision to the conversation's
// sliding window and returns how many distinct decisions fall inside it.
// The window lives in memory and the shared cache only: it is short-lived
// state and the lock table has no column for it.
//
// The shared record is read outside r.mu, so two decisions of one conversation
// arriving together can both read it before either writes it back. The window
// is therefore rebuilt under r.mu from the union of the shared record and this
// process's record (deduplicated by decision), which counts concurrent
// decisions of this process correctly. Across blue/green slots the shared
// cache has no compare-and-swap: concurrent writes from two slots remain
// last-writer-wins, so cross-slot counting is best effort.
func (r *promptConversationLockRuntime) recordConversationHit(ctx context.Context, tc cache.TokenCache, conversationKey, decisionID string, policy promptfilter.ConversationLockPolicy) int {
	now := r.clock()
	cutoff := now.Add(-policy.Window).UnixMilli()
	sharedKey := promptConversationLockHitsKeyPrefix + conversationKey
	var sharedRecord promptConversationHitRecord
	values, sharedOK := r.readShared(ctx, tc, []string{sharedKey})
	if sharedOK {
		if raw, found := values[sharedKey]; found {
			_ = json.Unmarshal(raw, &sharedRecord)
		}
	}
	r.mu.Lock()
	memoryRecord := r.hits[conversationKey]
	hits := make([]promptConversationHit, 0, len(sharedRecord.Hits)+len(memoryRecord.Hits)+1)
	positions := make(map[string]int, cap(hits))
	add := func(hit promptConversationHit) {
		if hit.At <= cutoff || hit.Decision == "" {
			return
		}
		if index, exists := positions[hit.Decision]; exists {
			// The same decision recorded twice keeps its first observation.
			hits[index].At = min(hits[index].At, hit.At)
			return
		}
		positions[hit.Decision] = len(hits)
		hits = append(hits, hit)
	}
	for _, hit := range sharedRecord.Hits {
		add(hit)
	}
	for _, hit := range memoryRecord.Hits {
		add(hit)
	}
	add(promptConversationHit{At: now.UnixMilli(), Decision: decisionID})
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].At < hits[j].At })
	if len(hits) > promptfilter.MaxConversationLockTriggerCount {
		hits = hits[len(hits)-promptfilter.MaxConversationLockTriggerCount:]
	}
	record := promptConversationHitRecord{Hits: hits}
	r.hits[conversationKey] = record
	r.mu.Unlock()
	if shared := r.shared(tc); shared != nil {
		if raw, err := json.Marshal(record); err == nil {
			if ctx == nil {
				ctx = context.Background()
			}
			writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), promptConversationLockSharedTimeout)
			if err := shared.SetRuntime(writeCtx, database.PromptConversationLockCacheNamespace, sharedKey, raw, policy.Window); err != nil {
				r.sharedFailed(nil, "write", err)
			}
			cancel()
		}
	}
	return len(hits)
}

// ---- asynchronous persistence ----

func (r *promptConversationLockRuntime) enqueuePersist(input database.PromptConversationLockInput, tc cache.TokenCache) {
	if r.store == nil {
		return
	}
	r.persistPending.Add(1)
	select {
	case r.persistQueue <- promptConversationPersistJob{input: input, cache: tc}:
	default:
		r.persistPending.Add(-1)
		r.persistDropped.Add(1)
		log.Printf("prompt conversation lock persistence queue full; lock stays enforced in memory/shared cache decision=%s", input.DecisionID)
		return
	}
	r.startPersistWorker()
}

func (r *promptConversationLockRuntime) startPersistWorker() {
	if !r.persistRunning.CompareAndSwap(false, true) {
		return
	}
	if r.store.RunBackgroundTask(r.persistLoop) {
		return
	}
	r.persistRunning.Store(false)
	// The database is shutting down; nothing can be written any more.
	for {
		select {
		case job := <-r.persistQueue:
			r.persistPending.Add(-1)
			log.Printf("prompt conversation lock not persisted, database closing decision=%s", job.input.DecisionID)
		default:
			return
		}
	}
}

// persistLoop drains the queue and exits once it is empty, so no goroutine
// outlives the burst that created it; DB.Close drains a running loop.
func (r *promptConversationLockRuntime) persistLoop(ctx context.Context) {
	for {
		select {
		case job := <-r.persistQueue:
			r.persistOne(ctx, job)
			r.persistPending.Add(-1)
		default:
			r.persistRunning.Store(false)
			if len(r.persistQueue) == 0 || !r.persistRunning.CompareAndSwap(false, true) {
				return
			}
		}
	}
}

func (r *promptConversationLockRuntime) persistOne(ctx context.Context, job promptConversationPersistJob) {
	writeCtx, cancel := context.WithTimeout(ctx, promptConversationLockPersistTimeout)
	defer cancel()
	item, _, err := r.store.LockPromptConversation(writeCtx, job.input)
	if err != nil {
		log.Printf("persist prompt conversation lock failed decision=%s: %v", job.input.DecisionID, err)
		return
	}
	r.persisted(job.input, item, job.cache)
}

// persisted reconciles the table's answer with the memory index. The table
// refuses to re-activate a decision an administrator already unlocked; the
// in-memory activation of that replay is withdrawn here.
func (r *promptConversationLockRuntime) persisted(input database.PromptConversationLockInput, item *database.PromptConversationLock, tc cache.TokenCache) {
	now := r.clock()
	var deletes []string
	r.mu.Lock()
	entry := r.locks[input.LockKey]
	if entry == nil || entry.item.DecisionID != input.DecisionID {
		r.mu.Unlock()
		return
	}
	userKey := ""
	if promptConversationLockIndexesUser(&entry.item) {
		userKey = promptUserCooldownLockKey(entry.item.Platform, entry.item.NewAPIUserID)
	}
	userEntry := r.users[userKey]
	if userEntry != nil && (userEntry.item.LockKey != input.LockKey || userEntry.item.DecisionID != input.DecisionID) {
		userEntry = nil
	}
	if item == nil || item.Status != database.PromptConversationLockStatusActive {
		r.removeLocked(input.LockKey)
		deletes = append(deletes, input.LockKey)
		if userEntry != nil {
			delete(r.users, userKey)
			deletes = append(deletes, promptConversationLockUserKeyPrefix+userKey)
		}
	} else {
		for _, target := range []*promptConversationLockEntry{entry, userEntry} {
			if target == nil {
				continue
			}
			target.item.ID = item.ID
			target.item.TriggerCount = item.TriggerCount
			target.item.UnlockCount = item.UnlockCount
			target.item.CreatedAt = item.CreatedAt
			target.persistedAt = now
		}
	}
	r.mu.Unlock()
	r.deleteShared(tc, deletes...)
}

// ---- restore, refresh, release and sweep ----

func (r *promptConversationLockRuntime) markRestored() {
	r.restoreOnce.Do(func() {
		r.restored.Store(true)
		close(r.restoreDone)
	})
}

// ensureRestored schedules the background table refresh and, only before the
// first restore has finished and only when no shared cache can answer, waits a
// bounded moment for it. The wait happens at most once per process start; a
// request never runs the table query itself.
func (r *promptConversationLockRuntime) ensureRestored(ctx context.Context, tc cache.TokenCache, policy promptfilter.ConversationLockPolicy) {
	r.maybeRefresh(tc, policy)
	if r.restored.Load() || r.shared(tc) != nil {
		return
	}
	timer := time.NewTimer(promptConversationLockRestoreWait)
	defer timer.Stop()
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	select {
	case <-r.restoreDone:
	case <-timer.C:
	case <-done:
	}
}

func (r *promptConversationLockRuntime) maybeRefresh(tc cache.TokenCache, policy promptfilter.ConversationLockPolicy) {
	if r.store == nil {
		r.markRestored()
		return
	}
	now := time.Now().UnixNano()
	if now < r.nextRefresh.Load() || !r.refreshing.CompareAndSwap(false, true) {
		return
	}
	r.nextRefresh.Store(now + int64(promptConversationLockRefreshInterval))
	if !r.store.RunBackgroundTask(func(ctx context.Context) {
		defer r.refreshing.Store(false)
		defer r.markRestored()
		r.refresh(ctx, tc, policy)
	}) {
		r.refreshing.Store(false)
		r.markRestored()
	}
}

// refresh rebuilds the memory index from the lock table: rows still valid
// under the current policy are added (and republished to the shared cache,
// which also extends entries an older slot cached for only 30 seconds), and
// entries the table confirmed earlier but no longer reports active are
// dropped, which is how an unlock performed on the other slot reaches this
// instance while the shared cache is unavailable.
func (r *promptConversationLockRuntime) refresh(ctx context.Context, tc cache.TokenCache, policy promptfilter.ConversationLockPolicy) {
	started := r.clock()
	horizon := policy.TTL
	if policy.UserCooldown > horizon {
		horizon = policy.UserCooldown
	}
	queryCtx, cancel := context.WithTimeout(ctx, promptConversationLockRestoreTimeout)
	rows, err := r.store.ListActivePromptConversationLocks(queryCtx, started.Add(-horizon), database.MaxActivePromptConversationLockRestoreRows)
	cancel()
	if err != nil {
		log.Printf("restore prompt conversation locks failed: %v", err)
		return
	}
	complete := len(rows) < database.MaxActivePromptConversationLockRestoreRows
	type sharedWrite struct {
		key   string
		entry *promptConversationLockEntry
		item  database.PromptConversationLock
		ttl   time.Duration
	}
	var writes []sharedWrite
	var deletes []string
	active := make(map[string]struct{}, len(rows))
	r.mu.Lock()
	// Rows arrive newest first; apply oldest first so the newest row wins.
	for index := len(rows) - 1; index >= 0; index-- {
		row := rows[index]
		if row == nil || row.Status != database.PromptConversationLockStatusActive {
			continue
		}
		ttl := promptConversationLockEffectiveTTL(row.IdentityKind, policy)
		if promptConversationLockExpiredAt(row, ttl, started) {
			continue
		}
		active[row.LockKey] = struct{}{}
		current := r.locks[row.LockKey]
		switch {
		case current != nil && current.item.DecisionID == row.DecisionID:
			current.item.ID = row.ID
			current.item.TriggerCount = row.TriggerCount
			current.item.UnlockCount = row.UnlockCount
			current.item.CreatedAt = row.CreatedAt
			if current.persistedAt.IsZero() {
				current.persistedAt = started
			}
		case current == nil || row.LockedAt.After(current.item.LockedAt):
			entry := &promptConversationLockEntry{item: *row, ttl: ttl, sharedDirty: true, persistedAt: started}
			r.putLocked(row.LockKey, entry)
			writes = append(writes, sharedWrite{key: row.LockKey, entry: entry, item: *row, ttl: ttl})
		}
		if policy.SessionOnly || !promptConversationLockIndexesUser(row) || promptConversationLockExpiredAt(row, policy.UserCooldown, started) {
			continue
		}
		userKey := promptUserCooldownLockKey(row.Platform, row.NewAPIUserID)
		currentUser := r.users[userKey]
		switch {
		case currentUser != nil && currentUser.item.LockKey == row.LockKey && currentUser.item.DecisionID == row.DecisionID:
			if currentUser.persistedAt.IsZero() {
				currentUser.persistedAt = started
			}
		case currentUser == nil || row.LockedAt.After(currentUser.item.LockedAt):
			entry := &promptConversationLockEntry{item: *row, ttl: policy.UserCooldown, sharedDirty: true, persistedAt: started}
			r.users[userKey] = entry
			writes = append(writes, sharedWrite{key: promptConversationLockUserKeyPrefix + userKey, entry: entry, item: *row, ttl: policy.UserCooldown})
		}
	}
	if complete {
		for key, entry := range r.locks {
			if _, ok := active[key]; ok || entry.persistedAt.IsZero() || !entry.persistedAt.Before(started) {
				continue
			}
			r.removeLocked(key)
			deletes = append(deletes, key)
		}
		for userKey, entry := range r.users {
			if _, ok := active[entry.item.LockKey]; ok || entry.persistedAt.IsZero() || !entry.persistedAt.Before(started) {
				continue
			}
			delete(r.users, userKey)
			deletes = append(deletes, promptConversationLockUserKeyPrefix+userKey)
		}
	}
	r.mu.Unlock()
	if shared := r.shared(tc); shared != nil {
		for _, write := range writes {
			if !r.writeShared(ctx, shared, write.key, write.entry, write.item, write.ttl) {
				break
			}
		}
		r.deleteShared(shared, deletes...)
	}
}

// release drops entries an administrator unlocked through this process's
// database handle (or that the table expired). The admin handler deletes the
// lock keys and, through ReleasePromptConversationSharedState, the derived
// user-cooldown and trigger-window keys from the shared cache itself; this
// listener repeats those shared deletes (idempotent) and clears process memory.
func (r *promptConversationLockRuntime) release(tc cache.TokenCache, release database.PromptConversationLockRelease) {
	deletes := make([]string, 0, len(release.LockKeys)*2+1)
	released := make(map[string]struct{}, len(release.LockKeys))
	r.mu.Lock()
	for _, key := range release.LockKeys {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		released[key] = struct{}{}
		r.removeLocked(key)
		delete(r.hits, key)
		deletes = append(deletes, key, promptConversationLockHitsKeyPrefix+key)
	}
	for userKey, entry := range r.users {
		if _, ok := released[entry.item.LockKey]; ok {
			delete(r.users, userKey)
			deletes = append(deletes, promptConversationLockUserKeyPrefix+userKey)
		}
	}
	if platform, userID := strings.TrimSpace(release.Platform), strings.TrimSpace(release.NewAPIUserID); platform != "" && userID != "" {
		userKey := promptUserCooldownLockKey(platform, userID)
		delete(r.users, userKey)
		deletes = append(deletes, promptConversationLockUserKeyPrefix+userKey)
	}
	r.mu.Unlock()
	r.deleteShared(tc, deletes...)
}

// ReleasePromptConversationSharedState deletes, directly from the shared cache,
// the entries derived from released locks that only the relay knows how to
// name: the trigger-window key (h:<lock key>) of every released lock and the
// user-cooldown key (u:<user key>) — for a user-scope release always, for a
// conversation-scope release only when the cached cooldown was created by one
// of the released locks (unlocked carries those lock rows). The admin unlock
// handler calls it after the table update, so an unlock reaches the other
// blue/green slot even when this process never built its lock runtime, whose
// release listener otherwise performs the same deletes. The lock keys
// themselves are deleted by the caller.
func ReleasePromptConversationSharedState(ctx context.Context, tc cache.TokenCache, release database.PromptConversationLockRelease, unlocked ...*database.PromptConversationLock) {
	if tc == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	released := make(map[string]struct{}, len(release.LockKeys))
	deletes := make([]string, 0, len(release.LockKeys)+1+len(unlocked))
	for _, key := range release.LockKeys {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		released[key] = struct{}{}
		deletes = append(deletes, promptConversationLockHitsKeyPrefix+key)
	}
	if platform, userID := strings.ToLower(strings.TrimSpace(release.Platform)), strings.TrimSpace(release.NewAPIUserID); platform != "" && userID != "" {
		deletes = append(deletes, promptConversationLockUserKeyPrefix+promptUserCooldownLockKey(platform, userID))
	}
	for _, item := range unlocked {
		if !promptConversationLockIndexesUser(item) {
			continue
		}
		userKey := promptConversationLockUserKeyPrefix + promptUserCooldownLockKey(item.Platform, item.NewAPIUserID)
		raw, found, err := tc.GetRuntime(ctx, database.PromptConversationLockCacheNamespace, userKey)
		if err != nil || !found {
			continue
		}
		var cached database.PromptConversationLock
		if json.Unmarshal(raw, &cached) != nil {
			continue
		}
		if _, ok := released[strings.ToLower(strings.TrimSpace(cached.LockKey))]; ok {
			deletes = append(deletes, userKey)
		}
	}
	for _, key := range deletes {
		_ = tc.DeleteRuntime(ctx, database.PromptConversationLockCacheNamespace, key)
	}
}

func (r *promptConversationLockRuntime) maybeSweep(policy promptfilter.ConversationLockPolicy) {
	now := r.clock()
	last := r.lastSweep.Load()
	if last != 0 && now.UnixNano()-last < int64(promptConversationLockSweepInterval) {
		return
	}
	if !r.lastSweep.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	cutoff := now.Add(-policy.Window).UnixMilli()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, entry := range r.locks {
		if entry.item.Status != database.PromptConversationLockStatusActive ||
			promptConversationLockExpiredAt(&entry.item, promptConversationLockEffectiveTTL(entry.item.IdentityKind, policy), now) {
			r.removeLocked(key)
		}
	}
	for key, entry := range r.users {
		if promptConversationLockExpiredAt(&entry.item, policy.UserCooldown, now) {
			delete(r.users, key)
		}
	}
	for key, record := range r.hits {
		if len(record.Hits) == 0 || record.Hits[len(record.Hits)-1].At <= cutoff {
			delete(r.hits, key)
		}
	}
	r.sweepRejectedLog(now)
}

// ---------------------------------------------------------------------------
// 指纹冷却身份（首撞只冷指纹）
// ---------------------------------------------------------------------------

// promptFingerprintCoolable reports whether a replay fingerprint names concrete
// prompt text. promptPolicyEvidenceFingerprintFor returns "" when nothing
// could be extracted — the request whose incident lands in the shared
// cyber-insufficient bucket — and such a bucket must never be cooled: one
// cooldown would block every unrelated request that also lacks text.
func promptFingerprintCoolable(fingerprint string) bool {
	if len(fingerprint) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(fingerprint)
	return err == nil
}

// promptConversationFingerprintCooldownIdentity scopes a first-hit fingerprint
// cooldown to the conversation's subject: the verified platform user, or the
// downstream API key of a Codex-local session. It reuses the fingerprint_replay
// row shape so the admin console lists and unlocks it like any replay lock.
func promptConversationFingerprintCooldownIdentity(conversation promptConversationLockIdentity, fingerprint string) (promptConversationLockIdentity, bool) {
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if !promptFingerprintCoolable(fingerprint) {
		return promptConversationLockIdentity{}, false
	}
	subject := ""
	switch conversation.Kind {
	case database.PromptConversationLockIdentityNewAPI:
		if conversation.Platform == "" || conversation.NewAPIUserID == "" {
			return promptConversationLockIdentity{}, false
		}
		subject = "newapi:" + conversation.Platform + ":" + conversation.NewAPIUserID
	case database.PromptConversationLockIdentityCodexSession:
		subject = strings.TrimSpace(conversation.NewAPIUserID)
	}
	if subject == "" {
		return promptConversationLockIdentity{}, false
	}
	return promptConversationLockIdentity{
		Kind:               database.PromptConversationLockIdentityFingerprintReplay,
		LockKey:            promptfilter.StableEvidenceFingerprint(promptConversationLockFingerprintScope, subject+"\x00"+fingerprint),
		Platform:           promptFingerprintReplayPlatform,
		NewAPIUserID:       subject,
		SessionFingerprint: fingerprint[:32],
		SessionHash:        fingerprint,
	}, true
}

func (h *Handler) activeConversationFingerprintCooldown(c *gin.Context, runtime *promptConversationLockRuntime, conversation promptConversationLockIdentity, policy promptfilter.ConversationLockPolicy, signedBody []byte, endpoint, model string) *database.PromptConversationLock {
	ctx := c.Request.Context()
	if !runtime.fingerprintGateOpen(ctx, h.cache) {
		return nil
	}
	identity, ok := promptConversationFingerprintCooldownIdentity(conversation, h.promptConversationCooldownFingerprint(c, signedBody, endpoint, model))
	if !ok {
		return nil
	}
	values, sharedOK := runtime.readShared(ctx, h.cache, []string{identity.LockKey})
	return runtime.lockFor(ctx, h.cache, identity.LockKey, policy.UserCooldown, values, sharedOK)
}

// coolPromptFingerprintAfterFirstCYB handles a CYB that has not yet reached
// ConversationLockTriggerCount: only the exact non-public prompt fingerprint
// is cooled; the conversation and the user stay unlocked.
func (h *Handler) coolPromptFingerprintAfterFirstCYB(c *gin.Context, runtime *promptConversationLockRuntime, conversation promptConversationLockIdentity, policy promptfilter.ConversationLockPolicy, endpoint, model, incidentID, decisionID, requestID string) {
	identity, ok := promptConversationFingerprintCooldownIdentity(conversation, h.promptConversationCooldownFingerprint(c, ingressRequestBody(c, nil), endpoint, model))
	if !ok {
		return
	}
	runtime.activate(context.WithoutCancel(c.Request.Context()), h.cache, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		IncidentID: incidentID, DecisionID: decisionID, RequestID: requestID,
		ReasonCode: promptFingerprintReplayReasonCode, Endpoint: endpoint, Model: model, LockedAt: runtime.clock(),
	}, policy)
}

// ---------------------------------------------------------------------------
// 判锁与加锁入口
// ---------------------------------------------------------------------------

func (h *Handler) activePromptConversationLock(c *gin.Context, cfg promptfilter.Config, signedBody []byte, endpoint, model string) (*database.PromptConversationLock, bool) {
	if h == nil || h.db == nil || c == nil || !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return nil, false
	}
	policy := cfg.Advanced.Enforcement.ConversationLockPolicy()
	runtime := h.promptConversationLocks()
	ctx := c.Request.Context()
	runtime.ensureRestored(ctx, h.cache, policy)
	runtime.maybeSweep(policy)
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody)
	if verified {
		userIdentity, ok := verifiedPromptUserCooldownIdentity(c, policyContext)
		if !ok {
			return nil, false
		}
		conversationIdentity, hasConversationIdentity := verifiedPromptConversationLockIdentity(c, policyContext)
		if policy.SessionOnly {
			if !hasConversationIdentity {
				// Global session-only mode never applies user-wide cooldowns;
				// sessionless requests fall through to per-prompt fingerprint
				// cooldown checked after local evaluation.
				return nil, false
			}
			values, sharedOK := runtime.readShared(ctx, h.cache, []string{conversationIdentity.LockKey})
			if item := runtime.lockFor(ctx, h.cache, conversationIdentity.LockKey, policy.TTL, values, sharedOK); item != nil {
				return promptCyberRestrictionLock(item, true), true
			}
			return nil, false
		}
		keys := make([]string, 0, 2)
		if hasConversationIdentity {
			keys = append(keys, conversationIdentity.LockKey)
		}
		keys = append(keys, promptConversationLockUserKeyPrefix+userIdentity.LockKey)
		values, sharedOK := runtime.readShared(ctx, h.cache, keys)
		if hasConversationIdentity {
			if item := runtime.lockFor(ctx, h.cache, conversationIdentity.LockKey, policy.TTL, values, sharedOK); item != nil {
				return promptCyberRestrictionLock(item, true), true
			}
		}
		if item := runtime.userCooldownFor(ctx, h.cache, userIdentity.LockKey, policy.UserCooldown, values, sharedOK); item != nil {
			return promptCyberRestrictionLock(item, false), true
		}
		// The first-hit fingerprint cooldown (TriggerCount > 1) is checked after
		// local evaluation by activePromptFingerprintCooldown.
		return nil, false
	}

	// 未接入签名 NewAPI 的请求只按 API Key + 客户端会话标识锁定当前会话；不应用
	// 用户级冷却，也不按输入内容冷却，避免共享 Key 下不同用户相互影响。没有会话
	// 标识的请求直接放行，判锁路径不组装检查输入。
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		return nil, false
	}
	values, sharedOK := runtime.readShared(ctx, h.cache, []string{identity.LockKey})
	item := runtime.lockFor(ctx, h.cache, identity.LockKey, policy.TTL, values, sharedOK)
	if item == nil {
		return nil, false
	}
	h.logPromptLockRejected(c, runtime, identity, item, policy, endpoint, model)
	return promptCyberRestrictionLock(item, true), true
}

// activePromptFingerprintCooldown answers the first-hit fingerprint cooldown
// (ConversationLockTriggerCount > 1) of a verified NewAPI request's
// conversation. Callers run it after local evaluation, before forwarding: the
// fingerprint then comes from the learning evidence captured from the
// evaluated envelope, the same source coolPromptFingerprintAfterFirstCYB
// records from. When local evaluation is disabled both fall back to the same
// raw-body capture. Conversation locks and user cooldowns stay in
// activePromptConversationLock, before evaluation. Unsigned requests have no
// fingerprint cooldown and are answered without reading the request body.
func (h *Handler) activePromptFingerprintCooldown(c *gin.Context, cfg promptfilter.Config, signedBody []byte, endpoint, model string) (*database.PromptConversationLock, bool) {
	if h == nil || h.db == nil || c == nil || !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return nil, false
	}
	policy := cfg.Advanced.Enforcement.ConversationLockPolicy()
	if policy.TriggerCount <= 1 && !policy.SessionOnly {
		return nil, false
	}
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, signedBody)
	if !verified {
		return nil, false
	}
	userIdentity, ok := verifiedPromptUserCooldownIdentity(c, policyContext)
	if !ok {
		return nil, false
	}
	identity := userIdentity
	exactConversation := false
	if conversationIdentity, ok := verifiedPromptConversationLockIdentity(c, policyContext); ok {
		identity = conversationIdentity
		exactConversation = true
	}
	if policy.TriggerCount <= 1 && exactConversation {
		return nil, false
	}
	if item := h.activeConversationFingerprintCooldown(c, h.promptConversationLocks(), identity, policy, signedBody, endpoint, model); item != nil {
		return promptCyberRestrictionLock(item, true), true
	}
	return nil, false
}

func (h *Handler) lockPromptConversationAfterUpstreamCYB(c *gin.Context, endpoint, model, incidentID string, metadata newAPIPolicyDecisionMetadata) bool {
	if h == nil || h.db == nil || c == nil || metadata.ReasonCode != newAPIUpstreamCyberPolicyReasonCode || metadata.DecisionID == "" {
		return false
	}
	cfg := h.promptFilterConfigForRequest(c)
	if !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return false
	}
	policy := cfg.Advanced.Enforcement.ConversationLockPolicy()
	policyContext, verified := h.verifyNewAPIPolicyContext(c, cfg.Advanced.NewAPI, ingressRequestBody(c, nil))
	identity := promptConversationLockIdentity{}
	exactConversation := false
	if verified {
		userIdentity, ok := verifiedPromptUserCooldownIdentity(c, policyContext)
		if !ok {
			return false
		}
		identity = userIdentity
		if conversationIdentity, ok := verifiedPromptConversationLockIdentity(c, policyContext); ok {
			identity = conversationIdentity
			exactConversation = true
		}
	} else {
		var ok bool
		identity, ok = promptConversationLockFallbackIdentity(c)
		if !ok {
			return false
		}
		exactConversation = true
	}
	runtime := h.promptConversationLocks()
	ctx := context.WithoutCancel(c.Request.Context())
	if policy.SessionOnly && !exactConversation {
		// Global session-only mode never locks a shared NewAPI user when no
		// session fingerprint is present; cool only the offending prompt fingerprint.
		h.coolPromptFingerprintAfterFirstCYB(c, runtime, identity, policy, endpoint, model, incidentID, metadata.DecisionID, metadata.RequestID)
		return false
	}
	if policy.TriggerCount > 1 &&
		runtime.recordConversationHit(ctx, h.cache, identity.LockKey, metadata.DecisionID, policy) < policy.TriggerCount {
		h.coolPromptFingerprintAfterFirstCYB(c, runtime, identity, policy, endpoint, model, incidentID, metadata.DecisionID, metadata.RequestID)
		return false
	}
	item := runtime.activate(ctx, h.cache, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		IncidentID: incidentID, DecisionID: metadata.DecisionID, RequestID: metadata.RequestID,
		ReasonCode: metadata.ReasonCode, Endpoint: endpoint, Model: model, LockedAt: runtime.clock(),
	}, policy)
	if !exactConversation {
		return false
	}
	return item != nil && item.Status == database.PromptConversationLockStatusActive
}

// lockPromptConversationAfterUnsignedUpstreamCYB counts an upstream CYB against
// the conversation of a request without a verified NewAPI identity and locks
// that conversation once ConversationLockTriggerCount is reached. The identity
// is only the downstream API key plus the client's own session identifier: a
// request without one is neither counted nor locked (nothing keyed by prompt
// content, client IP or the bare API key, which every client behind one shared
// key has in common). It never emits a NewAPI strike.
func (h *Handler) lockPromptConversationAfterUnsignedUpstreamCYB(c *gin.Context, endpoint, model, incidentID string) bool {
	if h == nil || h.db == nil || c == nil {
		return false
	}
	cfg := h.promptFilterConfigForRequest(c)
	if !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return false
	}
	policy := cfg.Advanced.Enforcement.ConversationLockPolicy()
	identity, ok := promptConversationLockFallbackIdentity(c)
	if !ok {
		logPromptLockEvent("no_session", "", requestAPIKeyID(c), endpoint, model, "")
		return false
	}
	requestID := ensurePromptPolicyRequestCorrelationID(c)
	decisionID := "upstream-cy:" + requestID
	runtime := h.promptConversationLocks()
	ctx := context.WithoutCancel(c.Request.Context())
	if policy.TriggerCount > 1 {
		if count := runtime.recordConversationHit(ctx, h.cache, identity.LockKey, decisionID, policy); count < policy.TriggerCount {
			logPromptLockEvent("hit", identity.SessionHash, requestAPIKeyID(c), endpoint, model,
				fmt.Sprintf(" count=%d trigger_count=%d", count, policy.TriggerCount))
			return false
		}
	}
	item := runtime.activate(ctx, h.cache, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		IncidentID: incidentID, DecisionID: decisionID, RequestID: requestID,
		ReasonCode: newAPIUpstreamCyberPolicyReasonCode, Endpoint: endpoint, Model: model, LockedAt: runtime.clock(),
	}, policy)
	locked := item != nil && item.Status == database.PromptConversationLockStatusActive
	if locked {
		logPromptLockEvent("locked", identity.SessionHash, requestAPIKeyID(c), endpoint, model,
			fmt.Sprintf(" ttl_seconds=%d", int64(policy.TTL/time.Second)))
	}
	return locked
}

// ---------------------------------------------------------------------------
// 未签名会话锁日志（[PromptLock]）
//
// 只打印事件名、会话标识的 session_hash（不打印原始标识）、api_key_id、入口路径、
// 模型与计数/剩余秒数；不打印请求内容、IP 或 Key。
// ---------------------------------------------------------------------------

const (
	// promptLockRejectedLogInterval allows at most one rejected line per
	// conversation per interval, so a client retry loop cannot flood the log;
	// the next line carries how many were suppressed.
	promptLockRejectedLogInterval = 10 * time.Second
	// promptLockRejectedLogRetention keeps a conversation's suppressed count
	// across quiet periods; older entries are dropped by the sweep.
	promptLockRejectedLogRetention = 10 * time.Minute
)

type promptLockRejectedLogEntry struct {
	last       time.Time
	suppressed int
}

func logPromptLockEvent(event, sessionHash string, apiKeyID int64, endpoint, model, detail string) {
	session := ""
	if sessionHash != "" {
		session = " session_hash=" + sessionHash
	}
	log.Printf("[PromptLock] event=%s%s api_key_id=%d endpoint=%q model=%q%s", event, session, apiKeyID, endpoint, model, detail)
}

// admitRejectedLog reports whether a rejected line for the conversation may be
// written at now, and how many lines were suppressed since the previous one.
func (r *promptConversationLockRuntime) admitRejectedLog(key string, now time.Time) (bool, int) {
	r.rejectedLogMu.Lock()
	defer r.rejectedLogMu.Unlock()
	if r.rejectedLog == nil {
		r.rejectedLog = make(map[string]promptLockRejectedLogEntry)
	}
	entry, exists := r.rejectedLog[key]
	if exists && now.Sub(entry.last) < promptLockRejectedLogInterval {
		entry.suppressed++
		r.rejectedLog[key] = entry
		return false, 0
	}
	r.rejectedLog[key] = promptLockRejectedLogEntry{last: now}
	return true, entry.suppressed
}

func (r *promptConversationLockRuntime) sweepRejectedLog(now time.Time) {
	r.rejectedLogMu.Lock()
	defer r.rejectedLogMu.Unlock()
	for key, entry := range r.rejectedLog {
		if now.Sub(entry.last) >= promptLockRejectedLogRetention {
			delete(r.rejectedLog, key)
		}
	}
}

// logPromptLockRejected writes the rate-limited rejected line for an unsigned
// request stopped before forwarding because its conversation is locked.
func (h *Handler) logPromptLockRejected(c *gin.Context, runtime *promptConversationLockRuntime, identity promptConversationLockIdentity, item *database.PromptConversationLock, policy promptfilter.ConversationLockPolicy, endpoint, model string) {
	admitted, suppressed := runtime.admitRejectedLog(identity.LockKey, runtime.clock())
	if !admitted {
		return
	}
	retryAfter := int64(0)
	if remaining := time.Until(item.LockedAt.Add(policy.TTL)); remaining > 0 {
		retryAfter = int64((remaining + time.Second - 1) / time.Second)
	}
	logPromptLockEvent("rejected", identity.SessionHash, requestAPIKeyID(c), endpoint, model,
		fmt.Sprintf(" retry_after_seconds=%d suppressed=%d", retryAfter, suppressed))
}

// promptGuardBlockHasLocalEvidence 判断最终 block 是否有本地检测证据(规则命中/
// 终局类别/分类器信号)支撑。仅由外部审核层产生的 block——审核模型对本地放行的
// 请求打了 flag,或 fail-closed 下审核调用本身失败——只拒绝当次请求,不触发会话
// 锁:概率型审核分数(如 moderation 各分类阈值)对正常会话存在误报,
// finalizePromptGuardDecision 也早已把这类命中归为不计违规笔数的弱证据。
// 一次误报锁死整段会话七天,代价与证据强度不匹配(issue #527)。
func promptGuardBlockHasLocalEvidence(decision promptfilter.Decision, verdict promptfilter.Verdict) bool {
	if decision.PrimaryDetector == promptGuardDetectorExternalReview {
		return false
	}
	if verdict.Reviewed && verdict.ReviewError != "" && len(verdict.Matched) == 0 &&
		!verdict.TerminalStrictHit && !verdict.TerminalCategoryHit {
		return false
	}
	return true
}

// lockPromptConversationOnLocalBlock 在本地规则判定 block 时立即锁定会话,
// 使风险在**发往上游供应商之前**就被扼杀。
//
// 为什么必须前置:纯正则单轮命中率有限(见 promptfilter 对抗性基线,12 种绕过
// 变形仅 3 种被拦),攻击者只要改写措辞、拆词、换语言就能让下一条请求穿透本地
// 规则打到上游,从而产生真实的 cyber_policy 封号信号。等上游返回 CYB 再锁,
// 风险已经泄露。会话级封锁把"逐条命中"变成"一次命中即封死整段会话",这是纵深
// 防御里唯一能覆盖未知变形的一层。
func (h *Handler) lockPromptConversationOnLocalBlock(c *gin.Context, cfg promptfilter.Config, signedBody []byte, endpoint, model string, decision promptfilter.Decision, verdict promptfilter.Verdict) bool {
	if h == nil || h.db == nil || c == nil || !cfg.Advanced.Enforcement.ConversationLockEnabled {
		return false
	}
	// 辅助层拦截(prompt_context_blocked)判的是工具 / 应用带来的内容,不是用户
	// 本人的提示词:只拦下本次请求,不锁会话,也不写用户冷却和指纹冷却。
	if promptContextBlockDecision(decision) {
		return false
	}
	if !promptGuardBlockHasLocalEvidence(decision, verdict) {
		return false
	}
	identity, ok := h.resolvePromptConversationLockIdentity(c, cfg, signedBody)
	if !ok {
		return false
	}
	reasonCode := strings.TrimSpace(decision.ReasonCode)
	if reasonCode == "" {
		reasonCode = "local_prompt_block"
	}
	// 每次本地 block 使用独立的决策 ID,使 trigger_count 如实反映命中次数;
	// 同一请求重放则保持幂等。
	decisionID := "local-block:" + ensurePromptPolicyRequestCorrelationID(c)
	runtime := h.promptConversationLocks()
	item := runtime.activate(context.WithoutCancel(c.Request.Context()), h.cache, database.PromptConversationLockInput{
		LockKey: identity.LockKey, IdentityKind: identity.Kind,
		Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
		SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
		DecisionID: decisionID, ReasonCode: reasonCode,
		Endpoint: endpoint, Model: model, LockedAt: runtime.clock(),
	}, cfg.Advanced.Enforcement.ConversationLockPolicy())
	return item != nil && item.Status == database.PromptConversationLockStatusActive
}

func (h *Handler) rejectLockedPromptConversation(c *gin.Context, cfg promptfilter.Config, signedBody, responseBody []byte, endpoint, model string) bool {
	item, locked := h.activePromptConversationLock(c, cfg, signedBody, endpoint, model)
	if !locked {
		return false
	}
	return h.respondPromptCyberRestriction(c, cfg, item, signedBody, responseBody, endpoint, model)
}

// rejectPromptFingerprintCooldown is the post-evaluation counterpart of
// rejectLockedPromptConversation for the first-hit fingerprint cooldown.
func (h *Handler) rejectPromptFingerprintCooldown(c *gin.Context, cfg promptfilter.Config, signedBody, responseBody []byte, endpoint, model string) bool {
	item, locked := h.activePromptFingerprintCooldown(c, cfg, signedBody, endpoint, model)
	if !locked {
		return false
	}
	return h.respondPromptCyberRestriction(c, cfg, item, signedBody, responseBody, endpoint, model)
}

func (h *Handler) respondPromptCyberRestriction(c *gin.Context, cfg promptfilter.Config, item *database.PromptConversationLock, signedBody, responseBody []byte, endpoint, model string) bool {
	restriction := promptCyberRestrictionDecision(item, cfg)
	profile := strings.ToLower(strings.TrimSpace(cfg.Advanced.Guard.DefaultProfile))
	switch profile {
	case promptfilter.GuardProfileBalanced, promptfilter.GuardProfileStrict, promptfilter.GuardProfileResearch:
	default:
		profile = promptfilter.GuardProfileBalanced
	}
	decision := promptfilter.Decision{
		Action: promptfilter.ActionBlock, Profile: profile,
		ReasonCode: restriction.ReasonCode, StrikeEligible: false, Terminal: true,
	}
	verdict := promptfilter.Verdict{Action: promptfilter.ActionBlock, Reason: restriction.Message, FullText: restriction.ReasonCode}
	if h.sendNewAPIPromptCyberRestriction(c, cfg, decision, verdict, responseBody, endpoint, model, signedBody, restriction) {
		return true
	}
	writePromptCyberRestrictionHeaders(c, restriction)
	apiErr := unsignedPromptCyberRestrictionAPIError(restriction)
	if requestUsesAnthropicErrorEnvelope(c) {
		c.JSON(http.StatusBadRequest, gin.H{"type": "error", "error": gin.H{
			"type": string(apiErr.Type), "message": apiErr.Message, "details": apiErr.Details,
		}})
		return true
	}
	api.SendErrorWithStatus(c, apiErr, http.StatusBadRequest)
	return true
}
