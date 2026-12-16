package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// Only these settings belong to the live front end or to independent
// controls. Nil means the whole subtree; shared objects use a field mask.
var promptSettingFields = map[string][]string{
	"template_block_enabled": nil, "keyword_preblock": nil,
	"sidecar": {"base_url"},
	"enforcement": {
		"local_block_message", "conversation_lock_enabled", "conversation_lock_ttl_hours",
		"conversation_lock_ttl_minutes", "conversation_lock_trigger_count", "conversation_lock_window_minutes",
		"user_cyber_cooldown_minutes", "session_only_enforcement", "cyb_strike_enabled",
	},
	"output": nil, "intelligence": nil,
}

type promptSettingsObject map[string]json.RawMessage

func decodePromptSettings(raw string) (promptSettingsObject, error) {
	obj := promptSettingsObject{}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
			return nil, errors.New("invalid prompt settings object")
		}
	}
	return obj, nil
}

func publicPromptSettings(raw string) string {
	doc, err := promptfilter.ParseAdvancedConfigDocument(raw)
	if err != nil {
		return "{}"
	}
	obj, err := decodePromptSettings(doc.Raw)
	if err != nil {
		return "{}"
	}
	visible := promptSettingsObject{}
	for name, fields := range promptSettingFields {
		if fields == nil {
			visible[name] = obj[name]
			continue
		}
		values, _ := decodePromptSettings(string(obj[name]))
		selected := promptSettingsObject{}
		for _, field := range fields {
			if value, ok := values[field]; ok {
				selected[field] = value
			}
		}
		visible[name], _ = json.Marshal(selected)
	}
	result, _ := json.Marshal(visible)
	return string(result)
}

// Validate and normalize using the shared document parser, but persist only
// changed live fields. Its expanded defaults must not overwrite dormant
// settings, including nested sidecar and enforcement fields used on rollback.
func mergePromptSettings(base, raw string) (promptfilter.AdvancedConfigDocument, error) {
	var empty promptfilter.AdvancedConfigDocument
	patch, err := decodePromptSettings(raw)
	if err != nil || len(patch) == 0 {
		return empty, errors.New("empty prompt settings patch")
	}
	original, err := decodePromptSettings(base)
	if err != nil {
		return empty, err
	}
	for name, value := range patch {
		fields, ok := promptSettingFields[name]
		if !ok {
			return empty, errors.New("unsupported prompt setting")
		}
		if fields != nil {
			updates, err := decodePromptSettings(string(value))
			if err != nil {
				return empty, err
			}
			if address, changed := updates["base_url"]; name == "sidecar" && changed {
				var base string
				if json.Unmarshal(address, &base) != nil || !validGuardV2Origin(base) {
					return empty, errors.New("invalid external review origin")
				}
			}
			for field := range updates {
				if !slices.Contains(fields, field) {
					return empty, errors.New("unsupported prompt setting")
				}
			}
		}
	}
	doc, err := promptfilter.MergeAdvancedConfigDocument(base, raw)
	if err != nil {
		return empty, err
	}
	normalized, err := decodePromptSettings(doc.Raw)
	if err != nil {
		return empty, err
	}
	for name, value := range patch {
		if promptSettingFields[name] == nil {
			original[name] = normalized[name]
			continue
		}
		stored, err := decodePromptSettings(string(original[name]))
		if err != nil {
			return empty, err
		}
		updated, _ := decodePromptSettings(string(normalized[name]))
		changes, _ := decodePromptSettings(string(value))
		for field := range changes {
			if v, ok := updated[field]; ok {
				stored[field] = v
			} else {
				delete(stored, field)
			}
		}
		original[name], err = json.Marshal(stored)
		if err != nil {
			return empty, err
		}
	}
	persisted, err := json.Marshal(original)
	if err != nil {
		return empty, err
	}
	doc.Raw = string(persisted)
	return doc, nil
}

// Do not persist an arbitrary destination for the internal bearer token,
// even when a server-side environment override currently takes precedence.
func validGuardV2Origin(base string) bool {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.ContainsAny(base, "?#") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.HasSuffix(u.Host, ":") ||
		(u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback()) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n != 0
	}
	return true
}

type promptFilterLogsResponse struct {
	Logs     []*database.PromptFilterLog `json:"logs"`
	Total    int                         `json:"total"`
	Page     int                         `json:"page"`
	PageSize int                         `json:"page_size"`
}

type promptPolicyIncidentsResponse struct {
	Incidents []*database.PromptPolicyIncident `json:"incidents"`
	Total     int                              `json:"total"`
	Page      int                              `json:"page"`
	PageSize  int                              `json:"page_size"`
}

type promptPolicyIncidentDetailResponse struct {
	Incident  *database.PromptPolicyIncident        `json:"incident"`
	Matches   json.RawMessage                       `json:"matches"`
	Candidate *database.PromptRuleCandidate         `json:"candidate,omitempty"`
	Evidence  *database.PromptRuleCandidateEvidence `json:"evidence,omitempty"`
	// RiskSubjects 是该 CY 关联的画像主体（人员 / 会话 / Key / IP / 上游账号），
	// 让归因时能直接看到并跳到对应的人员画像。
	RiskSubjects []database.PromptRiskIncidentSubject `json:"risk_subjects"`
}

type promptPolicyAuditQueueHealth struct {
	Enqueued      uint64 `json:"enqueued"`
	Completed     uint64 `json:"completed"`
	DroppedHigh   uint64 `json:"dropped_high"`
	DroppedLow    uint64 `json:"dropped_low"`
	Failed        uint64 `json:"failed"`
	PendingHigh   int    `json:"pending_high"`
	PendingLow    int    `json:"pending_low"`
	RetainedBytes int64  `json:"retained_bytes"`
}

type promptPolicyAuditHealthResponse struct {
	OK                      bool                         `json:"ok"`
	Status                  string                       `json:"status"`
	StorageReady            bool                         `json:"storage_ready"`
	PromptFilterEnabled     bool                         `json:"prompt_filter_enabled"`
	ConversationLockEnabled bool                         `json:"conversation_lock_enabled"`
	IncidentCount           int                          `json:"incident_count"`
	LatestIncidentID        string                       `json:"latest_incident_id,omitempty"`
	LatestIncidentAt        *time.Time                   `json:"latest_incident_at,omitempty"`
	Queue                   promptPolicyAuditQueueHealth `json:"queue"`
}

var matchImageTemplates = promptfilter.MatchBlockedTemplates

func (h *Handler) inspectImageStudioPromptFilter(c *gin.Context, prompt, style, model string, keyID int64, keyName string, keyMasked string) bool {
	endpoint := "/api/admin/images/jobs"
	if strings.HasSuffix(c.FullPath(), "/images/edit-jobs") || strings.HasSuffix(strings.TrimRight(c.Request.URL.Path, "/"), "/images/edit-jobs") {
		endpoint = "/api/admin/images/edit-jobs"
	}
	return h.inspectImagePromptFilter(c, prompt, style, model, keyID, keyName, keyMasked, endpoint, nil, false)
}

func (h *Handler) inspectImagePromptFilter(c *gin.Context, prompt, style, model string, keyID int64, keyName string, keyMasked string, endpoint string, writeBlock func(*gin.Context), _ bool) bool {
	if h == nil || h.store == nil {
		return false
	}
	cfg := h.store.GetPromptFilterConfigSnapshot()
	if !cfg.Enabled {
		return false
	}
	localOnly := false
	if binding, ok := h.store.GetPromptFilterNewAPIBinding(keyID); ok && binding.Enabled {
		if binding.PromptFilterScope == database.PromptFilterScopeOff {
			return false
		}
		localOnly = binding.PromptFilterScope == database.PromptFilterScopeLocalOnly
	}
	active, _, _ := h.guardV2Control.Snapshot()
	var blockSource, blockReason string
	if cfg.Advanced.TemplateBlockEnabled {
		digests := promptfilter.TemplateTextDigests(proxy.AppendImageStyleToPrompt(prompt, style))
		if matchImageTemplates(digests) {
			blockSource, blockReason = "template_block", "prompt_policy_template_block"
		}
	}
	if blockSource == "" && promptfilter.KeywordPreblockEnabled(cfg) {
		// Keep user segments separate; the style prefix is gateway-generated.
		hit := promptfilter.MatchKeywordPreblock(cfg, []promptfilter.KeywordPreblockSegment{
			{Source: "prompt", Text: prompt}, {Source: "style", Text: style},
		})
		promptfilter.RecordKeywordPreblock(hit)
		if hit.Matched && hit.Mode == promptfilter.KeywordPreblockModeBlock {
			blockSource, blockReason = "keyword_block", "prompt_policy_keyword_block"
		}
	}
	var incomplete bool
	if blockSource == "" && active && !localOnly {
		// Edit jobs require reference images. The text-only checker cannot
		// establish coverage, so never send or accept a partial review.
		if strings.HasSuffix(endpoint, "/edit-jobs") {
			incomplete = true
		} else {
			blocked, missing := h.guardV2Control.CheckImagePrompt(c, cfg, prompt, style)
			incomplete = missing
			if blocked {
				blockSource, blockReason = "guard_v2", "prompt_policy_v2_block"
			}
		}
	}
	if blockSource != "" {
		// Only reject this request; never retain image prompt content.
		if cfg.LogMatches {
			h.recordPromptFilterLog(c, &database.PromptFilterLogInput{
				Source:          blockSource,
				ReasonCode:      blockReason,
				Endpoint:        endpoint,
				Model:           model,
				Action:          promptfilter.ActionBlock,
				Mode:            promptfilter.ModeBlock,
				MatchedPatterns: "[]",
				APIKeyID:        keyID,
				APIKeyName:      keyName,
				APIKeyMasked:    keyMasked,
				ClientIP:        c.ClientIP(),
			})
		}
		writeImagePromptBlock(c, writeBlock, strings.TrimSpace(cfg.Advanced.Enforcement.LocalBlockMessage))
		return true
	}
	if incomplete {
		c.Header("Retry-After", "1")
		writeError(c, http.StatusServiceUnavailable, "Prompt 检查暂时不可用，请稍后重试")
	}
	return incomplete
}

func writeImagePromptBlock(c *gin.Context, writeBlock func(*gin.Context), message string) {
	if writeBlock != nil {
		writeBlock(c)
		return
	}
	if message == "" {
		message = "Prompt 被检查规则拦截"
	}
	writeError(c, http.StatusBadRequest, message)
}

func (h *Handler) recordPromptFilterLog(c *gin.Context, input *database.PromptFilterLogInput) {
	if h == nil || h.db == nil || input == nil {
		return
	}
	priority := database.PromptFilterLogPriorityLow
	if input.Action == promptfilter.ActionWarn || input.Action == promptfilter.ActionBlock {
		priority = database.PromptFilterLogPriorityHigh
	}
	_ = h.db.EnqueuePromptFilterLog(input, priority)
}

func (h *Handler) ListPromptFilterLogs(c *gin.Context) {
	page := positiveQueryInt(c, "page", 1)
	pageSize := positiveQueryInt(c, "page_size", positiveQueryInt(c, "limit", 100))
	apiKeyID := int64(0)
	if raw := strings.TrimSpace(c.Query("api_key_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			apiKeyID = parsed
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	logs, total, err := h.db.ListPromptFilterLogsPage(ctx, database.PromptFilterLogQuery{
		Page:                page,
		PageSize:            pageSize,
		Source:              c.Query("source"),
		Action:              c.Query("action"),
		Endpoint:            c.Query("endpoint"),
		Model:               c.Query("model"),
		APIKeyID:            apiKeyID,
		Query:               c.Query("q"),
		ReviewState:         c.Query("reviewed"),
		ReviewResult:        c.Query("review_result"),
		ExcludeIntelligence: true,
	})
	if err != nil {
		writeInternalError(c, err)
		return
	}
	if logs == nil {
		logs = []*database.PromptFilterLog{}
	}
	c.JSON(http.StatusOK, promptFilterLogsResponse{Logs: logs, Total: total, Page: page, PageSize: pageSize})
}

func (h *Handler) ClearPromptFilterLogs(c *gin.Context) {
	// 手动清空改为后台分批删除：几十万行日志在一条 DELETE + 10s 请求超时下清不完，
	// 现在立即返回并在后台以 5000 行/批清理；与 CY 关联的日志一律跳过。
	filter := database.PromptLogPurgeFilter{}
	message := "Prompt 检查日志已开始后台清理；CY 关联日志、风险画像和上游 CY 事件已保留"
	source := strings.ToLower(strings.TrimSpace(c.Query("source")))
	if source != "" {
		if source != "local_filter" {
			writeError(c, http.StatusBadRequest, "source 仅支持 local_filter")
			return
		}
		filter.Source = source
		message = "本地过滤与异步审计日志已开始后台清理；CY 关联日志和风险画像已保留"
	} else {
		switch strings.ToLower(strings.TrimSpace(c.Query("reviewed"))) {
		case "":
		case "true", "reviewed":
			reviewed := true
			filter.Reviewed = &reviewed
			message = "外部模型复核历史已开始后台清理；CY 关联日志和风险画像已保留"
		case "false", "not_reviewed":
			reviewed := false
			filter.Reviewed = &reviewed
			message = "本地过滤与异步审计日志已开始后台清理；CY 关联日志和风险画像已保留"
		default:
			writeError(c, http.StatusBadRequest, "reviewed 必须为 true 或 false")
			return
		}
	}
	cutoff := time.Now().Add(time.Second)
	if !h.startPromptLogPurge(func(ctx context.Context) {
		started := time.Now()
		result, err := h.db.PurgePromptFilterLogs(ctx, cutoff, filter, promptLogPurgeBatchSize, promptLogPurgeBatchPause)
		if err != nil {
			log.Printf("[prompt-retention] 手动清空日志失败: %v（已删 %d 行）", err, result.Logs)
			return
		}
		log.Printf("[prompt-retention] 手动清空日志完成: 删除 %d 行, batches=%d, %s", result.Logs, result.Batches, time.Since(started).Round(time.Millisecond))
	}) {
		writeError(c, http.StatusConflict, "已有清理任务在运行，请稍后再试")
		return
	}
	writeMessage(c, http.StatusOK, message)
}

func (h *Handler) ClearPromptPolicyIncidents(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	if err := h.db.ClearPromptPolicyIncidents(ctx); err != nil {
		writeInternalError(c, err)
		return
	}
	writeMessage(c, http.StatusOK, "上游 CY 事件已清空；风险画像已保留")
}

func (h *Handler) DeletePromptPolicyIncident(c *gin.Context) {
	incidentID := strings.TrimSpace(c.Param("incident_id"))
	if incidentID == "" {
		writeError(c, http.StatusBadRequest, "incident_id 不能为空")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	if err := h.db.DeletePromptPolicyIncident(ctx, incidentID); errors.Is(err, sql.ErrNoRows) {
		writeError(c, http.StatusNotFound, "CY 事件不存在或已删除")
		return
	} else if err != nil {
		writeInternalError(c, err)
		return
	}
	writeMessage(c, http.StatusOK, "CY 事件已删除；风险画像和学习证据已保留")
}

func (h *Handler) GetPromptPolicyAuditHealth(c *gin.Context) {
	if h == nil || h.db == nil {
		writeError(c, http.StatusServiceUnavailable, "CY 审计存储不可用")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	incidents, total, err := h.db.ListPromptPolicyIncidentsPage(ctx, database.PromptPolicyIncidentQuery{Page: 1, PageSize: 1})
	if err != nil {
		writeInternalError(c, err)
		return
	}
	stats := h.db.PromptFilterAuditStats()
	cfg := promptfilter.DefaultConfig()
	if h.store != nil {
		cfg = h.store.GetPromptFilterConfig()
	}
	response := promptPolicyAuditHealthResponse{
		OK: true, Status: "healthy", StorageReady: true,
		PromptFilterEnabled:     cfg.Enabled,
		ConversationLockEnabled: cfg.Advanced.Enforcement.ConversationLockEnabled,
		IncidentCount:           total,
		Queue: promptPolicyAuditQueueHealth{
			Enqueued: stats.Enqueued, Completed: stats.Completed, DroppedHigh: stats.DroppedHigh,
			DroppedLow: stats.DroppedLow, Failed: stats.Failed, PendingHigh: stats.PendingHigh,
			PendingLow: stats.PendingLow, RetainedBytes: stats.RetainedBytes,
		},
	}
	if stats.DroppedHigh > 0 || stats.Failed > 0 {
		response.OK = false
		response.Status = "degraded"
	}
	if len(incidents) > 0 && incidents[0] != nil {
		response.LatestIncidentID = incidents[0].IncidentID
		latest := incidents[0].CreatedAt
		response.LatestIncidentAt = &latest
	}
	c.JSON(http.StatusOK, response)
}

func (h *Handler) ListPromptPolicyIncidents(c *gin.Context) {
	page := positiveQueryInt(c, "page", 1)
	pageSize := positiveQueryInt(c, "page_size", positiveQueryInt(c, "limit", 20))
	apiKeyID := int64(0)
	if raw := strings.TrimSpace(c.Query("api_key_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			apiKeyID = parsed
		}
	}
	accountID := int64(0)
	if raw := strings.TrimSpace(c.Query("account_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			accountID = parsed
		}
	}
	var localMiss *bool
	if raw := strings.TrimSpace(c.Query("local_miss")); raw != "" {
		if parsed, err := strconv.ParseBool(raw); err == nil {
			localMiss = &parsed
		}
	}
	evaluationState := strings.TrimSpace(c.Query("evaluation_state"))
	if evaluationState == "" {
		evaluationState = strings.TrimSpace(c.Query("status"))
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	incidents, total, err := h.db.ListPromptPolicyIncidentsPage(ctx, database.PromptPolicyIncidentQuery{
		Page: page, PageSize: pageSize, Endpoint: c.Query("endpoint"), Model: c.Query("model"), APIKeyID: apiKeyID, AccountID: accountID,
		EvaluationState: evaluationState, Outcome: c.Query("outcome"), LocalComparison: c.Query("local_comparison"), LocalMiss: localMiss, Query: c.Query("q"),
	})
	if err != nil {
		writeInternalError(c, err)
		return
	}
	if incidents == nil {
		incidents = []*database.PromptPolicyIncident{}
	}
	for _, incident := range incidents {
		h.enrichPromptPolicyIncidentRouting(incident)
	}
	c.JSON(http.StatusOK, promptPolicyIncidentsResponse{Incidents: incidents, Total: total, Page: page, PageSize: pageSize})
}

func (h *Handler) GetPromptPolicyIncident(c *gin.Context) {
	incidentID := strings.TrimSpace(c.Param("incident_id"))
	if incidentID == "" {
		writeError(c, http.StatusBadRequest, "缺少 incident_id")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	incident, err := h.db.GetPromptPolicyIncident(ctx, incidentID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(c, http.StatusNotFound, "CY 事件不存在")
		return
	}
	if err != nil {
		writeInternalError(c, err)
		return
	}
	h.enrichPromptPolicyIncidentRouting(incident)
	matches := json.RawMessage(incident.LocalMatchedPatterns)
	if !json.Valid(matches) {
		matches = json.RawMessage("[]")
	}
	response := promptPolicyIncidentDetailResponse{Incident: incident, Matches: matches, RiskSubjects: []database.PromptRiskIncidentSubject{}}
	if subjects, subjectsErr := h.db.ListPromptRiskSubjectsForIncident(ctx, incidentID); subjectsErr == nil {
		response.RiskSubjects = subjects
	}
	if incident.CandidateID > 0 {
		if candidate, candidateErr := h.db.GetPromptRuleCandidate(ctx, incident.CandidateID); candidateErr == nil {
			response.Candidate = candidate
		}
		if incident.CandidateEvidenceID > 0 {
			if item, evidenceErr := h.db.GetPromptRuleCandidateEvidence(ctx, incident.CandidateEvidenceID); evidenceErr == nil && item.CandidateID == incident.CandidateID {
				response.Evidence = item
			}
		}
	}
	c.JSON(http.StatusOK, response)
}

func (h *Handler) enrichPromptPolicyIncidentRouting(incident *database.PromptPolicyIncident) {
	if incident == nil {
		return
	}
	hasEventSnapshot := strings.TrimSpace(incident.AccountName) != "" ||
		strings.TrimSpace(incident.AccountPlatform) != "" ||
		len(incident.AccountGroupIDs) > 0 || len(incident.AccountGroupNames) > 0 ||
		len(incident.APIKeyAllowedGroupIDs) > 0 || len(incident.APIKeyAllowedGroupNames) > 0
	if hasEventSnapshot {
		incident.RoutingSnapshotState = "event_snapshot"
		return
	}
	if h == nil || h.store == nil {
		incident.RoutingSnapshotState = "unavailable"
		return
	}

	inferred := false
	if incident.AccountID > 0 {
		if account := h.store.FindByID(incident.AccountID); account != nil {
			account.Mu().RLock()
			incident.AccountName = strings.TrimSpace(account.Email)
			incident.AccountPlatform = strings.TrimSpace(account.UpstreamType)
			account.Mu().RUnlock()
			if incident.AccountPlatform == "" {
				incident.AccountPlatform = database.UpstreamChannelCodex
			}
			incident.AccountGroupIDs = account.GroupIDSnapshot()
			incident.AccountGroupNames = h.store.ResolveGroupNames(incident.AccountGroupIDs)
			inferred = true
		}
	}
	if incident.APIKeyID > 0 {
		incident.APIKeyAllowedGroupIDs = h.store.GetAPIKeyAllowedGroups(incident.APIKeyID)
		incident.APIKeyAllowedGroupNames = h.store.ResolveGroupNames(incident.APIKeyAllowedGroupIDs)
		if len(incident.APIKeyAllowedGroupIDs) > 0 {
			inferred = true
		}
	}
	if inferred {
		incident.RoutingSnapshotState = "current_inferred"
		return
	}
	incident.RoutingSnapshotState = "unavailable"
}

// MatchPromptFilterLog 按时间/端点/APIKey 找到与某次请求最接近的一条提示词过滤日志，
// 用于「使用统计」里点击 cyber_policy 报错时查看触发的完整请求内容。
// GET /api/prompt-filter/logs/match?at=<RFC3339>&endpoint=&api_key_id=&source=
func (h *Handler) MatchPromptFilterLog(c *gin.Context) {
	atRaw := strings.TrimSpace(c.Query("at"))
	if atRaw == "" {
		writeError(c, http.StatusBadRequest, "缺少 at 参数")
		return
	}
	at, err := time.Parse(time.RFC3339, atRaw)
	if err != nil {
		writeError(c, http.StatusBadRequest, "at 参数格式无效（需 RFC3339）")
		return
	}
	source := strings.TrimSpace(c.Query("source"))
	if source == "" {
		source = "upstream_cyber_policy"
	}
	apiKeyID := int64(0)
	if raw := strings.TrimSpace(c.Query("api_key_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			apiKeyID = parsed
		}
	}
	windowSeconds := positiveQueryInt(c, "window", 15)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	log, err := h.db.FindNearestPromptFilterLog(ctx, at, source, strings.TrimSpace(c.Query("endpoint")), apiKeyID, windowSeconds)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"found": log != nil, "log": log, "legacy_inferred": log != nil})
}

func (h *Handler) TestKeywordPreblock(c *gin.Context) {
	var req struct {
		Config *promptfilter.KeywordPreblockConfig `json:"keyword_preblock"`
		Text   string                              `json:"text"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Config == nil {
		writeError(c, http.StatusBadRequest, "keyword_preblock 请求体无效")
		return
	}
	if strings.TrimSpace(req.Text) == "" || len([]rune(req.Text)) > 20000 {
		writeError(c, http.StatusBadRequest, "text 需为 1 至 20000 个字符")
		return
	}
	hit, err := promptfilter.TestKeywordPreblock(*req.Config, req.Text)
	if err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, hit)
}

func (h *Handler) GetKeywordPreblockStats(c *gin.Context) {
	c.JSON(http.StatusOK, promptfilter.KeywordPreblockStatsSnapshot())
}

func positiveQueryInt(c *gin.Context, key string, fallback int) int {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
