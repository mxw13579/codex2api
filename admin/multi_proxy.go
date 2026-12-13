package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy/wsrelay"
	"github.com/gin-gonic/gin"
)

func (h *Handler) GetAccountProxyMonitor(c *gin.Context) {
	ids, err := parseAccountListIDs(c.Query("ids"))
	if err != nil || len(ids) == 0 || len(ids) > accountListPageMax {
		writeError(c, http.StatusBadRequest, "请选择 1 至 500 个账号")
		return
	}
	var snapshots map[int64]auth.MultiProxySnapshot
	now := time.Now()
	if c.Query("observations") == "1" {
		var detailID int64
		if raw := c.Query("detail_id"); raw != "" {
			detailID, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || detailID <= 0 || !slices.Contains(ids, detailID) {
				writeError(c, http.StatusBadRequest, "detail_id 必须是所选账号之一")
				return
			}
		}
		snapshots = h.store.ProxyObservationSnapshots(ids, now, detailID)
	} else {
		snapshots = h.store.MultiProxySnapshots(ids, now)
	}
	for id, snapshot := range snapshots {
		wsrelay.GetManager().FillProxyConnections(id, snapshot.Exits)
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"accounts": snapshots})
}

func supportsMultiProxy(row *database.AccountRow) bool {
	upstream := strings.TrimSpace(row.GetCredential("upstream_type"))
	return !isAgentIdentityCredentialRow(row) && strings.EqualFold(row.Platform, "openai") && strings.EqualFold(row.Type, "oauth") &&
		(upstream == "" || strings.EqualFold(upstream, database.UpstreamChannelCodex))
}

// 排空状态只在详情的 egress_runtime 公开，未加载账号仍需用它计算可用容量。
type accountMultiProxyResponse struct {
	Enabled     bool                   `json:"enabled"`
	Proxies     []auth.MultiProxyEntry `json:"proxies"`
	drainingIDs []int64
}

func accountMultiProxy(row *database.AccountRow) *accountMultiProxyResponse {
	raw := row.GetCredential(auth.MultiProxyCredentialKey)
	if raw == "" || !supportsMultiProxy(row) {
		return nil
	}
	cfg := auth.ParseMultiProxyConfig(raw)
	return &accountMultiProxyResponse{Enabled: cfg.Enabled, Proxies: cfg.Proxies, drainingIDs: cfg.DrainingIDs}
}

func multiProxyUnavailable(row *database.ProxyRow) bool {
	return !row.Enabled || strings.EqualFold(strings.TrimSpace(row.TestStatus), database.ProxyTestStatusError)
}

// 未加载到调度器的账号没有运行时容量。每次响应只查一次相关代理，保留原始绑定供编辑。
func (h *Handler) fillMultiProxyCapacity(ctx context.Context, accounts ...*accountResponse) error {
	if len(accounts) == 0 {
		return nil
	}
	usable := make(map[int64]bool)
	for _, account := range accounts {
		for _, entry := range account.MultiProxy.Proxies {
			usable[entry.ProxyID] = false
		}
	}
	rows, err := h.db.ListProxiesByIDs(ctx, slices.Collect(maps.Keys(usable)))
	if err != nil {
		return err
	}
	for _, row := range rows {
		if multiProxyUnavailable(row) {
			continue
		}
		_, err := normalizeManagedProxyURL(row.URL)
		usable[row.ID] = err == nil
	}
	for _, account := range accounts {
		account.BaseConcurrencyEffective = 0
		for _, entry := range account.MultiProxy.Proxies {
			if usable[entry.ProxyID] && entry.Concurrency > 0 && !slices.Contains(account.MultiProxy.drainingIDs, entry.ProxyID) {
				account.BaseConcurrencyEffective += entry.Concurrency
			}
		}
	}
	return nil
}

// 批量创建时只查库、编码一次。凭据与内存账号使用同一份已校验配置。
type multiProxySetting struct {
	config     auth.MultiProxyConfig
	credential string
}

func (h *Handler) prepareMultiProxy(c *gin.Context, raw json.RawMessage) (*multiProxySetting, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	var input struct {
		Enabled *bool                  `json:"enabled"`
		Proxies []auth.MultiProxyEntry `json:"proxies"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.Enabled == nil {
		writeError(c, http.StatusBadRequest, "multi_proxy 格式错误，需显式指定 enabled")
		return nil, false
	}
	// 关闭时即使代理已删除或 Resin 已接管，也应能恢复单代理配置。
	cfg := auth.MultiProxyConfig{Enabled: *input.Enabled, Proxies: []auth.MultiProxyEntry{}}
	if cfg.Enabled {
		if !h.validateMultiProxyEntries(c, input.Proxies) {
			return nil, false
		}
		cfg.Proxies = input.Proxies
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "多代理配置编码失败")
		return nil, false
	}
	return &multiProxySetting{config: cfg, credential: string(encoded)}, true
}

// An omitted drain list preserves retained routes. An explicit [] cancels it.
func prepareProxyDrains(c *gin.Context, row *database.AccountRow, setting *multiProxySetting, raw json.RawMessage) (*multiProxySetting, bool) {
	current := auth.ParseMultiProxyConfig(row.GetCredential(auth.MultiProxyCredentialKey))
	if setting == nil {
		setting = &multiProxySetting{config: current}
	}
	cfg := &setting.config
	ids := make(map[int64]bool, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		ids[p.ProxyID] = true
	}
	var draining []int64
	if len(raw) == 0 {
		for _, id := range current.DrainingIDs {
			if ids[id] {
				draining = append(draining, id)
			}
		}
	} else if json.Unmarshal(raw, &draining) != nil || draining == nil {
		writeError(c, http.StatusBadRequest, "draining_ids 必须是代理 ID 数组")
		return nil, false
	}
	for _, id := range draining {
		if !cfg.Enabled || id <= 0 || !ids[id] {
			writeError(c, http.StatusBadRequest, "draining_ids 只能包含已配置的代理 ID，不能重复")
			return nil, false
		}
		delete(ids, id)
	}
	slices.Sort(draining)
	cfg.DrainingIDs = draining
	encoded, err := json.Marshal(cfg)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "多代理配置编码失败")
		return nil, false
	}
	setting.credential = string(encoded)
	return setting, true
}

func (h *Handler) validateMultiProxyEntries(c *gin.Context, entries []auth.MultiProxyEntry) bool {
	if auth.ResinEgressEnabled() {
		writeError(c, http.StatusBadRequest, "Resin 已接管 Codex 出站，无法启用 multi_proxy")
		return false
	}
	if len(entries) == 0 {
		writeError(c, http.StatusBadRequest, "multi_proxy 至少需要一个代理")
		return false
	}
	ids := make([]int64, 0, len(entries))
	seen := make(map[int64]bool, len(entries))
	var total int64
	for _, entry := range entries {
		if entry.ProxyID <= 0 || entry.Concurrency <= 0 {
			writeError(c, http.StatusBadRequest, "multi_proxy 的 proxy_id 和 concurrency 必须为正整数")
			return false
		}
		if seen[entry.ProxyID] {
			writeError(c, http.StatusBadRequest, "multi_proxy 的 proxy_id 不能重复")
			return false
		}
		if entry.Concurrency > math.MaxInt64-total {
			writeError(c, http.StatusBadRequest, "multi_proxy 并发总和超出范围")
			return false
		}
		total += entry.Concurrency
		seen[entry.ProxyID] = true
		ids = append(ids, entry.ProxyID)
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.db.ListProxiesByIDs(ctx, ids)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "查询多代理配置失败")
		return false
	}
	if len(rows) != len(ids) {
		writeError(c, http.StatusBadRequest, "multi_proxy 包含不存在的代理")
		return false
	}
	for _, row := range rows {
		if multiProxyUnavailable(row) {
			writeError(c, http.StatusBadRequest, "multi_proxy 包含已禁用或测试失败的代理")
			return false
		}
		if _, err := normalizeManagedProxyURL(row.URL); err != nil {
			writeError(c, http.StatusBadRequest, "multi_proxy 包含无效的代理 URL")
			return false
		}
	}
	return true
}
