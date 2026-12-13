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
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
)

func parseProxyCountryCode(c *gin.Context, field, raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", true
	}
	// 只接受两个 ASCII 字母，避免 Unicode 转大写把 ſg 等输入误认成 SG。
	code := strings.ToUpper(trimmed)
	// Gin 的国家表另含用户自定义代码 XK，控制台只列正式分配的 ISO 代码。
	country := struct {
		Code string `binding:"iso3166_1_alpha2"`
	}{code}
	if len(trimmed) == 2 && code != "XK" && binding.Validator.ValidateStruct(country) == nil {
		return code, true
	}
	writeError(c, http.StatusBadRequest, field+" 必须是有效的 ISO 3166-1 两字母国家或地区代码")
	return "", false
}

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

// The editable payload never exposes internal route keys. Keep the drain
// state locally to compute capacity for accounts absent from the scheduler.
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
			if entry.ProxyID > 0 {
				usable[entry.ProxyID] = false
			}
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
			if slices.Contains(account.MultiProxy.drainingIDs, entry.RouteID()) {
				continue
			}
			available := usable[entry.ProxyID]
			if entry.ProxyURL != "" {
				_, err := security.ParseProxyURL(entry.ProxyURL)
				available = err == nil
			}
			if available && entry.Concurrency > 0 {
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
	// 旧版编辑器不传国家字段，只有显式空串才清除已有标注。
	countrySet map[int64]bool
}

func (h *Handler) prepareMultiProxy(c *gin.Context, raw json.RawMessage) (*multiProxySetting, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	var input struct {
		Enabled *bool `json:"enabled"`
		Proxies []struct {
			auth.MultiProxyEntry
			CountryCode *string `json:"country_code"`
		} `json:"proxies"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.Enabled == nil {
		writeError(c, http.StatusBadRequest, "multi_proxy 格式错误，需显式指定 enabled")
		return nil, false
	}
	// 关闭时即使代理已删除或 Resin 已接管，也应能恢复单代理配置。
	cfg := auth.MultiProxyConfig{Enabled: *input.Enabled, Proxies: []auth.MultiProxyEntry{}}
	var countrySet map[int64]bool
	if cfg.Enabled {
		countrySet = make(map[int64]bool)
		for _, inputEntry := range input.Proxies {
			entry := inputEntry.MultiProxyEntry
			if inputEntry.CountryCode != nil {
				code, ok := parseProxyCountryCode(c, "multi_proxy.proxies.country_code", *inputEntry.CountryCode)
				if !ok {
					return nil, false
				}
				entry.CountryCode = code
				countrySet[entry.RouteID()] = true
			}
			cfg.Proxies = append(cfg.Proxies, entry)
		}
		if !h.validateMultiProxyEntries(c, cfg.Proxies) {
			return nil, false
		}
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "多代理配置编码失败")
		return nil, false
	}
	return &multiProxySetting{config: cfg, credential: string(encoded), countrySet: countrySet}, true
}

// An omitted drain list preserves retained routes. An explicit [] cancels it.
func prepareProxyDrains(c *gin.Context, row *database.AccountRow, setting *multiProxySetting, raw, indexes json.RawMessage) (*multiProxySetting, bool) {
	current := auth.ParseMultiProxyConfig(row.GetCredential(auth.MultiProxyCredentialKey))
	if setting == nil {
		setting = &multiProxySetting{config: current}
	} else if len(setting.countrySet) < len(setting.config.Proxies) {
		previous := make(map[int64]string)
		for _, entry := range current.Proxies {
			previous[entry.RouteID()] = entry.CountryCode
		}
		for i, entry := range setting.config.Proxies {
			if id := entry.RouteID(); !setting.countrySet[id] {
				setting.config.Proxies[i].CountryCode = previous[id]
			}
		}
	}
	cfg := &setting.config
	ids := make(map[int64]bool, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		ids[p.RouteID()] = true
	}
	var draining []int64
	if len(indexes) > 0 {
		var positions []*int
		if json.Unmarshal(indexes, &positions) != nil || positions == nil {
			writeError(c, http.StatusBadRequest, "draining_indexes 必须是出口下标数组")
			return nil, false
		}
		for _, i := range positions {
			if i == nil || *i < 0 || *i >= len(cfg.Proxies) {
				writeError(c, http.StatusBadRequest, "排空出口下标无效")
				return nil, false
			}
			draining = append(draining, cfg.Proxies[*i].RouteID())
		}
	} else if len(raw) == 0 {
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
		if !cfg.Enabled || !ids[id] || (len(raw) > 0 && id <= 0) {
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
	manual := make(map[string]bool)
	var total int64
	for i := range entries {
		entry := &entries[i]
		entry.ProxyURL = strings.TrimSpace(entry.ProxyURL)
		if entry.Concurrency <= 0 || entry.ProxyID < 0 || (entry.ProxyID > 0) == (entry.ProxyURL != "") {
			writeError(c, http.StatusBadRequest, "每个出口需指定代理地址或代理 ID，并设置正整数并发")
			return false
		}
		if entry.Concurrency > math.MaxInt64-total {
			writeError(c, http.StatusBadRequest, "multi_proxy 并发总和超出范围")
			return false
		}
		total += entry.Concurrency
		if entry.ProxyURL != "" {
			if manual[entry.ProxyURL] {
				writeError(c, http.StatusBadRequest, "多代理出口地址不能重复")
				return false
			}
			manual[entry.ProxyURL] = true
			continue
		}
		if seen[entry.ProxyID] {
			writeError(c, http.StatusBadRequest, "multi_proxy 的 proxy_id 不能重复")
			return false
		}
		seen[entry.ProxyID] = true
		ids = append(ids, entry.ProxyID)
	}
	if len(ids) == 0 {
		return true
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
		if manual[strings.TrimSpace(row.URL)] {
			writeError(c, http.StatusBadRequest, "多代理出口地址不能重复")
			return false
		}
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
