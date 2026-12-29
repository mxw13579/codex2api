package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/jsondepth"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// turn 标识按上游账号派生（codex_turn_id_scope_mode）。
//
// 指纹收敛已经把 installation / session / thread / window 与谱系字段按账号派生，
// turn 级标识（turn_id / root_turn_id / parent_turn_id）此前原样透传：换号重试或
// 一个回合的多次请求落到不同账号时，同一个原始 turn 标识会出现在两个上游账号下。
// 开启后在指纹收敛的两个既有改写点（rewriteCodexTurnMetadataJSON、
// ApplyCodexFingerprintToBody）里把它们按账号确定性派生；请求头与请求体各自从
// 原值推导，取值天然一致。
//
//   - off（默认）：不派生，与引入本设置前字节级一致。
//   - consistent：turn_id / root_turn_id / parent_turn_id 共用同一映射，原值相等的
//     派生后仍相等，字段关系与官方客户端一致。
//   - turn_only：只派生 turn_id，root_turn_id / parent_turn_id 不动。
//
// 只对有效指纹档位为 session / full / single_machine_multi_window 的账号生效；
// turn_started_at_unix_ms 不动。

const turnScopeOff = database.CodexTurnIDScopeModeOff

// codexTurnIDScopeMode 读取当前派生方式；空值/未知值按 off 处理。
//
// 每个上游请求会调用数次（off 下也是），因此直接读已发布的设置快照、只归一化这一个
// 字段，不走 CurrentRuntimeSettings（后者每次整份归一化、要解析 UA 配置 JSON）。
// 快照未初始化时按 off 处理。
func codexTurnIDScopeMode() string {
	settings, ok := runtimeSettings.Load().(RuntimeSettings)
	if !ok {
		return database.CodexTurnIDScopeModeOff
	}
	return database.NormalizeCodexTurnIDScopeMode(settings.CodexTurnIDScopeMode)
}

// codexTurnScopeModeFor 返回对这组收敛目标值生效的派生方式：开关关闭、收敛未启用或
// device 档（不做会话级收敛）时返回 off。
func codexTurnScopeModeFor(ids *codexFingerprintIDs) string {
	if ids == nil || ids.accountID <= 0 || ids.mode == auth.CodexFingerprintModeDevice || ids.mode == auth.CodexFingerprintModeOff {
		return database.CodexTurnIDScopeModeOff
	}
	return codexTurnIDScopeMode()
}

// codexTurnScopeFields 列出某派生方式要改写的 turn metadata 键。
func codexTurnScopeFields(mode string) []string {
	switch mode {
	case database.CodexTurnIDScopeModeConsistent:
		return []string{"turn_id", "root_turn_id", "parent_turn_id"}
	case database.CodexTurnIDScopeModeTurnOnly:
		return []string{"turn_id"}
	default:
		return nil
	}
}

// canonicalCodexTurnUUID 判断 value 是否为规范写法（小写、带连字符）的 RFC 4122 UUID。
func canonicalCodexTurnUUID(value string) (uuid.UUID, bool) {
	if len(value) != 36 {
		return uuid.UUID{}, false
	}
	u, err := uuid.Parse(value)
	if err != nil || u.String() != value || u.Variant() != uuid.RFC4122 {
		return uuid.UUID{}, false
	}
	return u, true
}

// scopedCodexTurnID 把一个原始 turn 标识按账号确定性派生。
//
//   - 只接受规范写法的 RFC 4122 UUID，其余格式原样返回，不替不认识的格式编造形状。
//   - 种子不含字段名：同一原值出现在 turn_id / root_turn_id / parent_turn_id 上派生
//     结果相同，consistent 档据此保住 root == turn、子回合 parent == 父回合 turn。
//     （与 convergeCodexLineageValue 把字段名放进种子的做法相反，是有意的。）
//   - 保留原值版本位；v7 的前 48 bit 毫秒时间戳取「原值时间戳 − δ」（δ 由种子与原值
//     确定，∈ [60s, 2h)，见 codexIdentitySourceShiftMilli），时间序与原值大致一致，但
//     不再等于客户端原值，也不再与同轮的 turn_started_at_unix_ms 相等（已知并接受）。
//     原值时间戳不足 δ（远早于任何真实时间）时不保留原值时间，与其余派生标识一致地回落：
//     账号锚定时间可用（cutoff > 0 且入池时间已知）取锚定时刻，否则取旧占位时间，
//     两者都由含账号的种子确定。
//     CODEX_IDENTITY_SOURCE_TIME=keep 时原样保留原值时间戳（1.0.29 行为）。
//     变体位写成 RFC 4122。
//   - 不依赖当前时间、不落库：同账号同原值跨进程重启恒定。
//
// 刻意不复用 deriveCodexIdentityUUIDv7：它的 cutoff 判定受 CODEX_IDENTITY_V2_FROM_UNIX_MS
// 控制，turn 标识没有历史映射要兼容，不受 cutoff 影响。
func scopedCodexTurnID(accountID int64, original string) string {
	return scopedCodexTurnIDAnchored(accountID, 0, original)
}

// scopedCodexTurnIDAnchored 同 scopedCodexTurnID；anchorMilli 是账号入池时间（毫秒，
// 不可用时为 0），只在原值时间戳不足 δ 的回落里使用。
func scopedCodexTurnIDAnchored(accountID, anchorMilli int64, original string) string {
	trimmed := strings.TrimSpace(original)
	src, ok := canonicalCodexTurnUUID(trimmed)
	if !ok || accountID <= 0 {
		return original
	}
	seed := fmt.Sprintf("codex2api:codex-turn-scope:v1:%d:%s", accountID, trimmed)
	sum := sha256.Sum256([]byte(seed))
	var u uuid.UUID
	copy(u[:], sum[:16])
	if src.Version() == 7 {
		copy(u[:6], src[:6])
		if codexIdentitySourceTimeShifted() {
			var ts [8]byte
			copy(ts[2:], src[:6])
			ms := int64(binary.BigEndian.Uint64(ts[:]))
			var shifted int64
			if delta := codexAccountSourceShiftMilli(accountID); ms >= delta {
				shifted = ms - delta
			} else if anchored, ok := codexIdentityAnchoredUnixMilli(seed, anchorMilli); ok {
				// 原值时间戳不足 δ：不保留原值时间（否则两个账号前缀相同），按规则 2 / 3 回落。
				shifted = anchored
			} else {
				shifted = seededIdentityUnixMilli(seed)
			}
			u[0], u[1], u[2] = byte(shifted>>40), byte(shifted>>32), byte(shifted>>24)
			u[3], u[4], u[5] = byte(shifted>>16), byte(shifted>>8), byte(shifted)
		}
	}
	u[6] = (u[6] & 0x0f) | (src[6] & 0xf0) // 保留原值版本位
	u[8] = (u[8] & 0x3f) | 0x80            // RFC 4122 variant
	return u.String()
}

// scopedCodexTurnStartedAtUnixMilli 把真实区间内的 turn_started_at_unix_ms
// 减去与账号其它派生 ID 相同的账号级 δ(accountID)，使同回合的 turn_id 与
// turn_started_at_unix_ms 在同一账号下保持精确差值、跨账号互相隔离。
// 仅在 integer JSON 数字且落在 [codexIdentityDefaultCutoffMilli, now+10min] 内生效。
func scopedCodexTurnStartedAtUnixMilli(accountID int64, existing gjson.Result) (int64, bool) {
	if accountID <= 0 || !codexIdentitySourceTimeShifted() || existing.Type != gjson.Number {
		return 0, false
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(existing.Raw), 10, 64)
	if err != nil {
		return 0, false
	}
	if ms < codexIdentityDefaultCutoffMilli || ms > codexIdentityNow().UnixMilli()+codexIdentityFutureSkewMilli {
		return 0, false
	}
	shifted := ms - codexAccountSourceShiftMilli(accountID)
	if shifted < codexIdentityDefaultCutoffMilli {
		return 0, false
	}
	return shifted, true
}

// scopeCodexTurnMetadataJSON 按派生方式改写 turn metadata JSON 里的 turn 标识。
// 调用方负责 jsondepth.Valid 预检；只改写已存在的非空字符串键，sjson 定点替换，
// 键序与其余字节不变。
func scopeCodexTurnMetadataJSON(raw string, accountID, anchorMilli int64, mode string) (string, bool) {
	changed := false
	for _, key := range codexTurnScopeFields(mode) {
		existing := gjson.Get(raw, key)
		if existing.Type != gjson.String || strings.TrimSpace(existing.String()) == "" {
			continue
		}
		scoped := scopedCodexTurnIDAnchored(accountID, anchorMilli, existing.String())
		if scoped == existing.String() {
			continue
		}
		updated, err := sjson.Set(raw, key, scoped)
		if err != nil {
			continue
		}
		raw = updated
		changed = true
	}
	if mode != turnScopeOff {
		if shifted, ok := scopedCodexTurnStartedAtUnixMilli(accountID, gjson.Get(raw, "turn_started_at_unix_ms")); ok {
			if updated, err := sjson.Set(raw, "turn_started_at_unix_ms", shifted); err == nil {
				raw = updated
				changed = true
			}
		}
	}
	return raw, changed
}

// scopeCodexTurnBodyFields 按派生方式改写请求体 client_metadata 平铺的 turn 标识；字段经
// fields 读写（nil 时逐路径查找）。
func scopeCodexTurnBodyFields(fields *jsonbody.Fields, body []byte, accountID, anchorMilli int64, mode string) []byte {
	for _, key := range codexTurnScopeFields(mode) {
		path := "client_metadata." + key
		existing := fields.Get(body, path)
		if existing.Type != gjson.String || strings.TrimSpace(existing.String()) == "" {
			continue
		}
		scoped := scopedCodexTurnIDAnchored(accountID, anchorMilli, existing.String())
		if scoped == existing.String() {
			continue
		}
		if updated, err := jsonbody.SetWith(fields, body, path, scoped); err == nil {
			body = updated
		}
	}
	if mode != turnScopeOff {
		const path = "client_metadata.turn_started_at_unix_ms"
		if shifted, ok := scopedCodexTurnStartedAtUnixMilli(accountID, fields.Get(body, path)); ok {
			if updated, err := jsonbody.SetWith(fields, body, path, shifted); err == nil {
				body = updated
			}
		}
	}
	return body
}

// scopeCodexTurnMetadataHeaderValue 供遥测的请求头回退取数使用：下游请求头里是原值，
// 实际出站的头经 ApplyCodexFingerprintHeaders 派生过，这里补上同样的派生，
// 使遥测上报值与出站一致。只派生 turn 标识，其余字段保持遥测原有取数。
func scopeCodexTurnMetadataHeaderValue(raw string, account *auth.Account, downstreamHeaders http.Header) string {
	if raw == "" || !jsondepth.Valid(raw) || codexTurnIDScopeMode() == database.CodexTurnIDScopeModeOff {
		return raw
	}
	ids := resolveCodexFingerprintIDs(account, downstreamHeaders)
	mode := codexTurnScopeModeFor(ids)
	if mode == database.CodexTurnIDScopeModeOff {
		return raw
	}
	if scoped, ok := scopeCodexTurnMetadataJSON(raw, ids.accountID, ids.anchorMilli, mode); ok {
		return scoped
	}
	return raw
}

// rawCodexTurnID 取一次上游请求携带的原始 turn_id：请求体平铺键优先，其次内嵌
// turn metadata，最后下游请求头。必须在指纹收敛改写请求体之前调用。
func rawCodexTurnID(body []byte, headers http.Header) string {
	return rawCodexTurnIDWith(nil, body, headers)
}

// rawCodexTurnIDWith 同 rawCodexTurnID；字段经 fields 读取（nil 时逐路径查找）。
// 返回值是拷贝，不引用 body。
func rawCodexTurnIDWith(fields *jsonbody.Fields, body []byte, headers http.Header) string {
	if v := fields.Get(body, "client_metadata.turn_id"); v.Type == gjson.String {
		if id := strings.TrimSpace(v.String()); id != "" {
			return strings.Clone(id)
		}
	}
	if embedded := fields.Get(body, "client_metadata.x-codex-turn-metadata"); embedded.Type == gjson.String && jsondepth.Valid(embedded.String()) {
		if v := gjson.Get(embedded.String(), "turn_id"); v.Type == gjson.String {
			if id := strings.TrimSpace(v.String()); id != "" {
				return strings.Clone(id)
			}
		}
	}
	if headers != nil {
		if raw := strings.TrimSpace(headers.Get(codexTurnMetadataHeader)); raw != "" && jsondepth.Valid(raw) {
			if v := gjson.Get(raw, "turn_id"); v.Type == gjson.String {
				return strings.TrimSpace(v.String())
			}
		}
	}
	return ""
}

// observeCodexTurnScope 在一次 Codex 上游请求改写之前调用（每次上游请求一次）：
//   - 不论开关，把原始 turn 标识记入暴露面统计（是否在第二个账号上出现）；
//   - 开关开启且账号生效时，按原值是否为规范 UUID 计入 rewritten / skipped_non_uuid。
//     两个改写点对规范 UUID 一定改写、对其余格式一定原样，故此计数与实际改写一致，
//     且不会因为请求头、请求体各改一次而重复计数。
//
// 不打印、不保存任何标识的原值或派生值（暴露面表只存哈希）。
func observeCodexTurnScope(account *auth.Account, body []byte, headers http.Header) {
	observeCodexTurnScopeWith(nil, account, body, headers)
}

// observeCodexTurnScopeWith 同 observeCodexTurnScope；字段经 fields 读取（nil 时逐路径查找）。
func observeCodexTurnScopeWith(fields *jsonbody.Fields, account *auth.Account, body []byte, headers http.Header) {
	if account == nil || account.ID() <= 0 {
		return
	}
	turnID := rawCodexTurnIDWith(fields, body, headers)
	if turnID == "" {
		return
	}
	stats := codexTurnScopeGlobal
	stats.start()
	stats.exposure.observe(turnID, account.ID(), time.Now())
	if codexTurnIDScopeMode() == database.CodexTurnIDScopeModeOff {
		return
	}
	if codexTurnScopeModeFor(resolveCodexFingerprintIDs(account, headers)) == database.CodexTurnIDScopeModeOff {
		return
	}
	if _, ok := canonicalCodexTurnUUID(turnID); ok {
		stats.rewritten.Add(1)
	} else {
		stats.skippedNonUUID.Add(1)
	}
}

const (
	codexTurnExposureTTL        = 30 * time.Minute
	codexTurnExposureMaxEntries = 200_000
	// 单个 turn 记住的账号数上限：只为同一（turn，账号）去重，超过后新账号仍计数，
	// 但不再记住它（同一账号再次出现可能重复计数，规模上可忽略）。
	codexTurnExposureMaxAccounts = 8
	// 表满时清理过期项的最小间隔，避免满表时每次插入都扫全表。
	codexTurnExposurePruneInterval = 5 * time.Second
)

type codexTurnExposureEntry struct {
	firstSeen time.Time
	accounts  []int64 // accounts[0] 是首次见到的账号
}

// codexTurnExposureTracker 统计"同一原始 turn 标识在 30 分钟内出现在第二个上游账号上"
// 的次数。有容量上限与过期；键是原始标识的哈希，不保存原值。
type codexTurnExposureTracker struct {
	mu        sync.Mutex
	entries   map[[16]byte]*codexTurnExposureEntry
	ttl       time.Duration
	max       int
	lastPrune time.Time

	rawTurns     int64
	crossAccount int64
	dropped      int64
}

func newCodexTurnExposureTracker(ttl time.Duration, max int) *codexTurnExposureTracker {
	return &codexTurnExposureTracker{entries: make(map[[16]byte]*codexTurnExposureEntry), ttl: ttl, max: max}
}

func codexTurnExposureKey(turnID string) [16]byte {
	sum := sha256.Sum256([]byte("codex2api:turn-exposure:v1:" + turnID))
	var key [16]byte
	copy(key[:], sum[:16])
	return key
}

func (t *codexTurnExposureTracker) observe(turnID string, accountID int64, now time.Time) {
	key := codexTurnExposureKey(turnID)
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.entries[key]
	if entry != nil && now.Sub(entry.firstSeen) > t.ttl {
		delete(t.entries, key)
		entry = nil
	}
	if entry == nil {
		if len(t.entries) >= t.max && now.Sub(t.lastPrune) >= codexTurnExposurePruneInterval {
			t.pruneLocked(now)
		}
		t.rawTurns++
		if len(t.entries) >= t.max {
			t.dropped++
			return
		}
		t.entries[key] = &codexTurnExposureEntry{firstSeen: now, accounts: []int64{accountID}}
		return
	}
	for _, seen := range entry.accounts {
		if seen == accountID {
			return
		}
	}
	t.crossAccount++
	if len(entry.accounts) < codexTurnExposureMaxAccounts {
		entry.accounts = append(entry.accounts, accountID)
	}
}

func (t *codexTurnExposureTracker) pruneLocked(now time.Time) {
	t.lastPrune = now
	for key, entry := range t.entries {
		if now.Sub(entry.firstSeen) > t.ttl {
			delete(t.entries, key)
		}
	}
}

// swap 取出并清零本窗口计数，顺带清理过期项。
func (t *codexTurnExposureTracker) swap(now time.Time) (rawTurns, crossAccount, dropped int64, size int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	rawTurns, crossAccount, dropped = t.rawTurns, t.crossAccount, t.dropped
	t.rawTurns, t.crossAccount, t.dropped = 0, 0, 0
	return rawTurns, crossAccount, dropped, len(t.entries)
}

type codexTurnScopeStats struct {
	once           sync.Once
	rewritten      atomic.Int64
	skippedNonUUID atomic.Int64
	exposure       *codexTurnExposureTracker
}

var codexTurnScopeGlobal = &codexTurnScopeStats{
	exposure: newCodexTurnExposureTracker(codexTurnExposureTTL, codexTurnExposureMaxEntries),
}

// start 按需启动每分钟一行的汇总日志。
func (s *codexTurnScopeStats) start() {
	s.once.Do(func() {
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for now := range ticker.C {
				if line := s.summaryLine(now); line != "" {
					log.Print(line)
				}
			}
		}()
	})
}

// summaryLine 生成本窗口汇总并清零计数；整窗无活动时返回空串。
func (s *codexTurnScopeStats) summaryLine(now time.Time) string {
	rewritten := s.rewritten.Swap(0)
	skipped := s.skippedNonUUID.Swap(0)
	rawTurns, crossAccount, dropped, size := s.exposure.swap(now)
	if rewritten == 0 && skipped == 0 && rawTurns == 0 && crossAccount == 0 {
		return ""
	}
	return fmt.Sprintf("[TurnScope] mode=%s rewritten_requests=%d skipped_non_uuid=%d raw_turns=%d cross_account_turns=%d tracked=%d tracker_dropped=%d",
		codexTurnIDScopeMode(), rewritten, skipped, rawTurns, crossAccount, size, dropped)
}
