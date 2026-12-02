package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codex2api/auth"
	"github.com/google/uuid"
)

const codexIdentityV2FromEnv = "CODEX_IDENTITY_V2_FROM_UNIX_MS"

const (
	// codexIdentityDefaultCutoffMilli 是环境变量未设置时生效的 cutoff：
	// 2025-01-31T00:00:00Z，正好是旧占位时间窗口（2025-01-01 + 30 天）的末尾，
	// 所以旧占位时间戳天然不会被当成真实的客户端创建时间。
	codexIdentityDefaultCutoffMilli = codexIdentityFallbackEpochMilli + codexIdentitySpreadMilli
	// codexIdentityFutureSkewMilli 是原值时间戳允许超前当前时间的上限。
	codexIdentityFutureSkewMilli int64 = 10 * 60 * 1000
	// codexIdentityAnchorWindowMilli 是账号锚定时间戳相对入池时间向前散布的窗口。
	codexIdentityAnchorWindowMilli int64 = 60 * 60 * 1000
)

var codexIdentityV2From atomic.Int64

// codexIdentityNow 仅供规则 1 判断原值时间戳是否落在未来；测试可替换。
var codexIdentityNow = time.Now

// ConfigureCodexIdentityTimeFromEnv runs once at startup. The persisted cutoff
// must stay identical across restarts and replicas: changing it changes which
// existing source IDs use the legacy mapping.
//
// Empty/unset selects codexIdentityDefaultCutoffMilli (enabled); an explicit
// "0" restores the complete legacy mapping.
func ConfigureCodexIdentityTimeFromEnv() error {
	raw := strings.TrimSpace(os.Getenv(codexIdentityV2FromEnv))
	cutoff := codexIdentityDefaultCutoffMilli
	if raw != "" {
		var err error
		cutoff, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || cutoff < 0 || cutoff >= 1<<48 {
			return fmt.Errorf("%s must be a Unix millisecond timestamp in [0, 2^48); empty selects the default cutoff, 0 preserves legacy mapping", codexIdentityV2FromEnv)
		}
	}
	codexIdentityV2From.Store(cutoff)
	return nil
}

// CodexIdentityV2FromUnixMilli exposes only the non-secret, effective cutoff.
func CodexIdentityV2FromUnixMilli() int64 { return codexIdentityV2From.Load() }

// accountIdentityAnchorMilli 返回账号入池时间（毫秒），不可用时返回 0。
func accountIdentityAnchorMilli(account *auth.Account) int64 {
	if account == nil {
		return 0
	}
	if ms := account.AddedAt.Load() / int64(time.Millisecond); ms > 0 {
		return ms
	}
	return 0
}

// codexIdentitySourceUnixMilli 实现统一规则 1：cutoff > 0 时，原值是 RFC 4122
// UUIDv7 且其时间戳落在 [cutoff, now+10min] 内，返回该时间戳。
func codexIdentitySourceUnixMilli(original string) (int64, bool) {
	cutoff := codexIdentityV2From.Load()
	if cutoff <= 0 {
		return 0, false
	}
	return uuidV7UnixMilliInRange(original, cutoff)
}

// uuidV7UnixMilliInRange 在原值是 RFC 4122 UUIDv7 且其时间戳落在
// [lowerMilli, now+10min] 内时返回该时间戳。
func uuidV7UnixMilliInRange(original string, lowerMilli int64) (int64, bool) {
	source, err := uuid.Parse(original)
	if err != nil || source.Version() != 7 || source.Variant() != uuid.RFC4122 {
		return 0, false
	}
	// UUIDv7 stores its Unix milliseconds in the first 48 bits.
	var timestamp [8]byte
	copy(timestamp[2:], source[:6])
	millis := int64(binary.BigEndian.Uint64(timestamp[:]))
	if millis < lowerMilli || millis > codexIdentityNow().UnixMilli()+codexIdentityFutureSkewMilli {
		return 0, false
	}
	return millis, true
}

// codexIdentityAnchoredUnixMilli 实现统一规则 2：cutoff > 0 且入池时间可用时，
// 返回 floor_hour(入池时间) 之前一小时内的确定性时刻，即落在 [入池时间-2h, 入池时间]，
// 不依赖当前时间，不会落在未来。
//
// 入池时间先向下取整到 UTC 整点：运行时新增的账号内存里记的是 time.Now()，重启后
// 从数据库 created_at 加载，两者差几毫秒到几秒；取整后两者得到同一个值（只有恰好
// 跨整点时才不同）。所有走规则 2 的调用点都经过这里，取整方式一致。
func codexIdentityAnchoredUnixMilli(seed string, anchorMilli int64) (int64, bool) {
	if codexIdentityV2From.Load() <= 0 || anchorMilli <= 0 {
		return 0, false
	}
	anchorMilli -= anchorMilli % codexIdentityAnchorWindowMilli
	sum := sha256.Sum256([]byte("codex2api:codex-identity-anchor:v1:" + seed))
	offset := int64(binary.BigEndian.Uint64(sum[:8]) % uint64(codexIdentityAnchorWindowMilli))
	return anchorMilli - offset, true
}

// codexIdentityUnixMilliFor 按统一规则取派生标识的时间戳：
//  1. 原值是近期 UUIDv7 → 原值时间戳（preserved=true）；
//  2. 否则账号入池时间可用 → floor_hour(入池时间) 之前一小时内的锚定时刻；
//  3. 否则 → 旧占位时间戳 seededIdentityUnixMilli(seed)。
//
// cutoff = 0（显式关闭）时 1、2 都不生效，恒走 3。
func codexIdentityUnixMilliFor(original, seed string, anchorMilli int64) (millis int64, preserved bool) {
	if ms, ok := codexIdentitySourceUnixMilli(original); ok {
		return ms, true
	}
	if ms, ok := codexIdentityAnchoredUnixMilli(seed, anchorMilli); ok {
		return ms, false
	}
	return seededIdentityUnixMilli(seed), false
}

// deriveCodexIdentityUUIDv7 preserves the birth time of eligible source UUIDv7s
// while deriving their other bits in the caller's existing isolation namespace.
// Other IDs are anchored shortly before the account joined the pool when that
// time is known, and otherwise keep their exact legacy value. Only the
// timestamp bits differ between rule 2 and the legacy value.
// This follows the time-preserving scoped-ID approach in codex-proxy-rs v3.48.0.
func deriveCodexIdentityUUIDv7(seed, original string, anchorMilli int64) string {
	millis, preserved := codexIdentityUnixMilliFor(original, seed, anchorMilli)
	if preserved {
		return deriveStableCodexUUIDv7("codex2api:identity-time:v2:"+seed, millis)
	}
	return deriveStableCodexUUIDv7(seed, millis)
}

// ScopeCodexSessionIDForAccount 在出站边界把会话/缓存标识再按上游账号派生一次：
// 同一下游会话落到不同账号时，上游看到的 prompt_cache_key / 会话头互不相同。
//
// 原值是近期 UUIDv7（时间戳 >= codexIdentityDefaultCutoffMilli 且不超过 now+10min）
// 时一律保留其时间戳，与开关无关；其余按统一规则取。
//
// 只用于出站取值。WS 连接池键、账号粘性键等本地键必须继续使用未派生的原值，
// 否则连接分区方式会改变。输出恒为 UUIDv7（即使原值不是 UUID）；空值、无账号、
// stateless 连接池 ID 原样返回。
func ScopeCodexSessionIDForAccount(account *auth.Account, id string) string {
	if id == "" || account == nil {
		return id
	}
	accountID := account.ID()
	if accountID <= 0 || IsStatelessWebsocketSessionID(id) {
		return id
	}
	seed := fmt.Sprintf("codex2api:account-scope:v1:%d:%s", accountID, id)
	// 不论 cutoff 是多少，近期 v7（不在旧占位窗口内）都保留自己的时间戳：无会话
	// HTTP 请求的每请求 v7 是当前时间，开关为 0 时也不能被打回 2025-01 占位窗口。
	if millis, ok := uuidV7UnixMilliInRange(id, codexIdentityDefaultCutoffMilli); ok {
		return deriveStableCodexUUIDv7(seed, millis)
	}
	millis, _ := codexIdentityUnixMilliFor(id, seed, accountIdentityAnchorMilli(account))
	return deriveStableCodexUUIDv7(seed, millis)
}

// outboundCodexCacheKey 决定 HTTP 出站的 prompt_cache_key：显式会话请求（sessionID
// 非空且不是 stateless 连接池 ID）命中会话对齐规则时取 aligned，否则按账号派生。
func outboundCodexCacheKey(account *auth.Account, cacheKey, sessionID, aligned string) string {
	if aligned != "" && sessionID != "" && !IsStatelessWebsocketSessionID(sessionID) {
		return aligned
	}
	return ScopeCodexSessionIDForAccount(account, cacheKey)
}
