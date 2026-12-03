package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
)

// 1.0.30：CODEX_IDENTITY_SOURCE_TIME。shift（默认）下派生 UUIDv7 不再保留客户端原值的
// 毫秒时间戳，改取「原值时间戳 − δ」，δ ∈ [60s, 2h) 由（派生种子, 原值）哈希确定；
// keep 回到 1.0.29 行为。

func TestCodexIdentitySourceTimeConfiguration(t *testing.T) {
	configureIdentitySourceTimeForTest(t, "")
	if CodexIdentitySourceTime() != CodexIdentitySourceTimeShift {
		t.Fatalf("unset = %q, want shift", CodexIdentitySourceTime())
	}
	for value, want := range map[string]string{"shift": "shift", " KEEP ": "keep", "keep": "keep", "Shift": "shift"} {
		t.Setenv(codexIdentitySourceTimeEnv, value)
		if err := ConfigureCodexIdentitySourceTimeFromEnv(); err != nil || CodexIdentitySourceTime() != want {
			t.Fatalf("%q -> %q (%v), want %q", value, CodexIdentitySourceTime(), err, want)
		}
	}
	t.Setenv(codexIdentitySourceTimeEnv, "keep")
	if err := ConfigureCodexIdentitySourceTimeFromEnv(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"preserve", "0", "off", "shift,keep"} {
		t.Setenv(codexIdentitySourceTimeEnv, value)
		if err := ConfigureCodexIdentitySourceTimeFromEnv(); err == nil {
			t.Fatalf("invalid value %q accepted", value)
		}
		if CodexIdentitySourceTime() != CodexIdentitySourceTimeKeep {
			t.Fatal("invalid configuration changed the effective value")
		}
	}
}

// identitySourceGoldenInputs 用固定输入算出各派生调用点的值（时间与入池时间都固定）。
func identitySourceGoldenInputs(t *testing.T) map[string]string {
	t.Helper()
	configureIdentityTimeForTest(t, "")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pinIdentityNow(t, now)
	anchor := scopedAnchorTime.UnixMilli()
	a := scopedTestAccount(7, "")
	thread := deriveStableCodexUUIDv7("thread", identityTimeFixtureMilli+5)
	h := http.Header{}
	h.Set("Session-Id", scopedV7Fixture)
	h.Set(codexThreadIDHeader, thread)
	smmw := resolveCodexFingerprintIDs(scopedTestAccount(7, auth.CodexFingerprintModeSingleMachineMultiWindow), h)
	sess := resolveCodexFingerprintIDs(scopedTestAccount(7, auth.CodexFingerprintModeSession), h)
	out := map[string]string{
		"singleMachine": singleMachineIdentity(7, anchor, scopedV7Fixture),
		"scope":         ScopeCodexSessionIDForAccount(a, scopedV7Fixture),
		"scopeIsolated": ScopeCodexSessionIDForAccount(a, IsolateCodexSessionID(5, scopedV7Fixture)),
		"isolate":       IsolateCodexSessionID(5, scopedV7Fixture),
		"lineage":       convergeCodexLineageValue(7, anchor, "context_window_id", scopedV7Fixture),
		"smmwSession":   smmw.sessionID,
		"smmwThread":    smmw.threadID,
		"smmwContext":   convergeFingerprintLineageValue(smmw, "context_window_id", scopedV7Fixture),
		"sessThread":    sess.threadID,
		"turn":          scopedCodexTurnID(7, scopedV7Fixture),
	}
	configureIdentityTimeForTest(t, "0")
	out["scopeDisabledRecent"] = ScopeCodexSessionIDForAccount(a, deriveStableCodexUUIDv7("per-request", now.UnixMilli()))
	return out
}

// 验收 2：keep 时与 1.0.29（b7dec7c4）逐位相同。期望值是在 b7dec7c4 上用同一组输入实际跑出的。
var identitySourceKeepGolden = map[string]string{
	"singleMachine":       "01a1e838-fc93-774b-ab52-c1e4415e26d3",
	"scope":               "01a1e838-fc93-746b-86da-252fc6835a68",
	"scopeIsolated":       "01a1e838-fc93-767e-8711-1ce5ff0cd8f5",
	"isolate":             "01a1e838-fc93-79da-aef5-64ee8a9d6841",
	"lineage":             "01a1e838-fc93-71cc-85c9-1c8daba9a2be",
	"smmwSession":         "01a1e838-fc93-774b-ab52-c1e4415e26d3",
	"smmwThread":          "01a1e838-fc98-7a0c-ba92-1026b5dac45c",
	"smmwContext":         "01a1e838-fc93-71cc-85c9-1c8daba9a2be",
	"sessThread":          "01a1e838-fc98-79e7-aa5d-45acb9c7bfe7",
	"turn":                "01a1e838-fc93-72e8-b7a7-2984919b3a09",
	"scopeDisabledRecent": "01a22ee6-b000-77a1-b61f-c535b55c913f",
}

// 验收 4：shift 下同一（账号, 原值）的派生值跨进程稳定——固定样本断言具体取值。
var identitySourceShiftGolden = map[string]string{
	"singleMachine":       "01a1e82e-f7fa-774b-ab52-c1e4415e26d3",
	"scope":               "01a1e814-be0c-746b-86da-252fc6835a68",
	"scopeIsolated":       "01a1e7eb-5722-7ebe-82c7-fc27abede1d9",
	"isolate":             "01a1e817-e674-79da-aef5-64ee8a9d6841",
	"lineage":             "01a1e81b-3176-71cc-85c9-1c8daba9a2be",
	"smmwSession":         "01a1e82e-f7fa-774b-ab52-c1e4415e26d3",
	"smmwThread":          "01a1e818-31fd-7a0c-ba92-1026b5dac45c",
	"smmwContext":         "01a1e81b-3176-71cc-85c9-1c8daba9a2be",
	"sessThread":          "01a1e81e-0061-79e7-aa5d-45acb9c7bfe7",
	"turn":                "01a1e7f6-555b-72e8-b7a7-2984919b3a09",
	"scopeDisabledRecent": "01a22ec7-b0a4-77a1-b61f-c535b55c913f",
}

func TestCodexIdentitySourceTimeKeepMatchesBaseline(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
	got := identitySourceGoldenInputs(t)
	for key, want := range identitySourceKeepGolden {
		if got[key] != want {
			t.Fatalf("keep %s = %s, want 1.0.29 value %s", key, got[key], want)
		}
	}
}

func TestCodexIdentitySourceTimeShiftGolden(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeShift)
	got := identitySourceGoldenInputs(t)
	for key, want := range identitySourceShiftGolden {
		if got[key] != want {
			t.Fatalf("shift %s = %s, want %s", key, got[key], want)
		}
		kept := identitySourceKeepGolden[key]
		if got[key][:13] == kept[:13] {
			t.Fatalf("shift %s = %s kept the source timestamp of %s", key, got[key], kept)
		}
		delta := identityTimeMillis(t, kept) - identityTimeMillis(t, got[key])
		if key == "scopeIsolated" {
			// 两层派生（API Key 一层、账号一层）各平移一次；账号层的输入（API Key 层的
			// 派生值）本身变了，其余位随之不同。
			if delta < 2*codexIdentitySourceShiftMinMilli || delta >= 2*codexIdentitySourceShiftMaxMilli {
				t.Fatalf("shift %s total delta %d out of range", key, delta)
			}
			continue
		}
		// 输入相同的调用点只有时间戳位不同。
		if got[key][13:] != kept[13:] {
			t.Fatalf("shift %s = %s must differ from keep %s only in the timestamp", key, got[key], kept)
		}
		if delta < codexIdentitySourceShiftMinMilli || delta >= codexIdentitySourceShiftMaxMilli {
			t.Fatalf("shift %s delta %d out of [60s, 2h)", key, delta)
		}
	}
	for key, value := range got {
		if strings.HasPrefix(value, scopedV7Fixture[:13]) || strings.HasPrefix(value, deriveStableCodexUUIDv7("thread", identityTimeFixtureMilli+5)[:13]) {
			t.Fatalf("shift %s = %s still carries a source timestamp prefix", key, value)
		}
	}
}

func TestCodexIdentitySourceShiftDeltaRange(t *testing.T) {
	seen := map[int64]bool{}
	for i := 0; i < 5000; i++ {
		seed := fmt.Sprintf("codex2api:single-machine-identity:v1:%d:%s", i, scopedV7Fixture)
		delta := codexIdentitySourceShiftMilli(seed, scopedV7Fixture)
		if delta < codexIdentitySourceShiftMinMilli || delta >= codexIdentitySourceShiftMaxMilli {
			t.Fatalf("δ = %d out of [60s, 2h)", delta)
		}
		if delta != codexIdentitySourceShiftMilli(seed, scopedV7Fixture) {
			t.Fatal("δ is not deterministic")
		}
		seen[delta] = true
	}
	if len(seen) < 4990 {
		t.Fatalf("δ barely varies across accounts: %d distinct of 5000", len(seen))
	}
	if codexIdentitySourceShiftMinMilli != 60_000 || codexIdentitySourceShiftMaxMilli != 7_200_000 {
		t.Fatal("δ bounds moved")
	}
}

func TestCodexIdentitySourceTimeShiftRules(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeShift)
	configureIdentityTimeForTest(t, "")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pinIdentityNow(t, now)
	a, b := scopedTestAccount(7, ""), scopedTestAccount(8, "")

	// 两个账号：时间戳位互不相同，也都不等于原值；取值 = 原值 − δ(该账号种子, 原值)。
	ka, kb := ScopeCodexSessionIDForAccount(a, scopedV7Fixture), ScopeCodexSessionIDForAccount(b, scopedV7Fixture)
	if ka[:13] == kb[:13] || ka[:13] == scopedV7Fixture[:13] || kb[:13] == scopedV7Fixture[:13] {
		t.Fatalf("timestamp prefix shared: a=%s b=%s src=%s", ka, kb, scopedV7Fixture)
	}
	for _, tc := range []struct {
		account *auth.Account
		got     string
	}{{a, ka}, {b, kb}} {
		seed := fmt.Sprintf("codex2api:account-scope:v1:%d:%s", tc.account.ID(), scopedV7Fixture)
		if identityTimeMillis(t, tc.got) != identityTimeFixtureMilli-codexIdentitySourceShiftMilli(seed, scopedV7Fixture) {
			t.Fatalf("account %d: %s is not source − δ", tc.account.ID(), tc.got)
		}
	}
	// 不依赖当前时间（判定"是否近期"除外）、跨账号对象重载稳定。
	restarted := &auth.Account{DBID: 7}
	restarted.AddedAt.Store(scopedAnchorTime.UnixNano())
	pinIdentityNow(t, now.Add(36*time.Hour))
	if ScopeCodexSessionIDForAccount(restarted, scopedV7Fixture) != ka {
		t.Fatal("shifted key moved with the clock or across reload")
	}
	pinIdentityNow(t, now)

	// 未来 10 分钟以外：与改前一样走规则 2。
	future := deriveStableCodexUUIDv7("future", now.Add(11*time.Minute).UnixMilli())
	assertAnchored(t, "future", ScopeCodexSessionIDForAccount(a, future), scopedAnchorTime)
	assertAnchored(t, "future single-machine", singleMachineIdentity(7, scopedAnchorTime.UnixMilli(), future), scopedAnchorTime)
	// 未来 10 分钟以内：平移。
	nearFuture := deriveStableCodexUUIDv7("near", now.Add(9*time.Minute).UnixMilli())
	if got := identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, nearFuture)); got >= identityTimeMillis(t, nearFuture)-codexIdentitySourceShiftMinMilli+1 {
		t.Fatalf("near-future v7 not shifted back: %d", got)
	}

	// ScopeCodexSessionIDForAccount：平移后小于默认 cutoff → 按统一规则取（规则 2）。
	justAfterCutoff := deriveStableCodexUUIDv7("edge", codexIdentityDefaultCutoffMilli+30_000)
	assertAnchored(t, "shifted below default cutoff", ScopeCodexSessionIDForAccount(a, justAfterCutoff), scopedAnchorTime)
}

// 原值 − δ 小于 cutoff 时退回规则 2 / 3。
func TestCodexIdentitySourceTimeShiftBelowCutoffFallsBack(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeShift)
	// cutoff 恰为原值时间戳：keep 下原值合格（保留），shift 下平移后低于 cutoff。
	configureIdentityTimeForTest(t, fmt.Sprint(identityTimeFixtureMilli))
	// 入池时间不可用 → 规则 3：与 b7dec7c4 抓到的旧占位值逐位相同。
	const legacy = "01947252-285f-706c-b1fc-de83a71b52aa"
	if got := singleMachineIdentity(4, 0, identityTimeFixture); got != legacy {
		t.Fatalf("below-cutoff without anchor = %s, want rule 3 %s", got, legacy)
	}
	// 入池时间可用 → 规则 2。
	assertAnchored(t, "below-cutoff anchored", singleMachineIdentity(4, scopedAnchorTime.UnixMilli(), identityTimeFixture), scopedAnchorTime)
	// cutoff 比原值早 2 小时：平移结果一定不小于 cutoff，走规则 1（平移）。
	configureIdentityTimeForTest(t, fmt.Sprint(identityTimeFixtureMilli-codexIdentitySourceShiftMaxMilli))
	seed := fmt.Sprintf("codex2api:single-machine-identity:v1:%d:%s", 4, identityTimeFixture)
	if got := singleMachineIdentity(4, 0, identityTimeFixture); identityTimeMillis(t, got) != identityTimeFixtureMilli-codexIdentitySourceShiftMilli(seed, identityTimeFixture) {
		t.Fatalf("rule 1 not shifted: %s", got)
	}
}

// cutoff = 0（旧占位映射）时，ScopeCodexSessionIDForAccount 那一支在 shift 下也是平移；
// 号池为无会话请求现生成的每请求 v7 平移后仍是"不久之前"。
func TestCodexIdentitySourceTimeShiftWhenCutoffDisabled(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeShift)
	configureIdentityTimeForTest(t, "0")
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	pinIdentityNow(t, now)
	a := scopedTestAccount(7, "")
	current := deriveStableCodexUUIDv7("per-request", now.UnixMilli())
	seed := fmt.Sprintf("codex2api:account-scope:v1:%d:%s", a.ID(), current)
	if got := ScopeCodexSessionIDForAccount(a, current); identityTimeMillis(t, got) != now.UnixMilli()-codexIdentitySourceShiftMilli(seed, current) {
		t.Fatalf("recent v7 not shifted with the switch at 0: %s", got)
	}
	realNow := time.Now()
	pinIdentityNow(t, realNow)
	for i := 0; i < 64; i++ {
		got := identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, NewUpstreamSessionUUID()))
		if got > realNow.UnixMilli()-codexIdentitySourceShiftMinMilli+1000 || got < realNow.UnixMilli()-codexIdentitySourceShiftMaxMilli-1000 {
			t.Fatalf("per-request v7 shifted outside [now-2h, now-60s]: %s", time.UnixMilli(got).UTC())
		}
	}
	// 旧占位窗口内的输入照旧走规则 3。
	if ms := identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, scopedOpaqueFixture)); ms < codexIdentityFallbackEpochMilli || ms >= codexIdentityDefaultCutoffMilli {
		t.Fatalf("legacy input left the placeholder window: %d", ms)
	}
}

// session 档的 thread（codex_fingerprint.go 里直接取原值时间戳的那一支）与独立取值的
// X-Client-Request-Id 也按统一规则平移。
func TestCodexIdentitySourceTimeShiftSessionThreadAndClientRequestID(t *testing.T) {
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeShift)
	configureIdentityTimeForTest(t, "")
	pinIdentityNow(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	threadV7 := deriveStableCodexUUIDv7("thread", identityTimeFixtureMilli+5)
	h := http.Header{}
	h.Set("Session-Id", scopedV7Fixture)
	h.Set(codexThreadIDHeader, threadV7)
	for _, id := range []int64{7, 8} {
		ids := resolveCodexFingerprintIDs(scopedTestAccount(id, auth.CodexFingerprintModeSession), h)
		seed := fmt.Sprintf("codex2api:codex-thread-id:v2:%d:%s", id, threadV7)
		if identityTimeMillis(t, ids.threadID) != identityTimeFixtureMilli+5-codexIdentitySourceShiftMilli(seed, threadV7) {
			t.Fatalf("session-mode thread for account %d not shifted: %s", id, ids.threadID)
		}
	}
	requestID := deriveStableCodexUUIDv7("request", identityTimeFixtureMilli+9)
	x, y := scopedClientRequestID(7, scopedAnchorTime.UnixMilli(), requestID), scopedClientRequestID(8, scopedAnchorTime.UnixMilli(), requestID)
	if x == y || x[:13] == y[:13] || x[:13] == requestID[:13] {
		t.Fatalf("X-Client-Request-Id not account-scoped with shifted time: %s %s", x, y)
	}
	seed := fmt.Sprintf("codex2api:client-request-id:v1:%d:%s", 7, requestID)
	if identityTimeMillis(t, x) != identityTimeFixtureMilli+9-codexIdentitySourceShiftMilli(seed, requestID) {
		t.Fatalf("X-Client-Request-Id time is not source − δ: %s", x)
	}
	if scopedClientRequestID(7, scopedAnchorTime.UnixMilli(), requestID) != x {
		t.Fatal("X-Client-Request-Id derivation not stable")
	}
	// 非 v7 原值：规则 2。
	assertAnchored(t, "opaque request id", scopedClientRequestID(7, scopedAnchorTime.UnixMilli(), "per-request-random"), scopedAnchorTime)
}
