package proxy

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// 测试用标识均为自造值。
const (
	scopedV7Fixture     = "01a1e838-fc93-7ef0-b32b-c0c0c3466899" // 2026-11-17T06:36:51.219Z
	scopedOpaqueFixture = "opaque-session"
	scopedV4Fixture     = "00000000-0000-4000-8000-000000000001"
)

// 刻意不对齐整点，覆盖规则 2 的整点取整。
var scopedAnchorTime = time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC)

func scopedTestAccount(id int64, mode string) *auth.Account {
	a := &auth.Account{DBID: id, CodexFingerprintMode: mode}
	a.AddedAt.Store(scopedAnchorTime.UnixNano())
	return a
}

// pinIdentityNow 固定规则 1 使用的"当前时间"。
func pinIdentityNow(t *testing.T, now time.Time) {
	t.Helper()
	previous := codexIdentityNow
	codexIdentityNow = func() time.Time { return now }
	t.Cleanup(func() { codexIdentityNow = previous })
}

func uuidTimestampPrefix(id string) string { return strings.ReplaceAll(id, "-", "")[:12] }

func assertAnchored(t *testing.T, label, id string, anchor time.Time) {
	t.Helper()
	ms := identityTimeMillis(t, id)
	// 规则 2：floor_hour(入池时间) - [0, 1h)，因此落在 [入池时间-2h, 入池时间]。
	if ms > anchor.UnixMilli() || ms < anchor.Add(-2*time.Hour).UnixMilli() {
		t.Fatalf("%s: %s timestamp %s not in [anchor-2h, anchor]", label, id, time.UnixMilli(ms).UTC())
	}
	floor := anchor.Truncate(time.Hour).UnixMilli()
	if ms > floor || ms <= floor-codexIdentityAnchorWindowMilli {
		t.Fatalf("%s: %s timestamp %s not in (floor_hour-1h, floor_hour]", label, id, time.UnixMilli(ms).UTC())
	}
}

func TestScopeCodexSessionIDForAccountPassthrough(t *testing.T) {
	configureIdentityTimeForTest(t, "")
	a := scopedTestAccount(7, "")
	cases := []struct {
		account *auth.Account
		id      string
	}{
		{a, ""},
		{nil, scopedOpaqueFixture},
		{&auth.Account{DBID: 0}, scopedOpaqueFixture},
		{&auth.Account{DBID: -1}, scopedOpaqueFixture},
		{a, statelessWebsocketSessionPrefix + "fixture"},
	}
	for _, tc := range cases {
		if got := ScopeCodexSessionIDForAccount(tc.account, tc.id); got != tc.id {
			t.Fatalf("passthrough %q changed to %q", tc.id, got)
		}
	}
}

// 不变量 1、2、4、5：按账号派生、确定、跨"重启"稳定；v7 原值保留时间戳位。
func TestScopeCodexSessionIDForAccountRules(t *testing.T) {
	// 1.0.29 行为（CODEX_IDENTITY_SOURCE_TIME=keep）逐位不变；shift 下的对应断言见
	// codex_identity_source_time_test.go。
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
	configureIdentityTimeForTest(t, "")
	pinIdentityNow(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	a, b := scopedTestAccount(7, ""), scopedTestAccount(8, "")

	// v7 原值：两个账号时间戳位相同、其余位不同。
	isolated := IsolateCodexSessionID(5, scopedV7Fixture)
	ka, kb := ScopeCodexSessionIDForAccount(a, isolated), ScopeCodexSessionIDForAccount(b, isolated)
	if ka == kb || ka == isolated {
		t.Fatalf("account scope missing: a=%s b=%s isolated=%s", ka, kb, isolated)
	}
	if identityTimeMillis(t, ka) != identityTimeFixtureMilli || uuidTimestampPrefix(ka) != uuidTimestampPrefix(kb) {
		t.Fatalf("v7 source time not preserved: a=%s b=%s", ka, kb)
	}
	if strings.ReplaceAll(ka, "-", "")[12:] == strings.ReplaceAll(kb, "-", "")[12:] {
		t.Fatal("non-timestamp bits shared across accounts")
	}

	// "进程重启"：新建同 ID、同入池时间的账号对象，取值不变；也不随当前时间变化。
	restarted := &auth.Account{DBID: 7}
	restarted.AddedAt.Store(scopedAnchorTime.UnixNano())
	pinIdentityNow(t, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	if ScopeCodexSessionIDForAccount(restarted, isolated) != ka {
		t.Fatal("scoped key not stable across account reload")
	}

	// 非 v7 原值：落在 [入池-2h, 入池]，不随当前时间变化，输出恒为 v7。
	for _, original := range []string{scopedOpaqueFixture, scopedV4Fixture, IsolateCodexSessionID(5, scopedOpaqueFixture)} {
		first := ScopeCodexSessionIDForAccount(a, original)
		assertAnchored(t, original, first, scopedAnchorTime)
		pinIdentityNow(t, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
		if ScopeCodexSessionIDForAccount(a, original) != first {
			t.Fatalf("anchored key moved with the clock: %q", original)
		}
		if ScopeCodexSessionIDForAccount(b, original) == first {
			t.Fatalf("non-v7 key shared across accounts: %q", original)
		}
	}
	pinIdentityNow(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))

	// 未来（> now+10min）或早于 cutoff 的 v7 → 规则 2。
	now := codexIdentityNow()
	future := deriveStableCodexUUIDv7("future", now.Add(11*time.Minute).UnixMilli())
	nearFuture := deriveStableCodexUUIDv7("near", now.Add(9*time.Minute).UnixMilli())
	old := deriveStableCodexUUIDv7("old", codexIdentityDefaultCutoffMilli-1)
	assertAnchored(t, "future", ScopeCodexSessionIDForAccount(a, future), scopedAnchorTime)
	assertAnchored(t, "pre-cutoff", ScopeCodexSessionIDForAccount(a, old), scopedAnchorTime)
	if identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, nearFuture)) != identityTimeMillis(t, nearFuture) {
		t.Fatal("v7 within the 10-minute skew lost its time")
	}

	// 入池时间不可用 → 旧占位时间。
	noAnchor := &auth.Account{DBID: 9}
	if got := identityTimeMillis(t, ScopeCodexSessionIDForAccount(noAnchor, scopedOpaqueFixture)); got < codexIdentityFallbackEpochMilli || got >= codexIdentityDefaultCutoffMilli {
		t.Fatalf("no-anchor fallback time = %d", got)
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			if got := ScopeCodexSessionIDForAccount(a, isolated); got != ka {
				t.Errorf("concurrent drift: %s", got)
			}
		})
	}
	wg.Wait()
}

// 不变量 3、4：近期 v7 原值的 session/thread/context_window/谱系时间戳位等于原值；
// 非 v7 原值落在 [入池-2h, 入池]。
func TestCodexIdentityTimeUnifiedRuleAcrossFingerprintModes(t *testing.T) {
	// 1.0.29 行为（CODEX_IDENTITY_SOURCE_TIME=keep）逐位不变；shift 下的对应断言见
	// codex_identity_source_time_test.go。
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
	configureIdentityTimeForTest(t, "")
	pinIdentityNow(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	for _, mode := range []string{auth.CodexFingerprintModeSingleMachineMultiWindow, auth.CodexFingerprintModeSession} {
		a := scopedTestAccount(7, mode)
		threadV7 := deriveStableCodexUUIDv7("thread", identityTimeFixtureMilli+5)
		h := http.Header{}
		h.Set("Session-Id", scopedV7Fixture)
		h.Set(codexThreadIDHeader, threadV7)
		ids := resolveCodexFingerprintIDs(a, h)
		if identityTimeMillis(t, ids.threadID) != identityTimeFixtureMilli+5 {
			t.Fatalf("%s: thread-id lost source time: %s", mode, ids.threadID)
		}
		if mode == auth.CodexFingerprintModeSingleMachineMultiWindow && identityTimeMillis(t, ids.sessionID) != identityTimeFixtureMilli {
			t.Fatalf("%s: session-id lost source time: %s", mode, ids.sessionID)
		}
		if mode == auth.CodexFingerprintModeSession {
			// 账号级 session-id 无原值：按入池时间锚定（不再落在未来）。
			assertAnchored(t, mode+" session-id", ids.sessionID, scopedAnchorTime)
		}
		for _, key := range []string{"context_window_id", "parent_thread_id"} {
			got := convergeFingerprintLineageValue(ids, key, scopedV7Fixture)
			if identityTimeMillis(t, got) != identityTimeFixtureMilli {
				t.Fatalf("%s %s lost source time: %s", mode, key, got)
			}
			assertAnchored(t, mode+" "+key, convergeFingerprintLineageValue(ids, key, scopedOpaqueFixture), scopedAnchorTime)
		}
		h = http.Header{}
		h.Set("Session-Id", scopedOpaqueFixture)
		ids = resolveCodexFingerprintIDs(a, h)
		assertAnchored(t, mode+" opaque session", ids.sessionID, scopedAnchorTime)
		assertAnchored(t, mode+" opaque thread", ids.threadID, scopedAnchorTime)
	}
	full := resolveCodexFingerprintIDs(scopedTestAccount(7, auth.CodexFingerprintModeFull), http.Header{})
	assertAnchored(t, "full session-id", full.sessionID, scopedAnchorTime)
	// 原值是 v7 但时间戳在未来：走规则 2。
	future := deriveStableCodexUUIDv7("future", codexIdentityNow().Add(time.Hour).UnixMilli())
	assertAnchored(t, "future session", singleMachineIdentity(7, scopedAnchorTime.UnixMilli(), future), scopedAnchorTime)
	// IsolateCodexSessionID 拿不到账号：非 v7 原值得到旧占位时间戳。
	if got := identityTimeMillis(t, IsolateCodexSessionID(5, scopedOpaqueFixture)); got >= codexIdentityDefaultCutoffMilli {
		t.Fatalf("isolate without account must keep legacy placeholder: %d", got)
	}
}

// 不变量 6：显式 0 时，session/thread/谱系/Isolate 与 4d000b6e 逐位相同（以下期望值
// 在基线提交上用同一组输入实际跑出）；prompt_cache_key 仍按账号派生，时间戳为旧占位值。
func TestCodexIdentityTimeDisabledMatchesBaseline(t *testing.T) {
	configureIdentityTimeForTest(t, "0")
	golden := []struct{ original, mode, session, thread, contextWindow, parent string }{
		{scopedV7Fixture, "single_machine_multi_window", "01942d91-1c1a-7512-a558-043264f590e9", "01944ac0-8805-7bae-88d8-e76e2c0fa36f", "01945193-7d3c-7218-b960-29237ecd0109", "01942d91-1c1a-7512-a558-043264f590e9"},
		{scopedV7Fixture, "session", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "019eb991-9136-7076-943d-bd39035ade29", "01945193-7d3c-7218-b960-29237ecd0109", "01943edd-4be2-7e80-8eb8-8108958124a2"},
		{scopedV7Fixture, "full", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "01945193-7d3c-7218-b960-29237ecd0109", "01943edd-4be2-7e80-8eb8-8108958124a2"},
		{scopedOpaqueFixture, "single_machine_multi_window", "01942746-7d13-7d7d-a210-aeb13c110cf0", "01944d4b-fdb2-7b00-9d53-785a6012b59a", "01946c03-8a13-7c06-acfe-217713207e1c", "01942746-7d13-7d7d-a210-aeb13c110cf0"},
		{scopedOpaqueFixture, "session", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "019e921e-410d-74ea-ae20-a841483c6283", "01946c03-8a13-7c06-acfe-217713207e1c", "01946297-4e83-7087-900d-012d584aedb0"},
		{scopedOpaqueFixture, "full", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "019e85f3-a45a-7532-af0e-dad9f7c40bca", "01946c03-8a13-7c06-acfe-217713207e1c", "01946297-4e83-7087-900d-012d584aedb0"},
	}
	for _, g := range golden {
		// 期望值是用入池时间 2026-06-01T00:00:00Z 在基线上跑出的。
		a := &auth.Account{DBID: 7, CodexFingerprintMode: g.mode}
		a.AddedAt.Store(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).UnixNano())
		h := http.Header{}
		h.Set("Session-Id", g.original)
		h.Set(codexThreadIDHeader, g.original+"-t")
		ids := resolveCodexFingerprintIDs(a, h)
		if ids.sessionID != g.session || ids.threadID != g.thread ||
			convergeFingerprintLineageValue(ids, "context_window_id", g.original) != g.contextWindow ||
			convergeFingerprintLineageValue(ids, "parent_thread_id", g.original) != g.parent {
			t.Fatalf("%s/%s drifted from baseline: %+v", g.mode, g.original, ids)
		}
	}
	if IsolateCodexSessionID(5, scopedV7Fixture) != "019468b1-28ba-728c-b8ea-7b9a7042d4ec" || IsolateCodexSessionID(5, scopedOpaqueFixture) != "0194b049-9644-7c7d-b4e9-994c2f46a28d" {
		t.Fatal("IsolateCodexSessionID drifted from baseline")
	}
	a, b := scopedTestAccount(7, ""), scopedTestAccount(8, "")
	isolated := IsolateCodexSessionID(5, scopedV7Fixture)
	ka, kb := ScopeCodexSessionIDForAccount(a, isolated), ScopeCodexSessionIDForAccount(b, isolated)
	if ka == kb || ka == isolated {
		t.Fatal("account scope must stay on when the time switch is 0")
	}
	for _, k := range []string{ka, kb} {
		if ms := identityTimeMillis(t, k); ms < codexIdentityFallbackEpochMilli || ms >= codexIdentityDefaultCutoffMilli {
			t.Fatalf("disabled switch must use legacy placeholder time: %s", k)
		}
	}
	if _, err := uuid.Parse(ka); err != nil {
		t.Fatal(err)
	}
}

// 规则 2 先把入池时间向下取整到整点：运行时新增账号的内存 time.Now() 与重启后
// 加载的数据库 created_at 相差几秒（同一整点内）时，所有走规则 2 的输出逐位相同。
func TestCodexIdentityAnchorRoundsToHour(t *testing.T) {
	configureIdentityTimeForTest(t, "")
	pinIdentityNow(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	inMemory := time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC)
	fromDB := inMemory.Add(-3 * time.Second)
	build := func(added time.Time, mode string) *auth.Account {
		a := &auth.Account{DBID: 7, CodexFingerprintMode: mode}
		a.AddedAt.Store(added.UnixNano())
		return a
	}
	for _, original := range []string{scopedOpaqueFixture, IsolateCodexSessionID(5, scopedOpaqueFixture)} {
		x, y := ScopeCodexSessionIDForAccount(build(inMemory, ""), original), ScopeCodexSessionIDForAccount(build(fromDB, ""), original)
		if x != y {
			t.Fatalf("scoped key moved with a 3s join-time difference: %s vs %s", x, y)
		}
		assertAnchored(t, "scoped", x, fromDB)
	}
	for _, mode := range []string{auth.CodexFingerprintModeSingleMachineMultiWindow, auth.CodexFingerprintModeSession, auth.CodexFingerprintModeFull} {
		h := http.Header{}
		h.Set("Session-Id", scopedOpaqueFixture)
		h.Set(codexThreadIDHeader, scopedOpaqueFixture+"-t")
		a, b := resolveCodexFingerprintIDs(build(inMemory, mode), h), resolveCodexFingerprintIDs(build(fromDB, mode), h)
		if a.sessionID != b.sessionID || a.threadID != b.threadID ||
			convergeFingerprintLineageValue(a, "context_window_id", scopedOpaqueFixture) != convergeFingerprintLineageValue(b, "context_window_id", scopedOpaqueFixture) ||
			convergeFingerprintLineageValue(a, "parent_thread_id", scopedOpaqueFixture) != convergeFingerprintLineageValue(b, "parent_thread_id", scopedOpaqueFixture) {
			t.Fatalf("%s: identities moved with a 3s join-time difference: %+v vs %+v", mode, a, b)
		}
		assertAnchored(t, mode+" session", a.sessionID, fromDB)
	}
	// 跨整点时允许不同（概率约千分之一）；这里只确认取整确实按 UTC 整点发生。
	if ScopeCodexSessionIDForAccount(build(time.Date(2026, 6, 1, 0, 59, 59, 0, time.UTC), ""), scopedOpaqueFixture) ==
		ScopeCodexSessionIDForAccount(build(time.Date(2026, 6, 1, 1, 0, 1, 0, time.UTC), ""), scopedOpaqueFixture) {
		t.Fatal("anchors on different hours unexpectedly collapsed")
	}
}

// 开关为 0 时，ScopeCodexSessionIDForAccount 仍保留近期 v7 的时间戳（无会话 HTTP
// 请求的每请求 v7 是当前时间），旧占位窗口内的输入照旧走规则 3。
func TestScopeCodexSessionIDForAccountKeepsRecentV7WhenDisabled(t *testing.T) {
	// 1.0.29 行为（CODEX_IDENTITY_SOURCE_TIME=keep）逐位不变；shift 下的对应断言见
	// codex_identity_source_time_test.go。
	configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
	configureIdentityTimeForTest(t, "0")
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	pinIdentityNow(t, now)
	a := scopedTestAccount(7, "")
	current := deriveStableCodexUUIDv7("per-request", now.UnixMilli())
	if got := ScopeCodexSessionIDForAccount(a, current); identityTimeMillis(t, got) != now.UnixMilli() || got == current {
		t.Fatalf("recent v7 lost its time or scope with the switch at 0: %s", got)
	}
	pinIdentityNow(t, time.Now())
	if got := ScopeCodexSessionIDForAccount(a, NewUpstreamSessionUUID()); identityTimeMillis(t, got) < codexIdentityDefaultCutoffMilli {
		t.Fatalf("NewUpstreamSessionUUID pushed back into the placeholder window: %s", got)
	}
	placeholderInputs := []string{IsolateCodexSessionID(5, scopedOpaqueFixture), IsolateCodexSessionID(5, scopedV7Fixture), scopedOpaqueFixture}
	for _, input := range placeholderInputs {
		ms := identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, input))
		if ms < codexIdentityFallbackEpochMilli || ms >= codexIdentityDefaultCutoffMilli {
			t.Fatalf("legacy input %q left the placeholder window with the switch at 0: %d", input, ms)
		}
	}
	pinIdentityNow(t, now)
	future := deriveStableCodexUUIDv7("future", now.Add(11*time.Minute).UnixMilli())
	if ms := identityTimeMillis(t, ScopeCodexSessionIDForAccount(a, future)); ms >= codexIdentityDefaultCutoffMilli {
		t.Fatalf("future v7 must not keep its time: %d", ms)
	}
}

// 单机多窗口档、下游没有会话头、会话只来自请求体 prompt_cache_key / Idempotency-Key
// （由 handler 换算成 sessionID）时，遥测回落到 input.sessionID，取值必须与实际
// 出站的 session-id 头相同。WS 路径的遥测在同一处（ExecuteRequest 分流前）开始，
// 取值点相同。
func TestCodexTelemetrySessionMatchesOutboundHeaderOnFallback(t *testing.T) {
	configureIdentityTimeForTest(t, "")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	t.Setenv("CODEX_TELEMETRY_ENABLED", "true")
	previousRuntime := CurrentRuntimeSettings()
	runtime := previousRuntime
	runtime.CodexTelemetryEnabled = true
	ApplyRuntimeSettings(runtime)
	t.Cleanup(func() { ApplyRuntimeSettings(previousRuntime) })
	previous := codexTelemetryGlobal
	capture := newCodexTelemetryManager()
	capture.once.Do(func() {}) // 不启动 worker，直接读队列
	codexTelemetryGlobal = capture
	t.Cleanup(func() { codexTelemetryGlobal = previous })

	account := scopedTestAccount(7, auth.CodexFingerprintModeSingleMachineMultiWindow)
	account.AccessToken = "synthetic-token"
	account.AccountID = "acct-fixture"
	captured := scopeUpstreamServer(t, account, `data: {"type":"response.completed","response":{"status":"completed","output":[]}}`+"\n\n")
	sessionID := IsolateCodexSessionID(5, "idempotency-key-fixture")
	resp, err := ExecuteRequest(context.Background(), account, []byte(`{"model":"gpt-5.4","input":"fixture"}`), sessionID, "", "api-key-1", nil, http.Header{}, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	got := <-captured
	header := got.header.Get("Session-Id")
	if header == "" || header != ScopeCodexSessionIDForAccount(account, sessionID) {
		t.Fatalf("outbound session-id = %q, want account-scoped %q", header, ScopeCodexSessionIDForAccount(account, sessionID))
	}
	checked := 0
	for len(capture.queue) > 0 {
		job := <-capture.queue
		for _, event := range gjson.GetBytes(job.body, "events").Array() {
			if event.Get("event_type").String() != "codex_thread_initialized" || event.Get("event_params.thread_source").String() == "thread_title" {
				continue
			}
			if got := event.Get("event_params.session_id").String(); got != header {
				t.Fatalf("telemetry session_id = %q, outbound session-id = %q", got, header)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no telemetry thread events captured")
	}
}
