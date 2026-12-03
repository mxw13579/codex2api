package proxy

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tidwall/gjson"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
)

// 合成夹具：v7 的 turn 标识（根回合 root == turn），v4 的父回合标识。
const (
	scopeTurnID   = "019a8f4e-1234-7abc-8def-0123456789ab"
	scopeParentID = "33333333-3333-4333-8333-333333333333"
	scopeOtherID  = "019a8f4e-5678-7abc-9def-0123456789ab"
)

const scopeTurnMetadata = `{"session_id":"sess-scope","turn_id":"` + scopeTurnID + `","root_turn_id":"` + scopeTurnID + `","parent_turn_id":"` + scopeParentID + `","turn_started_at_unix_ms":1764000000000,"request_kind":"turn"}`

var scopeTurnBody = []byte(`{"model":"gpt-5.5","stream":true,"input":"hello","client_metadata":{"session_id":"sess-scope","turn_id":"` + scopeTurnID + `","root_turn_id":"` + scopeTurnID + `","parent_turn_id":"` + scopeParentID + `","x-codex-turn-metadata":` + fmt.Sprintf("%q", scopeTurnMetadata) + `}}`)

func setTurnScopeMode(t *testing.T, mode string) {
	t.Helper()
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
		s.CodexTurnIDScopeMode = mode
		return s
	})
}

// restoreScopedIDs 把派生值（含账号级平移后的 turn_started_at_unix_ms）换回原值，便于逐字节比较其余部分。
func restoreScopedIDs(data string, accountID int64, originals ...string) string {
	for _, original := range originals {
		data = strings.ReplaceAll(data, scopedCodexTurnID(accountID, original), original)
	}
	if accountID > 0 && codexIdentitySourceTimeShifted() {
		delta := codexAccountSourceShiftMilli(accountID)
		for _, ts := range []int64{1764000000000, 1764000000001} {
			data = strings.ReplaceAll(data, fmt.Sprint(ts-delta), fmt.Sprint(ts))
		}
	}
	return data
}

func TestScopedCodexTurnIDDerivation(t *testing.T) {
	a := scopedCodexTurnID(1, scopeTurnID)
	if a == scopeTurnID || a != scopedCodexTurnID(1, scopeTurnID) {
		t.Fatalf("derivation must be deterministic and differ from the original: %q", a)
	}
	if b := scopedCodexTurnID(2, scopeTurnID); b == a {
		t.Fatal("different accounts must derive different values")
	}
	if scopedCodexTurnID(1, scopeOtherID) == a {
		t.Fatal("different originals must derive different values")
	}
	// 不是幂等映射：二次派生会漂移，这正是各路径测试守"只派生一次"的原因。
	if scopedCodexTurnID(1, a) == a {
		t.Fatal("unexpected idempotent mapping")
	}

	src := uuid.MustParse(scopeTurnID)
	got := uuid.MustParse(a)
	// 默认 shift：v7 保留版本位，48 位时间戳 = 原值时间戳 − δ(accountID)（δ ∈ [60s, 2h)）。
	srcMilli := identityTimeMillis(t, scopeTurnID)
	delta := codexAccountSourceShiftMilli(1)
	if got.Version() != 7 || got.Variant() != uuid.RFC4122 || bytes.Equal(got[:6], src[:6]) || identityTimeMillis(t, a) != srcMilli-delta {
		t.Fatalf("v7 must keep version and shift the 48-bit timestamp by δ: %s", a)
	}
	if delta < codexIdentitySourceShiftMinMilli || delta >= codexIdentitySourceShiftMaxMilli {
		t.Fatalf("δ out of range: %d", delta)
	}
	if b := uuid.MustParse(scopedCodexTurnID(2, scopeTurnID)); bytes.Equal(b[:6], got[:6]) {
		t.Fatal("different accounts must not share the derived timestamp")
	}
	// keep：1.0.29 行为，48 位时间戳原样保留。
	t.Run("keep", func(t *testing.T) {
		configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
		kept := uuid.MustParse(scopedCodexTurnID(1, scopeTurnID))
		if kept.Version() != 7 || !bytes.Equal(kept[:6], src[:6]) || !bytes.Equal(kept[6:], got[6:]) {
			t.Fatalf("keep must preserve the 48-bit timestamp and only differ in it: %s", kept)
		}
	})
	if got.String() != a {
		t.Fatal("derived value must be canonical")
	}
	v4 := uuid.MustParse(scopedCodexTurnID(1, scopeParentID))
	if v4.Version() != 4 || v4.Variant() != uuid.RFC4122 || v4.String() == scopeParentID {
		t.Fatalf("v4 original must stay v4: %s", v4)
	}
	if trimmed := scopedCodexTurnID(1, "  "+scopeTurnID+" "); trimmed != a {
		t.Fatalf("surrounding whitespace must be ignored: %q", trimmed)
	}

	for _, raw := range []string{
		"", "   ", "turn-1", strings.ToUpper(scopeTurnID), strings.ReplaceAll(scopeTurnID, "-", ""),
		"{" + scopeTurnID + "}", "urn:uuid:" + scopeTurnID,
		"019a8f4e-1234-7abc-cdef-0123456789ab", // 非 RFC 4122 变体
	} {
		if got := scopedCodexTurnID(1, raw); got != raw {
			t.Fatalf("%q must be returned unchanged, got %q", raw, got)
		}
	}
	if scopedCodexTurnID(0, scopeTurnID) != scopeTurnID {
		t.Fatal("non-positive account must not derive")
	}
}

func TestScopeCodexTurnMetadataSameValueAcrossFields(t *testing.T) {
	raw := `{"turn_id":"` + scopeTurnID + `","root_turn_id":"` + scopeTurnID + `","parent_turn_id":"` + scopeTurnID + `"}`
	got, ok := scopeCodexTurnMetadataJSON(raw, 9, 0, database.CodexTurnIDScopeModeConsistent)
	want := scopedCodexTurnID(9, scopeTurnID)
	if !ok || gjson.Get(got, "turn_id").String() != want || gjson.Get(got, "root_turn_id").String() != want || gjson.Get(got, "parent_turn_id").String() != want {
		t.Fatalf("same original must derive the same value in every field: %s", got)
	}
	if _, ok := scopeCodexTurnMetadataJSON(raw, 9, 0, database.CodexTurnIDScopeModeOff); ok {
		t.Fatal("off must not rewrite")
	}
	for _, unchanged := range []string{`{}`, `{"turn_id":7}`, `{"turn_id":""}`, `{"turn_id":"not-a-uuid"}`, `{"root_turn_id":"` + scopeTurnID + `"}`} {
		if out, ok := scopeCodexTurnMetadataJSON(unchanged, 9, 0, database.CodexTurnIDScopeModeTurnOnly); ok || out != unchanged {
			t.Fatalf("%s must stay unchanged under turn_only, got %s", unchanged, out)
		}
	}
}

type scopeOutbound struct {
	header string
	body   []byte
}

func scopeConverge(t *testing.T, account *auth.Account, downstream http.Header, body []byte) scopeOutbound {
	t.Helper()
	outbound := http.Header{}
	outbound.Set(codexTurnMetadataHeader, downstream.Get(codexTurnMetadataHeader))
	before := downstream.Get(codexTurnMetadataHeader)
	ApplyCodexFingerprintHeaders(outbound, account, downstream, "")
	if downstream.Get(codexTurnMetadataHeader) != before {
		t.Fatal("downstream headers must not be modified")
	}
	input := append([]byte(nil), body...)
	out := ApplyCodexFingerprintToBody(input, account, downstream, "")
	if !bytes.Equal(input, body) {
		t.Fatal("input body slice was mutated")
	}
	return scopeOutbound{header: outbound.Get(codexTurnMetadataHeader), body: out}
}

func scopeEmbedded(body []byte) string {
	return gjson.GetBytes(body, "client_metadata.x-codex-turn-metadata").String()
}

func TestTurnScopeModesOnHeaderAndBody(t *testing.T) {
	account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
	downstream := codexClientHeaders(scopeTurnMetadata, "sess-scope")
	setTurnScopeMode(t, database.CodexTurnIDScopeModeOff)
	off := scopeConverge(t, account, downstream, scopeTurnBody)
	for label, value := range map[string]string{"header": off.header, "embedded": scopeEmbedded(off.body), "flat": string(off.body)} {
		if strings.Count(value, scopeTurnID) < 2 || !strings.Contains(value, scopeParentID) {
			t.Fatalf("off must leave %s turn ids untouched: %s", label, value)
		}
	}
	derivedTurn := scopedCodexTurnID(account.ID(), scopeTurnID)
	derivedParent := scopedCodexTurnID(account.ID(), scopeParentID)

	t.Run("turn_only", func(t *testing.T) {
		setTurnScopeMode(t, database.CodexTurnIDScopeModeTurnOnly)
		got := scopeConverge(t, account, downstream, scopeTurnBody)
		embedded := scopeEmbedded(got.body)
		for label, carrier := range map[string]gjson.Result{
			"header":   gjson.Parse(got.header),
			"embedded": gjson.Parse(embedded),
			"flat":     gjson.GetBytes(got.body, "client_metadata"),
		} {
			if carrier.Get("turn_id").String() != derivedTurn {
				t.Fatalf("%s turn_id = %q, want %q", label, carrier.Get("turn_id").String(), derivedTurn)
			}
			if carrier.Get("root_turn_id").String() != scopeTurnID || carrier.Get("parent_turn_id").String() != scopeParentID {
				t.Fatalf("turn_only must keep %s root/parent unchanged: %s", label, carrier.Raw)
			}
			if carrier.Get("turn_id").String() == carrier.Get("root_turn_id").String() {
				t.Fatalf("turn_only: %s root turn must now differ from turn_id", label)
			}
		}
		wantTurnStart := int64(1764000000000) - codexAccountSourceShiftMilli(account.ID())
		if gotStart := gjson.Get(got.header, "turn_started_at_unix_ms").Int(); gotStart != wantTurnStart {
			t.Fatalf("turn_started_at_unix_ms = %d, want shifted %d", gotStart, wantTurnStart)
		}
		if gotStart := gjson.Get(embedded, "turn_started_at_unix_ms").Int(); gotStart != wantTurnStart {
			t.Fatalf("embedded turn_started_at_unix_ms = %d, want shifted %d", gotStart, wantTurnStart)
		}
		// 除 turn_id 与 turn_started_at_unix_ms 外逐字节与 off 一致（含键序）。
		if restored := restoreScopedIDs(got.header, account.ID(), scopeTurnID); restored != off.header {
			t.Fatalf("header changed more than turn_id/turn_started_at_unix_ms:\n got %s\nwant %s", restored, off.header)
		}
		if restored := restoreScopedIDs(string(got.body), account.ID(), scopeTurnID); restored != string(off.body) {
			t.Fatalf("body changed more than turn_id/turn_started_at_unix_ms:\n got %s\nwant %s", restored, off.body)
		}
		if strings.Count(string(got.body), derivedTurn) != 2 || strings.Count(got.header, derivedTurn) != 1 {
			t.Fatalf("turn_id must be derived exactly in its own fields: header=%s body=%s", got.header, got.body)
		}
	})

	t.Run("consistent", func(t *testing.T) {
		setTurnScopeMode(t, database.CodexTurnIDScopeModeConsistent)
		got := scopeConverge(t, account, downstream, scopeTurnBody)
		embedded := scopeEmbedded(got.body)
		for label, carrier := range map[string]gjson.Result{
			"header":   gjson.Parse(got.header),
			"embedded": gjson.Parse(embedded),
			"flat":     gjson.GetBytes(got.body, "client_metadata"),
		} {
			if carrier.Get("turn_id").String() != derivedTurn || carrier.Get("root_turn_id").String() != derivedTurn {
				t.Fatalf("%s: root == turn must hold after derivation: %s", label, carrier.Raw)
			}
			if carrier.Get("parent_turn_id").String() != derivedParent {
				t.Fatalf("%s parent_turn_id = %q, want %q", label, carrier.Get("parent_turn_id").String(), derivedParent)
			}
		}
		// 父回合自己那次请求派生出的 turn_id 必须等于子回合的 parent_turn_id。
		parentRequest := strings.ReplaceAll(scopeTurnMetadata, scopeTurnID, scopeParentID)
		parent := scopeConverge(t, account, codexClientHeaders(parentRequest, "sess-scope"), []byte(`{"client_metadata":{}}`))
		if gjson.Get(parent.header, "turn_id").String() != derivedParent {
			t.Fatalf("parent request turn_id = %s, want %s", gjson.Get(parent.header, "turn_id").String(), derivedParent)
		}
		if restored := restoreScopedIDs(got.header, account.ID(), scopeTurnID, scopeParentID); restored != off.header {
			t.Fatalf("header changed more than turn ids:\n got %s\nwant %s", restored, off.header)
		}
		if restored := restoreScopedIDs(string(got.body), account.ID(), scopeTurnID, scopeParentID); restored != string(off.body) {
			t.Fatalf("body changed more than turn ids:\n got %s\nwant %s", restored, off.body)
		}
	})

	for _, mode := range []string{database.CodexTurnIDScopeModeConsistent, database.CodexTurnIDScopeModeTurnOnly} {
		t.Run(mode+"/absent keys are never added", func(t *testing.T) {
			setTurnScopeMode(t, mode)
			body := []byte(`{"client_metadata":{"turn_id":"` + scopeTurnID + `"}}`)
			header := `{"turn_id":"` + scopeTurnID + `"}`
			got := scopeConverge(t, account, codexClientHeaders(header, "sess-scope"), body)
			want := `{"client_metadata":{"turn_id":"` + derivedTurn + `"}}`
			if string(got.body) != want || got.header != `{"turn_id":"`+derivedTurn+`"}` {
				t.Fatalf("got body=%s header=%s", got.body, got.header)
			}
		})
		t.Run(mode+"/non-uuid values pass through", func(t *testing.T) {
			setTurnScopeMode(t, mode)
			header := `{"turn_id":"turn-abc","root_turn_id":"TURN-ABC"}`
			body := []byte(`{"client_metadata":{"turn_id":"turn-abc","root_turn_id":"TURN-ABC"}}`)
			got := scopeConverge(t, account, codexClientHeaders(header, "sess-scope"), body)
			if got.header != header || !bytes.Equal(got.body, body) {
				t.Fatalf("non-uuid values changed: header=%s body=%s", got.header, got.body)
			}
		})
		for _, fpMode := range []string{auth.CodexFingerprintModeOff, auth.CodexFingerprintModeDevice} {
			t.Run(mode+"/fingerprint "+fpMode+" unchanged", func(t *testing.T) {
				setTurnScopeMode(t, database.CodexTurnIDScopeModeOff)
				plain := fingerprintAccount(t, fpMode)
				baseline := scopeConverge(t, plain, downstream, scopeTurnBody)
				setTurnScopeMode(t, mode)
				got := scopeConverge(t, plain, downstream, scopeTurnBody)
				if got.header != baseline.header || !bytes.Equal(got.body, baseline.body) {
					t.Fatalf("%s account changed under %s:\n header %s\n body %s", fpMode, mode, got.header, got.body)
				}
				if fpMode == auth.CodexFingerprintModeOff && (got.header != scopeTurnMetadata || !bytes.Equal(got.body, scopeTurnBody)) {
					t.Fatal("fingerprint off must be a byte-for-byte no-op")
				}
			})
		}
	}

	t.Run("full and single machine modes derive too", func(t *testing.T) {
		setTurnScopeMode(t, database.CodexTurnIDScopeModeTurnOnly)
		for _, fpMode := range []string{auth.CodexFingerprintModeFull, auth.CodexFingerprintModeSingleMachineMultiWindow} {
			acc := fingerprintAccount(t, fpMode)
			got := scopeConverge(t, acc, downstream, scopeTurnBody)
			want := scopedCodexTurnID(acc.ID(), scopeTurnID)
			if gjson.Get(got.header, "turn_id").String() != want || gjson.GetBytes(got.body, "client_metadata.turn_id").String() != want ||
				gjson.Get(scopeEmbedded(got.body), "turn_id").String() != want {
				t.Fatalf("%s: header=%s body=%s", fpMode, got.header, got.body)
			}
		}
	})

	t.Run("unknown or empty runtime value behaves as off", func(t *testing.T) {
		for _, raw := range []string{"", "bogus", "TURN-ONLY"} {
			setTurnScopeMode(t, raw)
			got := scopeConverge(t, account, downstream, scopeTurnBody)
			if got.header != off.header || !bytes.Equal(got.body, off.body) {
				t.Fatalf("mode %q must behave as off", raw)
			}
		}
	})
}

func TestApplyRuntimeSettingsNormalizesTurnIDScopeMode(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	if DefaultRuntimeSettings().CodexTurnIDScopeMode != database.CodexTurnIDScopeModeOff {
		t.Fatal("default must be off")
	}
	for input, want := range map[string]string{
		"":             database.CodexTurnIDScopeModeOff,
		"bogus":        database.CodexTurnIDScopeModeOff,
		" Turn_Only ":  database.CodexTurnIDScopeModeTurnOnly,
		"consistent":   database.CodexTurnIDScopeModeConsistent,
		"off":          database.CodexTurnIDScopeModeOff,
		"turn_id_only": database.CodexTurnIDScopeModeOff,
	} {
		if got := ApplyRuntimeSettingsFromSystem(&database.SystemSettings{CodexTurnIDScopeMode: input}); got.CodexTurnIDScopeMode != want {
			t.Fatalf("%q -> %q, want %q", input, got.CodexTurnIDScopeMode, want)
		}
	}
}

// 遥测上报的 turn_id / root_turn_id 必须等于实际出站值：内嵌来源取自已改写的请求体
// （不得再派生一次），请求头回退来源要补上与出站请求头相同的派生。
func TestTelemetryProfileReportsOutboundTurnIDs(t *testing.T) {
	account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
	downstream := codexClientHeaders(scopeTurnMetadata, "sess-scope")
	for _, mode := range []string{database.CodexTurnIDScopeModeOff, database.CodexTurnIDScopeModeTurnOnly, database.CodexTurnIDScopeModeConsistent} {
		t.Run(mode, func(t *testing.T) {
			setTurnScopeMode(t, mode)
			sent := scopeConverge(t, account, downstream, scopeTurnBody)
			wantTurn := gjson.Get(sent.header, "turn_id").String()
			wantRoot := gjson.Get(sent.header, "root_turn_id").String()
			if gjson.Get(scopeEmbedded(sent.body), "turn_id").String() != wantTurn {
				t.Fatal("fixture: header and body disagree")
			}
			client := codexTelemetryClient{account: account}

			embedded := buildCodexTelemetryProfile(client, codexTelemetryRequest{account: account, body: sent.body, headers: downstream})
			if embedded.turnID != wantTurn || embedded.rootTurnID != wantRoot {
				t.Fatalf("embedded source: turn=%s root=%s, want %s %s", embedded.turnID, embedded.rootTurnID, wantTurn, wantRoot)
			}

			headerOnly := []byte(`{"model":"gpt-5.5","client_metadata":{"session_id":"sess-scope"}}`)
			fallback := buildCodexTelemetryProfile(client, codexTelemetryRequest{account: account, body: ApplyCodexFingerprintToBody(headerOnly, account, downstream, ""), headers: downstream})
			if fallback.turnID != wantTurn || fallback.rootTurnID != wantRoot {
				t.Fatalf("header fallback: turn=%s root=%s, want %s %s", fallback.turnID, fallback.rootTurnID, wantTurn, wantRoot)
			}
			if downstream.Get(codexTurnMetadataHeader) != scopeTurnMetadata {
				t.Fatal("telemetry must not modify downstream headers")
			}
		})
	}
}

func TestCodexTurnExposureTracker(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newCodexTurnExposureTracker(30*time.Minute, 3)
	tr.observe("t1", 1, now)
	tr.observe("t1", 1, now.Add(time.Second)) // 同账号重复：不计
	tr.observe("t1", 2, now.Add(2*time.Second))
	tr.observe("t1", 2, now.Add(3*time.Second)) // 同（turn，账号）重复：不计
	tr.observe("t1", 3, now.Add(4*time.Second))
	tr.observe("t2", 1, now)
	raw, cross, dropped, size := tr.swap(now.Add(5 * time.Second))
	if raw != 2 || cross != 2 || dropped != 0 || size != 2 {
		t.Fatalf("raw=%d cross=%d dropped=%d size=%d", raw, cross, dropped, size)
	}
	if raw, cross, _, _ := tr.swap(now.Add(6 * time.Second)); raw != 0 || cross != 0 {
		t.Fatal("swap must reset counters")
	}

	// 过期：30 分钟后同一 turn 在另一账号出现，视为新 turn，不算跨账号。
	tr.observe("t2", 2, now.Add(31*time.Minute))
	if raw, cross, _, _ := tr.swap(now.Add(31 * time.Minute)); raw != 1 || cross != 0 {
		t.Fatalf("expired entry: raw=%d cross=%d", raw, cross)
	}

	// 容量上限：表满后新 turn 不再跟踪（计入 dropped），已有 turn 照常计数。
	full := newCodexTurnExposureTracker(30*time.Minute, 2)
	full.observe("a", 1, now)
	full.observe("b", 1, now)
	full.observe("c", 1, now)
	full.observe("c", 2, now) // 未被跟踪的 turn 每次都按新 turn 计、计入 dropped，不会误判跨账号
	full.observe("a", 2, now)
	raw, cross, dropped, size = full.swap(now)
	if raw != 4 || cross != 1 || dropped != 2 || size != 2 {
		t.Fatalf("capacity: raw=%d cross=%d dropped=%d size=%d", raw, cross, dropped, size)
	}
	// 满表时先清过期项再插入。
	full.lastPrune = time.Time{}
	full.observe("d", 1, now.Add(31*time.Minute))
	raw, _, dropped, size = full.swap(now.Add(31 * time.Minute))
	if raw != 1 || dropped != 0 || size != 1 {
		t.Fatalf("prune on full: raw=%d dropped=%d size=%d", raw, dropped, size)
	}
}

func resetCodexTurnScopeStats(t *testing.T) {
	t.Helper()
	previous := codexTurnScopeGlobal
	codexTurnScopeGlobal = &codexTurnScopeStats{exposure: newCodexTurnExposureTracker(codexTurnExposureTTL, codexTurnExposureMaxEntries)}
	codexTurnScopeGlobal.once.Do(func() {}) // 测试里不启动后台日志
	t.Cleanup(func() { codexTurnScopeGlobal = previous })
}

func TestObserveCodexTurnScopeCountsRegardlessOfMode(t *testing.T) {
	a := fingerprintAccount(t, auth.CodexFingerprintModeSession)
	b := &auth.Account{DBID: 43, CodexFingerprintMode: auth.CodexFingerprintModeSession}
	plain := &auth.Account{DBID: 44, CodexFingerprintMode: auth.CodexFingerprintModeOff}
	downstream := codexClientHeaders(scopeTurnMetadata, "sess-scope")
	headerOnly := []byte(`{"model":"gpt-5.5"}`)

	t.Run("off still measures exposure", func(t *testing.T) {
		resetCodexTurnScopeStats(t)
		setTurnScopeMode(t, database.CodexTurnIDScopeModeOff)
		observeCodexTurnScope(a, scopeTurnBody, downstream)
		observeCodexTurnScope(a, scopeTurnBody, downstream)
		observeCodexTurnScope(b, headerOnly, downstream) // 只在请求头里带 turn 标识
		observeCodexTurnScope(plain, scopeTurnBody, nil) // 收敛关闭的账号同样计入暴露面
		line := codexTurnScopeGlobal.summaryLine(time.Now())
		for _, want := range []string{"mode=off", "rewritten_requests=0", "skipped_non_uuid=0", "raw_turns=1", "cross_account_turns=2"} {
			if !strings.Contains(line, want) {
				t.Fatalf("summary %q missing %q", line, want)
			}
		}
		if strings.Contains(line, scopeTurnID) || strings.Contains(line, scopedCodexTurnID(a.ID(), scopeTurnID)) {
			t.Fatal("summary must not print identifiers")
		}
		if codexTurnScopeGlobal.summaryLine(time.Now()) != "" {
			t.Fatal("idle window must not log")
		}
	})
	t.Run("turn_only counts rewritten and skipped", func(t *testing.T) {
		resetCodexTurnScopeStats(t)
		setTurnScopeMode(t, database.CodexTurnIDScopeModeTurnOnly)
		observeCodexTurnScope(a, scopeTurnBody, downstream)
		observeCodexTurnScope(a, []byte(`{"client_metadata":{"turn_id":"turn-abc"}}`), nil)
		observeCodexTurnScope(plain, scopeTurnBody, nil) // 账号未启用收敛：不算改写
		observeCodexTurnScope(a, []byte(`{"model":"gpt-5.5"}`), nil)
		line := codexTurnScopeGlobal.summaryLine(time.Now())
		for _, want := range []string{"mode=turn_only", "rewritten_requests=1", "skipped_non_uuid=1", "raw_turns=2", "cross_account_turns=1"} {
			if !strings.Contains(line, want) {
				t.Fatalf("summary %q missing %q", line, want)
			}
		}
	})
}

// ---- 出站路径：断言实际发出的头和体，且只派生一次 ----

type scopeCapture struct {
	path   string
	body   []byte
	header http.Header
}

func scopeUpstreamServer(t *testing.T, account *auth.Account, response string) chan scopeCapture {
	t.Helper()
	captured := make(chan scopeCapture, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- scopeCapture{path: r.URL.Path, body: readUpstreamRequestBody(r), header: r.Header.Clone()}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(server.Close)
	previousResin := resinCfg.Load()
	t.Cleanup(func() { resinCfg.Store(previousResin) })
	SetResinConfig(&ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	clientPool.Delete(fmt.Sprintf("resin|%d", account.ID()))
	t.Cleanup(func() { clientPool.Delete(fmt.Sprintf("resin|%d", account.ID())) })
	return captured
}

// assertScopedOutbound 断言三处载体都等于原值派生一次的结果；turn_only 下
// root/parent 原样，consistent 下按同一映射派生。
// 这些路径都应当发出 X-Codex-Turn-Metadata 头：头为空直接失败。确实不发头的场景
// （如 WS 复用连接不再握手）改用 assertScopedOutboundBodyOnly 显式声明。
func assertScopedOutbound(t *testing.T, label, mode string, accountID int64, header string, body []byte) {
	t.Helper()
	if header == "" {
		t.Fatalf("%s: outbound %s header missing", label, codexTurnMetadataHeader)
	}
	assertScopedCarriers(t, label, mode, accountID, header, body, true)
}

// assertScopedOutboundBodyOnly 只断言请求体两处载体，供确实不发 turn metadata 头的场景使用。
func assertScopedOutboundBodyOnly(t *testing.T, label, mode string, accountID int64, body []byte) {
	t.Helper()
	assertScopedCarriers(t, label, mode, accountID, "", body, false)
}

func assertScopedCarriers(t *testing.T, label, mode string, accountID int64, header string, body []byte, checkHeader bool) {
	t.Helper()
	wantTurn := scopedCodexTurnID(accountID, scopeTurnID)
	wantRoot, wantParent := scopeTurnID, scopeParentID
	if mode == database.CodexTurnIDScopeModeConsistent {
		wantRoot, wantParent = wantTurn, scopedCodexTurnID(accountID, scopeParentID)
	}
	carriers := map[string]gjson.Result{
		"embedded": gjson.Parse(scopeEmbedded(body)),
		"flat":     gjson.GetBytes(body, "client_metadata"),
	}
	if checkHeader {
		carriers["header"] = gjson.Parse(header)
	}
	for name, carrier := range carriers {
		if got := carrier.Get("turn_id").String(); got != wantTurn {
			twice := scopedCodexTurnID(accountID, wantTurn)
			t.Fatalf("%s %s turn_id = %q, want %q (derived twice would be %q)", label, name, got, wantTurn, twice)
		}
		if carrier.Get("root_turn_id").String() != wantRoot || carrier.Get("parent_turn_id").String() != wantParent {
			t.Fatalf("%s %s root/parent = %s / %s, want %s / %s", label, name,
				carrier.Get("root_turn_id").String(), carrier.Get("parent_turn_id").String(), wantRoot, wantParent)
		}
	}
}

var scopeModes = []string{database.CodexTurnIDScopeModeTurnOnly, database.CodexTurnIDScopeModeConsistent}

func TestTurnScopeExecuteRequestHTTP(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			resetCodexTurnScopeStats(t)
			setTurnScopeMode(t, mode)
			account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
			account.AccessToken = "synthetic-token"
			captured := scopeUpstreamServer(t, account, rootTurnRerollSuccessSSE())
			downstream := codexClientHeaders(scopeTurnMetadata, "sess-scope")
			body := append([]byte(nil), scopeTurnBody...)
			resp, err := ExecuteRequest(context.Background(), account, body, "", "", "api-key-1", nil, downstream, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			got := <-captured
			assertScopedOutbound(t, "http", mode, account.ID(), got.header.Get(codexTurnMetadataHeader), got.body)
			if !bytes.Equal(body, scopeTurnBody) || downstream.Get(codexTurnMetadataHeader) != scopeTurnMetadata {
				t.Fatal("caller body/headers must not be modified")
			}
		})
	}
	t.Run("off is untouched", func(t *testing.T) {
		setTurnScopeMode(t, database.CodexTurnIDScopeModeOff)
		account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
		account.AccessToken = "synthetic-token"
		captured := scopeUpstreamServer(t, account, rootTurnRerollSuccessSSE())
		resp, err := ExecuteRequest(context.Background(), account, append([]byte(nil), scopeTurnBody...), "", "", "api-key-1", nil, codexClientHeaders(scopeTurnMetadata, "sess-scope"), false)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		got := <-captured
		if gjson.Get(got.header.Get(codexTurnMetadataHeader), "turn_id").String() != scopeTurnID ||
			gjson.GetBytes(got.body, "client_metadata.turn_id").String() != scopeTurnID ||
			gjson.Get(scopeEmbedded(got.body), "turn_id").String() != scopeTurnID {
			t.Fatalf("off must forward the original turn ids: header=%s body=%s", got.header.Get(codexTurnMetadataHeader), got.body)
		}
	})
}

func TestTurnScopeExecuteCompactRequest(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			resetCodexTurnScopeStats(t)
			setTurnScopeMode(t, mode)
			account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
			account.AccessToken = "synthetic-token"
			captured := scopeUpstreamServer(t, account, `{}`)
			resp, err := ExecuteCompactRequest(context.Background(), account, append([]byte(nil), scopeTurnBody...), "", "", "api-key-1", nil, codexClientHeaders(scopeTurnMetadata, "sess-scope"))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			got := <-captured
			if !strings.HasSuffix(got.path, "/responses/compact") {
				t.Fatalf("compact request went to %s", got.path)
			}
			assertScopedOutbound(t, "compact", mode, account.ID(), got.header.Get(codexTurnMetadataHeader), got.body)
			if line := codexTurnScopeGlobal.summaryLine(time.Now()); !strings.Contains(line, "rewritten_requests=1") {
				t.Fatalf("compact must be observed once: %q", line)
			}
		})
	}
}

// WS 执行器桩：帧体是执行器改写后的那份；握手头用与 wsrelay 相同的顺序装配
// （透传 → 指纹收敛）。真实握手装配在 wsrelay 包里另有端到端测试。
func TestTurnScopeExecuteRequestWebsocketStub(t *testing.T) {
	for _, mode := range scopeModes {
		t.Run(mode, func(t *testing.T) {
			setTurnScopeMode(t, mode)
			previous := WebsocketExecuteFunc
			t.Cleanup(func() { WebsocketExecuteFunc = previous })
			account := fingerprintAccount(t, auth.CodexFingerprintModeSession)
			account.AccessToken = "synthetic-token"
			var frame []byte
			var handshake string
			WebsocketExecuteFunc = func(ctx context.Context, a *auth.Account, requestBody []byte, _ string, _ string, _ string, _ *DeviceProfileConfig, headers http.Header, _ string) (*http.Response, error) {
				frame = append([]byte(nil), requestBody...)
				if headers.Get(codexTurnMetadataHeader) != scopeTurnMetadata {
					t.Errorf("headers handed to wsrelay must stay the downstream original: %s", headers.Get(codexTurnMetadataHeader))
				}
				h := http.Header{}
				h.Set(codexTurnMetadataHeader, headers.Get(codexTurnMetadataHeader))
				ApplyCodexTurnIDHeaderOverride(ctx, h)
				ApplyCodexFingerprintHeaders(h, a, headers, "")
				handshake = h.Get(codexTurnMetadataHeader)
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
			}
			resp, err := ExecuteRequest(context.Background(), account, append([]byte(nil), scopeTurnBody...), "", "", "api-key-1", nil, codexClientHeaders(scopeTurnMetadata, "sess-scope"), true)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			assertScopedOutbound(t, "ws", mode, account.ID(), handshake, frame)
		})
	}
}

// 性质：同一份输入、同一个账号下，把 turn_only / consistent 输出里的派生值换回原值后，
// 请求头值、内嵌 metadata、请求体三处都必须与 off 的输出逐字节相等——派生只动 turn
// 标识这几个值，其余一切（含键序）与 off 一致。
func TestTurnScopeOutputEqualsOffAfterRestoringDerivedValues(t *testing.T) {
	type fixture struct {
		name   string
		header string
		body   []byte
	}
	embeddedBody := func(metadata string, flat string) []byte {
		return []byte(`{"model":"gpt-5.5","input":"hi","client_metadata":{"session_id":"sess-scope",` + flat + `"x-codex-turn-metadata":` + fmt.Sprintf("%q", metadata) + `,"tail":"z"}}`)
	}
	childMeta := `{"turn_id":"` + scopeOtherID + `","root_turn_id":"` + scopeTurnID + `","parent_turn_id":"` + scopeParentID + `","session_id":"sess-scope","turn_started_at_unix_ms":1764000000001,"request_kind":"turn"}`
	partialMeta := `{"session_id":"sess-scope","request_kind":"turn","turn_id":"` + scopeTurnID + `"}`
	mixedMeta := `{"turn_id":"` + scopeTurnID + `","root_turn_id":"not-a-uuid","parent_turn_id":7,"session_id":"sess-scope"}`
	fixtures := []fixture{
		{"root turn", scopeTurnMetadata, scopeTurnBody},
		{"child turn", childMeta, embeddedBody(childMeta, `"turn_id":"`+scopeOtherID+`","root_turn_id":"`+scopeTurnID+`","parent_turn_id":"`+scopeParentID+`",`)},
		{"partial keys", partialMeta, embeddedBody(partialMeta, `"turn_id":"`+scopeTurnID+`",`)},
		{"mixed types", mixedMeta, embeddedBody(mixedMeta, `"turn_id":"`+scopeTurnID+`","root_turn_id":"not-a-uuid",`)},
		{"header only", scopeTurnMetadata, []byte(`{"model":"gpt-5.5","input":"hi"}`)},
	}
	originals := []string{scopeTurnID, scopeOtherID, scopeParentID}
	restore := func(data string, accountID int64) string {
		return restoreScopedIDs(data, accountID, originals...)
	}
	for _, fpMode := range []string{auth.CodexFingerprintModeSession, auth.CodexFingerprintModeFull, auth.CodexFingerprintModeSingleMachineMultiWindow, auth.CodexFingerprintModeDevice, auth.CodexFingerprintModeOff} {
		for _, fx := range fixtures {
			account := fingerprintAccount(t, fpMode)
			downstream := codexClientHeaders(fx.header, "sess-scope")
			setTurnScopeMode(t, database.CodexTurnIDScopeModeOff)
			off := scopeConverge(t, account, downstream, fx.body)
			if off.header == "" {
				t.Fatalf("%s/%s: off produced no header", fpMode, fx.name)
			}
			if fpMode == auth.CodexFingerprintModeOff && (off.header != fx.header || !bytes.Equal(off.body, fx.body)) {
				t.Fatalf("%s/%s: off with fingerprint off must equal the input", fpMode, fx.name)
			}
			for _, mode := range scopeModes {
				setTurnScopeMode(t, mode)
				got := scopeConverge(t, account, downstream, fx.body)
				label := fpMode + "/" + fx.name + "/" + mode
				if restored := restore(got.header, account.ID()); restored != off.header {
					t.Fatalf("%s header:\n got %s\nwant %s", label, restored, off.header)
				}
				if restored := restore(scopeEmbedded(got.body), account.ID()); restored != scopeEmbedded(off.body) {
					t.Fatalf("%s embedded:\n got %s\nwant %s", label, restored, scopeEmbedded(off.body))
				}
				if restored := restore(string(got.body), account.ID()); restored != string(off.body) {
					t.Fatalf("%s body:\n got %s\nwant %s", label, restored, off.body)
				}
				// 生效档位上确有派生发生（否则上面的相等是平凡成立）。
				derived := got.header != off.header
				switch fpMode {
				case auth.CodexFingerprintModeDevice, auth.CodexFingerprintModeOff:
					if derived || !bytes.Equal(got.body, off.body) {
						t.Fatalf("%s: %s account must not derive", label, fpMode)
					}
				default:
					if !derived {
						t.Fatalf("%s: expected the header turn_id to be derived", label)
					}
				}
			}
		}
	}
}

// v7 原值时间戳小于 δ（远早于任何真实时间）时不保留原值时间：按规则 2 / 3 回落，两个账号
// 的时间戳位互不相同，也不等于原值；keep 下保留原值（1.0.29 行为）。
func TestScopedCodexTurnIDTinyTimestampFallsBack(t *testing.T) {
	const tiny = "00000000-03e8-7abc-8def-0123456789ab" // 1970-01-01T00:00:01Z
	configureIdentityTimeForTest(t, "")
	a, b := scopedCodexTurnID(1, tiny), scopedCodexTurnID(2, tiny)
	if a[:13] == b[:13] || a[:13] == tiny[:13] || b[:13] == tiny[:13] {
		t.Fatalf("tiny timestamp kept or shared: a=%s b=%s", a, b)
	}
	for id, got := range map[int64]string{1: a, 2: b} {
		seed := fmt.Sprintf("codex2api:codex-turn-scope:v1:%d:%s", id, tiny)
		if identityTimeMillis(t, got) != seededIdentityUnixMilli(seed) {
			t.Fatalf("account %d without anchor must use the legacy placeholder time: %s", id, got)
		}
	}
	// 入池时间可用（且 cutoff > 0）：规则 2 锚定时刻。
	anchored := scopedCodexTurnIDAnchored(1, scopedAnchorTime.UnixMilli(), tiny)
	assertAnchored(t, "tiny anchored", anchored, scopedAnchorTime)
	if anchored[13:] != a[13:] {
		t.Fatal("fallback must only change the timestamp bits")
	}
	// 其它字段一致性：同一原值在 metadata 各键、头与体上派生结果相同。
	raw := `{"turn_id":"` + tiny + `","root_turn_id":"` + tiny + `"}`
	got, ok := scopeCodexTurnMetadataJSON(raw, 1, scopedAnchorTime.UnixMilli(), database.CodexTurnIDScopeModeConsistent)
	if !ok || gjson.Get(got, "turn_id").String() != anchored || gjson.Get(got, "root_turn_id").String() != anchored {
		t.Fatalf("metadata fields disagree: %s", got)
	}
	t.Run("keep", func(t *testing.T) {
		configureIdentitySourceTimeForTest(t, CodexIdentitySourceTimeKeep)
		if kept := scopedCodexTurnIDAnchored(1, scopedAnchorTime.UnixMilli(), tiny); kept[:13] != tiny[:13] || kept[13:] != a[13:] {
			t.Fatalf("keep must preserve the source timestamp: %s", kept)
		}
	})
}
