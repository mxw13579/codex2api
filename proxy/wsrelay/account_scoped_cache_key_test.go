package wsrelay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/tidwall/gjson"
)

// 出站形状用真实跑出来的请求验证：同一个 httptest 上游既接 HTTP /responses，
// 也接 WS 握手 + response.create 首帧。测试用标识均为自造值。

type scopedWireCapture struct {
	transport string
	headers   http.Header
	body      []byte
}

type scopedWireHarness struct {
	captures chan scopedWireCapture
	// lastWs 记录最近一次 WS 请求实际拿到的连接，用于断言池键。
	mu     sync.Mutex
	lastWs *WsResponse
	// wsInputBody 是 proxy.ExecuteRequest 交给 wsrelay 的帧体（派生之前）。
	wsInputBody []byte
}

func decodeScopedWireBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "zstd") {
		return raw
	}
	decoder, err := zstd.NewReader(nil)
	if err != nil {
		t.Error(err)
		return raw
	}
	defer decoder.Close()
	plain, err := decoder.DecodeAll(raw, nil)
	if err != nil {
		t.Error(err)
		return raw
	}
	return plain
}

func newScopedWireHarness(t *testing.T, isolationMode string) *scopedWireHarness {
	t.Helper()
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	h := &scopedWireHarness{captures: make(chan scopedWireCapture, 16)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			h.captures <- scopedWireCapture{"http", r.Header.Clone(), decodeScopedWireBody(t, r)}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(`data: {"type":"response.completed","response":{"status":"completed","output":[]}}` + "\n\n"))
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			h.captures <- scopedWireCapture{"ws", r.Header.Clone(), frame}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	previousResin := proxy.GetResinConfig()
	previousRuntime := proxy.CurrentRuntimeSettings()
	previousWS := proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		proxy.SetResinConfig(previousResin)
		proxy.ApplyRuntimeSettings(previousRuntime)
		proxy.WebsocketExecuteFunc = previousWS
	})
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "test"})
	runtime := previousRuntime
	runtime.RequestIsolationMode = isolationMode
	proxy.ApplyRuntimeSettings(runtime)
	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyURL, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		h.mu.Lock()
		h.wsInputBody = append([]byte(nil), body...)
		h.mu.Unlock()
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, sessionID, proxyURL, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.lastWs = response
		h.mu.Unlock()
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}
	return h
}

func (h *scopedWireHarness) run(t *testing.T, account *auth.Account, body []byte, sessionID string, downstream http.Header, useWebsocket bool) scopedWireCapture {
	t.Helper()
	return h.runWithKey(t, account, body, sessionID, downstream, useWebsocket, "fixture-api-key")
}

func (h *scopedWireHarness) runWithKey(t *testing.T, account *auth.Account, body []byte, sessionID string, downstream http.Header, useWebsocket bool, apiKey string) scopedWireCapture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := proxy.ExecuteRequest(ctx, account, append([]byte(nil), body...), sessionID, "", apiKey, nil, downstream, useWebsocket)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	select {
	case got := <-h.captures:
		want := "http"
		if useWebsocket {
			want = "ws"
		}
		if got.transport != want {
			t.Fatalf("request went over %s, want %s", got.transport, want)
		}
		return got
	case <-ctx.Done():
		t.Fatal("upstream received nothing")
		return scopedWireCapture{}
	}
}

func scopedUUIDMilli(t *testing.T, id string) int64 {
	t.Helper()
	u, err := uuid.Parse(id)
	if err != nil || u.Version() != 7 || u.Variant() != uuid.RFC4122 {
		t.Fatalf("not an RFC 4122 UUIDv7: %q", id)
	}
	seconds, nanos := u.Time().UnixTime()
	return seconds*1000 + nanos/1_000_000
}

func scopedPrefixAndDate(t *testing.T, id string) string {
	t.Helper()
	if len(id) < 13 {
		return id
	}
	return fmt.Sprintf("%s (%s)", id[:13], time.UnixMilli(scopedUUIDMilli(t, id)).UTC().Format("2006-01-02T15:04:05.000Z"))
}

// 不变量 1、2、3、4、9：同一下游会话 × 两个账号 × HTTP/WS 的真实出站值。
// keep = 1.0.29 行为（原值时间戳原样保留）；shift（默认）= 原值时间戳减去按账号确定的 δ。
func TestAccountScopedCacheKeyRealWireHTTPAndWebsocket(t *testing.T) {
	for _, mode := range []string{proxy.CodexIdentitySourceTimeKeep, proxy.CodexIdentitySourceTimeShift} {
		t.Run(mode, func(t *testing.T) {
			setIdentitySourceTimeEnvForTest(t, mode)
			testAccountScopedCacheKeyRealWireHTTPAndWebsocket(t, mode == proxy.CodexIdentitySourceTimeShift)
		})
	}
}

// assertSourceTime：keep 下派生值时间戳等于原值；shift 下比原值早 [60s, 2h)。
func assertSourceTime(t *testing.T, shift bool, label, id string, sourceMilli int64) {
	t.Helper()
	got := scopedUUIDMilli(t, id)
	if !shift {
		if got != sourceMilli {
			t.Fatalf("%s lost the source time: %s", label, id)
		}
		return
	}
	if delta := sourceMilli - got; delta < 60_000 || delta >= 2*60*60*1000 {
		t.Fatalf("%s not shifted back by [60s, 2h): %s (delta=%dms)", label, id, delta)
	}
}

func testAccountScopedCacheKeyRealWireHTTPAndWebsocket(t *testing.T, shift bool) {
	setIdentityTimeEnvForTest(t, "")
	h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	// 刻意不对齐整点，覆盖规则 2 的整点取整。
	anchor := time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC)
	newAccount := func(id int64) *auth.Account {
		a := &auth.Account{DBID: id, AccessToken: "fixture-token", Status: auth.StatusReady, CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow}
		a.AddedAt.Store(anchor.UnixNano())
		return a
	}
	const apiKeyID = 5
	accounts := []*auth.Account{newAccount(61001), newAccount(61002)}
	originals := map[string]string{
		"v7":     "01a1e838-fc93-7ef0-b32b-c0c0c3466899", // 2026-11-17T06:36:51.219Z
		"non-v7": "opaque-session-fixture",
	}
	contextV7 := "01a1e838-fd00-7ef0-b32b-c0c0c3466899"
	for _, kind := range []string{"v7", "non-v7"} {
		original := originals[kind]
		isolated := proxy.IsolateCodexSessionID(apiKeyID, original)
		contextOriginal := contextV7
		if kind == "non-v7" {
			contextOriginal = "opaque-context-fixture"
		}
		metadata := fmt.Sprintf(`{"session_id":%q,"thread_id":%q,"context_window_id":%q,"turn_id":"turn-fixture"}`, original, original, contextOriginal)
		body := []byte(fmt.Sprintf(`{"model":"gpt-5.4","input":"fixture","client_metadata":{"session_id":%q,"thread_id":%q}}`, original, original))
		cacheByAccount := map[int64]string{}
		for _, account := range accounts {
			perTransport := map[string]scopedWireCapture{}
			for _, ws := range []bool{false, true} {
				downstream := http.Header{}
				downstream.Set("Session-Id", original)
				downstream.Set("X-Codex-Turn-Metadata", metadata)
				got := h.run(t, account, body, isolated, downstream, ws)
				perTransport[got.transport] = got
				pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
				session, thread := got.headers.Get("Session-Id"), got.headers.Get("Thread-Id")
				contextWindow := gjson.Get(got.headers.Get("X-Codex-Turn-Metadata"), "context_window_id").String()
				t.Logf("%-6s account=%d %-4s prompt_cache_key=%s session-id=%s thread-id=%s x-client-request-id=%s context_window_id=%s",
					kind, account.ID(), got.transport, scopedPrefixAndDate(t, pck), scopedPrefixAndDate(t, session), scopedPrefixAndDate(t, thread),
					scopedPrefixAndDate(t, got.headers.Get("X-Client-Request-Id")), scopedPrefixAndDate(t, contextWindow))
				// 会话来自 Session-Id 头且等于客户端自报会话：出站缓存键与收敛后的
				// session-id 相等（缓存键/会话对齐规则）。
				if want, _ := proxy.ConvergedCodexSessionIdentity(account, downstream); pck != want || pck != session {
					t.Fatalf("%s %s prompt_cache_key=%s want converged session %s (session-id=%s)", kind, got.transport, pck, want, session)
				}
				// 不变量 9：请求头与请求体/帧体身份一致。
				if gjson.GetBytes(got.body, "client_metadata.session_id").String() != session ||
					gjson.GetBytes(got.body, "client_metadata.thread_id").String() != thread ||
					got.headers.Get("X-Client-Request-Id") != thread {
					t.Fatalf("%s %s header/body identities differ: headers=%v body=%s", kind, got.transport, got.headers, got.body)
				}
				switch kind {
				case "v7": // 不变量 3
					for name, id := range map[string]string{"prompt_cache_key": pck, "session-id": session, "thread-id": thread} {
						assertSourceTime(t, shift, got.transport+" "+name, id, 1794897411219)
					}
					assertSourceTime(t, shift, "context_window_id", contextWindow, scopedUUIDMilli(t, contextV7))
				case "non-v7": // 不变量 4
					for name, id := range map[string]string{"prompt_cache_key": pck, "session-id": session, "thread-id": thread, "context_window_id": contextWindow} {
						ms := scopedUUIDMilli(t, id)
						if ms > anchor.UnixMilli() || ms < anchor.Add(-2*time.Hour).UnixMilli() {
							t.Fatalf("%s %s not anchored before pool join: %s", got.transport, name, id)
						}
					}
				}
			}
			httpPCK := gjson.GetBytes(perTransport["http"].body, "prompt_cache_key").String()
			wsPCK := gjson.GetBytes(perTransport["ws"].body, "prompt_cache_key").String()
			if httpPCK != wsPCK || perTransport["http"].headers.Get("Session-Id") != perTransport["ws"].headers.Get("Session-Id") {
				t.Fatalf("%s HTTP/WS disagree: %s vs %s", kind, httpPCK, wsPCK)
			}
			// 不变量 8（显式会话）：WS 池键用未派生的原值，不含派生后的缓存键。
			h.mu.Lock()
			poolKey := h.lastWs.conn.PoolKey
			h.mu.Unlock()
			if !strings.Contains(poolKey, isolated) || strings.Contains(poolKey, wsPCK) {
				t.Fatalf("WS pool key must use the un-derived session %s: %s", isolated, poolKey)
			}
			cacheByAccount[account.ID()] = httpPCK
		}
		a, b := cacheByAccount[accounts[0].ID()], cacheByAccount[accounts[1].ID()]
		if a == b { // 不变量 2
			t.Fatalf("%s: two accounts share prompt_cache_key %s", kind, a)
		}
		if kind == "v7" && !shift && a[:13] != b[:13] {
			t.Fatalf("v7: timestamp bits differ across accounts: %s / %s", a, b)
		}
		// shift：两个账号的时间戳位互不相同，上游不能凭前 13 个字符把它们关联起来。
		if kind == "v7" && shift && a[:13] == b[:13] {
			t.Fatalf("v7: timestamp bits shared across accounts: %s / %s", a, b)
		}
		// 同一账号重复请求恒定（跨请求）。
		downstream := http.Header{}
		downstream.Set("Session-Id", original)
		again := h.run(t, accounts[0], body, isolated, downstream, false)
		if gjson.GetBytes(again.body, "prompt_cache_key").String() != a {
			t.Fatal("prompt_cache_key changed across requests")
		}
	}
}

// 不变量 7、8：无会话请求。HTTP 每请求唯一；WS 默认隔离下握手不带会话头、帧体每请求
// 唯一、仍复用 8 槽池里的同一条连接，池键不含任何出站缓存键。per-api-key 模式下池键
// 用未派生的确定性键，出站头与帧体用派生值。
func TestAccountScopedCacheKeyStatelessRequestsKeepPoolPartition(t *testing.T) {
	setIdentityTimeEnvForTest(t, "")
	account := &auth.Account{DBID: 61010, AccessToken: "fixture-token", Status: auth.StatusReady}
	account.AddedAt.Store(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	body := []byte(`{"model":"gpt-5.4","input":"fixture"}`)

	t.Run("isolated", func(t *testing.T) {
		h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
		seen := map[string]bool{}
		for i := 0; i < 2; i++ {
			got := h.run(t, account, body, proxy.NewUpstreamSessionUUID(), http.Header{}, false)
			pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
			if pck == "" || seen[pck] || got.headers.Get("Session-Id") != pck {
				t.Fatalf("HTTP stateless identity must be unique per request and match the header: %s / %s", pck, got.headers.Get("Session-Id"))
			}
			seen[pck] = true
		}
		var connections []*WsConnection
		var keys []string
		for i := 0; i < 3; i++ {
			got := h.run(t, account, body, "", http.Header{}, true)
			pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
			if got.headers.Get("Session-Id") != "" || got.headers.Get("Thread-Id") != "" || got.headers.Get("Conversation_id") != "" {
				t.Fatalf("stateless handshake must not carry a session identity: %v", got.headers)
			}
			if pck == "" || seen[pck] {
				t.Fatalf("WS stateless prompt_cache_key must be unique per request: %s", pck)
			}
			seen[pck] = true
			h.mu.Lock()
			connections = append(connections, h.lastWs.conn)
			keys = append(keys, h.lastWs.conn.PoolKey)
			h.mu.Unlock()
			if strings.Contains(keys[i], pck) {
				t.Fatalf("pool key contains the outbound cache key: %s", keys[i])
			}
			if !proxy.IsStatelessWebsocketSessionID(connections[i].session.ID) && !strings.Contains(connections[i].session.ID, "#") {
				t.Fatalf("stateless request left the reusable slot pool: %s", connections[i].session.ID)
			}
		}
		if connections[0] != connections[1] || connections[1] != connections[2] {
			t.Fatal("sequential stateless requests stopped reusing the slot connection")
		}
	})

	t.Run("per-api-key", func(t *testing.T) {
		h := newScopedWireHarness(t, proxy.RequestIsolationModePerAPIKey)
		var first *WsConnection
		for i := 0; i < 2; i++ {
			got := h.run(t, account, body, "", http.Header{}, true)
			h.mu.Lock()
			det := gjson.GetBytes(h.wsInputBody, "prompt_cache_key").String()
			conn := h.lastWs.conn
			h.mu.Unlock()
			want := proxy.ScopeCodexSessionIDForAccount(account, det)
			if det == "" || want == det {
				t.Fatalf("per-api-key deterministic key missing: %q", det)
			}
			if gjson.GetBytes(got.body, "prompt_cache_key").String() != want || got.headers.Get("Session-Id") != want {
				t.Fatalf("per-api-key outbound identity not account-scoped: frame=%s header=%s want=%s", got.body, got.headers.Get("Session-Id"), want)
			}
			if !strings.Contains(conn.PoolKey, det) || strings.Contains(conn.PoolKey, want) {
				t.Fatalf("per-api-key pool key must use the un-derived key %s: %s", det, conn.PoolKey)
			}
			if first == nil {
				first = conn
			} else if conn != first {
				t.Fatal("per-api-key requests stopped reusing the slot connection")
			}
		}
	})
}

// 开关为 0 时，无会话 HTTP 请求的出站 prompt_cache_key 仍是当前时间的 v7（与 1.0.28
// 时间行为一致），只是按账号再派生了一次。keep 下逐位保留当前时间（1.0.29 行为）；
// shift 下的对应断言见 TestAccountScopedCacheKeyStatelessHTTPShiftedWhenDisabled。
func TestAccountScopedCacheKeyStatelessHTTPKeepsCurrentTimeWhenDisabled(t *testing.T) {
	setIdentitySourceTimeEnvForTest(t, proxy.CodexIdentitySourceTimeKeep)
	setIdentityTimeEnvForTest(t, "0")
	h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	account := &auth.Account{DBID: 61020, AccessToken: "fixture-token", Status: auth.StatusReady}
	account.AddedAt.Store(time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC).UnixNano())
	before := time.Now().Add(-time.Second).UnixMilli()
	perRequest := proxy.NewUpstreamSessionUUID()
	got := h.run(t, account, []byte(`{"model":"gpt-5.4","input":"fixture"}`), perRequest, http.Header{}, false)
	after := time.Now().Add(time.Second).UnixMilli()
	pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
	t.Logf("switch=0 stateless http prompt_cache_key=%s session-id=%s", scopedPrefixAndDate(t, pck), scopedPrefixAndDate(t, got.headers.Get("Session-Id")))
	if pck == perRequest || got.headers.Get("Session-Id") != pck {
		t.Fatalf("outbound key not account-scoped or header differs: %s / %s", pck, got.headers.Get("Session-Id"))
	}
	if ms := scopedUUIDMilli(t, pck); ms < before || ms > after {
		t.Fatalf("stateless prompt_cache_key time %s is not the current time", time.UnixMilli(ms).UTC())
	}
}

// shift（默认）+ 开关为 0：无会话 HTTP 请求的出站 prompt_cache_key 是"不久之前"
// （当前时间往前 [60s, 2h)），不落到未来，也不被打回 2025-01 占位窗口。
func TestAccountScopedCacheKeyStatelessHTTPShiftedWhenDisabled(t *testing.T) {
	setIdentitySourceTimeEnvForTest(t, proxy.CodexIdentitySourceTimeShift)
	setIdentityTimeEnvForTest(t, "0")
	h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	account := &auth.Account{DBID: 61021, AccessToken: "fixture-token", Status: auth.StatusReady}
	account.AddedAt.Store(time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC).UnixNano())
	before := time.Now().Add(-time.Second).UnixMilli()
	perRequest := proxy.NewUpstreamSessionUUID()
	got := h.run(t, account, []byte(`{"model":"gpt-5.4","input":"fixture"}`), perRequest, http.Header{}, false)
	after := time.Now().Add(time.Second).UnixMilli()
	pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
	if pck == perRequest || got.headers.Get("Session-Id") != pck || pck[:13] == perRequest[:13] {
		t.Fatalf("outbound key not account-scoped/shifted or header differs: %s / %s", pck, got.headers.Get("Session-Id"))
	}
	if ms := scopedUUIDMilli(t, pck); ms > after-60_000 || ms < before-2*60*60*1000 {
		t.Fatalf("stateless prompt_cache_key time %s not in [now-2h, now-60s]", time.UnixMilli(ms).UTC())
	}
}
