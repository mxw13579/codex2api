package wsrelay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// 安装标识按「下游 Key + 上游账号 + 原值」派生、缓存键与会话标识对齐：均用真实
// 出站请求验证（HTTP 用 httptest 接上游，WS 读握手头与首帧）。测试用标识均为自造值。

type installWireUser struct {
	name         string
	installation string
	session      string
}

func installWireRequest(user installWireUser, withBodyCacheKey bool) ([]byte, http.Header) {
	metadata := fmt.Sprintf(`{"installation_id":%q,"session_id":%q,"thread_id":%q,"turn_id":"turn-fixture"}`, user.installation, user.session, user.session)
	cacheKey := ""
	if withBodyCacheKey {
		cacheKey = fmt.Sprintf(`"prompt_cache_key":%q,`, user.session)
	}
	body := []byte(fmt.Sprintf(`{"model":"gpt-5.4","input":"fixture",%s"client_metadata":{"x-codex-installation-id":%q,"installation_id":%q,"session_id":%q,"thread_id":%q,"x-codex-turn-metadata":%q}}`,
		cacheKey, user.installation, user.installation, user.session, user.session, metadata))
	headers := http.Header{}
	headers.Set("Session-Id", user.session)
	headers.Set("X-Codex-Turn-Metadata", metadata)
	return body, headers
}

// installationPositions 返回一次出站请求里所有安装标识位置的取值。
func installationPositions(got scopedWireCapture) map[string]string {
	out := map[string]string{
		"header.turn_metadata":         gjson.Get(got.headers.Get("X-Codex-Turn-Metadata"), "installation_id").String(),
		"body.x-codex-installation-id": gjson.GetBytes(got.body, "client_metadata.x-codex-installation-id").String(),
		"body.installation_id":         gjson.GetBytes(got.body, "client_metadata.installation_id").String(),
		"body.embedded_turn_metadata":  gjson.Get(gjson.GetBytes(got.body, "client_metadata.x-codex-turn-metadata").String(), "installation_id").String(),
	}
	return out
}

func newInstallWireAccount(id int64) *auth.Account {
	a := &auth.Account{DBID: id, AccessToken: "fixture-token", Status: auth.StatusReady, CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow}
	a.AddedAt.Store(time.Date(2026, 6, 1, 0, 25, 17, 0, time.UTC).UnixNano())
	return a
}

// 不变量 1、2、7、8：两个终端用户 × 两个账号 × HTTP/WS 的真实出站值。
// 未设置（默认 = account_source）与显式 key_account_source 各跑一遍。
func TestInstallationScopeRealWireUsersAccountsTransports(t *testing.T) {
	for _, scope := range []string{"", "key_account_source"} {
		t.Run("scope="+scope, func(t *testing.T) {
			testInstallationScopeRealWireUsersAccountsTransports(t, scope)
		})
	}
}

func testInstallationScopeRealWireUsersAccountsTransports(t *testing.T, scope string) {
	setIdentityTimeEnvForTest(t, "")
	setInstallationScopeEnvForTest(t, scope)
	wantScope := scope
	if wantScope == "" {
		wantScope = proxy.CodexInstallationIDScopeAccountSource
	}
	if proxy.CodexInstallationIDScope() != wantScope {
		t.Fatalf("effective scope = %s, want %s", proxy.CodexInstallationIDScope(), wantScope)
	}
	h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	users := []installWireUser{
		{"user-1", "0a0a0a0a-0000-4000-8000-000000000001", "01a1e838-fc93-7ef0-b32b-c0c0c3466899"},
		{"user-2", "install-opaque-user-2", "opaque-session-user-2"},
	}
	accounts := []*auth.Account{newInstallWireAccount(62001), newInstallWireAccount(62002)}
	const apiKey = "fixture-api-key"
	const apiKeyID = 5
	installByUserAccount := map[string]string{}
	for _, user := range users {
		var firstAccountCache string
		for _, account := range accounts {
			var transportInstall, transportCache string
			var transportConn *WsConnection
			for _, ws := range []bool{false, true} {
				body, downstream := installWireRequest(user, true)
				got := h.runWithKey(t, account, body, proxy.IsolateCodexSessionID(apiKeyID, user.session), downstream, ws, apiKey)
				positions := installationPositions(got)
				pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
				session := got.headers.Get("Session-Id")
				t.Logf("%s account=%d %-4s installation header.turn_metadata=%s body.x-codex-installation-id=%s body.installation_id=%s body.embedded=%s prompt_cache_key=%s session-id=%s",
					user.name, account.ID(), got.transport, positions["header.turn_metadata"], positions["body.x-codex-installation-id"],
					positions["body.installation_id"], positions["body.embedded_turn_metadata"], pck, session)
				first := positions["header.turn_metadata"]
				u, err := uuid.Parse(first)
				if err != nil || u.Version() != 4 || first == user.installation {
					t.Fatalf("installation not a derived v4: %q", first)
				}
				for name, value := range positions {
					if value != first {
						t.Fatalf("%s %s position %s = %s, want %s", user.name, got.transport, name, value, first)
					}
				}
				// 不变量 7：缓存键 == session-id 头 == 体内 session_id。
				if pck != session || gjson.GetBytes(got.body, "client_metadata.session_id").String() != session {
					t.Fatalf("%s %s cache key/session mismatch: pck=%s session=%s", user.name, got.transport, pck, session)
				}
				if transportInstall == "" {
					transportInstall, transportCache = first, pck
				} else if first != transportInstall || pck != transportCache {
					t.Fatalf("HTTP/WS disagree for %s on account %d", user.name, account.ID())
				}
				if ws {
					h.mu.Lock()
					transportConn = h.lastWs.conn
					h.mu.Unlock()
				}
			}
			installByUserAccount[fmt.Sprintf("%s/%d", user.name, account.ID())] = transportInstall
			installByUserAccount[fmt.Sprintf("conn:%s/%d", user.name, account.ID())] = fmt.Sprintf("%p", transportConn)
			if firstAccountCache == "" {
				firstAccountCache = transportCache
			} else if transportCache == firstAccountCache {
				t.Fatalf("%s: cache key shared across accounts", user.name)
			}
		}
		// 换回原号：取值不变（不变量 8）。
		body, downstream := installWireRequest(user, true)
		again := h.runWithKey(t, accounts[0], body, proxy.IsolateCodexSessionID(apiKeyID, user.session), downstream, false, apiKey)
		if gjson.GetBytes(again.body, "prompt_cache_key").String() != firstAccountCache ||
			installationPositions(again)["header.turn_metadata"] != installByUserAccount[fmt.Sprintf("%s/%d", user.name, accounts[0].ID())] {
			t.Fatalf("%s: values changed when switching back to the first account", user.name)
		}
	}
	// 不变量 2：用户不同 → 不同；账号不同 → 不同；WS 连接不跨用户共用。
	for _, account := range accounts {
		a := installByUserAccount[fmt.Sprintf("user-1/%d", account.ID())]
		b := installByUserAccount[fmt.Sprintf("user-2/%d", account.ID())]
		if a == b {
			t.Fatal("two end users share an installation id on one account")
		}
		if installByUserAccount[fmt.Sprintf("conn:user-1/%d", account.ID())] == installByUserAccount[fmt.Sprintf("conn:user-2/%d", account.ID())] {
			t.Fatal("two end users shared one WS connection")
		}
	}
	for _, user := range users {
		if installByUserAccount[fmt.Sprintf("%s/%d", user.name, accounts[0].ID())] == installByUserAccount[fmt.Sprintf("%s/%d", user.name, accounts[1].ID())] {
			t.Fatal("one end user keeps the same installation id across accounts")
		}
	}
	// 下游 Key 不同：key_account_source 下不同，account_source（默认）下相同。
	body, downstream := installWireRequest(users[0], true)
	other := h.runWithKey(t, accounts[0], body, proxy.IsolateCodexSessionID(apiKeyID, users[0].session), downstream, false, "fixture-api-key-2")
	sameAcrossKeys := installationPositions(other)["header.turn_metadata"] == installByUserAccount[fmt.Sprintf("user-1/%d", accounts[0].ID())]
	switch proxy.CodexInstallationIDScope() {
	case proxy.CodexInstallationIDScopeKeyAccountSource:
		if sameAcrossKeys {
			t.Fatal("different downstream keys share an installation id")
		}
	case proxy.CodexInstallationIDScopeAccountSource:
		if !sameAcrossKeys {
			t.Fatal("account_source installation id differs across downstream keys")
		}
	default:
		t.Fatalf("unexpected scope %s", proxy.CodexInstallationIDScope())
	}
}

// 不变量 7：HTTP/WS/compact 三条路径；v7 与非 v7 原值；只带会话头（体内无缓存键）
// 时补上的缓存键也等于 session-id；客户端缓存键与会话不同时出站也不同。
func TestCacheKeySessionParityRealWire(t *testing.T) {
	setIdentityTimeEnvForTest(t, "")
	h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
	account := newInstallWireAccount(62010)
	const apiKeyID = 5
	compact := func(body []byte, sessionID string, downstream http.Header) scopedWireCapture {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := proxy.ExecuteCompactRequest(ctx, account, body, sessionID, "", "fixture-api-key", nil, downstream)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		got := <-h.captures
		if got.transport != "http" {
			t.Fatalf("compact went over %s", got.transport)
		}
		return got
	}
	for _, user := range []installWireUser{
		{"v7", "install-a", "01a1e838-fc93-7ef0-b32b-c0c0c3466899"},
		{"non-v7", "install-b", "opaque-session-parity"},
	} {
		for _, withKey := range []bool{true, false} {
			for _, path := range []string{"http", "ws", "compact"} {
				body, downstream := installWireRequest(user, withKey)
				sessionID := proxy.IsolateCodexSessionID(apiKeyID, user.session)
				var got scopedWireCapture
				switch path {
				case "compact":
					got = compact(body, sessionID, downstream)
				default:
					got = h.run(t, account, body, sessionID, downstream, path == "ws")
				}
				pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
				session := got.headers.Get("Session-Id")
				if pck == "" || pck != session || gjson.GetBytes(got.body, "client_metadata.session_id").String() != session {
					t.Fatalf("%s/%s body-key=%v: prompt_cache_key=%s session-id=%s body session=%s", user.name, path, withKey, pck, session, gjson.GetBytes(got.body, "client_metadata.session_id").String())
				}
			}
		}
		// 客户端缓存键 != 会话标识：出站也不相等，沿用按账号派生的缓存键。
		for _, path := range []string{"http", "ws", "compact"} {
			body, downstream := installWireRequest(user, false)
			body = []byte(strings.Replace(string(body), `"model":"gpt-5.4",`, `"model":"gpt-5.4","prompt_cache_key":"different-client-cache",`, 1))
			sessionID := proxy.IsolateCodexSessionID(apiKeyID, user.session)
			var got scopedWireCapture
			if path == "compact" {
				got = compact(body, sessionID, downstream)
			} else {
				got = h.run(t, account, body, sessionID, downstream, path == "ws")
			}
			pck := gjson.GetBytes(got.body, "prompt_cache_key").String()
			if pck == got.headers.Get("Session-Id") || pck != proxy.ScopeCodexSessionIDForAccount(account, sessionID) {
				t.Fatalf("%s/%s: differing client cache key must stay different: pck=%s session=%s", user.name, path, pck, got.headers.Get("Session-Id"))
			}
		}
	}
}

// 不变量 5（安装标识部分）与 6：CODEX_INSTALLATION_ID_SCOPE=account 时安装标识回到
// 账号级恒定值；两种范围下，除安装标识位置外的全部出站字段逐位相同。device / session /
// full 档新规则不生效，两种范围逐位相同。
func TestInstallationScopeAccountSwitchOnlyChangesInstallation(t *testing.T) {
	setIdentityTimeEnvForTest(t, "")
	user := installWireUser{"user", "install-switch", "01a1e838-fc93-7ef0-b32b-c0c0c3466899"}
	mask := func(got scopedWireCapture) (string, string) {
		body := string(got.body)
		meta := got.headers.Get("X-Codex-Turn-Metadata")
		for _, v := range installationPositions(got) {
			if v != "" {
				body = strings.ReplaceAll(body, v, "<installation>")
				meta = strings.ReplaceAll(meta, v, "<installation>")
			}
		}
		headers := got.headers.Clone()
		headers.Del("X-Codex-Turn-Metadata")
		for _, name := range []string{"Sec-Websocket-Key", "Content-Length", "X-Oai-Attestation"} {
			headers.Del(name)
		}
		return body + "\n" + meta, fmt.Sprint(headers)
	}
	for _, mode := range []string{auth.CodexFingerprintModeSingleMachineMultiWindow, auth.CodexFingerprintModeSession, auth.CodexFingerprintModeFull, auth.CodexFingerprintModeDevice} {
		for _, ws := range []bool{false, true} {
			results := map[string]scopedWireCapture{}
			for _, scope := range []string{"key_account_source", "account_source", "account"} {
				setInstallationScopeEnvForTest(t, scope)
				// 每个范围用独立的上游桩和连接池：握手头逐连接冻结，不能复用另一范围建的连接。
				h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
				account := newInstallWireAccount(62020)
				account.CodexFingerprintMode = mode
				body, downstream := installWireRequest(user, true)
				results[scope] = h.run(t, account, body, proxy.IsolateCodexSessionID(5, user.session), downstream, ws)
			}
			accountValue := installationPositions(results["account"])["body.x-codex-installation-id"]
			for name, value := range installationPositions(results["account"]) {
				if name == "body.installation_id" && mode != auth.CodexFingerprintModeSingleMachineMultiWindow {
					// 只有单机多窗口档改写 client_metadata.installation_id。
					if value != user.installation {
						t.Fatalf("%s ws=%v: body.installation_id must stay the client value: %s", mode, ws, value)
					}
					continue
				}
				if value != accountValue || value == user.installation {
					t.Fatalf("%s ws=%v account scope position %s = %s", mode, ws, name, value)
				}
			}
			for _, scope := range []string{"key_account_source", "account_source"} {
				scoped := installationPositions(results[scope])["body.x-codex-installation-id"]
				if mode == auth.CodexFingerprintModeSingleMachineMultiWindow {
					if scoped == accountValue {
						t.Fatalf("%s ws=%v %s: produced the account-level installation id", mode, ws, scope)
					}
				} else if string(results[scope].body) != string(results["account"].body) ||
					results[scope].headers.Get("X-Codex-Turn-Metadata") != results["account"].headers.Get("X-Codex-Turn-Metadata") {
					// device / session / full：新规则不生效，与 account 范围逐位相同。
					t.Fatalf("%s ws=%v: %s differs from account scope", mode, ws, scope)
				}
				bodyA, headersA := mask(results["account"])
				bodyB, headersB := mask(results[scope])
				if bodyA != bodyB || headersA != headersB {
					t.Fatalf("%s ws=%v %s: fields other than installation differ:\n%s\n%s\n%s\n%s", mode, ws, scope, bodyA, bodyB, headersA, headersB)
				}
			}
			if mode == auth.CodexFingerprintModeSingleMachineMultiWindow &&
				installationPositions(results["key_account_source"])["body.x-codex-installation-id"] == installationPositions(results["account_source"])["body.x-codex-installation-id"] {
				t.Fatalf("ws=%v: key_account_source and account_source produced the same installation id", ws)
			}
		}
	}
}

// device / session / full 档的 WS 复用连接池不按终端用户分区：两个安装标识原值不同的
// 终端用户的无会话请求复用同一条连接时，握手头冻结的 installation_id 必须与两人各自
// 帧体里的取值一致（都是账号级恒定值）。
func TestInstallationIDConsistentOnSharedWebsocketOutsideSingleMachine(t *testing.T) {
	setInstallationScopeEnvForTest(t, "")
	for _, mode := range []string{auth.CodexFingerprintModeFull, auth.CodexFingerprintModeSession} {
		t.Run(mode, func(t *testing.T) {
			h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
			account := newInstallWireAccount(62030)
			account.CodexFingerprintMode = mode
			var conn *WsConnection
			var handshake string
			for i, original := range []string{"install-shared-user-1", "install-shared-user-2"} {
				metadata := fmt.Sprintf(`{"installation_id":%q,"turn_id":"turn-%d"}`, original, i)
				body := []byte(fmt.Sprintf(`{"model":"gpt-5.4","input":"fixture","client_metadata":{"x-codex-installation-id":%q,"x-codex-turn-metadata":%q}}`, original, metadata))
				downstream := http.Header{}
				downstream.Set("X-Codex-Turn-Metadata", metadata)
				got := h.run(t, account, body, "", downstream, true)
				h.mu.Lock()
				current := h.lastWs.conn
				h.mu.Unlock()
				if i == 0 {
					conn = current
					handshake = gjson.Get(got.headers.Get("X-Codex-Turn-Metadata"), "installation_id").String()
				} else if current != conn {
					t.Fatal("stateless requests did not reuse the pooled connection")
				}
				// 复用连接时捕获的是该连接建连时的握手头。
				if frozen := gjson.Get(got.headers.Get("X-Codex-Turn-Metadata"), "installation_id").String(); frozen != handshake {
					t.Fatalf("handshake changed on a reused connection: %s vs %s", frozen, handshake)
				}
				for name, value := range map[string]string{
					"frame x-codex-installation-id": gjson.GetBytes(got.body, "client_metadata.x-codex-installation-id").String(),
					"frame embedded":                gjson.Get(gjson.GetBytes(got.body, "client_metadata.x-codex-turn-metadata").String(), "installation_id").String(),
				} {
					if value != handshake || value == original {
						t.Fatalf("user %d %s = %s, handshake installation_id = %s", i+1, name, value, handshake)
					}
				}
			}
		})
	}
}

// account_source（也是未设置时的默认值）：同一终端用户、同一会话、同一账号，经两把不同的下游 Key（按模型分 Key
// 的前置网关）进来时，安装标识相同，与 session-id / prompt_cache_key 的"跨 Key 相同"一致；
// 原值不同、账号不同仍然不同。对照 key_account_source：会话相同而安装标识不同。
func TestAccountSourceInstallationSameAcrossDownstreamKeysRealWire(t *testing.T) {
	setIdentityTimeEnvForTest(t, "")
	type observed struct{ installation, cache, session string }
	run := func(t *testing.T, scope string) map[string]observed {
		setInstallationScopeEnvForTest(t, scope)
		h := newScopedWireHarness(t, proxy.RequestIsolationModeIsolated)
		out := map[string]observed{}
		for _, account := range []*auth.Account{newInstallWireAccount(62040), newInstallWireAccount(62041)} {
			for _, user := range []installWireUser{
				{"user-1", "install-cross-key-1", "01a1e838-fc93-7ef0-b32b-c0c0c3466899"},
				{"user-2", "install-cross-key-2", "01a1e838-fc93-7ef0-b32b-c0c0c3466800"},
			} {
				for i, key := range []string{"fixture-key-sol", "fixture-key-luna"} {
					for _, ws := range []bool{false, true} {
						body, downstream := installWireRequest(user, true)
						// 两把 Key 在数据库里是不同的 Key 编号。
						got := h.runWithKey(t, account, body, proxy.IsolateCodexSessionID(int64(11+i), user.session), downstream, ws, key)
						positions := installationPositions(got)
						for name, value := range positions {
							if value != positions["header.turn_metadata"] {
								t.Fatalf("%s: position %s disagrees", scope, name)
							}
						}
						label := fmt.Sprintf("%s/%d/%s/ws=%v", user.name, account.ID(), key, ws)
						out[label] = observed{positions["header.turn_metadata"], gjson.GetBytes(got.body, "prompt_cache_key").String(), got.headers.Get("Session-Id")}
						t.Logf("%s %s installation=%s prompt_cache_key=%s session-id=%s", scope, label, out[label].installation, out[label].cache, out[label].session)
					}
				}
			}
		}
		return out
	}
	accountSource := run(t, "account_source")
	keyScoped := run(t, "key_account_source")
	// 未设置（默认）：与显式 account_source 逐项相同——同一用户同一会话经两把 Key 落在
	// 同一账号上时，安装标识、session-id、prompt_cache_key 都相同（下面的循环对 accountSource
	// 断言跨 Key 相同，这里先证明默认值的出站与它逐项一致，并单独再断言一遍）。
	defaultScope := run(t, "")
	if len(defaultScope) != len(accountSource) {
		t.Fatalf("default run observed %d requests, account_source %d", len(defaultScope), len(accountSource))
	}
	for label, want := range accountSource {
		if got := defaultScope[label]; got != want {
			t.Fatalf("default scope %s = %+v, want account_source %+v", label, got, want)
		}
	}
	for _, account := range []int64{62040, 62041} {
		for _, ws := range []bool{false, true} {
			d1 := defaultScope[fmt.Sprintf("user-1/%d/fixture-key-sol/ws=%v", account, ws)]
			d2 := defaultScope[fmt.Sprintf("user-1/%d/fixture-key-luna/ws=%v", account, ws)]
			if d1.installation == "" || d1.installation != d2.installation || d1.session != d2.session || d1.cache != d2.cache {
				t.Fatalf("default scope across downstream keys: %+v vs %+v", d1, d2)
			}
		}
	}
	for _, account := range []int64{62040, 62041} {
		for _, user := range []string{"user-1", "user-2"} {
			for _, ws := range []bool{false, true} {
				sol := fmt.Sprintf("%s/%d/fixture-key-sol/ws=%v", user, account, ws)
				luna := fmt.Sprintf("%s/%d/fixture-key-luna/ws=%v", user, account, ws)
				a, b := accountSource[sol], accountSource[luna]
				if a.session != b.session || a.cache != b.cache {
					t.Fatalf("session/cache key differ across keys: %+v %+v", a, b)
				}
				if a.installation != b.installation {
					t.Fatalf("account_source installation differs across downstream keys: %s vs %s", a.installation, b.installation)
				}
				if k1, k2 := keyScoped[sol], keyScoped[luna]; k1.installation == k2.installation || k1.session != k2.session {
					t.Fatalf("key_account_source baseline changed: %+v %+v", k1, k2)
				}
			}
		}
	}
	if accountSource["user-1/62040/fixture-key-sol/ws=false"].installation == accountSource["user-2/62040/fixture-key-sol/ws=false"].installation {
		t.Fatal("account_source: different originals share an installation id")
	}
	if accountSource["user-1/62040/fixture-key-sol/ws=false"].installation == accountSource["user-1/62041/fixture-key-sol/ws=false"].installation {
		t.Fatal("account_source: different accounts share an installation id")
	}
}
