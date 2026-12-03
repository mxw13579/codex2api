package wsrelay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

const (
	scopeFixtureTurnID  = "019a8f4e-1234-7abc-8def-0123456789ab"
	scopeFixtureNextID  = "019a8f4e-5678-7abc-9def-0123456789ab"
	scopeFixtureRootID  = "019a8f4e-0000-7abc-8def-0123456789ab"
	scopeFixtureSession = "sess-scope"
	// scopeFixtureTinyID 的时间戳是 1970-01-01T00:00:01Z，小于任何 δ。
	scopeFixtureTinyID = "00000000-03e8-7abc-8def-0123456789ab"
)

// expectedScopedTurnID 独立复算 proxy 包的派生规则（规格见 codex_turn_scope.go），
// 用来断言 WS 握手头与帧体上的值恰好是原值派生一次的结果。
// expectedScopedTurnID 独立复算 turn 标识的派生值。v7：keep 下保留原值 48 位时间戳；
// shift（默认）下取原值时间戳 − δ，δ = 60s + SHA-256("codex2api:identity-source-shift:v1:" +
// 种子 + "\x00" + 原值) 前 8 字节 mod (2h − 60s)。
func expectedScopedTurnID(accountID int64, original string) string {
	src := uuid.MustParse(original)
	seed := fmt.Sprintf("codex2api:codex-turn-scope:v1:%d:%s", accountID, original)
	sum := sha256.Sum256([]byte(seed))
	var u uuid.UUID
	copy(u[:], sum[:16])
	if src.Version() == 7 {
		copy(u[:6], src[:6])
		if proxy.CodexIdentitySourceTime() == proxy.CodexIdentitySourceTimeShift {
			var ts [8]byte
			copy(ts[2:], src[:6])
			shiftSum := sha256.Sum256([]byte("codex2api:identity-source-shift:v1:" + seed + "\x00" + original))
			delta := 60_000 + binary.BigEndian.Uint64(shiftSum[:8])%(7_200_000-60_000)
			ms := binary.BigEndian.Uint64(ts[:])
			if ms >= delta {
				ms -= delta
			} else {
				// 原值时间戳不足 δ：回落。本文件的账号没有入池时间，规则 2 不适用，取规则 3
				// 旧占位时间：2025-01-01Z + SHA-256("codex2api:session-identity-ts:v1:"+种子) mod 30 天。
				placeholder := sha256.Sum256([]byte("codex2api:session-identity-ts:v1:" + seed))
				ms = 1_735_689_600_000 + binary.BigEndian.Uint64(placeholder[:8])%(30*24*60*60*1000)
			}
			binary.BigEndian.PutUint64(ts[:], ms)
			copy(u[:6], ts[2:])
		}
	}
	u[6] = (u[6] & 0x0f) | (src[6] & 0xf0)
	u[8] = (u[8] & 0x3f) | 0x80
	return u.String()
}

func scopeFixtureMetadata(turnID string) string {
	return `{"session_id":"` + scopeFixtureSession + `","turn_id":"` + turnID + `","root_turn_id":"` + scopeFixtureRootID + `","turn_started_at_unix_ms":1764000000000}`
}

func scopeFixtureBody(turnID string) []byte {
	return []byte(`{"model":"gpt-5.4","input":"test","stream":true,"client_metadata":{"turn_id":"` + turnID + `","root_turn_id":"` + scopeFixtureRootID + `","x-codex-turn-metadata":` + fmt.Sprintf("%q", scopeFixtureMetadata(turnID)) + `}}`)
}

// 经 proxy.ExecuteRequest 与真实 WS 执行器：新建连接时握手头与帧体都按账号派生
// 一次；复用连接时握手头沿用建连那次请求的派生值，新请求只在帧体里携带自己的派生值。
func TestTurnIDScopeReachesWebsocketHandshakeAndFrame(t *testing.T) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	previousResin, previousExecute := proxy.GetResinConfig(), proxy.WebsocketExecuteFunc
	previousSettings := proxy.CurrentRuntimeSettings()
	t.Cleanup(func() {
		proxy.SetResinConfig(previousResin)
		proxy.WebsocketExecuteFunc = previousExecute
		proxy.ApplyRuntimeSettings(previousSettings)
	})
	type observation struct {
		handshake string
		body      []byte
	}
	frames := make(chan observation, 8)
	dials := make(chan struct{}, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dials <- struct{}{}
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
			frames <- observation{r.Header.Get("X-Codex-Turn-Metadata"), frame}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"status":"completed","output":[]}}`)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "test"})

	tinyByAccount := map[int64]string{}
	for _, mode := range []string{database.CodexTurnIDScopeModeTurnOnly, database.CodexTurnIDScopeModeConsistent} {
		t.Run(mode, func(t *testing.T) {
			proxy.UpdateRuntimeSettings(func(s proxy.RuntimeSettings) proxy.RuntimeSettings {
				s.CodexTurnIDScopeMode = mode
				s.CodexTelemetryEnabled = false
				return s
			})
			manager := NewManager()
			t.Cleanup(manager.Stop)
			manager.probeFunc = func(*WsConnection) bool { return true }
			executor := NewExecutorWithManager(manager)
			proxy.WebsocketExecuteFunc = func(ctx context.Context, a *auth.Account, body []byte, sessionID, proxyURL, key string, cfg *proxy.DeviceProfileConfig, headers http.Header, poolKey string) (*http.Response, error) {
				response, err := executor.ExecuteRequestViaWebsocket(ctx, a, body, sessionID, proxyURL, key, cfg, headers, poolKey)
				if err != nil {
					return nil, err
				}
				return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
			}
			accountDBID := int64(9100)
			if mode == database.CodexTurnIDScopeModeConsistent {
				accountDBID = 9101
			}
			account := &auth.Account{DBID: accountDBID, AccessToken: "fixture-token", CodexFingerprintMode: auth.CodexFingerprintModeSession}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			send := func(turnID string) observation {
				t.Helper()
				headers := http.Header{}
				headers.Set("X-Codex-Turn-Metadata", scopeFixtureMetadata(turnID))
				headers.Set("Session-Id", scopeFixtureSession)
				resp, err := proxy.ExecuteRequest(ctx, account, scopeFixtureBody(turnID), "", "", "fixture-key", nil, headers, true)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if headers.Get("X-Codex-Turn-Metadata") != scopeFixtureMetadata(turnID) {
					t.Fatal("caller headers must not be modified")
				}
				select {
				case frame := <-frames:
					return frame
				case <-ctx.Done():
					t.Fatal("no upstream frame")
				}
				return observation{}
			}
			wantRoot := scopeFixtureRootID
			if mode == database.CodexTurnIDScopeModeConsistent {
				wantRoot = expectedScopedTurnID(account.ID(), scopeFixtureRootID)
			}
			check := func(label string, obs observation, handshakeTurn, frameTurn string) {
				t.Helper()
				embedded := gjson.GetBytes(obs.body, "client_metadata.x-codex-turn-metadata").String()
				if got := gjson.Get(obs.handshake, "turn_id").String(); got != handshakeTurn {
					t.Fatalf("%s handshake turn_id = %q, want %q", label, got, handshakeTurn)
				}
				if got := gjson.GetBytes(obs.body, "client_metadata.turn_id").String(); got != frameTurn {
					t.Fatalf("%s frame turn_id = %q, want %q", label, got, frameTurn)
				}
				if got := gjson.Get(embedded, "turn_id").String(); got != frameTurn {
					t.Fatalf("%s embedded turn_id = %q, want %q", label, got, frameTurn)
				}
				for name, got := range map[string]string{
					"handshake": gjson.Get(obs.handshake, "root_turn_id").String(),
					"frame":     gjson.GetBytes(obs.body, "client_metadata.root_turn_id").String(),
					"embedded":  gjson.Get(embedded, "root_turn_id").String(),
				} {
					if got != wantRoot {
						t.Fatalf("%s %s root_turn_id = %q, want %q", label, name, got, wantRoot)
					}
				}
			}

			first := send(scopeFixtureTurnID)
			<-dials
			firstWant := expectedScopedTurnID(account.ID(), scopeFixtureTurnID)
			check("new dial", first, firstWant, firstWant)

			second := send(scopeFixtureNextID)
			select {
			case <-dials:
				t.Fatal("expected connection reuse")
			default:
			}
			// 握手头逐连接冻结：沿用建连请求的派生值；帧体是本次请求自己的派生值。
			check("reused connection", second, firstWant, expectedScopedTurnID(account.ID(), scopeFixtureNextID))

			// 原值时间戳极小（不足 δ）：帧体 turn_id 按回落规则派生，不保留原值时间。
			tiny := send(scopeFixtureTinyID)
			got := gjson.GetBytes(tiny.body, "client_metadata.turn_id").String()
			if want := expectedScopedTurnID(account.ID(), scopeFixtureTinyID); got != want {
				t.Fatalf("tiny-timestamp frame turn_id = %q, want %q", got, want)
			}
			tinyByAccount[account.ID()] = got
		})
	}
	if len(tinyByAccount) != 2 {
		t.Fatalf("tiny-timestamp turn ids = %v", tinyByAccount)
	}
	var prefixes []string
	for _, id := range tinyByAccount {
		if id[:13] == scopeFixtureTinyID[:13] {
			t.Fatalf("tiny-timestamp turn id kept the source prefix: %s", id)
		}
		prefixes = append(prefixes, id[:13])
	}
	if prefixes[0] == prefixes[1] {
		t.Fatalf("two accounts share the tiny-timestamp prefix: %v", tinyByAccount)
	}
}
