package wsrelay

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/metrics"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/bancapture"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
)

// 端到端：开着封号抓包、经真实 proxy.ExecuteRequest + WS 执行器发一个大请求，
// 在"上游挂住不回包"和"连接回池之后"两个时点量存活堆。帧体交给抓包记录、记录写完
// 之后，请求 ctx（读流协程和池化连接的握手响应都曾留住它）不能再留住帧体。
// 这个测试守的是 observeUpstreamWSBanCapture 交出帧体后清空 ctx 上的抓包状态；池化
// 连接不再留住拨号 ctx 另由 TestPooledConnectionDoesNotRetainDialContext 和
// TestPooledConnectionReleasesRequestContextOverTLSAndProxies 守着（见下面回池后的检查点）。
func TestWebsocketFrameNotRetainedAfterCaptureHandoff(t *testing.T) {
	t.Setenv("CODEX_WS_STATELESS_ONESHOT", "false")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")

	captureMgr, err := bancapture.NewManager(t.TempDir(), bancapture.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	previousCapture := proxy.GetBanCaptureManager()
	proxy.SetBanCaptureManager(captureMgr)
	t.Cleanup(func() {
		proxy.SetBanCaptureManager(previousCapture)
		captureMgr.Close()
	})

	received := make(chan int, 1)
	release := make(chan struct{}, 1)
	// 假上游每收完一帧就挂在 release 上等放行。测试在两次放行之间失败时也要让它退出：
	// 测试结束后在这里关掉 release（只在这里关一次；往里送令牌的 finishTurn 只在测试
	// 函数里调用，测试结束后不会再送）。
	t.Cleanup(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			http.Error(w, "websocket only", http.StatusBadRequest)
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			// 丢弃帧内容，假上游自己不留住帧体。
			_, reader, err := conn.NextReader()
			if err != nil {
				return
			}
			n, err := io.Copy(io.Discard, reader)
			if err != nil {
				return
			}
			received <- int(n)
			<-release
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp-frame-release","status":"completed","output":[]}}`)); err != nil {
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
	settings := previousRuntime
	settings.RequestIsolationMode = proxy.RequestIsolationModeIsolated
	proxy.ApplyRuntimeSettings(settings)
	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, body []byte, sessionID, proxyURL, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, body, sessionID, proxyURL, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}

	account := &auth.Account{DBID: 61901, AccessToken: "fixture-token", Status: auth.StatusReady}
	const bodySize = 24 << 20
	const limit = bodySize / 4

	liveHeap := func() int64 {
		captureMgr.Flush()
		runtime.GC()
		runtime.GC()
		sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		metrics.Read(sample)
		return int64(sample[0].Value.Uint64())
	}
	// 读流协程、抓包后台协程收尾需要一点时间：在期限内反复量，取到达标的一次即可。
	requireLiveGrowthBelow := func(label string, base int64) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			grown := liveHeap() - base
			if grown < limit {
				t.Logf("%s: live heap grew %d bytes for a %d-byte request", label, grown, bodySize)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: live heap grew %d bytes for a %d-byte request, want < %d", label, grown, bodySize, limit)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// 发出一轮请求，等上游收完整个帧后返回（上游此时挂住不回包）。
	// 请求体只在这个函数里存在，测试本身不留住它。
	startTurn := func(sessionID string) *http.Response {
		t.Helper()
		body := make([]byte, 0, bodySize+64)
		body = append(body, `{"model":"gpt-5.4","input":"`...)
		body = append(body, strings.Repeat("x", bodySize)...)
		body = append(body, `"}`...)
		resp, err := proxy.ExecuteRequest(ctx, account, body, sessionID, "", "fixture-api-key", nil, http.Header{}, true)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case n := <-received:
			if n < bodySize {
				t.Fatalf("upstream received a %d-byte frame, want >= %d", n, bodySize)
			}
		case <-ctx.Done():
			t.Fatal("upstream received nothing")
		}
		return resp
	}
	// 放行上游回 response.completed，读完响应，等连接空闲回池。
	finishTurn := func(resp *http.Response, wantPooled int) {
		t.Helper()
		release <- struct{}{}
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !strings.Contains(string(data), "resp-frame-release") {
			t.Fatalf("response = %q, err = %v", data, err)
		}
		requireMemoryLifecycleCondition(t, "connection back in the pool", func() bool {
			pooled, busy := 0, false
			manager.connections.Range(func(_, value any) bool {
				pooled++
				busy = busy || value.(*WsConnection).session.PendingCount() != 0
				return true
			})
			return pooled == wantPooled && !busy
		})
	}

	// 预热一轮（另一个会话、另一条连接）：抓包后台的 zstd 历史窗口等一次性缓冲
	// 在这里长到上限，不算进下面的增量。
	finishTurn(startTurn("frame-release-warmup"), 1)
	base := liveHeap()

	// 被测这一轮新拨一条连接，拨号 ctx 就是这轮请求的 ctx。
	resp := startTurn("frame-release-session")
	requireLiveGrowthBelow("upstream holding the response", base)
	finishTurn(resp, 2)
	resp = nil
	// 回池之后：只要"清空 ctx 上的抓包状态"和"池化连接不留拨号 ctx"有一处在，这里就会
	// 通过。所以它不守后一处（后一处回退了这里照样通过）；前一处回退时，是上面挂住时的
	// 检查点先失败。
	requireLiveGrowthBelow("connection back in the pool", base)
}
