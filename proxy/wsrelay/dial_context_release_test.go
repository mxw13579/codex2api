package wsrelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
)

const (
	dialProxyTestUser     = "fixture-proxy-user"
	dialProxyTestPassword = "fixture-proxy-pass"
)

// 线上实际走的拨号方式：TLS 直连、TLS 经带认证的 HTTP CONNECT 代理、TLS 经带认证的
// socks5h 代理。TLS 握手和代理握手都拿着发起拨号的请求 ctx；连接回池之后，以及同一条
// 池化连接再跑一轮之后，两轮请求的 ctx 都不能再被这条连接留住。打开 cookie 诊断日志，
// 让拨号时建的 cookie 追踪也走一遍。
func TestPooledConnectionReleasesRequestContextOverTLSAndProxies(t *testing.T) {
	cases := []struct {
		name       string
		startProxy func(t *testing.T) (proxyURL string, tunnels *atomic.Int32)
	}{
		{name: "tls_direct"},
		{name: "tls_http_connect_proxy", startProxy: startAuthConnectProxyForTest},
		{name: "tls_socks5h_proxy", startProxy: startAuthSOCKS5ProxyForTest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			previousResin := proxy.GetResinConfig()
			previousRuntime := proxy.CurrentRuntimeSettings()
			t.Cleanup(func() {
				proxy.SetResinConfig(previousResin)
				proxy.ApplyRuntimeSettings(previousRuntime)
			})
			// Resin 开着时账号代理不参与 WS 拨号，这里要求按账号代理出站。
			proxy.SetResinConfig(nil)
			proxy.UpdateRuntimeSettings(func(s proxy.RuntimeSettings) proxy.RuntimeSettings {
				s.CodexUpstreamCookieLogEnabled = true
				return s
			})

			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := (&websocket.Upgrader{}).Upgrade(w, r, http.Header{"X-Handshake-Probe": {"kept"}})
				if err != nil {
					return
				}
				defer conn.Close()
				for {
					if _, _, err := conn.ReadMessage(); err != nil {
						return
					}
					if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp-dial-ctx-tls"}}`)); err != nil {
						return
					}
				}
			}))
			defer upstream.Close()
			manager := NewManager()
			defer manager.Stop()
			manager.dialer.HandshakeTimeout = dialContextTestHandshakeTimeout
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			// 生产拨号器不设 TLSClientConfig（gorilla 用空配置）；这里只补本地服务器的信任根。
			manager.dialer.TLSClientConfig = &tls.Config{RootCAs: roots}

			proxyURL := ""
			var tunnels *atomic.Int32
			if tc.startProxy != nil {
				proxyURL, tunnels = tc.startProxy(t)
			}
			account := &auth.Account{DBID: 6791, DynamicConcurrencyLimit: 2, ProxyURL: proxyURL}
			wsURL := "wss" + strings.TrimPrefix(upstream.URL, "https")
			const sessionKey = "session-dial-ctx-tls"

			// 一轮完整请求，ctx 可取消并带 4 MiB 载荷；除了池化连接，这一轮的东西都不带出函数。
			runTurn := func() (*WsConnection, weak.Pointer[byte]) {
				payload := make([]byte, 4<<20)
				ref := weak.Make(&payload[0])
				requestCtx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx := context.WithValue(requestCtx, dialContextProbeKey{}, payload)
				conn, pending, err := manager.AcquireConnection(ctx, account, wsURL, sessionKey, http.Header{}, "")
				if err != nil {
					t.Fatal(err)
				}
				if _, isTLS := conn.conn.UnderlyingConn().(*tls.Conn); !isTLS {
					t.Fatalf("connection is not TLS: %T", conn.conn.UnderlyingConn())
				}
				if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create"}`)); err != nil {
					t.Fatal(err)
				}
				turn := &WsResponse{conn: conn, pendingReq: pending, sessionID: sessionKey, manager: manager, apiKey: "test-key"}
				httpResp := websocketResponseToHTTP(ctx, turn, http.StatusOK, nil)
				body, err := io.ReadAll(httpResp.Body)
				_ = httpResp.Body.Close()
				if err != nil || !strings.Contains(string(body), "resp-dial-ctx-tls") {
					t.Fatalf("turn response = %q, err = %v", body, err)
				}
				return conn, ref
			}

			wc, dialRef := runTurn()
			requireMemoryLifecycleCondition(t, "first turn released", func() bool { return wc.session.PendingCount() == 0 })
			if !wc.IsConnected() || manager.ConnectionCount() != 1 {
				t.Fatalf("connection must stay pooled after the turn (connected=%v, pooled=%d)", wc.IsConnected(), manager.ConnectionCount())
			}
			if tunnels != nil && tunnels.Load() != 1 {
				t.Fatalf("proxy tunnels = %d, want 1 (the dial must go through the proxy)", tunnels.Load())
			}
			requireWeakCleared(t, "the dialing request's ctx payload", dialRef)
			handshake := wc.HTTPResponse()
			if handshake == nil || handshake.Request == nil {
				t.Fatal("pooled connection lost its handshake response request")
			}
			if handshake.Request.Context().Value(dialContextProbeKey{}) != nil {
				t.Fatal("pooled handshake response still carries the dialing request's ctx")
			}
			if handshake.StatusCode != http.StatusSwitchingProtocols || handshake.Header.Get("X-Handshake-Probe") != "kept" {
				t.Fatalf("handshake response changed: status=%d header=%v", handshake.StatusCode, handshake.Header)
			}

			reused, reusedRef := runTurn()
			if reused != wc {
				t.Fatal("second turn did not reuse the pooled connection")
			}
			requireMemoryLifecycleCondition(t, "second turn released", func() bool { return wc.session.PendingCount() == 0 })
			if tunnels != nil && tunnels.Load() != 1 {
				t.Fatalf("proxy tunnels = %d after reuse, want 1", tunnels.Load())
			}
			requireWeakCleared(t, "the reused turn's ctx payload", reusedRef)
		})
	}
}

// startAuthConnectProxyForTest 起一个要求 Basic 认证、只做 CONNECT 隧道的本地 HTTP
// 代理，返回带凭据的代理地址和已建立的隧道数。
func startAuthConnectProxyForTest(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var tunnels atomic.Int32
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(dialProxyTestUser+":"+dialProxyTestPassword))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}
		target, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = target.Close()
			return
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = client.Close()
			_ = target.Close()
			return
		}
		if n := buffered.Reader.Buffered(); n > 0 {
			pending, _ := buffered.Reader.Peek(n)
			if _, err := target.Write(pending); err != nil {
				_ = client.Close()
				_ = target.Close()
				return
			}
		}
		tunnels.Add(1)
		relayConnsForTest(client, target)
	}))
	t.Cleanup(server.Close)
	return "http://" + dialProxyTestUser + ":" + dialProxyTestPassword + "@" + strings.TrimPrefix(server.URL, "http://"), &tunnels
}

// startAuthSOCKS5ProxyForTest 起一个要求用户名/密码认证（RFC 1929）、只支持 CONNECT
// 的本地 SOCKS5 代理，返回 socks5h 形式的带凭据地址和已建立的隧道数。
func startAuthSOCKS5ProxyForTest(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var tunnels atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				target, err := socks5HandshakeForTest(client)
				if err != nil {
					_ = client.Close()
					return
				}
				tunnels.Add(1)
				relayConnsForTest(client, target)
			}()
		}
	}()
	return "socks5h://" + dialProxyTestUser + ":" + dialProxyTestPassword + "@" + listener.Addr().String(), &tunnels
}

// socks5HandshakeForTest 完成服务端握手并连上目标，返回到目标的连接。
func socks5HandshakeForTest(client net.Conn) (net.Conn, error) {
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	read := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(client, buf)
		return buf, err
	}
	greeting, err := read(2)
	if err != nil || greeting[0] != 5 {
		return nil, fmt.Errorf("bad greeting %v: %w", greeting, err)
	}
	methods, err := read(int(greeting[1]))
	if err != nil {
		return nil, err
	}
	if !strings.ContainsRune(string(methods), 2) {
		_, _ = client.Write([]byte{5, 0xff})
		return nil, errors.New("client does not offer username/password auth")
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return nil, err
	}
	authHeader, err := read(2)
	if err != nil || authHeader[0] != 1 {
		return nil, fmt.Errorf("bad auth header %v: %w", authHeader, err)
	}
	user, err := read(int(authHeader[1]))
	if err != nil {
		return nil, err
	}
	passwordLen, err := read(1)
	if err != nil {
		return nil, err
	}
	password, err := read(int(passwordLen[0]))
	if err != nil {
		return nil, err
	}
	if string(user) != dialProxyTestUser || string(password) != dialProxyTestPassword {
		_, _ = client.Write([]byte{1, 1})
		return nil, errors.New("bad proxy credentials")
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return nil, err
	}
	request, err := read(4)
	if err != nil || request[0] != 5 || request[1] != 1 {
		return nil, fmt.Errorf("unsupported request %v: %w", request, err)
	}
	var host string
	switch request[3] {
	case 1:
		addr, err := read(net.IPv4len)
		if err != nil {
			return nil, err
		}
		host = net.IP(addr).String()
	case 3:
		hostLen, err := read(1)
		if err != nil {
			return nil, err
		}
		name, err := read(int(hostLen[0]))
		if err != nil {
			return nil, err
		}
		host = string(name)
	case 4:
		addr, err := read(net.IPv6len)
		if err != nil {
			return nil, err
		}
		host = net.IP(addr).String()
	default:
		return nil, fmt.Errorf("unsupported address type %d", request[3])
	}
	port, err := read(2)
	if err != nil {
		return nil, err
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), 2*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return nil, err
	}
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = target.Close()
		return nil, err
	}
	_ = client.SetDeadline(time.Time{})
	return target, nil
}

// relayConnsForTest 双向转发，任一方向结束就关掉两端。
func relayConnsForTest(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
}
