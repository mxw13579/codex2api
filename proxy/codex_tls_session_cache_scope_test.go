package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	utls "github.com/refraction-networking/utls"
)

// TLS 扩展号 41：pre_shared_key（RFC 8446 4.2.11）。出现即表示客户端在出示会话票据。
const tlsExtensionPreSharedKey = 41

func configureTLSSessionCacheScopeForTest(t *testing.T, value string) {
	t.Helper()
	previous := CodexTLSSessionCacheScope()
	t.Cleanup(func() { codexTLSSessionCacheScopeValue.Store(previous) })
	t.Setenv(codexTLSSessionCacheScopeEnv, value)
	if err := ConfigureCodexTLSSessionCacheScopeFromEnv(); err != nil {
		t.Fatal(err)
	}
}

// freshGlobalTLSSessionCachesForTest 把两个进程共用缓存换成空的，避免本包其他测试留下的
// 同名（127.0.0.1）票据混进 global 场景；结束时还原。
func freshGlobalTLSSessionCachesForTest(t *testing.T) {
	t.Helper()
	savedStd, savedUTLS := codexTLSSessionCache, utlsSessionCache
	codexTLSSessionCache = tls.NewLRUClientSessionCache(256)
	utlsSessionCache = utls.NewLRUClientSessionCache(256)
	t.Cleanup(func() { codexTLSSessionCache, utlsSessionCache = savedStd, savedUTLS })
}

func TestCodexTLSSessionCacheScopeConfiguration(t *testing.T) {
	configureTLSSessionCacheScopeForTest(t, "")
	if CodexTLSSessionCacheScope() != CodexTLSSessionCacheScopeTransport || codexTLSSessionCacheScopeDefault != CodexTLSSessionCacheScopeTransport {
		t.Fatalf("unset scope = %s, want transport", CodexTLSSessionCacheScope())
	}
	saved := codexTLSSessionCacheScopeValue
	codexTLSSessionCacheScopeValue = atomic.Value{}
	if CodexTLSSessionCacheScope() != CodexTLSSessionCacheScopeTransport {
		t.Fatalf("unconfigured scope = %s", CodexTLSSessionCacheScope())
	}
	codexTLSSessionCacheScopeValue = saved
	for value, want := range map[string]string{" Global ": CodexTLSSessionCacheScopeGlobal, "transport": CodexTLSSessionCacheScopeTransport, "": CodexTLSSessionCacheScopeTransport} {
		t.Setenv(codexTLSSessionCacheScopeEnv, value)
		if err := ConfigureCodexTLSSessionCacheScopeFromEnv(); err != nil || CodexTLSSessionCacheScope() != want {
			t.Fatalf("%q -> %s (%v), want %s", value, CodexTLSSessionCacheScope(), err, want)
		}
	}
	t.Setenv(codexTLSSessionCacheScopeEnv, "global")
	_ = ConfigureCodexTLSSessionCacheScopeFromEnv()
	for _, bad := range []string{"account", "off", "1", "per-transport"} {
		t.Setenv(codexTLSSessionCacheScopeEnv, bad)
		if err := ConfigureCodexTLSSessionCacheScopeFromEnv(); err == nil {
			t.Fatalf("invalid scope %q accepted", bad)
		}
		if CodexTLSSessionCacheScope() != CodexTLSSessionCacheScopeGlobal {
			t.Fatal("invalid value changed the effective scope")
		}
	}
}

// tlsHandshakeRecord 是服务端看到的一次握手：ClientHello 是否带 pre_shared_key、是否恢复会话。
type tlsHandshakeRecord struct {
	psk       bool // ClientHello 带 pre_shared_key 扩展（TLS 1.3 会话恢复）
	ticket    bool // 客户端出示了会话票据（TLS 1.2 session_ticket 或 TLS 1.3 PSK 身份）
	didResume bool
	done      bool
}

type tlsHandshakeRecorder struct {
	mu      sync.Mutex
	records []*tlsHandshakeRecord
	byHello map[*tls.ClientHelloInfo]*tlsHandshakeRecord
}

// install 在服务端 TLS 配置上挂钩：ClientHello 阶段记扩展，握手完成（含恢复）后记 DidResume。
// 测试里的握手按顺序进行，VerifyConnection 对应最近一条未完成的记录。
func (r *tlsHandshakeRecorder) install(cfg *tls.Config) {
	if cfg.MaxVersion == 0 {
		cfg.MinVersion = tls.VersionTLS13
	}
	// 固定票据密钥：httptest 会克隆这份配置，克隆体与这里的 DecryptTicket 必须用同一把密钥。
	if _, err := io.ReadFull(rand.Reader, cfg.SessionTicketKey[:]); err != nil {
		panic(err)
	}
	cfg.UnwrapSession = func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		if len(identity) > 0 {
			r.mu.Lock()
			if n := len(r.records); n > 0 {
				r.records[n-1].ticket = true
			}
			r.mu.Unlock()
		}
		return cfg.DecryptTicket(identity, cs)
	}
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		r.mu.Lock()
		r.records = append(r.records, &tlsHandshakeRecord{psk: slices.Contains(hello.Extensions, tlsExtensionPreSharedKey)})
		r.mu.Unlock()
		return nil, nil
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		for i := len(r.records) - 1; i >= 0; i-- {
			if !r.records[i].done {
				r.records[i].didResume, r.records[i].done = cs.DidResume, true
				break
			}
		}
		return nil
	}
}

func (r *tlsHandshakeRecorder) snapshot() []tlsHandshakeRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]tlsHandshakeRecord, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, *rec)
	}
	return out
}

// newCountingConnectProxy 起一个只做 CONNECT 隧道的本地 HTTP 代理，代表某个账号绑定的出口。
func newCountingConnectProxy(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var tunnels atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		tunnels.Add(1)
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			if n := buffered.Reader.Buffered(); n > 0 {
				pending, _ := buffered.Reader.Peek(n)
				_, _ = upstream.Write(pending)
			}
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		go func() {
			_, _ = io.Copy(client, upstream)
			_ = client.Close()
		}()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &tunnels
}

// pooledStandardClientForTest 走生产连接池拿账号的标准 transport，只补本地服务器的信任根。
func pooledStandardClientForTest(t *testing.T, account *auth.Account, proxyURL string, roots *x509.CertPool) *http.Client {
	t.Helper()
	key := clientPoolKey(account, proxyURL, codexTransportModeStandard)
	clientPool.Delete(key)
	client := getPooledClient(account, proxyURL)
	t.Cleanup(func() {
		if v, ok := clientPool.LoadAndDelete(key); ok {
			v.(*poolEntry).client.CloseIdleConnections()
		}
	})
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("pooled transport = %T, want *http.Transport", client.Transport)
	}
	transport.TLSClientConfig.RootCAs = roots
	return client
}

func getOK(t *testing.T, client *http.Client, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status %d", resp.StatusCode)
	}
}

// runStandardTLSSessionScenario：账号 A、B 各绑一个代理，经生产连接池的标准 transport
// 依次请求同一个签发会话票据的本地 TLS 服务器：A 首连 → B 首连 → A 关空闲连接后重连。
func runStandardTLSSessionScenario(t *testing.T, scope string) []tlsHandshakeRecord {
	t.Helper()
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	freshGlobalTLSSessionCachesForTest(t)
	configureTLSSessionCacheScopeForTest(t, scope)
	recorder := &tlsHandshakeRecorder{}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{}
	recorder.install(upstream.TLS)
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	proxyA, tunnelsA := newCountingConnectProxy(t)
	proxyB, tunnelsB := newCountingConnectProxy(t)
	accountA := &auth.Account{DBID: 91001, AccessToken: "fixture-a", Status: auth.StatusReady}
	accountB := &auth.Account{DBID: 91002, AccessToken: "fixture-b", Status: auth.StatusReady}
	clientA := pooledStandardClientForTest(t, accountA, proxyA, roots)
	clientB := pooledStandardClientForTest(t, accountB, proxyB, roots)
	if clientA.Transport == clientB.Transport {
		t.Fatal("two accounts share one pooled transport")
	}

	getOK(t, clientA, upstream.URL)
	getOK(t, clientB, upstream.URL)
	clientA.CloseIdleConnections()
	getOK(t, clientA, upstream.URL)

	if tunnelsA.Load() != 2 || tunnelsB.Load() != 1 {
		t.Fatalf("proxy tunnels A=%d B=%d, want 2/1 (each account on its own egress)", tunnelsA.Load(), tunnelsB.Load())
	}
	records := recorder.snapshot()
	if len(records) != 3 {
		t.Fatalf("handshakes = %+v, want 3", records)
	}
	for i, name := range []string{"A first", "B first", "A reconnect"} {
		t.Logf("scope=%q standard(TLS1.3) %s: pre_shared_key=%v ticket_presented=%v DidResume=%v", scope, name, records[i].psk, records[i].ticket, records[i].didResume)
	}
	return records
}

// 不变量 1（标准 TLS）：默认下 B 的第一次握手不带 pre_shared_key、不恢复；A 自己重连仍恢复。
func TestStandardTLSSessionCacheIsolatedPerTransport(t *testing.T) {
	records := runStandardTLSSessionScenario(t, "")
	if records[0].psk || records[0].didResume {
		t.Fatalf("A first handshake = %+v, want full handshake", records[0])
	}
	if records[1].psk || records[1].didResume {
		t.Fatalf("B first handshake presented A's ticket: %+v", records[1])
	}
	if !records[2].psk || !records[2].didResume {
		t.Fatalf("A reconnect = %+v, want resumed with pre_shared_key", records[2])
	}
}

// 不变量 2（标准 TLS）：global 回到旧行为，B 的第一次握手出示 A 的票据并恢复。
func TestStandardTLSSessionCacheGlobalScopeSharesTickets(t *testing.T) {
	records := runStandardTLSSessionScenario(t, "global")
	if records[0].psk || records[0].didResume {
		t.Fatalf("A first handshake = %+v, want full handshake", records[0])
	}
	if !records[1].psk || !records[1].didResume {
		t.Fatalf("global scope: B first handshake = %+v, want A's ticket (legacy)", records[1])
	}
	if !records[2].psk || !records[2].didResume {
		t.Fatalf("A reconnect = %+v, want resumed", records[2])
	}
}

// 默认下每个标准 transport 一个自己的缓存；global 下全部是 codexTLSSessionCache。
func TestStandardTransportSessionCacheIdentity(t *testing.T) {
	configureTLSSessionCacheScopeForTest(t, "")
	a := newCodexStandardTransport("").(*http.Transport)
	b := newCodexStandardTransport("").(*http.Transport)
	if a.TLSClientConfig.ClientSessionCache == nil || a.TLSClientConfig.ClientSessionCache == b.TLSClientConfig.ClientSessionCache ||
		a.TLSClientConfig.ClientSessionCache == codexTLSSessionCache {
		t.Fatal("transport scope: standard transports share a session cache")
	}
	configureTLSSessionCacheScopeForTest(t, "global")
	c := newCodexStandardTransport("").(*http.Transport)
	if c.TLSClientConfig.ClientSessionCache != codexTLSSessionCache {
		t.Fatal("global scope: standard transport does not use the process-wide cache")
	}
}

// uTLS 握手：与 utlsRoundTripper.createConnection 同一组参数（ServerName、实例的会话缓存、
// HelloChrome_Auto、实例的拨号器），只多一个本地服务器的信任根——生产代码没有注入信任根
// 的入口，httptest 证书无法通过系统根校验。
func utlsHandshakeForTest(t *testing.T, rt *utlsRoundTripper, addr string, roots *x509.CertPool) {
	t.Helper()
	conn, err := rt.dialer.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	host, _, _ := net.SplitHostPort(addr)
	tlsConn := utls.UClient(conn, &utls.Config{ServerName: host, ClientSessionCache: rt.sessionCache, RootCAs: roots}, utls.HelloChrome_Auto)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		t.Fatalf("utls handshake: %v", err)
	}
	// 读到服务端关闭为止：TLS 1.3 的会话票据在握手后到达，读的过程中才写入缓存。
	_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, tlsConn)
	_ = tlsConn.Close()
}

// newRecordingTLSListener 起一个签发会话票据的本地 TLS 服务端：握手后写一句话并关闭。
func newRecordingTLSListener(t *testing.T, recorder *tlsHandshakeRecorder) (string, *x509.CertPool) {
	t.Helper()
	cert := httptest.NewUnstartedServer(http.NotFoundHandler())
	cert.StartTLS()
	certificate := cert.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	cert.Close()

	// HelloChrome_Auto（utls v1.8.2 = Chrome 133）不带 pre_shared_key 扩展，对 TLS 1.3 服务端
	// 从不做会话恢复；它带 session_ticket 扩展，会话缓存实际作用于 TLS 1.2。所以 uTLS 场景用
	// TLS 1.2 服务端观察票据出示与恢复。
	cfg := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}, MaxVersion: tls.VersionTLS12}
	recorder.install(cfg)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				_, _ = c.Write([]byte("ok"))
			}(conn)
		}
	}()
	return ln.Addr().String(), roots
}

// 不变量 1、2（uTLS）：两个账号经生产维护池（强制 uTLS）拿到各自的 RoundTripper，
// 用实例上的缓存和拨号器对同一本地服务端握手。
func TestUTLSSessionCacheScopeRealHandshake(t *testing.T) {
	for _, tc := range []struct {
		scope   string
		bShared bool
	}{{"", false}, {"global", true}} {
		t.Run("scope="+tc.scope, func(t *testing.T) {
			freshGlobalTLSSessionCachesForTest(t)
			configureTLSSessionCacheScopeForTest(t, tc.scope)
			recorder := &tlsHandshakeRecorder{}
			addr, roots := newRecordingTLSListener(t, recorder)
			proxyA, tunnelsA := newCountingConnectProxy(t)
			proxyB, tunnelsB := newCountingConnectProxy(t)
			accountA := &auth.Account{DBID: 91011, AccessToken: "fixture-a"}
			accountB := &auth.Account{DBID: 91012, AccessToken: "fixture-b"}
			rts := make([]*utlsRoundTripper, 0, 2)
			for _, pair := range []struct {
				account *auth.Account
				proxy   string
			}{{accountA, proxyA}, {accountB, proxyB}} {
				key := maintenanceClientKey(pair.account, pair.proxy, codexTransportModeUTLSChrome, maintenancePurposeSubscription)
				clientPool.Delete(key)
				t.Cleanup(func() {
					if v, ok := clientPool.LoadAndDelete(key); ok {
						releaseEvictedClient(v.(*poolEntry).client)
					}
				})
				rt, ok := getMaintenanceClient(pair.account, pair.proxy, maintenancePurposeSubscription, true).Transport.(*utlsRoundTripper)
				if !ok {
					t.Fatal("forced uTLS maintenance client is not a utlsRoundTripper")
				}
				rts = append(rts, rt)
			}
			if (rts[0].sessionCache == rts[1].sessionCache) != tc.bShared {
				t.Fatalf("scope %q: caches shared=%v", tc.scope, rts[0].sessionCache == rts[1].sessionCache)
			}
			if tc.bShared && rts[0].sessionCache != utlsSessionCache {
				t.Fatal("global scope must use the process-wide uTLS cache")
			}
			// 同一实例前后一致：池再取一次是同一个 RoundTripper、同一个缓存。
			again := getMaintenanceClient(accountA, proxyA, maintenancePurposeSubscription, true).Transport.(*utlsRoundTripper)
			if again != rts[0] || again.sessionCache != rts[0].sessionCache {
				t.Fatal("pooled uTLS round tripper changed its session cache")
			}

			utlsHandshakeForTest(t, rts[0], addr, roots)
			utlsHandshakeForTest(t, rts[1], addr, roots)
			utlsHandshakeForTest(t, rts[0], addr, roots)
			if tunnelsA.Load() != 2 || tunnelsB.Load() != 1 {
				t.Fatalf("proxy tunnels A=%d B=%d, want 2/1", tunnelsA.Load(), tunnelsB.Load())
			}
			records := recorder.snapshot()
			if len(records) != 3 {
				t.Fatalf("handshakes = %+v, want 3", records)
			}
			for i, name := range []string{"A first", "B first", "A reconnect"} {
				t.Logf("scope=%q utls(TLS1.2) %s: ticket_presented=%v pre_shared_key=%v DidResume=%v", tc.scope, name, records[i].ticket, records[i].psk, records[i].didResume)
			}
			if records[0].ticket || records[0].didResume {
				t.Fatalf("A first = %+v", records[0])
			}
			if records[1].ticket != tc.bShared || records[1].didResume != tc.bShared {
				t.Fatalf("B first = %+v, want ticket/resume=%v", records[1], tc.bShared)
			}
			if !records[2].ticket || !records[2].didResume {
				t.Fatalf("A reconnect = %+v, want resumed", records[2])
			}
		})
	}
}

// createConnection 握手用的是实例上的缓存（不是包级变量）：默认下把包级缓存换成
// 会 panic 的实现，经生产 RoundTrip 发起握手也不会碰到它。握手本身因信任根失败，
// 但 ClientHello 已发出，足以证明缓存来源。
type panicSessionCache struct{}

func (panicSessionCache) Get(string) (*utls.ClientSessionState, bool) {
	panic("package-level uTLS session cache used")
}
func (panicSessionCache) Put(string, *utls.ClientSessionState) {
	panic("package-level uTLS session cache used")
}

type countingUTLSSessionCache struct{ gets atomic.Int64 }

func (c *countingUTLSSessionCache) Get(string) (*utls.ClientSessionState, bool) {
	c.gets.Add(1)
	return nil, false
}
func (c *countingUTLSSessionCache) Put(string, *utls.ClientSessionState) {}

func TestUTLSCreateConnectionUsesInstanceSessionCache(t *testing.T) {
	configureTLSSessionCacheScopeForTest(t, "")
	recorder := &tlsHandshakeRecorder{}
	addr, _ := newRecordingTLSListener(t, recorder)
	saved := utlsSessionCache
	utlsSessionCache = panicSessionCache{}
	t.Cleanup(func() { utlsSessionCache = saved })

	rt := NewUTLSTransport("").(*utlsRoundTripper)
	counting := &countingUTLSSessionCache{}
	rt.sessionCache = counting
	req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/", nil)
	_, err := rt.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected TLS verification failure against the local server, got %v", err)
	}
	if counting.gets.Load() == 0 {
		t.Fatal("createConnection did not consult the instance session cache")
	}
}
