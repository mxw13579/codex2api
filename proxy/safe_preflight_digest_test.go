package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/codex2api/auth"
)

// D.2：重试摘要只记"是否设置了 TLS 会话缓存"，不记缓存对象的地址。1.0.29 起每个
// transport 一个缓存，按地址记会让两个配置相同的 transport 摘要恒不相等。
// 直接调用 guard（consume=false，只算摘要、不发请求）。
func TestSafePreflightDigestIgnoresSessionCacheIdentity(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	previousResin := GetResinConfig()
	SetResinConfig(nil)
	t.Cleanup(func() { SetResinConfig(previousResin) })

	const proxyURL = "http://127.0.0.1:9"
	proxyParsed, _ := url.Parse(proxyURL)
	dial := (&net.Dialer{Timeout: time.Second}).DialContext
	transport := func(cache tls.ClientSessionCache) *http.Transport {
		return &http.Transport{
			Proxy:        http.ProxyURL(proxyParsed),
			DialContext:  dial,
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
			TLSClientConfig: &tls.Config{
				ServerName: "example.com", MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"}, ClientSessionCache: cache,
			},
		}
	}
	account := &auth.Account{DBID: 4242, AccessToken: "fixture-token", Status: auth.StatusReady, ProxyURL: proxyURL}
	digest := func(t *testing.T, tr *http.Transport) [32]byte {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/backend-api/codex/responses", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		state := &safePreflightState{started: time.Now(), attempts: 1}
		egress := CodexEgress{Kind: CodexEgressProxy, URL: req.URL.String(), ProxyURL: proxyURL, DialProxyURL: proxyURL}
		if err := state.guard(req, []byte(`{"model":"fixture"}`), "fixture", account, egress, &http.Client{Transport: tr}, false); err != nil {
			t.Fatalf("guard rejected the fixture: %v", err)
		}
		if !state.staged {
			t.Fatal("guard did not stage a digest")
		}
		return state.digest
	}
	a := digest(t, transport(tls.NewLRUClientSessionCache(8)))
	b := digest(t, transport(tls.NewLRUClientSessionCache(8)))
	if a != b {
		t.Fatal("digests differ only by the session cache instance")
	}
	if none := digest(t, transport(nil)); none == a {
		t.Fatal("digest must still distinguish a transport without a session cache")
	}
}
