package proxy

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	utls "github.com/refraction-networking/utls"
)

const codexTLSSessionCacheScopeEnv = "CODEX_TLS_SESSION_CACHE_SCOPE"

const (
	// CodexTLSSessionCacheScopeTransport 每个 transport 实例一个自己的 TLS 会话缓存（默认）：
	// 会话恢复只发生在同一 transport 实例内。连接池键已带账号 + 代理 + 用途，
	// 等价于「同账号、同代理、同用途」内才复用票据，不同账号 / 出口之间不串票据。
	CodexTLSSessionCacheScopeTransport = "transport"
	// CodexTLSSessionCacheScopeGlobal 回到旧行为：全进程共用一个标准 TLS 会话缓存、
	// 一个 uTLS 会话缓存。
	CodexTLSSessionCacheScopeGlobal = "global"

	// codexTLSSessionCacheScopeDefault 是 CODEX_TLS_SESSION_CACHE_SCOPE 未设置时的取值，
	// 也是进程未调用 ConfigureCodexTLSSessionCacheScopeFromEnv 时的取值。改默认只改这里。
	codexTLSSessionCacheScopeDefault = CodexTLSSessionCacheScopeTransport

	// codexPerTransportTLSSessionCacheCapacity 是按实例隔离时每个缓存的容量：
	// 一个 transport 只连一两个主机，按服务器名取票据，8 足够。
	codexPerTransportTLSSessionCacheCapacity = 8
)

// codexTLSSessionCacheScopeValue 保存实际生效的范围；未设置（nil / 空串）即默认值。
var codexTLSSessionCacheScopeValue atomic.Value

// ConfigureCodexTLSSessionCacheScopeFromEnv 在启动时读一次 CODEX_TLS_SESSION_CACHE_SCOPE。
// 未设置 = codexTLSSessionCacheScopeDefault；transport / global 按各自含义；
// 其余值报错且不改变生效值。只影响此后新建的 transport。
func ConfigureCodexTLSSessionCacheScopeFromEnv() error {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(codexTLSSessionCacheScopeEnv)))
	switch raw {
	case "":
		codexTLSSessionCacheScopeValue.Store(codexTLSSessionCacheScopeDefault)
	case CodexTLSSessionCacheScopeTransport, CodexTLSSessionCacheScopeGlobal:
		codexTLSSessionCacheScopeValue.Store(raw)
	default:
		return fmt.Errorf("%s must be %q or %q (empty = %q)", codexTLSSessionCacheScopeEnv,
			CodexTLSSessionCacheScopeTransport, CodexTLSSessionCacheScopeGlobal, codexTLSSessionCacheScopeDefault)
	}
	return nil
}

// CodexTLSSessionCacheScope 返回实际生效的 TLS 会话缓存范围。
func CodexTLSSessionCacheScope() string {
	if scope, _ := codexTLSSessionCacheScopeValue.Load().(string); scope != "" {
		return scope
	}
	return codexTLSSessionCacheScopeDefault
}

// newCodexStandardTLSSessionCache 返回新建标准 transport 时使用的会话缓存：
// global 返回进程共用的 codexTLSSessionCache，否则新建一个只属于该 transport 的缓存。
func newCodexStandardTLSSessionCache() tls.ClientSessionCache {
	if CodexTLSSessionCacheScope() == CodexTLSSessionCacheScopeGlobal {
		return codexTLSSessionCache
	}
	return tls.NewLRUClientSessionCache(codexPerTransportTLSSessionCacheCapacity)
}

// newUTLSSessionCache 返回新建 uTLS RoundTripper 时使用的会话缓存：
// global 返回进程共用的 utlsSessionCache，否则新建一个只属于该实例的缓存。
func newUTLSSessionCache() utls.ClientSessionCache {
	if CodexTLSSessionCacheScope() == CodexTLSSessionCacheScopeGlobal {
		return utlsSessionCache
	}
	return utls.NewLRUClientSessionCache(codexPerTransportTLSSessionCacheCapacity)
}
