package proxy

import (
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/codex2api/api"
)

const defaultWSMaxConnectionsPerIP = 16

// DownstreamWSStats counts inbound connection slots, not turns or upstream sockets.
type DownstreamWSStats struct {
	Limit      int    `json:"limit"`
	Current    int    `json:"current"`
	Peak       int    `json:"peak"`
	Rejections uint64 `json:"rejections"`
}

type wsConnectionLimiter struct {
	mu         sync.Mutex
	total      int
	peak       int
	rejections uint64
	perIP      map[string]int
}

var globalWSConnectionLimiter = wsConnectionLimiter{perIP: make(map[string]int)}

func downstreamWSLimit() int {
	return runtimeSettings.Load().(RuntimeSettings).DownstreamWSMaxConnections
}

func GetDownstreamWSStats() DownstreamWSStats {
	l := &globalWSConnectionLimiter
	l.mu.Lock()
	defer l.mu.Unlock()
	return DownstreamWSStats{Limit: downstreamWSLimit(), Current: l.total, Peak: l.peak, Rejections: l.rejections}
}

// A shared gateway key represents many users. Only anonymous clients have
// an additional per-IP cap. Lowering the global limit never evicts a socket.
func (l *wsConnectionLimiter) acquire(anonymousIP string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= downstreamWSLimit() || (anonymousIP != "" && l.perIP[anonymousIP] >= defaultWSMaxConnectionsPerIP) {
		l.rejections++
		return nil, false
	}
	l.total++
	l.peak = max(l.peak, l.total)
	if anonymousIP != "" {
		l.perIP[anonymousIP]++
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		if anonymousIP != "" {
			l.perIP[anonymousIP]--
			if l.perIP[anonymousIP] == 0 {
				delete(l.perIP, anonymousIP)
			}
		}
	}), true
}

// Reserve before the HTTP connection is hijacked. On rejection do not upgrade.
func (h *Handler) acquireDownstreamWebSocket(c *gin.Context) (func(), bool) {
	var anonymousIP string
	// Configured keys also pass authentication but have ID 0.
	if _, authenticated := c.Get(contextAPIKeyID); !authenticated {
		anonymousIP = c.ClientIP()
	}
	release, ok := globalWSConnectionLimiter.acquire(anonymousIP)
	if !ok {
		c.Header("Retry-After", "5")
		api.SendErrorWithStatus(c, api.NewAPIError(
			api.ErrCodeServiceUnavailable,
			"too many concurrent WebSocket connections",
			api.ErrorTypeServer,
		), http.StatusServiceUnavailable)
		return nil, false
	}
	return release, true
}
