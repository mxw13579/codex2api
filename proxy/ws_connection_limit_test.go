package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func TestWSConnectionLimiterSharedKeyAndHotLimit(t *testing.T) {
	_, _, router := newModelQuotaTestHandler(t, 1, "", true)
	server := httptest.NewServer(router)
	defer server.Close()
	before := GetDownstreamWSStats()
	if before.Current != 0 || before.Limit != 4096 {
		t.Fatalf("initial stats: %+v", before)
	}
	var conns []*websocket.Conn
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
		deadline := time.Now().Add(3 * time.Second)
		for GetDownstreamWSStats().Current != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := GetDownstreamWSStats(); got.Current != 0 || got.Peak < 66 || got.Rejections != before.Rejections+2 {
			t.Errorf("after close: %+v", got)
		}
	}()
	dial := func(path string, accept bool) {
		t.Helper()
		url := "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/" + path
		conn, resp, err := websocket.DefaultDialer.Dial(url, http.Header{"Authorization": {"Bearer " + modelQuotaTestKey}})
		if conn != nil {
			conns = append(conns, conn)
		}
		if accept {
			if err != nil {
				t.Fatalf("%s handshake %d: %v", path, len(conns)+1, err)
			}
			return
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" {
			t.Fatalf("expected handshake 503 with retry advice: %v, %v", resp, err)
		}
		resp.Body.Close()
	}
	setLimit := func(n int) {
		UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
			s.DownstreamWSMaxConnections = n
			return s
		})
	}
	for range 65 {
		dial("responses", true)
	}
	setLimit(64)
	dial("realtime", false)
	if got := GetDownstreamWSStats(); got.Current != 65 || got.Limit != 64 {
		t.Fatalf("lower limit must not evict existing connections: %+v", got)
	}
	setLimit(66)
	dial("realtime", true)
	dial("responses", false)
}

func TestWSConnectionLimiterAnonymousPerIP(t *testing.T) {
	l := wsConnectionLimiter{perIP: make(map[string]int)}
	for range defaultWSMaxConnectionsPerIP {
		release, ok := l.acquire("203.0.113.7")
		if !ok {
			t.Fatal("rejected before per-IP limit")
		}
		defer release()
	}
	if _, ok := l.acquire("203.0.113.7"); ok || l.rejections != 1 {
		t.Fatal("per-IP limit should reject and count anonymous connection")
	}
	release, ok := l.acquire("203.0.113.8")
	if !ok {
		t.Fatal("different IP should be admitted")
	}
	release()
	release()
	if l.total != defaultWSMaxConnectionsPerIP || len(l.perIP) != 1 {
		t.Fatal("release must be idempotent and forget the idle IP")
	}
}

func TestWSConnectionLimiterConfiguredKeyIsAuthenticated(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	c.Set(contextAPIKeyID, int64(0)) // Config-file keys have no database ID.
	h := &Handler{}
	for range defaultWSMaxConnectionsPerIP + 1 {
		release, ok := h.acquireDownstreamWebSocket(c)
		if !ok {
			t.Fatal("authenticated key unexpectedly subject to anonymous IP cap")
		}
		defer release()
	}
}
