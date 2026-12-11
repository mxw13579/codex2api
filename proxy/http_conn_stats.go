package proxy

import (
	"log"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/auth"
)

var codexHTTPConnStats = httpConnStats{logger: log.Default()}

type httpConnCounts struct {
	newConn      uint64
	idleReused   uint64
	activeReused uint64
}

type httpConnStats struct {
	mu       sync.Mutex
	accounts map[int64]httpConnCounts
	logger   *log.Logger
}

func (s *httpConnStats) trace(req *http.Request, account *auth.Account) *http.Request {
	if account == nil || account.ID() <= 0 || req.Method != http.MethodPost || req.URL == nil {
		return req
	}
	// Resin 会在原始 Codex 路径前加上反代前缀。中转账号即使路径相同也不计入。
	path := req.URL.Path
	if !strings.HasSuffix(path, "/backend-api/codex/responses") && !strings.HasSuffix(path, "/backend-api/codex/responses/compact") {
		return req
	}
	if account.IsRelayStyle() || isCodexDetectorRequest(req.Context()) {
		return req
	}

	accountID := account.ID()
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		s.record(accountID, info)
	}}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

// 每次 GotConn 计一次。同一请求可能多次取连接，也可能完全没有回调。
func (s *httpConnStats) record(accountID int64, info httptrace.GotConnInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts == nil {
		s.accounts = make(map[int64]httpConnCounts)
		go s.flushLoop()
	}
	counts := s.accounts[accountID]
	switch {
	case !info.Reused:
		counts.newConn++
	case info.WasIdle:
		counts.idleReused++
	default:
		counts.activeReused++
	}
	s.accounts[accountID] = counts
}

// 只有一个协程定期取走整窗，慢日志不会阻塞取连接或积压多份快照。
func (s *httpConnStats) flushLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.mu.Lock()
		accounts := s.accounts
		if len(accounts) == 0 {
			s.accounts = nil
			s.mu.Unlock()
			return
		}
		s.accounts = make(map[int64]httpConnCounts)
		s.mu.Unlock()

		s.logWindow(accounts)
	}
}

func (s *httpConnStats) logWindow(accounts map[int64]httpConnCounts) {
	for accountID, counts := range accounts {
		reused := counts.idleReused + counts.activeReused
		total := counts.newConn + reused
		s.logger.Printf("[HTTP-Stats] account=%d window_s=60 new=%d reused=%d idle_reused=%d active_reused=%d reuse_pct=%.2f",
			accountID, counts.newConn, reused, counts.idleReused, counts.activeReused, 100*float64(reused)/float64(total))
	}
}
