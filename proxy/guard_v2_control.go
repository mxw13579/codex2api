package proxy

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// GuardV2Control publishes immutable external review selections. A nil
// selection (including after restart) leaves only the gateway prechecks.
type GuardV2Control struct {
	current atomic.Pointer[guardV2Selection]
}

type guardV2Selection struct {
	revision int
	rules    string
	executor guardV2Executor
}

func NewGuardV2Control() *GuardV2Control { return &GuardV2Control{} }

// SetGuardV2Control is startup-only, before registering routes.
func (h *Handler) SetGuardV2Control(ctrl *GuardV2Control) { h.guardV2Control = ctrl }

// Activate is called by admin only after validating the Sidecar readiness reply.
// The HTTP adapter returns an unavailable closure on invalid configuration, so
// reject invalid bindings before replacing a working selection.
func (ctrl *GuardV2Control) Activate(baseURL, token string, revision int, rules string, timeout time.Duration) error {
	if ctrl == nil || revision <= 0 || timeout <= 0 || timeout > guardV2MaxCheckTimeout || !validGuardV2Binding(baseURL, token) {
		return errGuardV2HTTP
	}
	var mode guardV2Mode
	switch rules {
	case "off":
		mode = guardV2Off
	case "observe":
		mode = guardV2Observe
	case "required":
		mode = guardV2Required
	default:
		return errGuardV2HTTP
	}
	ctrl.current.Store(&guardV2Selection{
		revision: revision, rules: rules,
		executor: guardV2Executor{
			policy: guardV2Policy{Version: "local-v2-1", Timeout: timeout, Rules: mode, Business: guardV2Off},
			check:  newGuardV2HTTPCheck(baseURL, token),
		},
	})
	return nil
}

func validGuardV2Origin(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.ContainsAny(baseURL, "?#") ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || strings.HasSuffix(u.Host, ":") ||
		(u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback()) {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	return true
}

func validGuardV2Binding(baseURL, token string) bool {
	return validGuardV2Origin(baseURL) && token != "" && strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) < 0
}

// Deactivate stops external review for new requests without contacting Sidecar.
func (ctrl *GuardV2Control) Deactivate() {
	if ctrl != nil {
		ctrl.current.Store(nil)
	}
}

func (ctrl *GuardV2Control) Snapshot() (active bool, revision int, rules string) {
	if ctrl != nil {
		if s := ctrl.current.Load(); s != nil {
			return true, s.revision, s.rules
		}
	}
	return false, 0, "off"
}

// Pin even a typed nil at ingress. Gin copies Keys to each multiplexed WS
// frame, so activation cannot opt an existing connection into external review.
const guardV2SelectionKey = "proxy.guardV2.selection"

func (h *Handler) requestGuardV2(c *gin.Context) *guardV2Executor {
	if h == nil {
		return nil
	}
	if h.guardV2Control == nil {
		return h.guardV2
	}
	if c != nil {
		if v, ok := c.Get(guardV2SelectionKey); ok {
			return v.(*guardV2Executor)
		}
	}
	var executor *guardV2Executor
	if s := h.guardV2Control.current.Load(); s != nil {
		executor = &s.executor
	}
	if c != nil {
		c.Set(guardV2SelectionKey, executor)
	}
	return executor
}
