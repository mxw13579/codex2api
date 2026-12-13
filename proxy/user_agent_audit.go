package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

const maxUsageLogUserAgentLength = 2048

type userAgentAuditContextKey struct{}

type userAgentAudit struct {
	mu                sync.RWMutex
	upstreamUserAgent string
	upstreamKnown     bool
	promptAction      string
	attempts          int
}

func withUserAgentAudit(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if userAgentAuditFromContext(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, userAgentAuditContextKey{}, &userAgentAudit{})
}

func userAgentAuditFromContext(ctx context.Context) *userAgentAudit {
	if ctx == nil {
		return nil
	}
	audit, _ := ctx.Value(userAgentAuditContextKey{}).(*userAgentAudit)
	return audit
}

func resetUpstreamUserAgentAudit(ctx context.Context) {
	resetUpstreamAttemptTrace(ctx)
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.Lock()
		audit.upstreamUserAgent = ""
		audit.upstreamKnown = false
		audit.promptAction = ""
		audit.mu.Unlock()
	}
}

// RecordUpstreamUserAgent records the final User-Agent used for an upstream
// HTTP request or WebSocket handshake. An empty value is meaningful when the
// WebSocket User-Agent has explicitly been disabled.
func RecordUpstreamUserAgent(ctx context.Context, userAgent string) {
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.Lock()
		audit.upstreamUserAgent = normalizeUsageLogUserAgent(userAgent)
		audit.upstreamKnown = true
		audit.mu.Unlock()
	}
}

func upstreamUserAgentAudit(ctx context.Context) (string, bool) {
	audit := userAgentAuditFromContext(ctx)
	if audit == nil {
		return "", false
	}
	audit.mu.RLock()
	defer audit.mu.RUnlock()
	return audit.upstreamUserAgent, audit.upstreamKnown
}

func attachUserAgentAudit(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	c.Request = c.Request.WithContext(withUserAgentAudit(c.Request.Context()))
}

func recordPromptDecision(ctx context.Context, action string) {
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.Lock()
		audit.promptAction = action
		audit.mu.Unlock()
	}
}

func populateUserAgentMetaFromRequest(c *gin.Context, input *database.UsageLogInput) {
	if c == nil || c.Request == nil || input == nil {
		return
	}
	clientUserAgent := normalizeUsageLogUserAgent(c.GetHeader("User-Agent"))
	input.ClientUserAgent = clientUserAgent
	ctx := c.Request.Context()
	var action string
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.RLock()
		if audit.upstreamKnown {
			input.UpstreamUserAgent = audit.upstreamUserAgent
			input.UserAgentOverridden = clientUserAgent != audit.upstreamUserAgent
		}
		action = audit.promptAction
		audit.mu.RUnlock()
	}
	if profile, ok := RequestAgentProfile(ctx); ok {
		// Only fixed scalar fields, no prompt text, request headers or tools.
		raw, _ := json.Marshal(struct {
			AgentProfile
			PromptAction string `json:"prompt_action,omitempty"`
		}{profile, action})
		input.AgentAudit = string(raw)
	}
}

func normalizeUsageLogUserAgent(userAgent string) string {
	userAgent = strings.ToValidUTF8(strings.TrimSpace(userAgent), "")
	if len(userAgent) <= maxUsageLogUserAgentLength {
		return userAgent
	}
	return strings.ToValidUTF8(userAgent[:maxUsageLogUserAgentLength], "")
}

// WithUpstreamIdentityAudit lets internal probes record the actual outbound UA
// without exposing authorization headers or borrowing a downstream identity.
func WithUpstreamIdentityAudit(ctx context.Context) context.Context { return withUserAgentAudit(ctx) }

func UpstreamIdentityAudit(ctx context.Context) (string, bool) { return upstreamUserAgentAudit(ctx) }

// UpstreamAttemptCount includes transport retries made by a shared executor.
func UpstreamAttemptCount(ctx context.Context) int {
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.RLock()
		defer audit.mu.RUnlock()
		return audit.attempts
	}
	return 0
}
func recordUpstreamAttempt(ctx context.Context) {
	if audit := userAgentAuditFromContext(ctx); audit != nil {
		audit.mu.Lock()
		audit.attempts++
		audit.mu.Unlock()
	}
}
