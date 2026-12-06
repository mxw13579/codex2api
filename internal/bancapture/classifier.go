package bancapture

import (
	"strings"

	"github.com/tidwall/gjson"
)

// ClassifyAccountBan inspects an upstream status code and error body to decide
// whether the response represents a confirmed account or workspace ban.
//
// Plain 401 unauthorized/expired-token errors (token_expired, invalid_api_key,
// missing_scope, refresh_token_expired/reused, bare 401) intentionally return
// banned=false so only real bans trigger disk archive dumps. A revoked OAuth
// token is how a banned account shows up upstream, so it does trigger, with
// reason token_revoked, but only from server-controlled places (request
// content echoed back must not trigger it and take the 30-minute dedupe):
//   - a JSON body whose structured error code (error.code, detail.code, code,
//     response.error.code) is token_revoked, at any status;
//   - an HTTP 401 JSON body without a structured error code whose structured
//     message contains "invalidated oauth token";
//   - a body that is not JSON (a WebSocket handshake failure wrapping the
//     upstream response) containing "token_revoked" in quotes.
func ClassifyAccountBan(statusCode int, body []byte) (reasonCode string, detail string, banned bool) {
	if len(body) == 0 {
		return "", "", false
	}

	code := firstNonEmptyJSONString(body,
		"error.code",
		"detail.code",
		"code",
		"response.error.code",
	)
	msg := firstNonEmptyJSONString(body,
		"error.message",
		"detail.message",
		"message",
		"response.error.message",
	)
	lowerCode := strings.ToLower(code)
	lowerMsg := strings.ToLower(msg)

	// Explicitly ignore transient/token-expiry 401 codes.
	switch lowerCode {
	case "token_expired", "invalid_api_key", "invalid_authentication",
		"missing_scope", "invalid_grant", "invalid_client", "unauthorized_client",
		"refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated",
		"refresh_token_revoked", "token_invalidated",
		"usage_limit_reached", "rate_limit_exceeded", "cyber_policy",
		"codex_access_restricted", "payment_required", "insufficient_quota":
		return "", "", false
	}

	switch lowerCode {
	case BanCodeTokenRevoked:
		return BanCodeTokenRevoked, truncateDetail(msg, body), true
	case "account_deactivated":
		return "account_deactivated", truncateDetail(msg, body), true
	case "deactivated_workspace":
		return "deactivated_workspace", truncateDetail(msg, body), true
	case "user_suspended", "account_suspended":
		return lowerCode, truncateDetail(msg, body), true
	case "organization_deactivated":
		return "organization_deactivated", truncateDetail(msg, body), true
	case "access_terminated":
		return "access_terminated", truncateDetail(msg, body), true
	case "biscuit_baker_service_agent_error_status":
		if strings.Contains(lowerMsg, "agent runtime has been deleted") {
			return "agent_runtime_deleted", truncateDetail(msg, body), true
		}
		return "", "", false
	}

	// Fallback: structured error message explicitly stating account/workspace ban.
	// Never match raw HTML or generic "Unauthorized" text.
	if lowerMsg != "" {
		switch {
		case strings.Contains(lowerMsg, "account has been deactivated") ||
			strings.Contains(lowerMsg, "openai account has been deactivated"):
			return "account_deactivated", truncateDetail(msg, body), true
		case strings.Contains(lowerMsg, "deactivated_workspace") ||
			strings.Contains(lowerMsg, "workspace has been deactivated"):
			return "deactivated_workspace", truncateDetail(msg, body), true
		case strings.Contains(lowerMsg, "account has been suspended") ||
			strings.Contains(lowerMsg, "account has been banned") ||
			strings.Contains(lowerMsg, "user has been suspended"):
			return "account_suspended", truncateDetail(msg, body), true
		case strings.Contains(lowerMsg, "agent runtime has been deleted"):
			return "agent_runtime_deleted", truncateDetail(msg, body), true
		case statusCode == 401 && lowerCode == "" && strings.Contains(lowerMsg, "invalidated oauth token"):
			return BanCodeTokenRevoked, truncateDetail(msg, body), true
		}
	}

	// Structured JSON without message/code fields, or wrapped WS handshake text
	// containing explicit deactivated_workspace / account_deactivated codes.
	lowerRaw := strings.ToLower(string(body))
	if strings.Contains(lowerRaw, `"deactivated_workspace"`) {
		return "deactivated_workspace", truncateDetail(msg, body), true
	}
	if strings.Contains(lowerRaw, `"account_deactivated"`) {
		return "account_deactivated", truncateDetail(msg, body), true
	}
	// token_revoked is searched as raw text only outside JSON (handshake
	// failure wrappers); in JSON only the structured code above counts.
	if strings.Contains(lowerRaw, `"token_revoked"`) && !gjson.ValidBytes(body) {
		return BanCodeTokenRevoked, truncateDetail(msg, body), true
	}

	return "", "", false
}

func firstNonEmptyJSONString(body []byte, paths ...string) string {
	if !gjson.ValidBytes(body) {
		return ""
	}
	for _, p := range paths {
		if v := strings.TrimSpace(gjson.GetBytes(body, p).String()); v != "" {
			return v
		}
	}
	return ""
}

func truncateDetail(msg string, body []byte) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		s = strings.TrimSpace(string(body))
	}
	if len(s) > 320 {
		s = s[:320] + "..."
	}
	return s
}
