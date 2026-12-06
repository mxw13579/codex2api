package bancapture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	// MaxCapturedBodyBytes caps the private copy CopyBody makes of a body on
	// the request path (bodies whose owners may still rewrite them).
	MaxCapturedBodyBytes = 8 * 1024 * 1024

	// MaxRetainedBodyBytes caps a body RetainBody hands over by reference (no
	// copy on the request path). The worker stores at most this many bytes of
	// one side, so request bodies sent upstream are practically never cut.
	MaxRetainedBodyBytes = 64 * 1024 * 1024

	// MaxCapturedErrorBodyBytes caps upstream error bodies captured on failures.
	MaxCapturedErrorBodyBytes = 64 * 1024
)

type HeaderEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Body integrity values set when a stored record is read back.
const (
	IntegrityOK               = "ok"
	IntegrityMismatch         = "mismatch"
	IntegrityMissingFragments = "missing_fragments"
	// IntegrityReadError marks the placeholder of a stored record that could
	// not be read at all (damaged frame); its bodies are empty.
	IntegrityReadError = "read_error"
)

type PacketSide struct {
	Method          string        `json:"method,omitempty"`
	URL             string        `json:"url,omitempty"`
	UserAgent       string        `json:"user_agent,omitempty"`
	Headers         []HeaderEntry `json:"headers,omitempty"`
	Body            string        `json:"body,omitempty"`
	BodyBytes       int           `json:"body_bytes"`
	BodyTruncated   bool          `json:"body_truncated,omitempty"`
	ContentEncoding string        `json:"content_encoding,omitempty"`

	// Filled by the worker when the record is stored. Body read back from a
	// stored record is the slimmed body: base64 image payloads and
	// encrypted_content values replaced by placeholders, everything else as
	// received. BodyBytes stays the original body length.
	//
	// RawSHA256 covers the RawSHA256Bytes bytes the worker received; when the
	// body was truncated (BodyTruncated) that is a prefix of the body.
	RawSHA256      string `json:"raw_sha256,omitempty"`
	RawSHA256Bytes int    `json:"raw_sha256_bytes,omitempty"`
	// SlimBytes / SlimSHA256 describe the slimmed body; reading a stored
	// record recomputes the SHA-256 of the rebuilt body against SlimSHA256.
	SlimBytes             int    `json:"slim_bytes,omitempty"`
	SlimSHA256            string `json:"slim_sha256,omitempty"`
	OmittedImages         int    `json:"omitted_images,omitempty"`
	OmittedImageBytes     int64  `json:"omitted_image_bytes,omitempty"`
	OmittedEncrypted      int    `json:"omitted_encrypted,omitempty"`
	OmittedEncryptedBytes int64  `json:"omitted_encrypted_bytes,omitempty"`
	// Integrity is set on read: IntegrityOK, IntegrityMismatch (rebuilt body
	// does not match SlimSHA256), IntegrityMissingFragments (some stored
	// fragments were gone; their places hold "[missing-fragment ...]") or
	// IntegrityReadError (the record itself could not be read).
	Integrity string `json:"integrity,omitempty"`

	// RawBody lets the request goroutine hand over body bytes without
	// converting them: the background worker reads RawBody (a CopyBody prefix
	// of at most MaxCapturedBodyBytes, or a RetainBody slice of at most
	// MaxRetainedBodyBytes) and BodyBytes (the full body length), then drops
	// RawBody. Never serialized. The slice must not be modified after Record.
	RawBody []byte `json:"-"`
}

// RetainBody returns raw itself (no copy) when it fits in
// MaxRetainedBodyBytes. Larger bodies are cut to a private copy of the first
// MaxCapturedBodyBytes so the queue never pins a huge buffer. Only use it when
// raw is provably not modified until the worker has run.
func RetainBody(raw []byte) []byte {
	if len(raw) <= MaxRetainedBodyBytes {
		if len(raw) == 0 {
			return nil
		}
		return raw
	}
	return CopyBody(raw)
}

// CopyBody returns a private copy of at most MaxCapturedBodyBytes of raw, for
// bodies whose owners may still rewrite them before the worker runs.
func CopyBody(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > MaxCapturedBodyBytes {
		raw = raw[:MaxCapturedBodyBytes]
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out
}

type PacketResponse struct {
	StatusCode int           `json:"status_code"`
	Headers    []HeaderEntry `json:"headers,omitempty"`
	ErrorCode  string        `json:"error_code,omitempty"`
	ErrorBody  string        `json:"error_body,omitempty"`
}

type PacketRecord struct {
	ID                string         `json:"id"`
	CapturedAt        time.Time      `json:"captured_at"`
	DurationMS        int64          `json:"duration_ms"`
	AccountID         int64          `json:"account_id"`
	AccountEmail      string         `json:"account_email,omitempty"`
	PlanType          string         `json:"plan_type,omitempty"`
	WorkspaceID       string         `json:"workspace_id,omitempty"`
	Endpoint          string         `json:"endpoint,omitempty"`
	Model             string         `json:"model,omitempty"`
	Transport         string         `json:"transport,omitempty"` // "websocket" or "http"
	SessionID         string         `json:"session_id,omitempty"`
	DownstreamKeyHint string         `json:"downstream_key_hint,omitempty"`
	ClientIP          string         `json:"client_ip,omitempty"`
	Inbound           PacketSide     `json:"inbound"`
	Outbound          PacketSide     `json:"outbound"`
	Response          PacketResponse `json:"response"`
}

func (r PacketRecord) ApproximateRawBytes() int64 {
	return int64(r.Inbound.BodyBytes + r.Outbound.BodyBytes + len(r.Response.ErrorBody) + 512)
}

// SanitizeHeaders clones HTTP headers in deterministic sorted order while
// redacting credentials (Bearer/API keys, Cookies, AgentAssertion) and keeping
// diagnostic structure (scheme, token length, UA, session/turn headers).
func SanitizeHeaders(h http.Header) []HeaderEntry {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]HeaderEntry, 0, len(keys))
	for _, k := range keys {
		vals := h[k]
		for _, v := range vals {
			entries = append(entries, HeaderEntry{
				Key:   k,
				Value: sanitizeHeaderValue(k, v),
			})
		}
	}
	return entries
}

func sanitizeHeaderValue(key, val string) string {
	lk := strings.ToLower(strings.TrimSpace(key))
	switch lk {
	case "authorization", "proxy-authorization":
		return redactAuthHeader(val)
	case "cookie", "set-cookie":
		return fmt.Sprintf("[REDACTED_COOKIE len=%d]", len(val))
	case "x-api-key", "api-key", "x-goog-api-key", "anthropic-api-key":
		return redactSecretToken(val)
	case "agent-assertion", "agentassertion", "x-agent-assertion":
		return fmt.Sprintf("[REDACTED_ASSERTION len=%d]", len(val))
	default:
		if strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "password") {
			// Keep non-secret Codex metadata headers like x-codex-turn-state / x-codex-turn-metadata.
			if !strings.HasPrefix(lk, "x-codex-") {
				return fmt.Sprintf("[REDACTED len=%d]", len(val))
			}
		}
		return val
	}
}

func redactAuthHeader(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) == 2 {
		scheme := parts[0]
		tok := strings.TrimSpace(parts[1])
		return fmt.Sprintf("%s [REDACTED len=%d sha256=%s]", scheme, len(tok), shortSHA256(tok))
	}
	return fmt.Sprintf("[REDACTED len=%d sha256=%s]", len(trimmed), shortSHA256(trimmed))
}

func redactSecretToken(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	return fmt.Sprintf("[REDACTED len=%d sha256=%s]", len(trimmed), shortSHA256(trimmed))
}

// MaskAPIKeyHint returns a non-reversible hint suitable for correlating
// downstream requests from the same API key without leaking the key itself.
func MaskAPIKeyHint(apiKey string) string {
	k := strings.TrimSpace(apiKey)
	if k == "" {
		return ""
	}
	prefix := ""
	if len(k) >= 6 {
		prefix = k[:6] + "..."
	}
	return fmt.Sprintf("%s#%s", prefix, shortSHA256(k))
}

func shortSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// BoundBody converts raw bytes to a bounded string for storage, reporting the
// true byte length and whether truncation occurred.
func BoundBody(raw []byte, maxBytes int) (body string, totalBytes int, truncated bool) {
	return boundBodyPrefix(raw, len(raw), maxBytes)
}

// boundBodyPrefix is BoundBody for a body of totalBytes of which prefix holds
// at least the first min(totalBytes, maxBytes) bytes.
func boundBodyPrefix(prefix []byte, totalBytes int, maxBytes int) (body string, total int, truncated bool) {
	if totalBytes == 0 {
		return "", 0, false
	}
	if maxBytes <= 0 {
		maxBytes = MaxCapturedBodyBytes
	}
	if totalBytes <= maxBytes {
		if len(prefix) > totalBytes {
			prefix = prefix[:totalBytes]
		}
		return string(prefix), totalBytes, false
	}
	if len(prefix) > maxBytes {
		prefix = prefix[:maxBytes]
	}
	return fmt.Sprintf("%s\n...[TRUNCATED total_bytes=%d]", string(prefix), totalBytes), totalBytes, true
}
