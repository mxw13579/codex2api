package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const promptRequestSecurityContextKey = "prompt_filter_request_security_context"
const promptPolicyRequestCorrelationContextKey = "prompt_policy_request_correlation_id"

// promptRequestSecurityContext owns request-local prompt security state. It is
// deliberately separate from the verified NewAPI identity keys because an HTTP
// request has one body/config snapshot while a WebSocket connection can carry
// multiple logical request frames under one verified connection identity.
type promptRequestSecurityContext struct {
	guardV2Degraded    bool
	localOnly          bool
	configOwner        *Handler
	config             promptfilter.Config
	configReady        bool
	digestBody         []byte
	digest             [sha256.Size]byte
	digestHex          string
	digestReady        bool
	digestComputations uint8
	// evidenceEnvelope caches the full-layer envelope re-extracted for
	// upstream-CYB evidence (promptPolicyFullEvidenceEnvelope), keyed by the
	// body buffer it was built from. A WebSocket frame starts with a fresh
	// state, so one frame never reads another frame's envelope.
	evidenceEnvelopeBody     []byte
	evidenceEnvelope         promptfilter.RequestEnvelope
	evidenceEnvelopeReady    bool
	evidenceEnvelopeRebuilds uint8
	// Only independent conversation and upstream-CYB evidence needs envelopes.
	envelopeBuilds uint16
	// A normalized Messages retry is not a new client turn.
	templateMiss   []string
	keywordChecked bool
	// Only set when portable history became a gateway developer message.
	keywordOriginalBody []byte
	// sessionBody is the client's own request body as the entry received it
	// (an HTTP entry's raw body, or a WebSocket frame before normalization).
	// The conversation session signal reads only this body, never a body the
	// relay rewrote later, so a value the relay writes itself (the derived
	// prompt_cache_key, ...) can never become a conversation identity.
	sessionBody         []byte
	sessionBodyCaptured bool
	// sessionBodyMessages enables the /v1/messages metadata.user_id source.
	sessionBodyMessages bool
	// sessionSignal is resolved once per request (or frame): the lock check
	// before forwarding, the counting/lock after an upstream rejection and the
	// audit session_hash all read this same value.
	sessionSignal      string
	sessionSignalReady bool
	replay             *rejectedReplayRequest
}

func normalizePromptCompactionHistory(c *gin.Context, body []byte) []byte {
	normalized, changed := normalizePortableResponsesCompactionHistory(body)
	if changed && c != nil {
		promptRequestSecurityState(c).keywordOriginalBody = body
	}
	return normalized
}

func promptRequestSecurityState(c *gin.Context) *promptRequestSecurityContext {
	if c == nil {
		return nil
	}
	if value, ok := c.Get(promptRequestSecurityContextKey); ok {
		if state, valid := value.(*promptRequestSecurityContext); valid && state != nil {
			return state
		}
	}
	state := &promptRequestSecurityContext{}
	c.Set(promptRequestSecurityContextKey, state)
	return state
}

// resetPromptRequestSecurityFrame starts a fresh per-frame config/digest scope.
// The verified NewAPI identity remains connection-scoped, while the WebSocket
// turn boundary first refreshes/revokes its API-key binding. This keeps policy
// changes hot without letting a removed tenant or expired secret survive on an
// old connection.
func resetPromptRequestSecurityFrame(c *gin.Context) {
	if c != nil {
		c.Set(promptRequestSecurityContextKey, &promptRequestSecurityContext{})
		// A WebSocket connection carries multiple logical requests. Never let a
		// prior turn's upstream CYB decision leak into the next turn.
		c.Set(newAPIUpstreamCyberDecisionContextKey, nil)
	}
}

// releasePromptRequestFrameBody drops turn-local payload references before a
// WebSocket waits for its next message. Connection identity and API-key binding
// remain available across turns; request bodies and body digests must not.
func releasePromptRequestFrameBody(c *gin.Context) {
	if c == nil {
		return
	}
	c.Set("raw_body", nil)
	c.Set(ingressRequestBodyContextKey, nil)
	c.Set(promptRequestSecurityContextKey, nil)
	c.Set(promptRuleLearningEvidenceContextKey, nil)
}

func (h *Handler) promptFilterConfigForRequest(c *gin.Context) promptfilter.Config {
	if h == nil || h.store == nil {
		return promptfilter.DefaultConfig()
	}
	state := promptRequestSecurityState(c)
	if state == nil {
		return h.store.GetPromptFilterConfigSnapshot()
	}
	if state.configReady && state.configOwner == h {
		return state.config
	}
	state.config = h.store.GetPromptFilterConfigSnapshot()
	state.localOnly = false
	// Signed NewAPI identity is available only through an explicit API-key
	// binding. Ignore any retired persisted enablement value.
	state.config.Advanced.NewAPI.Enabled = false
	if binding, bound := h.resolvePromptFilterNewAPIBinding(c); bound {
		state.config.Advanced.NewAPI.Enabled = binding.Enabled
		if binding.Enabled {
			switch binding.PromptFilterScope {
			case database.PromptFilterScopeLocalOnly:
				// Local prechecks remain independent of external activation.
				state.localOnly = true
			case database.PromptFilterScopeOff:
				// This explicit admin-side API-key exception disables Prompt checks
				// only. NewAPI signature verification remains enabled above and API
				// key authentication is enforced before this request-local snapshot.
				state.config.Enabled = false
			}
		}
	}
	state.configOwner = h
	state.configReady = true
	return state.config
}

// capturePromptRequestIngress retains the already-owned request buffer by
// reference when signed NewAPI verification or a Codex-local conversation lock
// can need the pre-mapping body (upstream-CYB evidence reads it first). The
// conversation session signal does not read this buffer: entries hand it the
// client body through capturePromptConversationSessionBody, which also works
// on WebSocket frames and with local inspection disabled. Callers must treat
// the buffer as immutable; body rewrites use a new slice.
func (h *Handler) capturePromptRequestIngress(c *gin.Context, body []byte) {
	if c == nil {
		return
	}
	ensurePromptPolicyRequestCorrelationID(c)
	if h == nil || h.store == nil {
		return
	}
	cfg := h.promptFilterConfigForRequest(c)
	needsSignedBody := cfg.Advanced.NewAPI.Enabled && strings.TrimSpace(c.GetHeader("X-NewAPI-Signature")) != ""
	needsFallbackSessionBody := cfg.Enabled && cfg.Advanced.Enforcement.ConversationLockEnabled
	if !needsSignedBody && !needsFallbackSessionBody {
		return
	}
	setIngressRequestBodyIfAbsent(c, body)
}

func ensurePromptPolicyRequestCorrelationID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if raw, exists := c.Get(promptPolicyRequestCorrelationContextKey); exists {
		if value, ok := raw.(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	value := uuid.NewString()
	c.Set(promptPolicyRequestCorrelationContextKey, value)
	return value
}

func resetPromptPolicyRequestCorrelationID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	value := uuid.NewString()
	c.Set(promptPolicyRequestCorrelationContextKey, value)
	return value
}

func sameRequestBodyBuffer(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	if len(left) == 0 {
		return true
	}
	return &left[0] == &right[0]
}

func promptRequestBodyDigest(c *gin.Context, body []byte) ([sha256.Size]byte, string) {
	state := promptRequestSecurityState(c)
	if state != nil && state.digestReady && sameRequestBodyBuffer(state.digestBody, body) {
		return state.digest, state.digestHex
	}
	digest := sha256.Sum256(body)
	digestHex := hex.EncodeToString(digest[:])
	if state != nil {
		state.digestBody = body
		state.digest = digest
		state.digestHex = digestHex
		state.digestReady = true
		state.digestComputations++
	}
	return digest, digestHex
}

func promptRequestDigestComputationCount(c *gin.Context) int {
	state := promptRequestSecurityState(c)
	if state == nil {
		return 0
	}
	return int(state.digestComputations)
}

// promptRequestEvidenceEnvelopeRebuildCount reports how many times the current
// request (or WebSocket frame) re-extracted the upstream-CYB evidence envelope.
func promptRequestEvidenceEnvelopeRebuildCount(c *gin.Context) int {
	state := promptRequestSecurityState(c)
	if state == nil {
		return 0
	}
	return int(state.evidenceEnvelopeRebuilds)
}

// notePromptRequestEnvelopeBuild records one prompt-inspection envelope
// assembly for the current request (or WebSocket frame).
func notePromptRequestEnvelopeBuild(c *gin.Context) {
	if state := promptRequestSecurityState(c); state != nil && state.envelopeBuilds < ^uint16(0) {
		state.envelopeBuilds++
	}
}

// promptRequestEnvelopeBuildCount reports how many prompt-inspection envelopes
// the current request (or WebSocket frame) assembled.
func promptRequestEnvelopeBuildCount(c *gin.Context) int {
	state := promptRequestSecurityState(c)
	if state == nil {
		return 0
	}
	return int(state.envelopeBuilds)
}

// capturePromptConversationSessionBody records the client's own request body
// for the conversation session signal. Entries call it with the body exactly
// as received, before any mapping or rewrite; the first capture of a request
// (or WebSocket frame) wins. The slice is retained by reference and must not
// be modified (see request_body_fields.go). messages enables the /v1/messages
// metadata.user_id source.
func capturePromptConversationSessionBody(c *gin.Context, body []byte, messages bool) {
	state := promptRequestSecurityState(c)
	if state == nil || state.sessionBodyCaptured {
		return
	}
	state.sessionBody = body
	state.sessionBodyCaptured = true
	state.sessionBodyMessages = messages
}
