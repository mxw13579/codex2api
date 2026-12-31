package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codex2api/api"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// body is the original HTTP error or an unwrapped response.failed/error.
// A bare message is not proof of a policy decision. In particular, never
// promote a generic proxy block page to a safety incident.
func classifyRejectedReplay(status int, body []byte) string {
	if upstreamCyberPolicyCode(body) != "" {
		return "policy"
	}
	return classifyNonCyberReplay(status, body)
}

func classifyNonCyberReplay(status int, body []byte) string {
	e := jsonbody.View(body)
	if nested := e.Get("error"); nested.IsObject() {
		e = nested
	}
	code, typ := strings.TrimSpace(e.Get("code").Str), strings.TrimSpace(e.Get("type").Str)
	for _, marker := range []string{code, typ} {
		switch strings.ToLower(marker) {
		case "invalid_prompt", "content_policy_violation":
			return "policy"
		}
	}
	if status == http.StatusBadRequest && code == "invalid_response" && typ == "invalid_request_error" && strings.TrimSpace(e.Get("message").Str) == "Request blocked." {
		return "blocked"
	}
	return ""
}

// Some upstreams emit only event:error before EOF. Publishing it as ordinary
// output would commit 200 and append a misleading retryable stream-break error.
func preContentRequestRejection(eventType string, payload []byte) bool {
	return eventType == "error" && classifyRejectedReplay(responseFailedStatusCode(payload), payload) != ""
}

const rejectedReplayLimit = 16384
const rejectedReplayNoSessionPrefix = "apikey-nosess:"

type RejectedReplayStats struct {
	Mode              string `json:"mode"`
	PolicyRefusals    uint64 `json:"policy_refusals"`
	BlockedRefusals   uint64 `json:"blocked_refusals"`
	UnscopedRefusals  uint64 `json:"unscoped_refusals"`
	RepeatedRefusals  uint64 `json:"repeated_refusals"`
	WouldBlock        uint64 `json:"would_block"`
	WouldBlockSuccess uint64 `json:"would_block_success"`
	LocalBlocks       uint64 `json:"local_blocks"`
	CapacitySkips     uint64 `json:"capacity_skips"`
}

type rejectedReplayEntry struct {
	until   time.Time
	pending bool // first unconfirmed refusal: permit one more upstream check
}

type rejectedReplayRequest struct {
	scope, endpoint, model string
	key                    [sha256.Size]byte
	seen                   rejectedReplayEntry
}

// Process-local by design: no Redis round trip per inference, no durable
// payloads or identifiers. Losing entries only permits another upstream check.
type rejectedReplayCache struct {
	secret    [32]byte
	mu        sync.Mutex
	entries   map[string]map[[sha256.Size]byte]rejectedReplayEntry
	count     int
	nextSweep time.Time
	stats     RejectedReplayStats
	now       func() time.Time
}

func newRejectedReplayCache() *rejectedReplayCache {
	r := &rejectedReplayCache{entries: make(map[string]map[[sha256.Size]byte]rejectedReplayEntry), now: time.Now}
	rand.Read(r.secret[:])
	return r
}

// Read the published policy once per HTTP request or WS turn, without copying
// and normalizing the retry selectors on the inference path.
func currentRejectedReplayMode() string {
	return runtimeSettings.Load().(RuntimeSettings).ContinuousRetryPolicy.RejectedReplayMode
}

func (h *Handler) RejectedReplayStats() RejectedReplayStats {
	if h == nil || h.rejectedReplays == nil {
		return RejectedReplayStats{Mode: "off"}
	}
	r := h.rejectedReplays
	r.mu.Lock()
	defer r.mu.Unlock()
	stats := r.stats
	stats.Mode = currentRejectedReplayMode()
	return stats
}

func rejectedReplayError() *api.APIError {
	return api.NewAPIError("repeated_request_rejected", "This request was recently rejected by the upstream provider. Please review the request before retrying.", api.ErrorTypeInvalidRequest)
}

func (h *Handler) rejectReplayHTTP(c *gin.Context, endpoint, model string) bool {
	if !h.checkRejectedReplay(c, endpoint, model, false) {
		return false
	}
	api.SendErrorWithStatus(c, rejectedReplayError(), http.StatusBadRequest)
	return true
}

func (h *Handler) checkRejectedReplay(c *gin.Context, endpoint, model string, ws bool) bool {
	r := h.rejectedReplays
	mode := currentRejectedReplayMode()
	if r == nil || mode == "off" || c.GetBool("prompt_intelligence_internal") {
		return false
	}
	state := promptRequestSecurityState(c)
	if state.replay != nil || len(state.sessionBody) == 0 {
		return false
	}
	q := &rejectedReplayRequest{endpoint: endpoint, model: model}
	state.replay = q
	cfg := h.promptFilterConfigForRequest(c).Advanced.NewAPI
	var identity promptConversationLockIdentity
	var ok bool
	if cfg.Enabled {
		body := ingressRequestBody(c, state.sessionBody)
		if ws {
			body = nil // signature covers the upgrade, not the current frame
		}
		if policy, verified := h.verifyNewAPIPolicyContext(c, cfg, body); verified {
			identity, ok = verifiedPromptUserCooldownIdentity(c, policy)
		}
	} else {
		identity, ok = promptConversationLockFallbackIdentity(c)
	}
	if ok {
		q.scope = identity.LockKey
	} else if !cfg.Enabled {
		// This bucket scopes exact replays only, never a user or session lock.
		switch endpoint {
		case "/v1/chat/completions", "/v1/responses", "/v1/responses/compact":
			if id := requestAPIKeyID(c); id > 0 {
				q.scope = rejectedReplayNoSessionPrefix + strconv.FormatInt(id, 10)
			}
		}
	}
	if q.scope == "" {
		return false
	}
	r.mu.Lock()
	now := r.now()
	if r.count > 0 && !now.Before(r.nextSweep) {
		r.sweep(now)
	}
	active := len(r.entries[q.scope]) != 0
	r.mu.Unlock()
	if !active {
		return false // no full-history scan for subjects without recent refusals
	}
	q.key = r.fingerprint(c, q)
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.entries[q.scope][q.key]
	if !r.now().Before(entry.until) {
		return false
	}
	q.seen = entry
	if entry.pending {
		return false
	}
	if mode == "observe" {
		r.stats.WouldBlock++
		return false
	}
	r.stats.LocalBlocks++
	markPromptRequestAction(c, "error")
	return true
}

func (r *rejectedReplayCache) sweep(now time.Time) {
	for scope, group := range r.entries {
		for key, entry := range group {
			if !now.Before(entry.until) {
				delete(group, key)
				r.count--
			}
		}
		if len(group) == 0 {
			delete(r.entries, scope)
		}
	}
	r.nextSweep = now.Add(time.Minute)
}

// Hash the original input, not the Guard's extracted user text or a translated
// upstream prompt. Raw values include instructions, history, tools and media.
// NUL cannot occur unescaped in a JSON value. No full-body copies are made.
func (r *rejectedReplayCache) fingerprint(c *gin.Context, q *rejectedReplayRequest) [sha256.Size]byte {
	body := promptRequestSecurityState(c).sessionBody
	mac := hmac.New(sha256.New, r.secret[:])
	mac.Write([]byte(strings.Join([]string{q.scope, c.Request.Method, q.endpoint, q.model, c.GetHeader(codexTurnStateHeader), ""}, "\x00")))
	jsonbody.View(body).ForEach(func(k, v gjson.Result) bool {
		switch k.Str {
		case "event_id", "request_id", "stream_id", "trace_id", "timestamp":
			return true
		}
		mac.Write([]byte(k.Raw))
		mac.Write([]byte{0})
		mac.Write(body[v.Index : v.Index+len(v.Raw)])
		mac.Write([]byte{0})
		return true
	})
	return [sha256.Size]byte(mac.Sum(nil))
}

func rejectedReplayHasHistory(endpoint string, body []byte) bool {
	root := jsonbody.View(body)
	responses := endpoint != "/v1/chat/completions"
	field := "messages"
	if responses {
		if strings.TrimSpace(root.Get("previous_response_id").Str) != "" {
			return true
		}
		field = "input"
	}
	items := root.Get(field)
	if !items.IsArray() {
		return false
	}
	found := false
	items.ForEach(func(_, item gjson.Result) bool {
		if !item.IsObject() {
			return true
		}
		role := item.Get("role").Str
		found = role == "assistant" || role == "tool"
		if responses && !found {
			typ := item.Get("type").Str
			switch typ {
			case "reasoning", "compaction", "context_compaction", "compaction_summary", "tool_search_output":
				found = true
			default:
				_, call, output := responseContextPairType(typ)
				found = call || output
			}
		}
		return !found
	})
	return found
}

func (r *rejectedReplayCache) record(c *gin.Context, kind string) {
	state := promptRequestSecurityState(c)
	q := state.replay
	if q == nil {
		return
	}
	state.replay = nil // at most one observation per logical request, not per frame
	// Check history only on refusal: a lookup can only match a full request
	// that already passed this test, even when the key is shared.
	if strings.HasPrefix(q.scope, rejectedReplayNoSessionPrefix) && !rejectedReplayHasHistory(q.endpoint, state.sessionBody) {
		q.scope = ""
	}
	if q.scope != "" && q.key == [sha256.Size]byte{} {
		q.key = r.fingerprint(c, q)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if kind == "policy" {
		r.stats.PolicyRefusals++
	} else {
		r.stats.BlockedRefusals++
	}
	if q.scope == "" {
		r.stats.UnscopedRefusals++
		return
	}
	now := r.now()
	group := r.entries[q.scope]
	old, exists := group[q.key]
	if now.Before(old.until) {
		r.stats.RepeatedRefusals++
		if !old.pending {
			return // observation and concurrent in-flight failures never slide TTL
		}
	}
	if !exists {
		if r.count >= rejectedReplayLimit {
			r.stats.CapacitySkips++
			return
		}
		if group == nil {
			group = make(map[[sha256.Size]byte]rejectedReplayEntry)
			r.entries[q.scope] = group
		}
		r.count++
	}
	// Without a session the scope is a whole API key, which a gateway may share
	// between unrelated users. One refusal must not cool everyone's request.
	noSession := strings.HasPrefix(q.scope, rejectedReplayNoSessionPrefix)
	switch {
	case kind == "policy" && !noSession:
		group[q.key] = rejectedReplayEntry{until: now.Add(10 * time.Minute)}
	case old.pending && now.Before(old.until):
		group[q.key] = rejectedReplayEntry{until: now.Add(3 * time.Minute)}
	default:
		group[q.key] = rejectedReplayEntry{until: now.Add(time.Minute), pending: true}
	}
}

func (r *rejectedReplayCache) success(c *gin.Context) {
	state := promptRequestSecurityState(c)
	q := state.replay
	if q == nil || q.seen.until.IsZero() {
		return
	}
	state.replay = nil
	r.mu.Lock()
	defer r.mu.Unlock()
	if !q.seen.pending {
		r.stats.WouldBlockSuccess++
	}
	// A later, concurrent rejection must not be cleared by this result.
	group := r.entries[q.scope]
	if group[q.key] == q.seen {
		delete(group, q.key)
		r.count--
		if len(group) == 0 {
			delete(r.entries, q.scope)
		}
	}
}
