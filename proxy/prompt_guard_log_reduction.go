package proxy

import (
	"crypto/sha256"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
)

// PROMPT_GUARD_LOG_ALL_EVALUATIONS=true restores the previous behaviour of
// persisting every local-filter evaluation that carries matched evidence,
// without the no-evidence skip or the auxiliary shadow deduplication below.
// It is resolved once per process; changing it requires a restart.
const promptGuardLogAllEvaluationsEnv = "PROMPT_GUARD_LOG_ALL_EVALUATIONS"

const (
	promptGuardShadowLogDedupTTL       = 30 * time.Minute
	promptGuardShadowLogDedupMaxKeys   = 16384
	promptSidecarShadowLogDedupTTL     = 10 * time.Minute
	promptSidecarShadowLogDedupMaxKeys = 16384
	promptSidecarErrorLogDedupTTL      = 60 * time.Second
	promptSidecarErrorLogDedupMaxKeys  = 4096
)

const (
	promptGuardLogAllUnresolved int32 = iota
	promptGuardLogAllDisabled
	promptGuardLogAllEnabled
)

var promptGuardLogAllEvaluationsState atomic.Int32

var defaultPromptGuardShadowLogDeduper = newPromptGuardShadowLogDeduper(promptGuardShadowLogDedupTTL, promptGuardShadowLogDedupMaxKeys)
var defaultPromptSidecarShadowLogDeduper = newPromptGuardShadowLogDeduper(promptSidecarShadowLogDedupTTL, promptSidecarShadowLogDedupMaxKeys)
var defaultPromptSidecarErrorLogDeduper = newPromptGuardShadowLogDeduper(promptSidecarErrorLogDedupTTL, promptSidecarErrorLogDedupMaxKeys)

var (
	sidecarDedupUUIDPattern      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	sidecarDedupTimestampPattern = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	sidecarDedupHexPattern       = regexp.MustCompile(`(?i)\b[0-9a-f]{16,64}\b`)
	sidecarDedupLongNumPattern   = regexp.MustCompile(`\b\d{5,}\b`)
)

func promptGuardLogAllEvaluations() bool {
	switch promptGuardLogAllEvaluationsState.Load() {
	case promptGuardLogAllEnabled:
		return true
	case promptGuardLogAllDisabled:
		return false
	}
	enabled := parsePromptGuardLogAllEvaluations(os.Getenv(promptGuardLogAllEvaluationsEnv))
	resolved := promptGuardLogAllDisabled
	if enabled {
		resolved = promptGuardLogAllEnabled
	}
	promptGuardLogAllEvaluationsState.CompareAndSwap(promptGuardLogAllUnresolved, resolved)
	return enabled
}

func parsePromptGuardLogAllEvaluations(raw string) bool {
	enabled, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && enabled
}

// promptGuardEvaluationLogSkippable reports whether a local-filter evaluation
// has nothing worth persisting: it was allowed, not model-reviewed, raised no
// review error, and its decision neither scored, suggested warn/block, nor
// reached the audit threshold. The adapter-unclassified audit has no score by
// construction but is an explicit audit state, so it is never skipped here.
// A current-user evaluation whose matches feed the risk profile's
// security-context score is kept too: its row is what produces the
// local_security_context_observed risk event.
func promptGuardEvaluationLogSkippable(source string, verdict promptfilter.Verdict, decision *promptfilter.Decision) bool {
	if source != "local_filter" || verdict.Action != promptfilter.ActionAllow || verdict.ReviewError != "" || verdict.Reviewed {
		return false
	}
	if decision == nil {
		return true
	}
	if promptFilterDecisionRequiresAudit(decision) {
		return false
	}
	if promptGuardCurrentUserSecurityContext(verdict, decision) {
		return false
	}
	return decision.Score == 0 &&
		decision.WouldAction != promptfilter.ActionWarn &&
		decision.WouldAction != promptfilter.ActionBlock &&
		decision.AuditScore < verdict.Threshold
}

// promptGuardCurrentUserSecurityContext mirrors the risk profile's
// local_security_context_observed condition for an allowed log: the primary
// origin is the current user and a matched rule has a security-context
// category with positive weight (database.promptRiskSecurityContextScore).
func promptGuardCurrentUserSecurityContext(verdict promptfilter.Verdict, decision *promptfilter.Decision) bool {
	if decision == nil || decision.PrimaryOrigin != promptfilter.OriginCurrentUser {
		return false
	}
	for _, match := range verdict.Matched {
		if match.Weight > 0 && database.PromptRiskSecurityContextCategory(match.Category) {
			return true
		}
	}
	return false
}

// promptGuardAuxiliaryShadowHit reports whether an allowed evaluation is an
// auxiliary-layer shadow hit at or above the audit threshold. Such rows repeat
// on every turn of a session that keeps resending the same system prompt or
// tool context, so they are deduplicated per session, origin and rule set.
func promptGuardAuxiliaryShadowHit(source string, verdict promptfilter.Verdict, decision *promptfilter.Decision) bool {
	if source != "local_filter" || decision == nil || verdict.Action != promptfilter.ActionAllow || verdict.ReviewError != "" || verdict.Reviewed {
		return false
	}
	switch decision.PrimaryOrigin {
	case "", promptfilter.OriginCurrentUser, promptfilter.OriginApplicationCandidate:
		return false
	}
	if promptGuardDecisionHasCurrentUserAction(decision) {
		return false
	}
	return verdict.Threshold > 0 && decision.AuditScore >= verdict.Threshold
}

// promptGuardDecisionHasCurrentUserAction reports whether a current-user
// signal suggested warn or block. An auxiliary signal can outscore it and
// become the primary origin, but the current-user signal is still per-request
// user evidence that must not be deduplicated away with repeated context.
func promptGuardDecisionHasCurrentUserAction(decision *promptfilter.Decision) bool {
	for _, signal := range decision.Signals {
		if signal.Origin == promptfilter.OriginCurrentUser && signal.SuggestedAction != "" && signal.SuggestedAction != promptfilter.ActionAllow {
			return true
		}
	}
	return false
}

type promptGuardShadowLogDedupKey [sha256.Size]byte

// promptGuardShadowLogDedupKeyFor derives the (session_hash, primary_origin,
// matched_rules_digest) key. Requests without a session identity are never
// deduplicated: an empty session hash would merge unrelated callers.
func promptGuardShadowLogDedupKeyFor(sessionHash string, origin promptfilter.SegmentOrigin, matches []promptfilter.Match) (promptGuardShadowLogDedupKey, bool) {
	sessionHash = strings.TrimSpace(sessionHash)
	if sessionHash == "" || origin == "" || len(matches) == 0 {
		return promptGuardShadowLogDedupKey{}, false
	}
	rules := make([]string, 0, len(matches))
	for _, match := range matches {
		rules = append(rules, strings.TrimSpace(match.Name)+"\x00"+strings.TrimSpace(match.Category))
	}
	sort.Strings(rules)
	digest := sha256.New()
	digest.Write([]byte("prompt-guard-shadow-log-dedup-v1\x00"))
	digest.Write([]byte(sessionHash))
	digest.Write([]byte{0})
	digest.Write([]byte(origin))
	digest.Write([]byte{0})
	previous := ""
	for index, rule := range rules {
		if index > 0 && rule == previous {
			continue
		}
		previous = rule
		digest.Write([]byte(rule))
		digest.Write([]byte{1})
	}
	var key promptGuardShadowLogDedupKey
	copy(key[:], digest.Sum(nil))
	return key, true
}

type promptGuardShadowLogDedupEntry struct {
	key       promptGuardShadowLogDedupKey
	expiresAt time.Time
}

// promptGuardShadowLogDeduper is a process-local TTL set bounded by maxKeys.
// The TTL is constant, so insertion order equals expiry order and a ring
// buffer both expires and evicts the oldest key in O(1).
type promptGuardShadowLogDeduper struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxKeys int
	expires map[promptGuardShadowLogDedupKey]time.Time
	ring    []promptGuardShadowLogDedupEntry
	head    int
	size    int
}

func newPromptGuardShadowLogDeduper(ttl time.Duration, maxKeys int) *promptGuardShadowLogDeduper {
	if maxKeys < 1 {
		maxKeys = 1
	}
	return &promptGuardShadowLogDeduper{ttl: ttl, maxKeys: maxKeys}
}

// admit records key and returns true when it was not seen within the TTL.
// The returned expiry identifies this admission for release.
func (d *promptGuardShadowLogDeduper) admit(key promptGuardShadowLogDedupKey, now time.Time) (time.Time, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ring == nil {
		d.ring = make([]promptGuardShadowLogDedupEntry, d.maxKeys)
		d.expires = make(map[promptGuardShadowLogDedupKey]time.Time)
	}
	for d.size > 0 && !now.Before(d.ring[d.head].expiresAt) {
		d.removeOldestLocked()
	}
	if _, exists := d.expires[key]; exists {
		return time.Time{}, false
	}
	if d.size == len(d.ring) {
		d.removeOldestLocked()
	}
	expiresAt := now.Add(d.ttl)
	d.ring[(d.head+d.size)%len(d.ring)] = promptGuardShadowLogDedupEntry{key: key, expiresAt: expiresAt}
	d.size++
	d.expires[key] = expiresAt
	return expiresAt, true
}

// release forgets an admission whose log could not be enqueued, so the next
// duplicate is persisted instead of being suppressed without any stored row.
// The ring slot stays until it ages out; removeOldestLocked ignores it.
func (d *promptGuardShadowLogDeduper) release(key promptGuardShadowLogDedupKey, expiresAt time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if current, exists := d.expires[key]; exists && current.Equal(expiresAt) {
		delete(d.expires, key)
	}
}

func (d *promptGuardShadowLogDeduper) removeOldestLocked() {
	oldest := d.ring[d.head]
	if current, exists := d.expires[oldest.key]; exists && current.Equal(oldest.expiresAt) {
		delete(d.expires, oldest.key)
	}
	d.ring[d.head] = promptGuardShadowLogDedupEntry{}
	d.head = (d.head + 1) % len(d.ring)
	d.size--
}

func (d *promptGuardShadowLogDeduper) keyCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.expires)
}

// promptGuardShadowLogClaim is a held deduplication admission for one log.
type promptGuardShadowLogClaim struct {
	deduper   *promptGuardShadowLogDeduper
	key       promptGuardShadowLogDedupKey
	expiresAt time.Time
}

func (claim promptGuardShadowLogClaim) release() {
	if claim.deduper != nil {
		claim.deduper.release(claim.key, claim.expiresAt)
	}
}

// claimPromptGuardShadowLog applies the auxiliary shadow deduplication. It
// returns false when the log duplicates one admitted within the TTL; otherwise
// the claim must be released if the log is not enqueued.
func claimPromptGuardShadowLog(sessionHash string, verdict promptfilter.Verdict, decision *promptfilter.Decision, now time.Time) (promptGuardShadowLogClaim, bool) {
	key, ok := promptGuardShadowLogDedupKeyFor(sessionHash, decision.PrimaryOrigin, verdict.Matched)
	if !ok {
		return promptGuardShadowLogClaim{}, true
	}
	deduper := defaultPromptGuardShadowLogDeduper
	expiresAt, admitted := deduper.admit(key, now)
	if !admitted {
		return promptGuardShadowLogClaim{}, false
	}
	return promptGuardShadowLogClaim{deduper: deduper, key: key, expiresAt: expiresAt}, true
}

func normalizeSidecarDedupPrompt(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	text = sidecarDedupUUIDPattern.ReplaceAllString(text, "<UUID>")
	text = sidecarDedupTimestampPattern.ReplaceAllString(text, "<TS>")
	text = sidecarDedupHexPattern.ReplaceAllString(text, "<HEX>")
	text = sidecarDedupLongNumPattern.ReplaceAllString(text, "<NUM>")
	return text
}

func promptGuardSidecarShadowHit(source string, verdict promptfilter.Verdict, _ *promptfilter.Decision) bool {
	return source == "local_filter" &&
		verdict.Action == promptfilter.ActionAllow &&
		verdict.Reviewed &&
		verdict.ReviewFlagged &&
		verdict.ReviewModel == "semantic-sidecar" &&
		verdict.ReviewError == ""
}

func promptGuardSidecarErrorHit(source string, verdict promptfilter.Verdict) bool {
	return source == "local_filter" &&
		verdict.Action == promptfilter.ActionAllow &&
		strings.HasPrefix(verdict.ReviewError, "sidecar:")
}

func claimPromptSidecarShadowLog(auditContext promptFilterAuditContext, verdict promptfilter.Verdict, now time.Time) (promptGuardShadowLogClaim, bool) {
	digest := sha256.New()
	digest.Write([]byte("prompt-sidecar-shadow-dedup-v2\x00"))
	digest.Write([]byte(strconv.FormatInt(auditContext.APIKeyID, 10)))
	digest.Write([]byte{0})
	digest.Write([]byte(strings.TrimSpace(auditContext.NewAPIUserID)))
	digest.Write([]byte{0})
	digest.Write([]byte(strings.TrimSpace(auditContext.SessionHash)))
	digest.Write([]byte{0})
	digest.Write([]byte(strings.TrimSpace(verdict.ReviewReason)))
	digest.Write([]byte{0})
	digest.Write([]byte(normalizeSidecarDedupPrompt(boundedPromptText(verdict.FullText, 4096))))
	var key promptGuardShadowLogDedupKey
	copy(key[:], digest.Sum(nil))
	deduper := defaultPromptSidecarShadowLogDeduper
	expiresAt, admitted := deduper.admit(key, now)
	if !admitted {
		return promptGuardShadowLogClaim{}, false
	}
	return promptGuardShadowLogClaim{deduper: deduper, key: key, expiresAt: expiresAt}, true
}

func claimPromptSidecarErrorLog(auditContext promptFilterAuditContext, verdict promptfilter.Verdict, now time.Time) (promptGuardShadowLogClaim, bool) {
	digest := sha256.New()
	digest.Write([]byte("prompt-sidecar-error-dedup-v1\x00"))
	digest.Write([]byte(strconv.FormatInt(auditContext.APIKeyID, 10)))
	digest.Write([]byte{0})
	digest.Write([]byte(strings.TrimSpace(verdict.ReviewError)))
	var key promptGuardShadowLogDedupKey
	copy(key[:], digest.Sum(nil))
	deduper := defaultPromptSidecarErrorLogDeduper
	expiresAt, admitted := deduper.admit(key, now)
	if !admitted {
		return promptGuardShadowLogClaim{}, false
	}
	return promptGuardShadowLogClaim{deduper: deduper, key: key, expiresAt: expiresAt}, true
}
