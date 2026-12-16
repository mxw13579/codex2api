package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// ---- test doubles ----

// promptLockCountingStore counts every persistence call the lock runtime makes.
type promptLockCountingStore struct {
	inner      promptConversationLockStore
	lockCalls  atomic.Int64
	listCalls  atomic.Int64
	lockErr    error
	listGate   chan struct{}
	lockedKeys sync.Map
}

func (s *promptLockCountingStore) LockPromptConversation(ctx context.Context, input database.PromptConversationLockInput) (*database.PromptConversationLock, bool, error) {
	s.lockCalls.Add(1)
	if s.lockErr != nil {
		return nil, false, s.lockErr
	}
	s.lockedKeys.Store(input.LockKey, true)
	return s.inner.LockPromptConversation(ctx, input)
}

func (s *promptLockCountingStore) ListActivePromptConversationLocks(ctx context.Context, since time.Time, limit int) ([]*database.PromptConversationLock, error) {
	s.listCalls.Add(1)
	if s.listGate != nil {
		select {
		case <-s.listGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.inner.ListActivePromptConversationLocks(ctx, since, limit)
}

func (s *promptLockCountingStore) RunBackgroundTask(task func(context.Context)) bool {
	return s.inner.RunBackgroundTask(task)
}

func (s *promptLockCountingStore) total() int64 { return s.lockCalls.Load() + s.listCalls.Load() }

// promptLockSharedCache wraps an in-process memory cache as a shared
// (Redis-like) backend. Two handlers given wrappers around the same memory
// cache behave like the blue and green slots sharing one Redis. Outages and
// counters apply only to the conversation-lock namespace so NewAPI signature
// replay protection keeps working.
type promptLockSharedCache struct {
	cache.TokenCache
	shared bool
	fail   atomic.Bool
	hang   atomic.Bool
	calls  atomic.Int64
}

func newPromptLockSharedCache(base cache.TokenCache) *promptLockSharedCache {
	return &promptLockSharedCache{TokenCache: base, shared: true}
}

func (c *promptLockSharedCache) SharedAcrossInstances() bool { return c.shared }

func (c *promptLockSharedCache) outage(ctx context.Context, namespace string) error {
	if namespace != database.PromptConversationLockCacheNamespace {
		return nil
	}
	c.calls.Add(1)
	if c.hang.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	if c.fail.Load() {
		return errors.New("synthetic shared cache outage")
	}
	return nil
}

func (c *promptLockSharedCache) GetRuntime(ctx context.Context, namespace, key string) (json.RawMessage, bool, error) {
	if err := c.outage(ctx, namespace); err != nil {
		return nil, false, err
	}
	return c.TokenCache.GetRuntime(ctx, namespace, key)
}

func (c *promptLockSharedCache) SetRuntime(ctx context.Context, namespace, key string, value json.RawMessage, ttl time.Duration) error {
	if err := c.outage(ctx, namespace); err != nil {
		return err
	}
	return c.TokenCache.SetRuntime(ctx, namespace, key, value, ttl)
}

func (c *promptLockSharedCache) DeleteRuntime(ctx context.Context, namespace, key string) error {
	if err := c.outage(ctx, namespace); err != nil {
		return err
	}
	return c.TokenCache.DeleteRuntime(ctx, namespace, key)
}

func (c *promptLockSharedCache) GetRuntimeBatch(ctx context.Context, namespace string, keys []string) (map[string]json.RawMessage, error) {
	if err := c.outage(ctx, namespace); err != nil {
		return nil, err
	}
	return c.TokenCache.(cache.RuntimeBatchReader).GetRuntimeBatch(ctx, namespace, keys)
}

// ---- helpers ----

func waitPromptConversationLockPersisted(t testing.TB, handler *Handler) {
	t.Helper()
	runtime := handler.promptLockRuntime.Load()
	if runtime == nil {
		return
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.persistPending.Load() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("conversation lock persistence still pending: %d", runtime.persistPending.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

func waitPromptConversationLockRestored(t testing.TB, runtime *promptConversationLockRuntime) {
	t.Helper()
	select {
	case <-runtime.restoreDone:
	case <-time.After(5 * time.Second):
		t.Fatal("conversation lock restore did not finish")
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.refreshing.Load() {
		if time.Now().After(deadline) {
			t.Fatal("conversation lock refresh did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func newPromptLockHandlerForDB(t *testing.T, db *database.DB, tc cache.TokenCache, mutate func(*promptfilter.Config)) *Handler {
	t.Helper()
	cfg := promptGuardTestConfig()
	cfg.Advanced.Enforcement.ConversationLockEnabled = true
	cfg.Advanced.Enforcement.CYBStrikeEnabled = true
	if mutate != nil {
		mutate(&cfg)
	}
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(cfg)
	store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
		APIKeyID: 101, PlatformCode: "gateway-a", Secret: "gateway-a-secret", Enabled: true,
		PolicyMode: database.PromptFilterPolicyModeEnforce, PolicyProfile: database.PromptFilterPolicyProfileBalanced,
	}})
	handler := NewHandler(store, db, nil, nil)
	handler.SetRuntimeCache(tc)
	return handler
}

func newPromptLockTestDB(t *testing.T, path string) *database.DB {
	t.Helper()
	db, err := database.New("sqlite", path)
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func setPromptLockConfig(handler *Handler, mutate func(*promptfilter.Config)) {
	cfg := handler.store.GetPromptFilterConfig()
	mutate(&cfg)
	handler.store.SetPromptFilterConfig(cfg)
}

const (
	promptLockSessionA = "0123456789abcdef0123456789abcdef"
	promptLockSessionB = "fedcba9876543210fedcba9876543210"
)

var promptLockIdentity = newAPIIdentity{UserID: "42", ClientIP: "203.0.113.8"}

func promptLockSigned(t *testing.T, requestID, session string, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	c, recorder := signedBoundPromptConversationContextWithRecorder(t, requestID, promptLockIdentity, body, session)
	setIngressRequestBodyIfAbsent(c, body)
	return c, recorder
}

// promptLockSignedCYB records one synthetic upstream cyber_policy on a fresh
// signed request and returns the resulting NewAPI decision metadata.
func promptLockSignedCYB(t *testing.T, handler *Handler, requestID, session string, body []byte) newAPIPolicyDecisionMetadata {
	t.Helper()
	c, _ := promptLockSigned(t, requestID, session, body)
	handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	metadata, delegated := newAPIUpstreamCyberPolicyDecision(c)
	if !delegated {
		t.Fatalf("%s: signed CYB was not delegated", requestID)
	}
	return metadata
}

// promptLockInspect runs the real HTTP prompt inspection and returns the
// client-visible error code ("" when the request would be forwarded).
func promptLockInspect(t *testing.T, handler *Handler, c *gin.Context, recorder *httptest.ResponseRecorder, body []byte) string {
	t.Helper()
	if !handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
		return ""
	}
	return gjson.GetBytes(recorder.Body.Bytes(), "error.code").String()
}

func promptLockUnsigned(path, session, remoteAddr string, apiKeyID int64, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	return promptLockGoldenUnsignedContext(path, session, remoteAddr, apiKeyID, body)
}

// ---- 锁关闭：0 次 DB / Redis 调用 ----

func TestConversationLockDisabledMakesZeroStorageCalls(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "disabled.db"))
	shared := newPromptLockSharedCache(cache.NewMemory(1))
	handler := newPromptLockHandlerForDB(t, db, shared, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockEnabled = false
	})
	body := promptRequestBody(t, "synthetic disabled-lock prompt")
	exercise := func() {
		cfg := handler.store.GetPromptFilterConfig()
		signed, _ := promptLockSigned(t, "disabled-signed", promptLockSessionA, body)
		unsigned, _ := promptLockUnsigned("/v1/responses", "disabled-session", "198.51.100.9:1234", 999, body)
		replay, _ := promptLockUnsigned("/v1/responses", "", "198.51.100.9:1234", 999, body)
		for _, c := range []*gin.Context{signed, unsigned, replay} {
			if _, locked := handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5"); locked {
				t.Fatal("disabled conversation lock reported a lock")
			}
			if handler.rejectLockedPromptConversation(c, cfg, body, body, "/v1/responses", "gpt-5.5") {
				t.Fatal("disabled conversation lock rejected a request")
			}
			metadata := newAPIPolicyDecisionMetadata{ReasonCode: newAPIUpstreamCyberPolicyReasonCode, DecisionID: "dec-disabled"}
			if handler.lockPromptConversationAfterUpstreamCYB(c, "/v1/responses", "gpt-5.5", "incident-disabled", metadata) {
				t.Fatal("disabled conversation lock locked after upstream CYB")
			}
			if handler.lockPromptConversationAfterUnsignedUpstreamCYB(c, "/v1/responses", "gpt-5.5", "incident-disabled") {
				t.Fatal("disabled conversation lock locked after unsigned upstream CYB")
			}
			verdict := promptfilter.Verdict{Enabled: true, Action: promptfilter.ActionBlock, Matched: []promptfilter.Match{{Name: "terminal-rule", Weight: 100}}}
			if handler.lockPromptConversationOnLocalBlock(c, cfg, body, "/v1/responses", "gpt-5.5", promptfilter.Decision{Enabled: true, ReasonCode: "prompt_policy_match"}, verdict) {
				t.Fatal("disabled conversation lock locked after local block")
			}
		}
	}

	exercise()
	if handler.promptLockRuntime.Load() != nil {
		t.Fatal("disabled conversation lock created the lock runtime")
	}
	if calls := shared.calls.Load(); calls != 0 {
		t.Fatalf("disabled conversation lock made %d shared-cache calls", calls)
	}

	// Even with a runtime left over from an earlier enabled period, turning
	// the feature off must stop every storage access.
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockEnabled = true })
	runtime := handler.promptConversationLocks()
	store := &promptLockCountingStore{inner: db}
	runtime.store = store
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockEnabled = false })
	exercise()
	if store.total() != 0 || shared.calls.Load() != 0 {
		t.Fatalf("disabled conversation lock touched storage: table=%d shared=%d", store.total(), shared.calls.Load())
	}
}

// ---- 开启：判锁热路径 0 次表查询 ----

func TestConversationLockHotPathMakesNoTableQueries(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	runtime := handler.promptConversationLocks()
	store := &promptLockCountingStore{inner: db}
	runtime.store = store

	body := promptRequestBody(t, "synthetic hot path prompt")
	promptLockSignedCYB(t, handler, "hot-path-cyb", promptLockSessionA, body)
	anchor := promptRequestBody(t, "synthetic unsigned hot path anchor")
	unsigned, _ := promptLockUnsigned("/v1/responses", "hot-path-codex-session", "198.51.100.9:1234", 999, anchor)
	if handler.inspectPromptFilterOpenAI(unsigned, anchor, "/v1/responses", "gpt-5.5") {
		t.Fatal("unsigned session was blocked before the upstream rejection")
	}
	handler.logUpstreamCyberPolicy(unsigned, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	waitPromptConversationLockPersisted(t, handler)
	waitPromptConversationLockRestored(t, runtime)
	runtime.nextRefresh.Store(math.MaxInt64) // keep the periodic background refresh out of the window

	before := store.total()
	for index := 0; index < 50; index++ {
		lockedSigned, lockedRecorder := promptLockSigned(t, fmt.Sprintf("hot-path-locked-%d", index), promptLockSessionA, body)
		if code := promptLockInspect(t, handler, lockedSigned, lockedRecorder, body); code != promptConversationLockedReasonCode {
			t.Fatalf("locked signed session code = %q", code)
		}
		cooled, cooledRecorder := promptLockSigned(t, fmt.Sprintf("hot-path-cooldown-%d", index), promptLockSessionB, body)
		if code := promptLockInspect(t, handler, cooled, cooledRecorder, body); code != promptUserCyberCooldownReasonCode {
			t.Fatalf("user cooldown code = %q", code)
		}
		codex, codexRecorder := promptLockUnsigned("/v1/responses", "hot-path-codex-session", "198.51.100.9:1234", 999, body)
		if code := promptLockInspect(t, handler, codex, codexRecorder, body); code != promptConversationLockedReasonCode {
			t.Fatalf("locked codex session code = %q", code)
		}
		free, freeRecorder := promptLockUnsigned("/v1/responses", "hot-path-free-session", "198.51.100.9:1234", 999, body)
		if code := promptLockInspect(t, handler, free, freeRecorder, body); code != "" {
			t.Fatalf("unlocked codex session code = %q", code)
		}
		noSession, noSessionRecorder := promptLockUnsigned("/v1/responses", "", "198.51.100.9:1234", 999, body)
		if code := promptLockInspect(t, handler, noSession, noSessionRecorder, body); code != "" {
			t.Fatalf("unlocked fingerprint request code = %q", code)
		}
	}
	if after := store.total(); after != before {
		t.Fatalf("lock checks issued %d table calls", after-before)
	}
}

// 首次判锁只在后台调度恢复；共享缓存可用时请求不等待恢复完成。
func TestConversationLockRestoreNeverBlocksSharedCacheChecks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "restore-gate.db"))
	shared := newPromptLockSharedCache(cache.NewMemory(1))
	handler := newPromptLockHandlerForDB(t, db, shared, nil)
	runtime := handler.promptConversationLocks()
	gate := make(chan struct{})
	runtime.store = &promptLockCountingStore{inner: db, listGate: gate}
	body := promptRequestBody(t, "synthetic restore gate prompt")
	c, _ := promptLockSigned(t, "restore-gate", promptLockSessionA, body)
	started := time.Now()
	if _, locked := handler.activePromptConversationLock(c, handler.promptFilterConfigForRequest(c), body, "/v1/responses", "gpt-5.5"); locked {
		t.Fatal("empty runtime reported a lock")
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("shared-cache check waited %s for the table restore", elapsed)
	}
	close(gate)
	waitPromptConversationLockRestored(t, runtime)
}

// ---- p50 / p99 ----

func promptLockPercentiles(samples []time.Duration) (time.Duration, time.Duration) {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	return samples[len(samples)/2], samples[len(samples)*99/100]
}

// The pre-forwarding checks (conversation lock and fingerprint cooldown) stay
// within 0.2 ms at p99 on a request body of several hundred KB, with another
// session locked and a legacy fingerprint_replay row keeping the fingerprint
// gate open. Unsigned requests never assemble an inspection envelope there.
func TestConversationLockHotPathLatency(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, mode := range []string{"memory", "shared"} {
		t.Run(mode, func(t *testing.T) {
			db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "latency.db"))
			var tc cache.TokenCache = cache.NewMemory(1)
			if mode == "shared" {
				tc = newPromptLockSharedCache(tc)
			}
			handler := newPromptLockHandlerForDB(t, db, tc, nil)
			body := promptRequestBody(t, strings.Repeat("synthetic latency prompt with ordinary module notes. ", 8000))
			if len(body) < 300<<10 {
				t.Fatalf("latency body is %d bytes, want several hundred KB", len(body))
			}
			promptLockSignedCYB(t, handler, "latency-cyb", promptLockSessionA, body)
			runtime := handler.promptConversationLocks()
			policy := handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy()
			// Another unsigned session is locked, and a legacy content-keyed
			// replay row keeps the fingerprint gate open.
			lockedIdentity := promptSessionLockIdentityFor(t, 999, "latency-locked-session")
			runtime.activate(t.Context(), handler.cache, database.PromptConversationLockInput{
				LockKey: lockedIdentity.LockKey, IdentityKind: lockedIdentity.Kind, Platform: lockedIdentity.Platform,
				NewAPIUserID: lockedIdentity.NewAPIUserID, SessionFingerprint: lockedIdentity.SessionFingerprint, SessionHash: lockedIdentity.SessionHash,
				DecisionID: "latency-locked", ReasonCode: newAPIUpstreamCyberPolicyReasonCode, LockedAt: time.Now().UTC(),
			}, policy)
			legacy := promptfilter.PromptEvidenceFingerprint("synthetic latency prompt with ordinary module notes.")
			runtime.activate(t.Context(), handler.cache, database.PromptConversationLockInput{
				LockKey: promptfilter.StableEvidenceFingerprint("legacy-replay", legacy), IdentityKind: database.PromptConversationLockIdentityFingerprintReplay,
				Platform: promptFingerprintReplayPlatform, NewAPIUserID: "apikey:999|ip:legacy", SessionFingerprint: legacy[:32], SessionHash: legacy,
				DecisionID: "latency-legacy", ReasonCode: promptFingerprintReplayReasonCode, LockedAt: time.Now().UTC(),
			}, policy)
			waitPromptConversationLockPersisted(t, handler)
			if !runtime.fingerprintGateOpen(t.Context(), handler.cache) {
				t.Fatal("precondition: the legacy replay row did not open the fingerprint gate")
			}
			locked, _ := promptLockSigned(t, "latency-locked", promptLockSessionA, body)
			other := signedBoundNewAPIPolicyContext(t, "latency-other", newAPIIdentity{UserID: "77", ClientIP: "203.0.113.20"}, body, 101, "gateway-a", "gateway-a-secret", promptLockSessionB)
			setIngressRequestBodyIfAbsent(other, body)
			codex, _ := promptLockUnsigned("/v1/responses", "latency-codex-session", "198.51.100.9:1234", 999, body)
			codexLocked, _ := promptLockUnsigned("/v1/responses", "latency-locked-session", "198.51.100.9:1234", 999, body)
			codexNoSession, _ := promptLockUnsigned("/v1/responses", "", "198.51.100.9:1234", 999, body)
			cases := []struct {
				name     string
				c        *gin.Context
				locked   bool
				unsigned bool
			}{
				{"signed_locked", locked, true, false},
				{"signed_unlocked", other, false, false},
				{"codex_unlocked", codex, false, true},
				{"codex_locked", codexLocked, true, true},
				{"codex_no_session", codexNoSession, false, true},
			}
			check := func(c *gin.Context, cfg promptfilter.Config) bool {
				if _, got := handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5"); got {
					return true
				}
				_, cooled := handler.activePromptFingerprintCooldown(c, cfg, body, "/v1/responses", "gpt-5.5")
				return cooled
			}
			for _, item := range cases {
				cfg := handler.promptFilterConfigForRequest(item.c)
				if got := check(item.c, cfg); got != item.locked {
					t.Fatalf("%s locked=%t", item.name, got)
				}
			}
			waitPromptConversationLockRestored(t, runtime)
			const iterations = 20000
			for _, item := range cases {
				cfg := handler.promptFilterConfigForRequest(item.c)
				samples := make([]time.Duration, iterations)
				for index := 0; index < iterations; index++ {
					started := time.Now()
					_ = check(item.c, cfg)
					samples[index] = time.Since(started)
				}
				p50, p99 := promptLockPercentiles(samples)
				t.Logf("mode=%s case=%s body=%dKB iterations=%d p50=%s p99=%s race=%t", mode, item.name, len(body)>>10, iterations, p50, p99, promptLockRaceEnabled)
				if !promptLockRaceEnabled && p99 > 200*time.Microsecond {
					t.Errorf("mode=%s case=%s p99=%s exceeds 0.2ms", mode, item.name, p99)
				}
				if item.unsigned {
					if n := promptRequestEnvelopeBuildCount(item.c); n != 0 {
						t.Errorf("mode=%s case=%s assembled %d inspection envelopes on the lock path", mode, item.name, n)
					}
				}
			}
		})
	}
}

func benchmarkPromptConversationLockCheck(b *testing.B, shared, lockedSession bool) {
	gin.SetMode(gin.TestMode)
	db, err := database.New("sqlite", filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	var tc cache.TokenCache = cache.NewMemory(1)
	if shared {
		tc = newPromptLockSharedCache(tc)
	}
	cfg := promptGuardTestConfig()
	cfg.Advanced.Enforcement.ConversationLockEnabled = true
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(cfg)
	handler := NewHandler(store, db, nil, nil)
	handler.SetRuntimeCache(tc)
	body := []byte(`{"model":"gpt-5.5","input":"synthetic benchmark prompt"}`)
	c, _ := promptLockGoldenUnsignedContext("/v1/responses", "bench-session-0001", "198.51.100.9:1234", 999, body)
	if lockedSession {
		identity, ok := promptConversationLockFallbackIdentity(c)
		if !ok {
			b.Fatal("fallback identity unavailable")
		}
		handler.promptConversationLocks().activate(context.Background(), tc, database.PromptConversationLockInput{
			LockKey: identity.LockKey, IdentityKind: identity.Kind, Platform: identity.Platform, NewAPIUserID: identity.NewAPIUserID,
			SessionFingerprint: identity.SessionFingerprint, SessionHash: identity.SessionHash,
			DecisionID: "bench-decision", ReasonCode: "prompt_policy_match", LockedAt: time.Now().UTC(),
		}, cfg.Advanced.Enforcement.ConversationLockPolicy())
	}
	cfg = handler.store.GetPromptFilterConfig()
	if _, locked := handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5"); locked != lockedSession {
		b.Fatalf("locked=%t want %t", locked, lockedSession)
	}
	select {
	case <-handler.promptConversationLocks().restoreDone:
	case <-time.After(5 * time.Second):
		b.Fatal("restore did not finish")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		_, _ = handler.activePromptConversationLock(c, cfg, body, "/v1/responses", "gpt-5.5")
	}
}

func BenchmarkPromptConversationLockCheckMemoryUnlocked(b *testing.B) {
	benchmarkPromptConversationLockCheck(b, false, false)
}
func BenchmarkPromptConversationLockCheckMemoryLocked(b *testing.B) {
	benchmarkPromptConversationLockCheck(b, false, true)
}
func BenchmarkPromptConversationLockCheckSharedUnlocked(b *testing.B) {
	benchmarkPromptConversationLockCheck(b, true, false)
}
func BenchmarkPromptConversationLockCheckSharedLocked(b *testing.B) {
	benchmarkPromptConversationLockCheck(b, true, true)
}

// ---- TriggerCount ----

func TestConversationLockTriggerCountTwoCoolsFingerprintThenLocks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	first := promptRequestBody(t, "synthetic first risky prompt")
	other := promptRequestBody(t, "please summarize the synthetic meeting notes")

	metadata := promptLockSignedCYB(t, handler, "tc2-first", promptLockSessionA, first)
	if metadata.ConversationLocked {
		t.Fatal("first CYB locked the conversation with trigger count 2")
	}
	if message := newAPIPolicyDecisionAPIError(metadata).Message; message != upstreamCyberPolicyUserMessage {
		t.Fatalf("first CYB message = %q", message)
	}

	replay, replayRecorder := promptLockSigned(t, "tc2-replay", promptLockSessionA, first)
	if code := promptLockInspect(t, handler, replay, replayRecorder, first); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed prompt code = %q body=%s", code, replayRecorder.Body.String())
	}
	if scope := gjson.GetBytes(replayRecorder.Body.Bytes(), "error.details.restriction_scope").String(); scope != database.PromptConversationRestrictionScopeFingerprintReplay {
		t.Fatalf("replayed prompt scope = %q", scope)
	}
	if retry := gjson.GetBytes(replayRecorder.Body.Bytes(), "error.details.retry_after_seconds").Int(); retry <= 0 || retry > 30*60 {
		t.Fatalf("fingerprint cooldown remaining = %d", retry)
	}
	sameSessionOther, sameSessionOtherRecorder := promptLockSigned(t, "tc2-same-session-other", promptLockSessionA, other)
	if code := promptLockInspect(t, handler, sameSessionOther, sameSessionOtherRecorder, other); code != "" {
		t.Fatalf("different prompt in the same session code = %q", code)
	}
	otherSessionReplay, otherSessionReplayRecorder := promptLockSigned(t, "tc2-other-session-replay", promptLockSessionB, first)
	if code := promptLockInspect(t, handler, otherSessionReplay, otherSessionReplayRecorder, first); code != promptFingerprintReplayReasonCode {
		t.Fatalf("same user replaying the prompt in another session code = %q", code)
	}
	otherSession, otherSessionRecorder := promptLockSigned(t, "tc2-other-session", promptLockSessionB, other)
	if code := promptLockInspect(t, handler, otherSession, otherSessionRecorder, other); code != "" {
		t.Fatalf("first CYB applied a user cooldown: code = %q", code)
	}
	otherUser := signedBoundNewAPIPolicyContext(t, "tc2-other-user", newAPIIdentity{UserID: "43", ClientIP: "203.0.113.9"}, first, 101, "gateway-a", "gateway-a-secret", promptLockSessionB)
	setIngressRequestBodyIfAbsent(otherUser, first)
	if handler.inspectPromptFilterOpenAI(otherUser, first, "/v1/responses", "gpt-5.5") {
		t.Fatal("fingerprint cooldown leaked to another user")
	}

	waitPromptConversationLockPersisted(t, handler)
	c, _ := promptLockSigned(t, "tc2-identity", promptLockSessionA, first)
	policyContext, _ := handler.verifyNewAPIPolicyContext(c, handler.promptFilterConfigForRequest(c).Advanced.NewAPI, first)
	conversationIdentity, ok := verifiedPromptConversationLockIdentity(c, policyContext)
	if !ok {
		t.Fatal("conversation identity unavailable")
	}
	if _, err := db.GetActivePromptConversationLock(t.Context(), conversationIdentity.LockKey); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("first CYB persisted a conversation lock: %v", err)
	}
	if _, _, err := db.GetActivePromptConversationRestriction(t.Context(), "", "gateway-a", "42", 24*time.Hour, 30*time.Minute); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("first CYB persisted a user cooldown: %v", err)
	}
	fingerprintRow, err := db.GetActivePromptConversationLockBySessionHash(t.Context(), promptfilter.PromptEvidenceFingerprint("synthetic first risky prompt"))
	if err != nil || fingerprintRow.IdentityKind != database.PromptConversationLockIdentityFingerprintReplay || fingerprintRow.ReasonCode != promptFingerprintReplayReasonCode {
		t.Fatalf("fingerprint cooldown row = %+v err=%v", fingerprintRow, err)
	}

	second := promptRequestBody(t, "synthetic second risky prompt")
	if metadata := promptLockSignedCYB(t, handler, "tc2-second", promptLockSessionA, second); !metadata.ConversationLocked {
		t.Fatal("second CYB within the window did not lock the conversation")
	}
	locked, lockedRecorder := promptLockSigned(t, "tc2-locked", promptLockSessionA, other)
	if code := promptLockInspect(t, handler, locked, lockedRecorder, other); code != promptConversationLockedReasonCode {
		t.Fatalf("after second CYB code = %q", code)
	}
	cooled, cooledRecorder := promptLockSigned(t, "tc2-cooled", promptLockSessionB, other)
	if code := promptLockInspect(t, handler, cooled, cooledRecorder, other); code != promptUserCyberCooldownReasonCode {
		t.Fatalf("after second CYB other session code = %q", code)
	}
}

func TestConversationLockTriggerWindowExpiryRestartsCount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2
		cfg.Advanced.Enforcement.ConversationLockWindowMinutes = 30
	})
	if promptLockSignedCYB(t, handler, "window-1", promptLockSessionA, promptRequestBody(t, "synthetic window prompt one")).ConversationLocked {
		t.Fatal("first CYB locked")
	}
	handler.promptConversationLocks().clockOffset.Add(int64(31 * time.Minute))
	if promptLockSignedCYB(t, handler, "window-2", promptLockSessionA, promptRequestBody(t, "synthetic window prompt two")).ConversationLocked {
		t.Fatal("a CYB after the window expired was counted with the stale hit")
	}
	expiredReplay, expiredReplayRecorder := promptLockSigned(t, "window-expired-replay", promptLockSessionA, promptRequestBody(t, "synthetic window prompt one"))
	if code := promptLockInspect(t, handler, expiredReplay, expiredReplayRecorder, promptRequestBody(t, "synthetic window prompt one")); code != "" {
		t.Fatalf("expired fingerprint cooldown still blocked: %q", code)
	}
	if !promptLockSignedCYB(t, handler, "window-3", promptLockSessionA, promptRequestBody(t, "synthetic window prompt three")).ConversationLocked {
		t.Fatal("second CYB inside the restarted window did not lock")
	}
}

func TestConversationLockTriggerCountIgnoresReplayedDecision(t *testing.T) {
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	policy := handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy()
	runtime := handler.promptConversationLocks()
	key := strings.Repeat("d", 64)
	if got := runtime.recordConversationHit(t.Context(), handler.cache, key, "decision-a", policy); got != 1 {
		t.Fatalf("first hit count = %d", got)
	}
	if got := runtime.recordConversationHit(t.Context(), handler.cache, key, "decision-a", policy); got != 1 {
		t.Fatalf("replayed decision counted twice: %d", got)
	}
	if got := runtime.recordConversationHit(t.Context(), handler.cache, key, "decision-b", policy); got != 2 {
		t.Fatalf("second decision count = %d", got)
	}
}

func TestConversationLockPublicBucketCountsButNeverCools(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	empty := []byte(`{"model":"gpt-5.5"}`)
	probe, _ := promptLockSigned(t, "public-probe", promptLockSessionA, empty)
	if fingerprint := handler.promptConversationCooldownFingerprint(probe, empty, "/v1/responses", "gpt-5.5"); promptFingerprintCoolable(fingerprint) {
		t.Fatalf("text-less request produced a coolable fingerprint %q", fingerprint)
	}
	if promptLockSignedCYB(t, handler, "public-1", promptLockSessionA, empty).ConversationLocked {
		t.Fatal("first public-bucket CYB locked")
	}
	waitPromptConversationLockPersisted(t, handler)
	runtime := handler.promptConversationLocks()
	runtime.mu.RLock()
	fingerprintLocks := runtime.fingerprintLocks
	runtime.mu.RUnlock()
	if fingerprintLocks != 0 {
		t.Fatalf("public bucket wrote %d fingerprint cooldowns", fingerprintLocks)
	}
	rows, err := db.ListActivePromptConversationLocks(t.Context(), time.Now().Add(-time.Hour), 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("public bucket persisted rows = %+v err=%v", rows, err)
	}
	if !promptLockSignedCYB(t, handler, "public-2", promptLockSessionA, empty).ConversationLocked {
		t.Fatal("public-bucket CYBs were not counted toward the conversation lock")
	}
}

func TestConversationLockTriggerCountTwoCodexSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2 })
	first := promptRequestBody(t, "synthetic codex risky prompt")
	other := promptRequestBody(t, "please summarize the synthetic codex notes")
	// Every fresh request context gets its own correlation ID, hence its own
	// upstream-cy:<request> decision.
	cyb := func(body []byte) {
		c, _ := promptLockUnsigned("/v1/responses", "tc2-codex-session", "198.51.100.9:1234", 999, body)
		handler.logUpstreamCyberPolicy(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	}
	cyb(first)
	// The first CYB only counts: an unsigned session has no content cooldown,
	// so replaying the rejected prompt is forwarded.
	replay, replayRecorder := promptLockUnsigned("/v1/responses", "tc2-codex-session", "198.51.100.9:1234", 999, first)
	if code := promptLockInspect(t, handler, replay, replayRecorder, first); code != "" {
		t.Fatalf("codex replay code = %q", code)
	}
	free, freeRecorder := promptLockUnsigned("/v1/responses", "tc2-codex-session", "198.51.100.9:1234", 999, other)
	if code := promptLockInspect(t, handler, free, freeRecorder, other); code != "" {
		t.Fatalf("codex different prompt code = %q", code)
	}
	cyb(promptRequestBody(t, "synthetic codex second prompt"))
	locked, lockedRecorder := promptLockUnsigned("/v1/responses", "tc2-codex-session", "198.51.100.9:1234", 999, other)
	if code := promptLockInspect(t, handler, locked, lockedRecorder, other); code != promptConversationLockedReasonCode {
		t.Fatalf("codex after second CYB code = %q", code)
	}
}

// TriggerCount 显式设为 1 与未设置一致：第一次 CYB 就锁定会话。
func TestConversationLockTriggerCountOneLocksImmediately(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTriggerCount = 1 })
	body := promptRequestBody(t, "synthetic explicit one prompt")
	if !promptLockSignedCYB(t, handler, "tc1-first", promptLockSessionA, body).ConversationLocked {
		t.Fatal("trigger count 1 did not lock on the first CYB")
	}
	repeat, recorder := promptLockSigned(t, "tc1-repeat", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("trigger count 1 repeat code = %q", code)
	}
}

// ---- TTL 分钟优先 ----

func TestConversationLockTTLMinutesTakesPrecedence(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTTLHours = 168
		cfg.Advanced.Enforcement.ConversationLockTTLMinutes = 45
	})
	if ttl := promptConversationLockTTL(handler.store.GetPromptFilterConfig()); ttl != 45*time.Minute {
		t.Fatalf("effective TTL = %s, want 45m", ttl)
	}
	body := promptRequestBody(t, "synthetic ttl prompt")
	promptLockSignedCYB(t, handler, "ttl-cyb", promptLockSessionA, body)
	repeat, recorder := promptLockSigned(t, "ttl-repeat", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("ttl repeat code = %q", code)
	}
	retry := gjson.GetBytes(recorder.Body.Bytes(), "error.details.retry_after_seconds").Int()
	if retry <= 30*60 || retry > 45*60 {
		t.Fatalf("retry_after_seconds = %d, want within the 45 minute TTL", retry)
	}
	handler.promptConversationLocks().clockOffset.Add(int64(46 * time.Minute))
	expired, expiredRecorder := promptLockSigned(t, "ttl-expired", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, expired, expiredRecorder, body); code != "" {
		t.Fatalf("lock outlived the minute TTL: %q", code)
	}

	setPromptLockConfig(handler, func(cfg *promptfilter.Config) { cfg.Advanced.Enforcement.ConversationLockTTLMinutes = 0 })
	if ttl := promptConversationLockTTL(handler.store.GetPromptFilterConfig()); ttl != 168*time.Hour {
		t.Fatalf("fallback TTL = %s, want 168h", ttl)
	}
}

// ---- Redis 不可用降级 ----

func TestConversationLockSharedCacheOutageDegradesToMemory(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "outage.db"))
	base := cache.NewMemory(1)
	shared := newPromptLockSharedCache(base)
	shared.fail.Store(true)
	handler := newPromptLockHandlerForDB(t, db, shared, nil)
	body := promptRequestBody(t, "synthetic outage prompt")
	if !promptLockSignedCYB(t, handler, "outage-cyb", promptLockSessionA, body).ConversationLocked {
		t.Fatal("shared-cache outage prevented the conversation lock")
	}
	calls := shared.calls.Load()
	for index := 0; index < 20; index++ {
		repeat, recorder := promptLockSigned(t, fmt.Sprintf("outage-repeat-%d", index), promptLockSessionA, body)
		if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
			t.Fatalf("outage repeat code = %q", code)
		}
	}
	if extra := shared.calls.Load() - calls; extra != 0 {
		t.Fatalf("open circuit still sent %d shared-cache calls", extra)
	}

	// Recovery: the lock written during the outage is republished so the
	// other slot can see it.
	shared.fail.Store(false)
	runtime := handler.promptConversationLocks()
	runtime.sharedDownUntil.Store(1)
	repeat, recorder := promptLockSigned(t, "outage-recovered", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("after recovery code = %q", code)
	}
	policyContext, _ := handler.verifyNewAPIPolicyContext(repeat, handler.promptFilterConfigForRequest(repeat).Advanced.NewAPI, body)
	identity, _ := verifiedPromptConversationLockIdentity(repeat, policyContext)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, found, _ := base.GetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, identity.LockKey); found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lock written during the outage was not republished to the shared cache")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConversationLockHungSharedCacheDoesNotBlockRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newPromptLockTestDB(t, filepath.Join(t.TempDir(), "hung.db"))
	shared := newPromptLockSharedCache(cache.NewMemory(1))
	handler := newPromptLockHandlerForDB(t, db, shared, nil)
	body := promptRequestBody(t, "synthetic hung prompt")
	promptLockSignedCYB(t, handler, "hung-cyb", promptLockSessionA, body)
	shared.hang.Store(true)
	first := time.Now()
	repeat, recorder := promptLockSigned(t, "hung-repeat", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("hung shared cache repeat code = %q", code)
	}
	if elapsed := time.Since(first); elapsed > promptConversationLockSharedTimeout+300*time.Millisecond {
		t.Fatalf("hung shared cache delayed the first check by %s", elapsed)
	}
	second := time.Now()
	again, againRecorder := promptLockSigned(t, "hung-again", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, again, againRecorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("hung shared cache second code = %q", code)
	}
	if elapsed := time.Since(second); elapsed > 50*time.Millisecond {
		t.Fatalf("open circuit still waited %s on the hung shared cache", elapsed)
	}
}

// ---- 蓝绿双槽通过共享缓存共享锁状态；新槽从表恢复 ----

func TestConversationLockBlueGreenShareStateThroughSharedCache(t *testing.T) {
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "blue-green.db")
	blueDB := newPromptLockTestDB(t, path)
	greenDB := newPromptLockTestDB(t, path)
	redis := cache.NewMemory(1)
	blueCache, greenCache := newPromptLockSharedCache(redis), newPromptLockSharedCache(redis)
	blue := newPromptLockHandlerForDB(t, blueDB, blueCache, nil)
	green := newPromptLockHandlerForDB(t, greenDB, greenCache, nil)
	body := promptRequestBody(t, "synthetic blue green prompt")
	other := promptRequestBody(t, "please summarize the synthetic blue green notes")

	if !promptLockSignedCYB(t, blue, "bg-cyb", promptLockSessionA, body).ConversationLocked {
		t.Fatal("blue slot did not lock the conversation")
	}
	greenRepeat, greenRecorder := promptLockSigned(t, "bg-green-repeat", promptLockSessionA, other)
	if code := promptLockInspect(t, green, greenRepeat, greenRecorder, other); code != promptConversationLockedReasonCode {
		t.Fatalf("green slot did not see blue's conversation lock: %q", code)
	}
	greenOther, greenOtherRecorder := promptLockSigned(t, "bg-green-other", promptLockSessionB, other)
	if code := promptLockInspect(t, green, greenOther, greenOtherRecorder, other); code != promptUserCyberCooldownReasonCode {
		t.Fatalf("green slot did not see blue's user cooldown: %q", code)
	}

	// Green has learned the lock; a later shared-cache outage on green keeps it enforced.
	greenCache.fail.Store(true)
	outage, outageRecorder := promptLockSigned(t, "bg-green-outage", promptLockSessionA, other)
	if code := promptLockInspect(t, green, outage, outageRecorder, other); code != promptConversationLockedReasonCode {
		t.Fatalf("green slot lost the lock during a shared-cache outage: %q", code)
	}
	greenCache.fail.Store(false)
	green.promptConversationLocks().sharedDownUntil.Store(1)

	// A freshly started slot without a shared cache restores from the table.
	waitPromptConversationLockPersisted(t, blue)
	fresh := newPromptLockHandlerForDB(t, greenDB, cache.NewMemory(1), nil)
	freshRepeat, freshRecorder := promptLockSigned(t, "bg-fresh-repeat", promptLockSessionA, other)
	if code := promptLockInspect(t, fresh, freshRepeat, freshRecorder, other); code != promptConversationLockedReasonCode {
		t.Fatalf("fresh slot did not restore the lock from the table: %q", code)
	}
	freshOther, freshOtherRecorder := promptLockSigned(t, "bg-fresh-other", promptLockSessionB, other)
	if code := promptLockInspect(t, fresh, freshOther, freshOtherRecorder, other); code != promptUserCyberCooldownReasonCode {
		t.Fatalf("fresh slot did not restore the user cooldown: %q", code)
	}

	// The administrator clears the user cooldown on the blue slot's process,
	// exactly like admin.UnlockPromptConversation: table update, then delete
	// the returned lock keys from the shared cache.
	keys, err := blueDB.UnlockPromptConversationUserCooldown(t.Context(), "gateway-a", "42", "synthetic false positive")
	if err != nil {
		t.Fatalf("UnlockPromptConversationUserCooldown: %v", err)
	}
	for _, key := range keys {
		_ = redis.DeleteRuntime(t.Context(), database.PromptConversationLockCacheNamespace, key)
	}
	greenAfter, greenAfterRecorder := promptLockSigned(t, "bg-green-after", promptLockSessionA, other)
	if code := promptLockInspect(t, green, greenAfter, greenAfterRecorder, other); code != "" {
		t.Fatalf("green slot kept the conversation lock after blue's unlock: %q", code)
	}
	greenAfterOther, greenAfterOtherRecorder := promptLockSigned(t, "bg-green-after-other", promptLockSessionB, other)
	if code := promptLockInspect(t, green, greenAfterOther, greenAfterOtherRecorder, other); code != "" {
		t.Fatalf("green slot kept the user cooldown after blue's unlock: %q", code)
	}

	// The memory-only slot learns about the unlock on its next table refresh.
	freshRuntime := fresh.promptConversationLocks()
	waitPromptConversationLockRestored(t, freshRuntime)
	freshRuntime.refresh(t.Context(), fresh.cache, fresh.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy())
	freshAfter, freshAfterRecorder := promptLockSigned(t, "bg-fresh-after", promptLockSessionA, other)
	if code := promptLockInspect(t, fresh, freshAfter, freshAfterRecorder, other); code != "" {
		t.Fatalf("memory-only slot kept the lock after the table refresh: %q", code)
	}
}

// ---- 本进程管理员解锁同步清理内存索引 ----

func TestConversationLockAdminUnlockReleasesMemoryIndex(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	body := promptRequestBody(t, "synthetic admin unlock prompt")
	promptLockSignedCYB(t, handler, "admin-cyb", promptLockSessionA, body)
	repeat, recorder := promptLockSigned(t, "admin-repeat", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("before unlock code = %q", code)
	}
	waitPromptConversationLockPersisted(t, handler)
	if _, err := db.UnlockPromptConversationUserCooldown(t.Context(), "gateway-a", "42", "synthetic false positive"); err != nil {
		t.Fatal(err)
	}
	after, afterRecorder := promptLockSigned(t, "admin-after", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, after, afterRecorder, body); code != "" {
		t.Fatalf("after unlock code = %q", code)
	}
	otherSession, otherRecorder := promptLockSigned(t, "admin-after-other", promptLockSessionB, body)
	if code := promptLockInspect(t, handler, otherSession, otherRecorder, body); code != "" {
		t.Fatalf("after unlock other session code = %q", code)
	}
}

// 表拒绝重新激活已被管理员解锁的同一决策时，内存里那次激活被撤回。
func TestConversationLockReplayOfUnlockedDecisionIsWithdrawn(t *testing.T) {
	handler, db := newPromptConversationLockTestHandler(t)
	runtime := handler.promptConversationLocks()
	policy := handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy()
	input := database.PromptConversationLockInput{
		LockKey: strings.Repeat("e", 64), IdentityKind: database.PromptConversationLockIdentityCodexSession,
		Platform: promptConversationLockFallbackPlatform, NewAPIUserID: "apikey:999",
		SessionFingerprint: strings.Repeat("1", 32), SessionHash: strings.Repeat("2", 64),
		DecisionID: "local-block:replayed", ReasonCode: "prompt_policy_match", LockedAt: time.Now().UTC(),
	}
	if item := runtime.activate(t.Context(), handler.cache, input, policy); item == nil {
		t.Fatal("activation failed")
	}
	waitPromptConversationLockPersisted(t, handler)
	if _, err := db.UnlockPromptConversation(t.Context(), input.LockKey, "synthetic false positive"); err != nil {
		t.Fatal(err)
	}
	if item := runtime.lockFor(t.Context(), handler.cache, input.LockKey, policy.TTL, nil, false); item != nil {
		t.Fatal("admin unlock did not release the memory entry")
	}
	if item := runtime.activate(t.Context(), handler.cache, input, policy); item == nil {
		t.Fatal("replayed activation failed")
	}
	waitPromptConversationLockPersisted(t, handler)
	if item := runtime.lockFor(t.Context(), handler.cache, input.LockKey, policy.TTL, nil, false); item != nil {
		t.Fatal("replayed decision of an unlocked lock stayed active")
	}
}

// 表写入改为后台异步：表写失败时锁仍在本进程生效，CYB 响应如实声明已锁定，
// 后台刷新也不会丢掉这条尚未落库的锁。
func TestConversationLockPersistenceFailureKeepsLockEnforced(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, db := newPromptConversationLockTestHandler(t)
	runtime := handler.promptConversationLocks()
	store := &promptLockCountingStore{inner: db, lockErr: errors.New("synthetic table write failure")}
	runtime.store = store
	body := promptRequestBody(t, "synthetic persistence failure prompt")
	c, _ := promptLockSigned(t, "persist-failure", promptLockSessionA, body)
	metadata, delegated := handler.emitNewAPIUpstreamCyberPolicyDecision(c, "/v1/responses", "gpt-5.5", []byte(`{"error":{"code":"cyber_policy"}}`))
	if !delegated {
		t.Fatal("signed CYB decision was not emitted")
	}
	canceled, cancel := context.WithCancel(c.Request.Context())
	cancel()
	c.Request = c.Request.WithContext(canceled)
	if !handler.lockPromptConversationAfterUpstreamCYB(c, "/v1/responses", "gpt-5.5", "incident-persist-failure", metadata) {
		t.Fatal("in-memory lock was not applied when the request context was canceled")
	}
	waitPromptConversationLockPersisted(t, handler)
	if store.lockCalls.Load() != 1 {
		t.Fatalf("table write attempts = %d", store.lockCalls.Load())
	}
	runtime.refresh(t.Context(), handler.cache, handler.store.GetPromptFilterConfig().Advanced.Enforcement.ConversationLockPolicy())
	repeat, recorder := promptLockSigned(t, "persist-failure-repeat", promptLockSessionA, body)
	if code := promptLockInspect(t, handler, repeat, recorder, body); code != promptConversationLockedReasonCode {
		t.Fatalf("lock was lost after a failed table write: %q", code)
	}
}

func TestConversationLockTriggerCountAppliesToVerifiedUserWithoutSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.ConversationLockTriggerCount = 2
	})
	first := promptRequestBody(t, "synthetic sessionless risky prompt one")
	second := promptRequestBody(t, "synthetic sessionless risky prompt two")
	benign := promptRequestBody(t, "please summarize the synthetic release notes")

	// First CYB without a session fingerprint cools only the exact prompt
	// fingerprint; it must not immediately lock out the entire user.
	metadata := promptLockSignedCYB(t, handler, "tc2-nosess-1", "", first)
	if metadata.ConversationLocked {
		t.Fatal("first CYB without session locked conversation with trigger count 2")
	}

	replay, replayRecorder := promptLockSigned(t, "tc2-nosess-replay", "", first)
	if code := promptLockInspect(t, handler, replay, replayRecorder, first); code != promptFingerprintReplayReasonCode {
		t.Fatalf("replayed sessionless prompt code = %q, want %q", code, promptFingerprintReplayReasonCode)
	}
	benignCtx, benignRecorder := promptLockSigned(t, "tc2-nosess-benign", "", benign)
	if code := promptLockInspect(t, handler, benignCtx, benignRecorder, benign); code != "" {
		t.Fatalf("benign sessionless prompt was unexpectedly blocked after 1st CYB: %q", code)
	}

	// Second distinct CYB within the window reaches TriggerCount=2 and activates
	// the user-level cooldown.
	promptLockSignedCYB(t, handler, "tc2-nosess-2", "", second)
	afterSecond, afterSecondRecorder := promptLockSigned(t, "tc2-nosess-after2", "", benign)
	if code := promptLockInspect(t, handler, afterSecond, afterSecondRecorder, benign); code != promptUserCyberCooldownReasonCode {
		t.Fatalf("after 2nd CYB code = %q, want %q", code, promptUserCyberCooldownReasonCode)
	}
}

func TestSessionOnlyEnforcementLocksConversationWithoutCoolingSharedUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler, _ := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.Advanced.Enforcement.SessionOnlyEnforcement = true
		cfg.Advanced.Enforcement.CYBStrikeEnabled = true
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
	})
	risky := promptRequestBody(t, "synthetic session-only risky prompt")
	benign := promptRequestBody(t, "please summarize the synthetic architecture doc")

	// Upstream CYB on SessionA locks SessionA, suppresses user strike accrual,
	// and must NEVER cool down SessionB under the same shared NewAPIUserID.
	metadata := promptLockSignedCYB(t, handler, "so-cyb-a", promptLockSessionA, risky)
	if !metadata.ConversationLocked {
		t.Fatal("SessionA was not locked after upstream CYB in session-only mode")
	}
	if metadata.StrikeEligible {
		t.Fatal("upstream CYB remained StrikeEligible in session-only mode")
	}

	repeatA, recorderA := promptLockSigned(t, "so-repeat-a", promptLockSessionA, benign)
	if code := promptLockInspect(t, handler, repeatA, recorderA, benign); code != promptConversationLockedReasonCode {
		t.Fatalf("SessionA repeat code = %q, want %q", code, promptConversationLockedReasonCode)
	}
	otherB, recorderB := promptLockSigned(t, "so-other-b", promptLockSessionB, benign)
	if code := promptLockInspect(t, handler, otherB, recorderB, benign); code != "" {
		t.Fatalf("SessionB sharing downstream NewAPIUserID was unexpectedly blocked: %q", code)
	}

	// Local severe block in session-only mode must also suppress StrikeEligible.
	cfg := handler.store.GetPromptFilterConfig()
	localSevere := promptfilter.Decision{
		Action: promptfilter.ActionBlock, ReasonCode: "terminal_policy_match",
		PrimaryOrigin: promptfilter.OriginCurrentUser, StrikeEligible: true, Terminal: true,
	}
	if strikeEligibleForDecision(localSevere, cfg) {
		t.Fatal("local severe block remained StrikeEligible in session-only mode")
	}
}

func TestSessionOnlyEnforcementCoolsOnlyPromptFingerprintWhenSessionMissing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, triggerCount := range []int{1, 2} {
		t.Run(fmt.Sprintf("trigger_%d", triggerCount), func(t *testing.T) {
			handler, _ := newPromptConversationLockTestHandler(t)
			setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
				cfg.Advanced.Enforcement.SessionOnlyEnforcement = true
				cfg.Advanced.Enforcement.ConversationLockTriggerCount = triggerCount
			})
			first := promptRequestBody(t, "synthetic sessionless aggregator prompt one")
			second := promptRequestBody(t, "synthetic sessionless aggregator prompt two")
			benign := promptRequestBody(t, "please format this Go struct definition")

			// Multiple distinct sessionless CYBs under the same downstream
			// aggregator user cool only those exact prompt fingerprints and
			// never escalate to user_cyber_cooldown.
			for index, body := range [][]byte{first, second} {
				meta := promptLockSignedCYB(t, handler, fmt.Sprintf("so-nosess-%d-%d", triggerCount, index), "", body)
				if meta.ConversationLocked || meta.StrikeEligible {
					t.Fatalf("hit %d unexpectedly locked=%t strike=%t", index, meta.ConversationLocked, meta.StrikeEligible)
				}
			}
			for index, body := range [][]byte{first, second} {
				replay, rec := promptLockSigned(t, fmt.Sprintf("so-nosess-replay-%d-%d", triggerCount, index), "", body)
				if code := promptLockInspect(t, handler, replay, rec, body); code != promptFingerprintReplayReasonCode {
					t.Fatalf("replay %d code = %q, want %q", index, code, promptFingerprintReplayReasonCode)
				}
			}
			benignCtx, benignRec := promptLockSigned(t, fmt.Sprintf("so-nosess-benign-%d", triggerCount), "", benign)
			if code := promptLockInspect(t, handler, benignCtx, benignRec, benign); code != "" {
				t.Fatalf("benign sessionless request under shared aggregator user was blocked: %q", code)
			}
		})
	}
}
