package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPromptConversationLockLifecycleAndDecisionReplay(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := context.Background()
	input := PromptConversationLockInput{
		LockKey:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Platform: "newapi", NewAPIUserID: "42",
		SessionFingerprint: "0123456789abcdef0123456789abcdef",
		SessionHash:        "session-hash", IncidentID: "incident-1", DecisionID: "decision-1",
		RequestID: "request-1", ReasonCode: "upstream_cyber_policy",
		Endpoint: "/v1/responses", Model: "gpt-5.6-sol", LockedAt: time.Now().UTC(),
	}

	locked, changed, err := db.LockPromptConversation(ctx, input)
	if err != nil || !changed || locked.Status != PromptConversationLockStatusActive || locked.TriggerCount != 1 {
		t.Fatalf("first lock = %#v changed=%t err=%v", locked, changed, err)
	}
	replay, changed, err := db.LockPromptConversation(ctx, input)
	if err != nil || changed || replay.TriggerCount != 1 {
		t.Fatalf("decision replay = %#v changed=%t err=%v", replay, changed, err)
	}

	unlocked, err := db.UnlockPromptConversation(ctx, input.LockKey, "confirmed false positive")
	if err != nil || unlocked.Status != PromptConversationLockStatusUnlocked || unlocked.UnlockCount != 1 || unlocked.UnlockedAt == nil {
		t.Fatalf("unlock = %#v err=%v", unlocked, err)
	}
	if _, err := db.GetActivePromptConversationLock(ctx, input.LockKey); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("active lookup after unlock err=%v, want sql.ErrNoRows", err)
	}

	// Replaying the original decision after a manual unlock must stay unlocked.
	replay, changed, err = db.LockPromptConversation(ctx, input)
	if err != nil || changed || replay.Status != PromptConversationLockStatusUnlocked {
		t.Fatalf("post-unlock replay = %#v changed=%t err=%v", replay, changed, err)
	}
	input.DecisionID = "decision-2"
	input.IncidentID = "incident-2"
	relocked, changed, err := db.LockPromptConversation(ctx, input)
	if err != nil || !changed || relocked.Status != PromptConversationLockStatusActive || relocked.TriggerCount != 2 {
		t.Fatalf("new CYB relock = %#v changed=%t err=%v", relocked, changed, err)
	}
}

func TestPromptConversationLockExpiresAfterTTL(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := context.Background()
	input := PromptConversationLockInput{
		LockKey:  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		Platform: "newapi", NewAPIUserID: "42",
		SessionFingerprint: "abcdef0123456789abcdef0123456789", SessionHash: "expired-session",
		IncidentID: "incident-expired", DecisionID: "decision-expired", ReasonCode: "upstream_cyber_policy",
		LockedAt: time.Now().UTC().Add(-2 * time.Hour),
	}
	if _, _, err := db.LockPromptConversation(ctx, input); err != nil {
		t.Fatalf("LockPromptConversation: %v", err)
	}
	if _, err := db.GetActivePromptConversationLockWithTTL(ctx, input.LockKey, time.Hour); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired lock lookup err=%v, want sql.ErrNoRows", err)
	}
	stored, err := db.GetPromptConversationLock(ctx, input.LockKey)
	if err != nil || stored.Status != PromptConversationLockStatusUnlocked || stored.UnlockReason != "automatic expiry after conversation-lock TTL" {
		t.Fatalf("expired stored lock = %#v err=%v", stored, err)
	}
}

func TestPromptConversationRestrictionUsesBoundedUserCooldownAcrossSessions(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := context.Background()
	input := PromptConversationLockInput{
		LockKey:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Platform: "newapi", NewAPIUserID: "42",
		SessionFingerprint: "0123456789abcdef0123456789abcdef", SessionHash: "session-a",
		IncidentID: "incident-cooldown", DecisionID: "decision-cooldown", ReasonCode: "upstream_cyber_policy",
		LockedAt: time.Now().UTC(),
	}
	if _, _, err := db.LockPromptConversation(ctx, input); err != nil {
		t.Fatalf("LockPromptConversation: %v", err)
	}

	otherLockKey := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	item, exact, err := db.GetActivePromptConversationRestriction(ctx, otherLockKey, "newapi", "42", 24*time.Hour, 30*time.Minute)
	if err != nil || exact || item.DecisionID != input.DecisionID {
		t.Fatalf("user cooldown restriction = %#v exact=%t err=%v", item, exact, err)
	}

	if _, _, err := db.GetActivePromptConversationRestriction(ctx, otherLockKey, "newapi", "43", 24*time.Hour, 30*time.Minute); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("different user inherited cooldown: %v", err)
	}
	if _, _, err := db.GetActivePromptConversationRestriction(ctx, otherLockKey, "other-platform", "42", 24*time.Hour, 30*time.Minute); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("different platform inherited cooldown: %v", err)
	}

	if _, _, err := db.GetActivePromptConversationRestriction(ctx, otherLockKey, "newapi", "42", 24*time.Hour, -time.Second); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("disabled cooldown returned restriction: %v", err)
	}
}

func TestPromptConversationRestrictionSupportsSessionlessUserCooldown(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := context.Background()
	input := PromptConversationLockInput{
		LockKey:  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		Platform: "newapi", NewAPIUserID: "42",
		IncidentID: "incident-sessionless", DecisionID: "decision-sessionless", ReasonCode: "upstream_cyber_policy",
		LockedAt: time.Now().UTC(),
	}
	stored, changed, err := db.LockPromptConversation(ctx, input)
	if err != nil || !changed || stored.SessionFingerprint != "" || stored.SessionHash != "" {
		t.Fatalf("sessionless cooldown lock = %#v changed=%t err=%v", stored, changed, err)
	}

	item, exact, err := db.GetActivePromptConversationRestriction(ctx, "", "newapi", "42", 24*time.Hour, 30*time.Minute)
	if err != nil || exact || item.DecisionID != input.DecisionID {
		t.Fatalf("sessionless user cooldown restriction = %#v exact=%t err=%v", item, exact, err)
	}
	otherSessionKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	item, exact, err = db.GetActivePromptConversationRestriction(ctx, otherSessionKey, "newapi", "42", 24*time.Hour, 30*time.Minute)
	if err != nil || exact || item.DecisionID != input.DecisionID {
		t.Fatalf("sessionless cooldown did not cover later session = %#v exact=%t err=%v", item, exact, err)
	}
}

func TestPromptConversationLockCreatesUserCooldownIndex(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	var name string
	err := db.conn.QueryRowContext(t.Context(), `SELECT name FROM sqlite_master WHERE type='index' AND name=$1`, "idx_prompt_conversation_locks_user_cooldown").Scan(&name)
	if err != nil || name != "idx_prompt_conversation_locks_user_cooldown" {
		t.Fatalf("user cooldown index = %q err=%v", name, err)
	}
}

func TestUnlockPromptConversationUserCooldownClearsEveryActiveLockForVerifiedUser(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := t.Context()
	locks := []PromptConversationLockInput{
		{
			LockKey:  "1111111111111111111111111111111111111111111111111111111111111111",
			Platform: "newapi", NewAPIUserID: "42", SessionFingerprint: "11111111111111111111111111111111",
			SessionHash: "session-a", DecisionID: "decision-a", ReasonCode: "upstream_cyber_policy",
		},
		{
			LockKey:  "2222222222222222222222222222222222222222222222222222222222222222",
			Platform: "newapi", NewAPIUserID: "42", SessionFingerprint: "22222222222222222222222222222222",
			SessionHash: "session-b", DecisionID: "decision-b", ReasonCode: "upstream_cyber_policy",
		},
		{
			LockKey:  "3333333333333333333333333333333333333333333333333333333333333333",
			Platform: "newapi", NewAPIUserID: "43", SessionFingerprint: "33333333333333333333333333333333",
			SessionHash: "session-c", DecisionID: "decision-c", ReasonCode: "upstream_cyber_policy",
		},
	}
	for _, input := range locks {
		if _, _, err := db.LockPromptConversation(ctx, input); err != nil {
			t.Fatalf("LockPromptConversation(%s): %v", input.DecisionID, err)
		}
	}

	keys, err := db.UnlockPromptConversationUserCooldown(ctx, "newapi", "42", "confirmed false positive")
	if err != nil || len(keys) != 2 {
		t.Fatalf("user cooldown unlock keys=%v err=%v", keys, err)
	}
	for _, input := range locks[:2] {
		if _, err := db.GetActivePromptConversationLock(ctx, input.LockKey); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("same-user lock %s remained active: %v", input.LockKey, err)
		}
		stored, err := db.GetPromptConversationLock(ctx, input.LockKey)
		if err != nil || stored.UnlockReason != "confirmed false positive" || stored.UnlockCount != 1 {
			t.Fatalf("unlocked row=%#v err=%v", stored, err)
		}
	}
	if _, err := db.GetActivePromptConversationLock(ctx, locks[2].LockKey); err != nil {
		t.Fatalf("different user lock was cleared: %v", err)
	}
}

// 建表 DDL 每个 DB 实例只成功执行一次：并发的读写热路径只做一次原子读，
// 不再串行跑 5 条 DDL，也不再争用进程级全局锁。
func TestPromptConversationLocksSchemaRunsOncePerDB(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	state := &db.promptConversationLocks
	before := state.schemaApplied.Load()
	if before > 1 {
		t.Fatalf("schema applied %d times during startup", before)
	}
	ctx := t.Context()
	var wg sync.WaitGroup
	errs := make(chan error, 64*3)
	for index := 0; index < 64; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			key := fmt.Sprintf("%064x", index+1)
			if _, _, err := db.LockPromptConversation(ctx, PromptConversationLockInput{
				LockKey: key, Platform: "newapi", NewAPIUserID: "42", DecisionID: fmt.Sprintf("decision-%d", index),
				ReasonCode: "upstream_cyber_policy",
			}); err != nil {
				errs <- err
			}
			if _, err := db.GetActivePromptConversationLock(ctx, key); err != nil {
				errs <- err
			}
			if _, err := db.ListActivePromptConversationLocks(ctx, time.Now().Add(-time.Hour), 0); err != nil {
				errs <- err
			}
		}(index)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent lock access: %v", err)
	}
	if got := state.schemaApplied.Load(); got != 1 {
		t.Fatalf("schema applied %d times, want exactly once per DB (startup applied %d)", got, before)
	}

	other := newPromptPolicySQLiteTestDB(t)
	if other.promptConversationLocks.schemaApplied.Load() > 1 || state.schemaApplied.Load() != 1 {
		t.Fatal("schema guard leaked across DB instances")
	}
}

// 一次失败（例如调用方 context 已取消）不能被缓存成永久失败。
func TestPromptConversationLocksSchemaRetriesAfterFailure(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	state := &db.promptConversationLocks
	state.schemaReady.Store(false)
	applied := state.schemaApplied.Load()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := db.ensurePromptConversationLocksTable(canceled); err == nil {
		t.Fatal("canceled context unexpectedly applied the schema")
	}
	if state.schemaReady.Load() || state.schemaApplied.Load() != applied {
		t.Fatal("failed schema attempt was cached as success")
	}
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
	if err := db.ensurePromptConversationLocksTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := state.schemaApplied.Load(); got != applied+1 {
		t.Fatalf("schema applied %d times after retry, want %d", got, applied+1)
	}
}

func TestPromptConversationLockReleaseListenerAndRestoreQuery(t *testing.T) {
	db := newPromptPolicySQLiteTestDB(t)
	ctx := t.Context()
	var mu sync.Mutex
	var releases []PromptConversationLockRelease
	remove := db.AddPromptConversationLockReleaseListener(func(release PromptConversationLockRelease) {
		mu.Lock()
		releases = append(releases, release)
		mu.Unlock()
	})
	now := time.Now().UTC()
	inputs := []PromptConversationLockInput{
		{LockKey: strings.Repeat("a", 64), Platform: "newapi", NewAPIUserID: "42", SessionFingerprint: strings.Repeat("1", 32), SessionHash: "s-a", DecisionID: "d-a", ReasonCode: "upstream_cyber_policy", LockedAt: now.Add(-3 * time.Minute)},
		{LockKey: strings.Repeat("b", 64), Platform: "newapi", NewAPIUserID: "42", SessionFingerprint: strings.Repeat("2", 32), SessionHash: "s-b", DecisionID: "d-b", ReasonCode: "upstream_cyber_policy", LockedAt: now.Add(-2 * time.Minute)},
		{LockKey: strings.Repeat("c", 64), Platform: "newapi", NewAPIUserID: "43", DecisionID: "d-c", ReasonCode: "upstream_cyber_policy", LockedAt: now.Add(-2 * time.Hour)},
	}
	for _, input := range inputs {
		if _, _, err := db.LockPromptConversation(ctx, input); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.ListActivePromptConversationLocks(ctx, now.Add(-time.Hour), 0)
	if err != nil || len(rows) != 2 || rows[0].LockKey != inputs[1].LockKey || rows[1].LockKey != inputs[0].LockKey {
		t.Fatalf("restore rows newest-first = %+v err=%v", rows, err)
	}
	if _, err := db.UnlockPromptConversation(ctx, inputs[0].LockKey, "false positive"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UnlockPromptConversationUserCooldown(ctx, "newapi", "42", "false positive"); err != nil {
		t.Fatal(err)
	}
	remove()
	if _, err := db.UnlockPromptConversation(ctx, inputs[2].LockKey, "after remove"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(releases) != 2 {
		t.Fatalf("releases = %+v", releases)
	}
	if len(releases[0].LockKeys) != 1 || releases[0].LockKeys[0] != inputs[0].LockKey || releases[0].Platform != "" {
		t.Fatalf("single unlock release = %+v", releases[0])
	}
	if len(releases[1].LockKeys) != 1 || releases[1].LockKeys[0] != inputs[1].LockKey || releases[1].Platform != "newapi" || releases[1].NewAPIUserID != "42" {
		t.Fatalf("user cooldown release = %+v", releases[1])
	}
}
