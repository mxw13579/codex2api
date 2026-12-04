package proxy

import (
	"path/filepath"
	"testing"

	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// promptLockSharedHas reports whether the shared cache still holds key.
func promptLockSharedHas(t *testing.T, tc cache.TokenCache, key string) bool {
	t.Helper()
	_, found, err := tc.GetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, key)
	if err != nil {
		t.Fatalf("GetRuntime(%q): %v", key, err)
	}
	return found
}

// An administrator unlocking a conversation must clear the derived
// user-cooldown key (u:) and trigger-window key (h:) from the shared cache,
// otherwise the other blue/green slot keeps enforcing the user cooldown.
func TestConversationLockUnlockClearsDerivedSharedKeysAcrossSlots(t *testing.T) {
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "release.db")
	blueDB := newPromptLockTestDB(t, path)
	greenDB := newPromptLockTestDB(t, path)
	redis := cache.NewMemory(1)
	blue := newPromptLockHandlerForDB(t, blueDB, newPromptLockSharedCache(redis), nil)
	green := newPromptLockHandlerForDB(t, greenDB, newPromptLockSharedCache(redis), nil)
	body := promptRequestBody(t, "synthetic release prompt")
	other := promptRequestBody(t, "please summarize the synthetic release notes")
	userKey := promptConversationLockUserKeyPrefix + promptUserCooldownLockKey("gateway-a", "42")

	lockConversation := func(t *testing.T, requestID string) string {
		t.Helper()
		if !promptLockSignedCYB(t, blue, requestID, promptLockSessionA, body).ConversationLocked {
			t.Fatal("blue slot did not lock the conversation")
		}
		waitPromptConversationLockPersisted(t, blue)
		c, _ := promptLockSigned(t, requestID+"-identity", promptLockSessionA, body)
		policyContext, _ := blue.verifyNewAPIPolicyContext(c, blue.promptFilterConfigForRequest(c).Advanced.NewAPI, body)
		identity, ok := verifiedPromptConversationLockIdentity(c, policyContext)
		if !ok {
			t.Fatal("conversation identity unavailable")
		}
		if !promptLockSharedHas(t, redis, userKey) {
			t.Fatal("the CYB did not publish the user cooldown to the shared cache")
		}
		greenOther, greenOtherRecorder := promptLockSigned(t, requestID+"-green", promptLockSessionB, other)
		if code := promptLockInspect(t, green, greenOther, greenOtherRecorder, other); code != promptUserCyberCooldownReasonCode {
			t.Fatalf("green slot did not see the user cooldown: %q", code)
		}
		return identity.LockKey
	}
	assertReleased := func(t *testing.T, requestID, lockKey string) {
		t.Helper()
		if promptLockSharedHas(t, redis, userKey) || promptLockSharedHas(t, redis, promptConversationLockHitsKeyPrefix+lockKey) {
			t.Fatal("derived shared keys survived the unlock")
		}
		greenOther, greenOtherRecorder := promptLockSigned(t, requestID+"-green-after", promptLockSessionB, other)
		if code := promptLockInspect(t, green, greenOther, greenOtherRecorder, other); code != "" {
			t.Fatalf("green slot kept the user cooldown after the unlock: %q", code)
		}
	}

	// 1. The unlock runs on the DB handle of a process whose lock runtime
	// exists (blue): its release listener deletes the derived keys.
	lockKey := lockConversation(t, "release-listener")
	if err := redis.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, promptConversationLockHitsKeyPrefix+lockKey, []byte(`{"hits":[]}`), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := blueDB.UnlockPromptConversation(t.Context(), lockKey, "synthetic false positive"); err != nil {
		t.Fatalf("UnlockPromptConversation: %v", err)
	}
	_ = redis.DeleteRuntime(t.Context(), database.PromptConversationLockCacheNamespace, lockKey)
	assertReleased(t, "release-listener", lockKey)

	// 2. The unlock runs in a process that never built a lock runtime, so no
	// listener exists; the admin handler's direct delete must do the work.
	adminDB := newPromptLockTestDB(t, path)
	lockKey = lockConversation(t, "release-admin")
	item, err := adminDB.UnlockPromptConversation(t.Context(), lockKey, "synthetic false positive")
	if err != nil {
		t.Fatalf("UnlockPromptConversation: %v", err)
	}
	_ = redis.DeleteRuntime(t.Context(), database.PromptConversationLockCacheNamespace, lockKey)
	if !promptLockSharedHas(t, redis, userKey) {
		t.Fatal("fixture: the runtime-less process already cleared the user cooldown")
	}
	ReleasePromptConversationSharedState(t.Context(), redis, database.PromptConversationLockRelease{LockKeys: []string{lockKey}}, item)
	assertReleased(t, "release-admin", lockKey)
}

// A conversation-scope release only clears a user cooldown that the released
// lock created; a user-scope release clears the user's cooldown key.
func TestReleasePromptConversationSharedStateScopes(t *testing.T) {
	redis := cache.NewMemory(1)
	userKey := promptConversationLockUserKeyPrefix + promptUserCooldownLockKey("gateway-a", "42")
	set := func(key string, item database.PromptConversationLock) {
		t.Helper()
		raw := []byte(`{}`)
		if item.LockKey != "" {
			raw = []byte(`{"lock_key":"` + item.LockKey + `"}`)
		}
		if err := redis.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, key, raw, 0); err != nil {
			t.Fatal(err)
		}
	}
	released := &database.PromptConversationLock{
		LockKey: "aaaa", Status: database.PromptConversationLockStatusUnlocked, IdentityKind: database.PromptConversationLockIdentityNewAPI,
		ReasonCode: newAPIUpstreamCyberPolicyReasonCode, Platform: "gateway-a", NewAPIUserID: "42",
	}
	set(userKey, database.PromptConversationLock{LockKey: "bbbb"})
	ReleasePromptConversationSharedState(t.Context(), redis, database.PromptConversationLockRelease{LockKeys: []string{"aaaa"}}, released)
	if !promptLockSharedHas(t, redis, userKey) {
		t.Fatal("conversation release cleared a user cooldown created by another lock")
	}
	ReleasePromptConversationSharedState(t.Context(), redis, database.PromptConversationLockRelease{LockKeys: []string{"bbbb"}, Platform: "Gateway-A", NewAPIUserID: "42"})
	if promptLockSharedHas(t, redis, userKey) {
		t.Fatal("user-scope release kept the user cooldown key")
	}
}

// The runtime's release listener deletes the user-scope cooldown key even when
// this process never indexed that cooldown in memory.
func TestConversationLockRuntimeReleaseDeletesUserScopeKeyWithoutMemoryEntry(t *testing.T) {
	redis := cache.NewMemory(1)
	shared := newPromptLockSharedCache(redis)
	userKey := promptConversationLockUserKeyPrefix + promptUserCooldownLockKey("gateway-a", "42")
	for _, key := range []string{userKey, promptConversationLockHitsKeyPrefix + "cccc"} {
		if err := redis.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, key, []byte(`{"lock_key":"dddd"}`), 0); err != nil {
			t.Fatal(err)
		}
	}
	runtime := newPromptConversationLockRuntime(nil)
	runtime.release(shared, database.PromptConversationLockRelease{LockKeys: []string{"cccc"}, Platform: "gateway-a", NewAPIUserID: "42"})
	if promptLockSharedHas(t, redis, userKey) || promptLockSharedHas(t, redis, promptConversationLockHitsKeyPrefix+"cccc") {
		t.Fatal("release kept the user-scope cooldown or trigger-window key")
	}
}
