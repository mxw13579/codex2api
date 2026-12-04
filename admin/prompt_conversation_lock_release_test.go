package admin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

// The relay derives these shared-cache keys from a lock (see
// proxy.ReleasePromptConversationSharedState); they are spelled out here so a
// drift in the derivation fails this test.
func adminPromptUserCooldownSharedKey(platform, userID string) string {
	digest := sha256.Sum256([]byte("prompt-user-cooldown-v1\x00" + platform + "\x00" + userID))
	return "u:" + hex.EncodeToString(digest[:])
}

// The admin unlock deletes the derived user-cooldown (u:) and trigger-window
// (h:) keys itself. This admin process has no relay lock runtime, so no
// release listener exists to do it; without the direct delete the other
// blue/green slot would keep enforcing the user cooldown.
func TestAdminUnlockDeletesDerivedSharedCacheKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "admin-release.db"))
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tokenCache := cache.NewMemory(1)
	lock := func(lockKey, session string) {
		t.Helper()
		item, _, err := db.LockPromptConversation(t.Context(), database.PromptConversationLockInput{
			LockKey: lockKey, Platform: "newapi", NewAPIUserID: "42",
			SessionFingerprint: session, SessionHash: "hash-" + session, DecisionID: "decision-" + lockKey[:4],
			ReasonCode: "upstream_cyber_policy",
		})
		if err != nil {
			t.Fatalf("LockPromptConversation: %v", err)
		}
		raw, _ := json.Marshal(item)
		if err := tokenCache.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, lockKey, raw, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := tokenCache.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, "h:"+lockKey, []byte(`{"hits":[]}`), time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	setUserCooldown := func(ownerLockKey string) {
		t.Helper()
		raw := []byte(`{"lock_key":"` + ownerLockKey + `","status":"active"}`)
		if err := tokenCache.SetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, adminPromptUserCooldownSharedKey("newapi", "42"), raw, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	has := func(key string) bool {
		t.Helper()
		_, found, err := tokenCache.GetRuntime(t.Context(), database.PromptConversationLockCacheNamespace, key)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	store := auth.NewStore(db, tokenCache, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	handler := NewHandler(store, db, tokenCache, nil, "")
	router := gin.New()
	router.POST("/api/admin/prompt-policy/conversation-locks/:lock_key/unlock", handler.UnlockPromptConversation)
	unlock := func(lockKey, scope string) {
		t.Helper()
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/admin/prompt-policy/conversation-locks/"+lockKey+"/unlock", bytes.NewBufferString(`{"reason":"reviewed","scope":"`+scope+`"}`))
		request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("unlock %s status=%d body=%s", scope, recorder.Code, recorder.Body.String())
		}
	}
	userKey := adminPromptUserCooldownSharedKey("newapi", "42")

	keyA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	lock(keyA, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	setUserCooldown(keyA)
	unlock(keyA, "conversation")
	if has(keyA) || has("h:"+keyA) || has(userKey) {
		t.Fatalf("conversation unlock left lock=%t window=%t user cooldown=%t", has(keyA), has("h:"+keyA), has(userKey))
	}

	// A conversation unlock keeps a user cooldown created by another lock; the
	// user-scope release clears it.
	keyB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	keyC := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	lock(keyB, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	lock(keyC, "cccccccccccccccccccccccccccccccc")
	setUserCooldown(keyC)
	unlock(keyB, "conversation")
	if has("h:"+keyB) || !has(userKey) {
		t.Fatalf("conversation unlock of another lock: window=%t user cooldown=%t, want window gone and cooldown kept", has("h:"+keyB), has(userKey))
	}
	unlock(keyC, "user_cooldown")
	if has(keyC) || has("h:"+keyC) || has(userKey) {
		t.Fatalf("user cooldown release left lock=%t window=%t user cooldown=%t", has(keyC), has("h:"+keyC), has(userKey))
	}
}
