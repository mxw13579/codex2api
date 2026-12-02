package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
)

func configureSubscriptionWebSyncForTest(t *testing.T, value string) {
	t.Helper()
	previous := CodexSubscriptionWebSync()
	t.Cleanup(func() { codexSubscriptionWebSyncValue.Store(previous) })
	t.Setenv(codexSubscriptionWebSyncEnv, value)
	if err := ConfigureCodexSubscriptionWebSyncFromEnv(); err != nil {
		t.Fatal(err)
	}
}

func TestCodexSubscriptionWebSyncConfiguration(t *testing.T) {
	configureSubscriptionWebSyncForTest(t, "")
	if CodexSubscriptionWebSync() != CodexSubscriptionWebSyncOff || codexSubscriptionAutoSyncEnabled() {
		t.Fatalf("unset = %s, want off", CodexSubscriptionWebSync())
	}
	saved := codexSubscriptionWebSyncValue
	codexSubscriptionWebSyncValue = atomic.Value{}
	if CodexSubscriptionWebSync() != CodexSubscriptionWebSyncOff {
		t.Fatalf("unconfigured = %s, want off", CodexSubscriptionWebSync())
	}
	codexSubscriptionWebSyncValue = saved
	for value, want := range map[string]string{" ON ": CodexSubscriptionWebSyncOn, "off": CodexSubscriptionWebSyncOff, "": CodexSubscriptionWebSyncOff} {
		t.Setenv(codexSubscriptionWebSyncEnv, value)
		if err := ConfigureCodexSubscriptionWebSyncFromEnv(); err != nil || CodexSubscriptionWebSync() != want {
			t.Fatalf("%q -> %s (%v), want %s", value, CodexSubscriptionWebSync(), err, want)
		}
	}
	t.Setenv(codexSubscriptionWebSyncEnv, "on")
	_ = ConfigureCodexSubscriptionWebSyncFromEnv()
	for _, bad := range []string{"true", "1", "auto", "manual"} {
		t.Setenv(codexSubscriptionWebSyncEnv, bad)
		if err := ConfigureCodexSubscriptionWebSyncFromEnv(); err == nil {
			t.Fatalf("invalid value %q accepted", bad)
		}
		if CodexSubscriptionWebSync() != CodexSubscriptionWebSyncOn {
			t.Fatal("invalid value changed the effective setting")
		}
	}
}

type subscriptionRequestRecorder struct {
	mu      sync.Mutex
	headers []http.Header
	count   atomic.Int64
}

func newSubscriptionUpstream(t *testing.T, rec *subscriptionRequestRecorder) {
	t.Helper()
	activeUntil := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.headers = append(rec.headers, r.Header.Clone())
		rec.mu.Unlock()
		rec.count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"self_serve_business_prolite","active_until":"` + activeUntil.Format(time.RFC3339) + `","will_renew":true}`))
	}))
	t.Cleanup(server.Close)
	t.Cleanup(SetSubscriptionsURLForTest(server.URL))
}

// off（默认）：wham 之后的自动同步不发请求、不记检查时间、不改订阅元数据；
// 显式同步（SyncSubscriptionExpiry / QueryChatGPTSubscription）照常发出。
func TestMaybeSyncSubscriptionExpiryOffSendsNothing(t *testing.T) {
	configureSubscriptionWebSyncForTest(t, "")
	rec := &subscriptionRequestRecorder{}
	newSubscriptionUpstream(t, rec)
	store, db, id := newSubscriptionSyncTestStore(t, "self_serve_business_prolite")
	account := &auth.Account{DBID: id, AccessToken: "test-at", PlanType: "self_serve_business_prolite", AccountID: testWorkspaceUUID}
	before := account.SubscriptionMetaSnapshot()

	if MaybeSyncSubscriptionExpiry(context.Background(), store, account, "") {
		t.Fatal("off: MaybeSyncSubscriptionExpiry reported an update")
	}
	if n := rec.count.Load(); n != 0 {
		t.Fatalf("off: subscriptions requests = %d, want 0", n)
	}
	if after := account.SubscriptionMetaSnapshot(); after != before || !after.CheckedAt.IsZero() {
		t.Fatalf("off: subscription meta changed: %+v -> %+v", before, after)
	}
	row, err := db.GetAccountByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{auth.SubscriptionCheckedAtCredentialKey, auth.SubscriptionSyncStateCredentialKey, auth.SubscriptionSourceCredentialKey} {
		if got := row.GetCredential(key); got != "" {
			t.Fatalf("off: persisted %s = %q, want empty", key, got)
		}
	}

	// 不变量 4：显式同步在 off 下仍发出请求。
	if res := SyncSubscriptionExpiry(context.Background(), store, account, ""); res.Outcome != SubscriptionSyncUpdated {
		t.Fatalf("explicit sync under off = %+v, want updated", res)
	}
	if _, err := QueryChatGPTSubscription(context.Background(), account, ""); err != nil {
		t.Fatalf("explicit query under off: %v", err)
	}
	if n := rec.count.Load(); n != 2 {
		t.Fatalf("explicit requests under off = %d, want 2", n)
	}
}

// on：自动同步发 1 次，请求头与显式查询逐项相同（请求形态不变）。
func TestMaybeSyncSubscriptionExpiryOnMatchesExplicitRequest(t *testing.T) {
	configureSubscriptionWebSyncForTest(t, "on")
	rec := &subscriptionRequestRecorder{}
	newSubscriptionUpstream(t, rec)
	store, _, id := newSubscriptionSyncTestStore(t, "self_serve_business_prolite")
	account := &auth.Account{DBID: id, AccessToken: "test-at", PlanType: "self_serve_business_prolite", AccountID: testWorkspaceUUID}

	if !MaybeSyncSubscriptionExpiry(context.Background(), store, account, "") {
		t.Fatal("on: MaybeSyncSubscriptionExpiry did not update")
	}
	if n := rec.count.Load(); n != 1 {
		t.Fatalf("on: requests = %d, want 1", n)
	}
	if account.SubscriptionMetaSnapshot().CheckedAt.IsZero() {
		t.Fatal("on: checked_at not recorded")
	}
	if _, err := QueryChatGPTSubscription(context.Background(), account, ""); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	auto, explicit := rec.headers[0], rec.headers[1]
	for _, h := range []http.Header{auto, explicit} {
		h.Del("Accept-Encoding") // transport 自动添加，与本改动无关
	}
	if len(auto) != len(explicit) {
		t.Fatalf("auto headers %v != explicit %v", auto, explicit)
	}
	for name := range explicit {
		if auto.Get(name) != explicit.Get(name) {
			t.Fatalf("header %s: auto %q explicit %q", name, auto.Get(name), explicit.Get(name))
		}
	}
	if auto.Get("Authorization") != "Bearer test-at" || auto.Get("Accept") != "application/json" || auto.Get("Origin") != "" {
		t.Fatalf("unexpected auto sync headers: %v", auto)
	}
}

// OnStaleSubscriptionCleared 钩子：off 时陈旧到期清理后不自动发起同步；on 时发 1 次。
func TestStaleSubscriptionClearedHookRespectsWebSyncMode(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want int64
	}{{"", 0}, {"on", 1}} {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			configureSubscriptionWebSyncForTest(t, tc.mode)
			rec := &subscriptionRequestRecorder{}
			newSubscriptionUpstream(t, rec)
			store, _, id := newSubscriptionSyncTestStore(t, "plus")
			account := &auth.Account{DBID: id, AccessToken: "test-at", PlanType: "plus", AccountID: testWorkspaceUUID,
				SubscriptionExpiresAt: time.Now().Add(-48 * time.Hour)}
			store.AddAccount(account)
			if !store.ClearStaleSubscriptionExpiresAt(account) {
				t.Fatal("stale expiry not cleared")
			}
			deadline := time.Now().Add(3 * time.Second)
			for tc.want > 0 && rec.count.Load() < tc.want && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if tc.want == 0 {
				time.Sleep(200 * time.Millisecond) // 给可能的异步同步留出时间
			}
			if n := rec.count.Load(); n != tc.want {
				t.Fatalf("hook requests = %d, want %d", n, tc.want)
			}
			// 等异步同步收尾（on）或确认没有在途同步（off）。
			for !account.BeginSubscriptionSync() && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			account.EndSubscriptionSync()
			meta := account.SubscriptionMetaSnapshot()
			if tc.want == 0 {
				// 只有清理本身写的「已续费 · 待确认」，没有同步留下的检查时间。
				if !meta.CheckedAt.IsZero() || meta.SyncState != auth.SubscriptionSyncPending || meta.Source != auth.SubscriptionSourcePlanHeader {
					t.Fatalf("off: meta = %+v", meta)
				}
			} else if meta.CheckedAt.IsZero() {
				t.Fatalf("on: meta = %+v, want checked", meta)
			}
		})
	}
}
