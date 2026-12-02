package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
)

// setSubscriptionWebSyncEnvForTest 设置 CODEX_SUBSCRIPTION_WEB_SYNC 并重新加载；清理注册在
// t.Setenv 之后，按后进先出先用旧的生效值重新加载，再由 t.Setenv 的清理还原环境变量。
func setSubscriptionWebSyncEnvForTest(t *testing.T, value string) {
	t.Helper()
	previous := proxy.CodexSubscriptionWebSync()
	t.Setenv("CODEX_SUBSCRIPTION_WEB_SYNC", value)
	t.Cleanup(func() {
		_ = os.Setenv("CODEX_SUBSCRIPTION_WEB_SYNC", previous)
		if err := proxy.ConfigureCodexSubscriptionWebSyncFromEnv(); err != nil || proxy.CodexSubscriptionWebSync() != previous {
			t.Errorf("subscription web sync not restored to %s: %v", previous, err)
		}
	})
	if err := proxy.ConfigureCodexSubscriptionWebSyncFromEnv(); err != nil {
		t.Fatal(err)
	}
}

// warmupUpstream 同时充当账号绑定的出站代理与假上游：wham / subscriptions 以绝对 URI
// 经代理到达这里按路径应答；对 chatgpt.com 的 CONNECT（预热末尾的模型能力检查）直接拒绝，
// 保证测试不触网。
type warmupUpstream struct {
	mu            sync.Mutex
	whamRequests  int
	subscriptions []http.Header
	connects      int
}

func (u *warmupUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case r.Method == http.MethodConnect:
		u.connects++
		http.Error(w, "isolated by test", http.StatusBadGateway)
	case r.URL.Path == "/backend-api/wham/usage":
		u.whamRequests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"self_serve_business_prolite","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":3,"limit_window_seconds":18000,"reset_after_seconds":1800}}}`))
	case r.URL.Path == "/backend-api/subscriptions":
		u.subscriptions = append(u.subscriptions, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"plan_type":"self_serve_business_prolite","active_until":"2099-01-01T00:00:00Z","will_renew":true}`))
	default:
		http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
	}
}

func (u *warmupUpstream) snapshot() (int, []http.Header) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.whamRequests, append([]http.Header(nil), u.subscriptions...)
}

// 不变量 3：Business 形态账号（plan_type=self_serve_business_prolite、令牌不带到期时间）
// 走完导入预热（probeImportedAccountUsage → wham 成功）后：默认对 /backend-api/subscriptions
// 的请求数为 0、subscription_checked_at 为空；CODEX_SUBSCRIPTION_WEB_SYNC=on 时为 1 次，
// 请求头与显式查询相同。
func TestImportWarmupSubscriptionWebSyncRealRequests(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want int
	}{{"", 0}, {"on", 1}} {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			t.Setenv("CODEX_TRANSPORT_MODE", "standard")
			setSubscriptionWebSyncEnvForTest(t, tc.mode)
			upstream := &warmupUpstream{}
			server := httptest.NewServer(upstream)
			t.Cleanup(server.Close)
			t.Cleanup(proxy.SetWhamUsageURLForTest(server.URL + "/backend-api/wham/usage"))
			t.Cleanup(proxy.SetSubscriptionsURLForTest(server.URL + "/backend-api/subscriptions"))

			db := newTestAdminDB(t)
			store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1, TestModel: "gpt-5.4"})
			id, err := db.InsertAccountWithCredentials(context.Background(), "business-warmup", map[string]interface{}{
				"access_token": "fixture-business-at",
				"plan_type":    "self_serve_business_prolite",
				"account_id":   "288c5d93-a113-4ed3-b6a9-08b6a4d35417",
			}, server.URL)
			if err != nil {
				t.Fatal(err)
			}
			account := &auth.Account{DBID: id, AccessToken: "fixture-business-at", PlanType: "self_serve_business_prolite",
				AccountID: "288c5d93-a113-4ed3-b6a9-08b6a4d35417", ProxyURL: server.URL, Status: auth.StatusReady}
			store.AddAccount(account)
			if got := store.ResolveProxyForAccount(account); got != server.URL {
				t.Fatalf("account proxy = %q, want the fixture proxy", got)
			}
			if !account.GetSubscriptionExpiresAt().IsZero() {
				t.Fatal("fixture token must not carry a subscription expiry")
			}
			h := &Handler{db: db, store: store}

			h.probeImportedAccountUsage(context.Background(), id, "manual_at")

			whamRequests, subs := upstream.snapshot()
			t.Logf("mode=%q wham requests=%d subscriptions requests=%d", tc.mode, whamRequests, len(subs))
			if whamRequests != 1 {
				t.Fatalf("wham requests = %d, want 1 (warmup must reach wham success)", whamRequests)
			}
			if len(subs) != tc.want {
				t.Fatalf("subscriptions requests = %d, want %d", len(subs), tc.want)
			}
			row, err := db.GetAccountByID(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			checked := row.GetCredential(auth.SubscriptionCheckedAtCredentialKey)
			if tc.want == 0 {
				if checked != "" || !account.SubscriptionMetaSnapshot().CheckedAt.IsZero() {
					t.Fatalf("off: subscription_checked_at = %q / %v, want empty", checked, account.SubscriptionMetaSnapshot().CheckedAt)
				}
				for _, key := range []string{auth.SubscriptionSyncStateCredentialKey, auth.SubscriptionSourceCredentialKey} {
					if got := row.GetCredential(key); got != "" {
						t.Fatalf("off: %s = %q, want empty", key, got)
					}
				}
				return
			}
			if checked == "" {
				t.Fatal("on: subscription_checked_at not persisted")
			}
			// 请求形态不变：与显式查询的请求头逐项相同。
			if _, err := proxy.QueryChatGPTSubscription(context.Background(), account, server.URL); err != nil {
				t.Fatal(err)
			}
			_, subs = upstream.snapshot()
			auto, explicit := subs[0], subs[1]
			if len(auto) != len(explicit) {
				t.Fatalf("auto headers %v != explicit %v", auto, explicit)
			}
			for name := range explicit {
				if auto.Get(name) != explicit.Get(name) {
					t.Fatalf("header %s: auto %q explicit %q", name, auto.Get(name), explicit.Get(name))
				}
			}
			if auto.Get("Authorization") != "Bearer fixture-business-at" || auto.Get("Origin") != "" || auto.Get("Originator") == "" {
				t.Fatalf("auto subscription headers = %v", auto)
			}
		})
	}
}
