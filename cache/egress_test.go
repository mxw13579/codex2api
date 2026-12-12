package cache

import (
	"fmt"
	"testing"
	"time"
)

func TestEgressBindings(t *testing.T) {
	for _, driver := range []string{"memory", "redis"} {
		t.Run(driver, func(t *testing.T) {
			var tc TokenCache
			if driver == "redis" {
				tc = newBatchTestRedis(t)
			} else {
				tc = NewMemory(1)
				defer tc.Close()
			}
			ctx := t.Context()
			id := time.Now().UnixNano()
			key := fmt.Sprint(id)
			const url = "http://fixture.invalid:1234"
			if err := tc.SetSessionAffinity(ctx, key, SessionAffinityBinding{AccountID: id, ProxyURL: url}, time.Hour); err != nil {
				t.Fatal(err)
			}
			setLive := func(controller string) {
				t.Helper()
				raw := fmt.Sprintf(`{"account_id":%d,"controller":%q,"expires_at":%q,"multi_proxy":true,"upstream_proxy_id":19}`, id, controller, time.Now().Add(time.Minute).Format(time.RFC3339))
				if err := tc.SetRuntime(ctx, "live_call", key, []byte(raw), time.Minute); err != nil {
					t.Fatal(err)
				}
			}
			setLive("observer")
			defer tc.DeleteRuntime(ctx, "live_call", key)
			read := tc.(EgressBindingReader).AccountEgressBindings
			bindings, err := read(ctx, id, false)
			if err != nil || !bindings.Sessions[url] || !bindings.Live[19] {
				t.Fatalf("lost session or Live call: %v", err)
			}
			if err := tc.DeleteSessionAffinity(ctx, key, id); err != nil {
				t.Fatal(err)
			}
			setLive("closed")
			bindings, err = read(ctx, id, true)
			if err != nil || len(bindings.Sessions) != 0 || len(bindings.Live) != 0 {
				t.Fatalf("stale binding after close: %v", err)
			}
		})
	}
}
