package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func startFixedRequestA(t *testing.T, a *auth.Account) func() {
	t.Helper()
	a.ActiveRequests.Add(1)
	lease, ok := a.AcquireFixedProxy(manualEgressA, &auth.SessionAffinityGuard{})
	if !ok || lease == nil || lease.URL != manualEgressA {
		t.Fatal("failed to acquire fixed A")
	}
	return func() {
		lease.Release()
		a.ActiveRequests.Add(-1)
	}
}

func (f manualEgressFixture) expectPromotionConflict(t *testing.T, fields, revision, reason string) {
	t.Helper()
	if revision != "" {
		fields += fmt.Sprintf(`,"expected_revision":%q`, revision)
	}
	rec := patchAccountScheduler(t, f.h, f.id, `{`+fields+`}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH scheduler returned %d, want 409 for %s", rec.Code, reason)
	}
	body := rec.Body.String()
	if strings.Contains(body, ".invalid") || strings.Contains(body, "://") {
		t.Fatal("conflict response exposed a proxy address")
	}
	if !strings.Contains(gjson.Get(body, "error").String(), reason) {
		t.Errorf("conflict message must identify %s", reason)
	}
}

func TestMultiProxyPromotionQuickSettings(t *testing.T) {
	f := newManualEgressFixture(t, newTestAdminDB(t))
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, manualEgressA), "", http.StatusOK)
	a := f.h.store.FindByID(f.id)
	// 快速设置不带版本，不能移除仍有绑定或在途请求的固定出口。
	onlyB := manualProxyFields(manualEntryB)
	f.h.store.BindSessionAffinity("existing", a, manualEgressA)
	f.expectPromotionConflict(t, onlyB, "", "绑定")
	f.h.store.UnbindSessionAffinity("existing", f.id)
	finish := startFixedRequestA(t, a)
	f.expectPromotionConflict(t, onlyB, "", "在途")
	f.patch(t, `"proxy_url":null,`+manualProxyFields(manualEntryA, manualEntryB), "", http.StatusOK)
	f.expectPromotionConflict(t, onlyB, "", "在途")
	fresh := a.AcquireMultiProxy(t.Context(), "fresh", manualEgressA, 0, false, nil)
	if fresh == nil || fresh.URL != manualEgressB {
		t.Fatal("fresh request should use B while fixed A is full")
	}
	defer fresh.Release()
	finish()
	resumed := a.AcquireMultiProxy(t.Context(), "resumed", manualEgressA, 0, true, nil)
	if resumed == nil || resumed.URL != manualEgressA {
		t.Fatal("fixed lease release did not reopen A")
	}
	resumed.Release()
}

func TestMultiProxyPromotionManagedAndManual(t *testing.T) {
	db := newTestAdminDB(t)
	poolID := insertMultiProxyFixture(t, db, manualEgressA)
	poolEntry := fmt.Sprintf(`{"proxy_id":%d,"concurrency":1}`, poolID)
	f := newManualEgressFixture(t, db)
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, manualEgressA), "", http.StatusOK)
	a := f.h.store.FindByID(f.id)
	finish := startFixedRequestA(t, a)
	f.h.store.BindSessionAffinity("existing", a, manualEgressA)
	fixed := f.detail(t, manualDrainState{})
	f.patch(t, manualProxyFields(poolEntry, manualEntryB), fixed, http.StatusOK)
	if extra := a.AcquireMultiProxy(t.Context(), "existing", manualEgressA, 0, true, nil); extra != nil {
		extra.Release()
		t.Fatal("managed A ignored the fixed lease")
	}

	checkMonitor := func(occupied string) {
		t.Helper()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/admin/accounts/proxy-monitor?ids=%d", f.id), nil)
		f.h.GetAccountProxyMonitor(c)
		exits := gjson.GetBytes(rec.Body.Bytes(), fmt.Sprintf("accounts.%d.exits", f.id)).Array()
		if rec.Code != http.StatusOK || len(exits) != 2 {
			t.Fatalf("proxy monitor returned %d with %d exits", rec.Code, len(exits))
		}
		if exits[0].Get("proxy_id").Int() != poolID || exits[0].Get("occupied").Raw != occupied || exits[0].Get("sticky_sessions").Int() != 1 {
			t.Fatalf("monitor must show managed A with occupancy %s and one binding", occupied)
		}
		if exits[1].Get("endpoint").String() != manualEgressB || exits[1].Get("occupied").Raw != "0" {
			t.Fatal("monitor must show manual B as idle")
		}
	}
	checkMonitor("1")
	onlyB := manualProxyFields(manualEntryB)
	current := f.detail(t, manualDrainState{})
	f.expectPromotionConflict(t, onlyB, current, "排空")
	f.patch(t, `"draining_indexes":[0]`, current, http.StatusOK)
	drain := manualDrainState{drainingIndexes: []int64{0}, drainingIDs: []int64{poolID}}
	revision := f.detail(t, drain)
	f.expectPromotionConflict(t, onlyB, revision, "在途")
	finish()
	checkMonitor("0")
	f.expectPromotionConflict(t, onlyB, revision, "绑定")
	f.h.store.UnbindSessionAffinity("existing", f.id)
	drain.removableIndexes = []int64{0}
	drain.removableIDs = []int64{poolID}
	if f.detail(t, drain) != revision {
		t.Fatal("rejected removal changed the revision")
	}
	f.expectPromotionConflict(t, onlyB, fixed, "版本")
	f.patch(t, onlyB, revision, http.StatusOK)
}
