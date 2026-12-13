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

const (
	promotionProxyA = "http://a.invalid:8080"
	promotionProxyB = "socks5://b.invalid:1080"
)

type promotionFixture struct {
	h            *Handler
	a            *auth.Account
	poolA, poolB int64
	both, onlyB  string
}

func newPromotionFixture(t *testing.T) promotionFixture {
	t.Helper()
	db := newTestAdminDB(t)
	poolA := insertMultiProxyFixture(t, db, promotionProxyA)
	poolB := insertMultiProxyFixture(t, db, promotionProxyB)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	entryA := fmt.Sprintf(`{"proxy_id":%d,"concurrency":1}`, poolA)
	entryB := fmt.Sprintf(`{"proxy_id":%d,"concurrency":1}`, poolB)
	f := promotionFixture{
		h:     &Handler{db: db, store: store},
		a:     store.FindByID(id),
		poolA: poolA,
		poolB: poolB,
		both:  `"multi_proxy":{"enabled":true,"proxies":[` + entryA + `,` + entryB + `]}`,
		onlyB: `"multi_proxy":{"enabled":true,"proxies":[` + entryB + `]}`,
	}
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, promotionProxyA), "", "")
	return f
}

func (f promotionFixture) startFixedRequest(t *testing.T) func() {
	t.Helper()
	f.a.ActiveRequests.Add(1)
	lease, ok := f.a.AcquireFixedProxy(promotionProxyA, &auth.SessionAffinityGuard{})
	if !ok || lease == nil || lease.URL != promotionProxyA {
		t.Fatal("failed to acquire fixed A")
	}
	return func() {
		lease.Release()
		f.a.ActiveRequests.Add(-1)
	}
}

func (f promotionFixture) patch(t *testing.T, fields, revision, conflict string) {
	t.Helper()
	if revision != "" {
		fields += fmt.Sprintf(`,"expected_revision":%q`, revision)
	}
	rec := patchAccountScheduler(t, f.h, f.a.DBID, `{`+fields+`}`)
	if conflict == "" {
		if rec.Code != http.StatusOK {
			t.Fatalf("PATCH scheduler returned %d, want 200", rec.Code)
		}
		return
	}
	body := rec.Body.String()
	if rec.Code != http.StatusConflict || !strings.Contains(gjson.Get(body, "error").String(), conflict) {
		t.Fatalf("PATCH scheduler returned %d, want 409 identifying %s", rec.Code, conflict)
	}
	if strings.Contains(body, ".invalid") || strings.Contains(body, "://") {
		t.Fatal("conflict response exposed a proxy address")
	}
}

func TestMultiProxyPromotionQuickSettings(t *testing.T) {
	f := newPromotionFixture(t)
	// 快速设置不带版本，不能移除仍有绑定或在途请求的固定出口。
	f.h.store.BindSessionAffinity("existing", f.a, promotionProxyA)
	f.patch(t, f.onlyB, "", "绑定")
	f.h.store.UnbindSessionAffinity("existing", f.a.DBID)
	finish := f.startFixedRequest(t)
	f.patch(t, f.onlyB, "", "在途")
	f.patch(t, `"proxy_url":null,`+f.both, "", "")
	f.patch(t, f.onlyB, "", "在途")
	fresh := f.a.AcquireMultiProxy(t.Context(), "fresh", promotionProxyA, 0, false, nil)
	if fresh == nil || fresh.ProxyID != f.poolB {
		t.Fatal("fresh request should use B while fixed A is full")
	}
	defer fresh.Release()
	finish()
	resumed := f.a.AcquireMultiProxy(t.Context(), "resumed", promotionProxyA, 0, true, nil)
	if resumed == nil || resumed.ProxyID != f.poolA {
		t.Fatal("fixed lease release did not reopen A")
	}
	resumed.Release()
}

func TestMultiProxyPromotionManaged(t *testing.T) {
	f := newPromotionFixture(t)
	finish := f.startFixedRequest(t)
	f.h.store.BindSessionAffinity("existing", f.a, promotionProxyA)
	router := gin.New()
	router.GET("/accounts/proxy-monitor", f.h.GetAccountProxyMonitor)
	router.GET("/accounts/:id", f.h.GetAccount)
	get := func(path string) gjson.Result {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET returned %d", rec.Code)
		}
		return gjson.ParseBytes(rec.Body.Bytes())
	}
	detail := func() gjson.Result {
		t.Helper()
		item := get(fmt.Sprintf("/accounts/%d", f.a.DBID))
		r := item.Get("egress_runtime")
		if r.Get("revision").String() == "" || item.Get("multi_proxy.draining_ids").Exists() {
			t.Fatal("missing revision or drain state leaked into editable config")
		}
		return r
	}
	fixed := detail().Get("revision").String()
	f.patch(t, f.both, fixed, "")
	if extra := f.a.AcquireMultiProxy(t.Context(), "existing", promotionProxyA, 0, true, nil); extra != nil {
		extra.Release()
		t.Fatal("managed A ignored the fixed lease")
	}
	checkMonitor := func(occupied string) {
		t.Helper()
		snapshot := get(fmt.Sprintf("/accounts/proxy-monitor?ids=%d", f.a.DBID))
		exits := snapshot.Get(fmt.Sprintf("accounts.%d.exits", f.a.DBID)).Array()
		if len(exits) != 2 || exits[0].Get("proxy_id").Int() != f.poolA || exits[0].Get("occupied").Raw != occupied || exits[0].Get("sticky_sessions").Int() != 1 {
			t.Fatalf("monitor must show managed A with occupancy %s and one binding", occupied)
		}
		if exits[1].Get("proxy_id").Int() != f.poolB || exits[1].Get("endpoint").String() != promotionProxyB || exits[1].Get("occupied").Raw != "0" {
			t.Fatal("monitor must show managed B as idle")
		}
	}
	checkMonitor("1")
	current := detail().Get("revision").String()
	f.patch(t, f.onlyB, current, "排空")
	f.patch(t, fmt.Sprintf(`"draining_ids":[%d]`, f.poolA), current, "")
	drain := detail()
	if drain.Get("draining_ids.0").Int() != f.poolA || drain.Get("draining_indexes").Raw != "[0]" || drain.Get("removable_ids").Raw != "[]" {
		t.Fatal("busy A must be draining but not removable")
	}
	revision := drain.Get("revision").String()
	f.patch(t, f.onlyB, revision, "在途")
	finish()
	checkMonitor("0")
	f.patch(t, f.onlyB, revision, "绑定")
	f.h.store.UnbindSessionAffinity("existing", f.a.DBID)
	idle := detail()
	if idle.Get("revision").String() != revision || idle.Get("removable_ids.0").Int() != f.poolA || idle.Get("removable_indexes").Raw != "[0]" {
		t.Fatal("idle A should become removable without changing the revision")
	}
	f.patch(t, f.onlyB, fixed, "版本")
	f.patch(t, f.onlyB, revision, "")
}
