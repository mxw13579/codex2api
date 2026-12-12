package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestMultiProxyGuardedDrain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	cfg := multiProxyFixture(t, db)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db, store: store}
	a := store.FindByID(id)
	first := gjson.Get(cfg, "proxies.0.proxy_id").Int()
	second := gjson.Get(cfg, "proxies.1.proxy_id").Int()
	fixed := findAdminProxyRow(t, db, first).URL
	one := `{"enabled":true,"proxies":[` + gjson.Get(cfg, "proxies.0").Raw + `]}`
	detail := func() gjson.Result {
		t.Helper()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "id", Value: strconv.FormatInt(id, 10)}}
		c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/admin/accounts/%d", id), nil)
		h.GetAccount(c)
		item := gjson.ParseBytes(rec.Body.Bytes())
		r := item.Get("egress_runtime")
		if rec.Code != 200 || r.Get("revision").String() == "" || !r.Get("removable_ids").IsArray() || !r.Get("draining_ids").IsArray() || item.Get("multi_proxy.draining_ids").Exists() {
			t.Fatalf("bad egress_runtime: %s", r.Raw)
		}
		return r
	}
	patch := func(fields, revision string, want int) {
		t.Helper()
		if revision != "" {
			fields += fmt.Sprintf(`,"expected_revision":%q`, revision)
		}
		rec := patchAccountScheduler(t, h, id, `{`+fields+`}`)
		if rec.Code != want {
			t.Fatalf("got %d, want %d: %s", rec.Code, want, rec.Body.String())
		}
	}
	patch(fmt.Sprintf(`"proxy_url":%q`, fixed), "", 200)
	var retired [][]string
	store.SetAccountConnectionRetirer(func(_ int64, urls ...string) { retired = append(retired, urls) })
	store.BindSessionAffinity("old", a, fixed)
	start := detail()
	if !start.Get("can_switch").Bool() || !start.Get("fixed_pinned").Bool() {
		t.Fatal("fixed route can be preserved")
	}
	a.ActiveRequests.Add(1)
	patch(`"multi_proxy":`+cfg, start.Get("revision").String(), 409)
	a.ActiveRequests.Add(-1)
	patch(`"multi_proxy":`+cfg, start.Get("revision").String(), 200)
	if len(retired) != 0 || store.SessionProxyForAccount("old", id) != fixed {
		t.Fatal("promotion retired fixed connection")
	}
	patch(`"multi_proxy":`+one, start.Get("revision").String(), 409)
	current := detail().Get("revision").String()
	patch(`"multi_proxy":`+one, current, 409)
	patch(`"draining_ids":[999]`, current, 400)
	drain := fmt.Sprintf(`"draining_ids":[%d]`, second)
	url := a.MultiProxyURL(second)
	lease := a.AcquireMultiProxy(t.Context(), "existing", url, 0, true, nil)
	if lease == nil {
		t.Fatal("no initial lease")
	}
	defer lease.Release()
	patch(drain, current, 200)
	if err := h.reloadTokenAccount(t.Context(), id, "import_test"); err != nil {
		t.Fatal(err)
	}
	if store.FindByID(id) != a {
		t.Fatal("credential reload replaced an account with a live route lease")
	}
	patch(`"multi_proxy":`+one, "", 409)
	r := detail()
	if r.Get("draining_ids.0").Int() != second || len(r.Get("removable_ids").Array()) != 0 || r.Get("can_switch").Bool() {
		t.Fatalf("busy route removable: %s", r.Raw)
	}
	rev := r.Get("revision").String()
	patch(`"multi_proxy":`+one, rev, 409)
	lease.Release()
	store.BindSessionAffinity("existing", a, url)
	patch(`"multi_proxy":`+one, rev, 409)
	patch(`"multi_proxy":{"enabled":false}`, rev, 409)
	store.UnbindSessionAffinity("existing", id)
	patch(`"draining_ids":[]`, rev, 200)
	if len(detail().Get("draining_ids").Array()) != 0 {
		t.Fatal("drain not cancelled")
	}
	patch(drain, detail().Get("revision").String(), 200)
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	fresh := a.AcquireMultiProxy(t.Context(), "fresh", "", 0, false, nil)
	if fresh == nil || fresh.ProxyID != first {
		t.Fatal("fresh session used draining proxy")
	}
	fresh.Release()
	continuation := a.AcquireMultiProxy(t.Context(), "existing", url, 0, true, nil)
	if continuation == nil || continuation.ProxyID != second {
		t.Fatal("lost strict continuation")
	}
	continuation.Release()
	r = detail()
	if r.Get("removable_ids.0").Int() != second {
		t.Fatalf("idle drain not removable: %s", r.Raw)
	}
	patch(`"multi_proxy":`+one, r.Get("revision").String(), 200)
	patch(`"multi_proxy":{"enabled":false}`, detail().Get("revision").String(), 200)
	if a.MultiProxyEnabled() || len(retired) != 1 || len(retired[0]) != 1 || retired[0][0] != url {
		t.Fatal("retired a retained connection or lost removal")
	}
}
