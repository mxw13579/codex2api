package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy/wsrelay"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestProxyObservationMonitorGET(t *testing.T) {
	// Keep database setup and the process-wide WS manager outside the virtual clock.
	wsrelay.GetManager()
	db := newTestAdminDB(t)
	firstID := insertMultiProxyFixture(t, db, "http://first.invalid:8080")
	secondID := insertMultiProxyFixture(t, db, "socks5h://fixture-user:fixture-password@second.invalid:9090")
	store := newAdminProxyTestStore(t, db)
	single := &auth.Account{DBID: 301, AccessToken: "fixture-access", ProxyURL: "http://fixture-user:fixture-password@fixed.invalid:8080/fixture-path?fixture-query"}
	multi := &auth.Account{DBID: 302, AccessToken: "fixture-access"}
	multi.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
		{ProxyID: firstID, Concurrency: 1},
		{ProxyID: secondID, Concurrency: 2},
	}})
	store.AddAccount(single)
	store.AddAccount(multi)
	store.AddAccount(&auth.Account{DBID: 303, UpstreamType: "other"})
	store.AddAccount(&auth.Account{DBID: 304, AccessToken: "fixture-access"})

	synctest.Test(t, func(t *testing.T) {
		testProxyObservationMonitorGET(t, store, secondID)
	})
}

func testProxyObservationMonitorGET(t *testing.T, store *auth.Store, secondID int64) {
	single, multi := store.FindByID(301), store.FindByID(302)
	lease, ok := single.AcquireFixedProxy(single.ProxyURL, nil)
	if !ok || lease == nil {
		t.Fatal("missing fixed route")
	}
	lease.RecordSend(false, false)
	lease.RecordUsage(41, 7, 11)
	lease.RecordResult(200, "")
	lease.Release()
	time.Sleep(14 * time.Minute)
	lease = multi.AcquireMultiProxy(t.Context(), "fixture-session", multi.MultiProxyURL(secondID), 0, true, nil)
	if lease == nil || lease.ProxyID != secondID {
		t.Fatal("missing second route")
	}
	lease.RecordSend(true, false)
	lease.RecordResult(503, "fixture-error")
	lease.Release()

	const path = "/api/admin/accounts/proxy-monitor"
	const ids = "ids=301,302,303,301,999"
	router := gin.New()
	router.GET(path, (&Handler{store: store}).GetAccountProxyMonitor)
	get := func(query string, want int) gjson.Result {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path+"?"+query, nil))
		if w.Code != want || !gjson.ValidBytes(w.Body.Bytes()) {
			t.Fatalf("monitor status %d, want %d and valid JSON", w.Code, want)
		}
		if strings.Contains(w.Body.String(), "fixture-") || strings.Contains(w.Body.String(), "@") {
			t.Fatal("monitor exposed private fixture data")
		}
		items := gjson.GetBytes(w.Body.Bytes(), "accounts")
		if want == http.StatusOK {
			if w.Header().Get("Cache-Control") != "no-store" || !items.IsObject() {
				t.Fatal("missing no-store header or accounts object")
			}
		} else if items.Exists() || !gjson.GetBytes(w.Body.Bytes(), "error").Exists() {
			t.Fatal("invalid selection must return an error without snapshots")
		}
		return items
	}
	for _, suffix := range []string{"", "&detail_id=301", "&observations=0", "&observations=true"} {
		items := get(ids+suffix, 200)
		if len(items.Map()) != 1 || !items.Get("302").Exists() || items.Get("302.history").Exists() {
			t.Fatal("legacy selection must include only the requested multi account")
		}
	}
	const optIn = ids + "&observations=1"
	list := get(optIn, 200)
	if len(list.Map()) != 2 || !list.Get("301.single").Bool() || list.Get("302.single").Bool() ||
		list.Get("301.history").Exists() || list.Get("302.history").Exists() {
		t.Fatal("incorrect observation list scope")
	}
	if list.Get("301.exits.#").Int() != 1 || list.Get("301.exits.0.endpoint").String() != "http://fixed.invalid:8080" || list.Get("301.exits.0.total_success").Int() != 1 {
		t.Fatal("incorrect fixed exit")
	}
	exits := list.Get("302.exits").Array()
	if len(exits) != 2 || exits[0].Get("errors_60s").Int() != 0 || exits[0].Get("last_error").Exists() ||
		exits[1].Get("proxy_id").Int() != secondID || exits[1].Get("index").Int() != 1 || exits[1].Get("endpoint").String() != "socks5h://second.invalid:9090" ||
		exits[1].Get("errors_60s").Int() != 1 || exits[1].Get("last_error").String() != "server" {
		t.Fatal("failure must be redacted and attributed only to exit index 1")
	}
	detail := func(id, other string) []gjson.Result {
		t.Helper()
		items := get(optIn+"&detail_id="+id, 200)
		history := items.Get(id + ".history").Array()
		if len(items.Map()) != 2 || items.Get(other+".history").Exists() || len(history) != 15 {
			t.Fatal("only the requested detail should include 15 minutes")
		}
		for i, bucket := range history {
			want := time.Now().Truncate(time.Minute).Unix() - int64(14-i)*60
			if bucket.Get("minute").Int() != want {
				t.Fatalf("wrong minute at index %d", i)
			}
		}
		return history
	}
	oldest := detail("301", "302")[0]
	if oldest.Get("http_sent").Int() != 1 || oldest.Get("success").Int() != 1 || oldest.Get("input_tokens").Int() != 41 || oldest.Get("output_tokens").Int() != 7 {
		t.Fatal("missing fixed usage at the oldest included minute")
	}
	latest := detail("302", "301")[14]
	if latest.Get("ws_sent").Int() != 1 || latest.Get("errors").Int() != 1 || latest.Get("overloaded").Int() != 0 {
		t.Fatal("incorrect current multi minute")
	}
	time.Sleep(time.Minute)
	for _, bucket := range detail("301", "302") {
		if bucket.Get("sent").Int() != 0 || bucket.Get("success").Int() != 0 || bucket.Get("input_tokens").Int() != 0 {
			t.Fatal("expired minute survived window rollover")
		}
	}
	for _, invalid := range []string{"0", "-1", "1", "304", "fixture-invalid", "9223372036854775808"} {
		get(optIn+"&detail_id="+invalid, 400)
	}
	get("ids=301,0&observations=1&detail_id=301", 400)
}
