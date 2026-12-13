package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestProxyCountrySingle(t *testing.T) {
	f := newManualEgressFixture(t, newTestAdminDB(t))
	store := f.h.store
	account := store.FindByID(f.id)
	check := func(url, country string) {
		t.Helper()
		row, err := f.h.db.GetAccountByID(t.Context(), f.id)
		if err != nil {
			t.Fatal(err)
		}
		if row.ProxyURL != url || account.GetProxyURL() != url || row.GetCredential("proxy_country_code") != country {
			t.Fatalf("unexpected fixed proxy or country, want country %q", country)
		}
		for _, view := range []string{"page", "lite"} {
			w := invokeListAccounts(t, f.h, "/api/admin/accounts?channel=codex&view="+view)
			item := gjson.GetBytes(w.Body.Bytes(), "accounts.0")
			if w.Code != http.StatusOK || item.Get("id").Int() != f.id || item.Get("proxy_country_code").String() != country {
				t.Errorf("%s account response should have country %q", view, country)
			}
		}
	}
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, manualEgressA), "", 200)
	store.BindSessionAffinity("fixed", account, manualEgressA)
	before := f.detail(t, manualDrainState{})
	f.patch(t, `"proxy_country_code":" jp "`, "", 200)
	check(manualEgressA, "JP")
	f.patch(t, `"proxy_country_code":""`, before, 409)
	f.patch(t, `"proxy_country_code":""`, "", 200)
	check(manualEgressA, "")
	if store.SessionProxyForAccount("fixed", f.id) != manualEgressA {
		t.Fatal("editing the fixed country dropped its binding")
	}
	f.patch(t, fmt.Sprintf(`"proxy_url":%q,"proxy_country_code":"ca"`, manualEgressA), "", 200)
	f.patch(t, `"base_concurrency_override":3`, "", 200)
	check(manualEgressA, "CA")
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, manualEgressB), "", 200)
	check(manualEgressB, "")
}

func proxyCountryExits(t *testing.T, h *Handler, id int64) []gjson.Result {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/admin/accounts/proxy-monitor?ids=%d", id), nil)
	h.GetAccountProxyMonitor(c)
	exits := gjson.GetBytes(w.Body.Bytes(), fmt.Sprintf("accounts.%d.exits", id)).Array()
	if w.Code != http.StatusOK || len(exits) != 2 {
		t.Fatalf("monitor status %d, got %d exits, want 2", w.Code, len(exits))
	}
	return exits
}

func TestProxyCountryMultiInFlight(t *testing.T) {
	db := newTestAdminDB(t)
	poolID := insertMultiProxyFixture(t, db, manualEgressB)
	f := newManualEgressFixture(t, db)
	store := f.h.store
	account := store.FindByID(f.id)
	fields := func(manual, managed string) string {
		return manualProxyFields(
			fmt.Sprintf(`{"proxy_url":%q,"concurrency":1,"country_code":%q}`, manualEgressA, manual),
			fmt.Sprintf(`{"proxy_id":%d,"concurrency":1,"country_code":%q}`, poolID, managed),
		)
	}
	f.patch(t, fields(" us ", "de"), "", 200)
	for i, url := range []string{manualEgressA, manualEgressB} {
		key := fmt.Sprintf("fixture-%d", i)
		lease := account.AcquireMultiProxy(t.Context(), key, url, 0, true, nil)
		if lease == nil || lease.URL != url {
			t.Fatalf("cannot acquire exit %d", i)
		}
		defer lease.Release()
		store.BindSessionAffinity(key, account, url)
		lease.RecordResult(http.StatusOK, "")
	}
	store.SetAccountConnectionRetirer(func(int64, ...string) { t.Error("country edit retired connections") })
	f.patch(t, fields("jp", " ca "), f.detail(t, manualDrainState{}), 200)
	row, err := db.GetAccountByID(t.Context(), f.id)
	if err != nil {
		t.Fatal(err)
	}
	cfg := auth.ParseMultiProxyConfig(row.GetCredential(auth.MultiProxyCredentialKey))
	if len(cfg.Proxies) != 2 || cfg.Proxies[0].ProxyURL != manualEgressA || cfg.Proxies[1].ProxyID != poolID {
		t.Fatal("country edit changed exit identities")
	}
	exits := proxyCountryExits(t, f.h, f.id)
	for i, want := range []string{"JP", "CA"} {
		exit := exits[i]
		if cfg.Proxies[i].CountryCode != want || exit.Get("country_code").String() != want {
			t.Errorf("exit %d expected country %s in storage and monitor", i, want)
		}
		for _, field := range []string{"occupied", "sticky_sessions", "total_dispatches", "total_success"} {
			if got := exit.Get(field).Int(); got != 1 {
				t.Errorf("exit %d %s = %d, want 1", i, field, got)
			}
		}
	}
	if extra := account.AcquireMultiProxy(t.Context(), "overflow", "", 0, false, nil); extra != nil {
		extra.Release()
		t.Fatal("country edit reopened an occupied slot")
	}
}

func TestProxyCountryMultiPatch(t *testing.T) {
	for _, tc := range []struct{ name, field, want string }{
		{"omitted", "", "US"},
		{"clear", `,"country_code":""`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManualEgressFixture(t, newTestAdminDB(t))
			entry := `{"proxy_url":"` + manualEgressA + `","concurrency":`
			f.patch(t, manualProxyFields(entry+`1,"country_code":"us"}`, manualEntryB), "", 200)
			if got := proxyCountryExits(t, f.h, f.id)[0].Get("country_code").String(); got != "US" {
				t.Fatalf("country before patch = %q, want US", got)
			}
			f.patch(t, manualProxyFields(entry+`2`+tc.field+`}`, manualEntryB), "", 200)
			w := invokeListAccounts(t, f.h, "/api/admin/accounts?view=page&channel=codex")
			proxy := gjson.GetBytes(w.Body.Bytes(), "accounts.0.multi_proxy.proxies.0")
			exit := proxyCountryExits(t, f.h, f.id)[0]
			for view, item := range map[string]gjson.Result{"page": proxy, "monitor": exit} {
				if item.Get("concurrency").Int() != 2 || item.Get("country_code").String() != tc.want {
					t.Errorf("%s expected concurrency 2 and country %q, got %d and %q", view, tc.want, item.Get("concurrency").Int(), item.Get("country_code").String())
				}
			}
		})
	}
}

func TestProxyCountryManagedImportAndReorder(t *testing.T) {
	h, router, _ := newImportMultiProxyFixture(t)
	first := insertMultiProxyFixture(t, h.db, manualEgressA)
	second := insertMultiProxyFixture(t, h.db, manualEgressB)
	if err := h.store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	files := []string{`{"refresh_token":"fixture-managed-country"}`}
	opts := map[string]string{
		"format":      "json",
		"multi_proxy": fmt.Sprintf(`{"enabled":true,"proxies":[{"proxy_id":%d,"concurrency":2,"country_code":" jp "},{"proxy_id":%d,"concurrency":7,"country_code":"SG"}]}`, first, second),
	}
	result := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, files, opts))
	if result.Success != 1 || len(result.CreatedIDs) != 1 {
		t.Fatal("expected one imported account")
	}
	f := manualEgressFixture{h: h, id: result.CreatedIDs[0]}
	// A manager may reorder IDs and change limits without resending the original labels.
	fields := manualProxyFields(
		fmt.Sprintf(`{"proxy_id":%d,"concurrency":6}`, second),
		fmt.Sprintf(`{"proxy_id":%d,"concurrency":3}`, first),
	)
	f.patch(t, fields+`,"draining_ids":[]`, f.detail(t, manualDrainState{}), http.StatusOK)
	exits := proxyCountryExits(t, h, f.id)
	for i, want := range []struct {
		id, limit int64
		country   string
	}{{second, 6, "SG"}, {first, 3, "JP"}} {
		if exits[i].Get("proxy_id").Int() != want.id || exits[i].Get("concurrency").Int() != want.limit || exits[i].Get("country_code").String() != want.country {
			t.Errorf("exit %d lost its imported country or limit", i)
		}
	}
}

func TestProxyCountryInvalid(t *testing.T) {
	f := newManualEgressFixture(t, newTestAdminDB(t))
	before := f.detail(t, manualDrainState{})
	f.patch(t, fmt.Sprintf(`"proxy_url":%q,"proxy_country_code":"ZZ"`, manualEgressA), "", 400)
	f.patch(t, manualProxyFields(manualEntryA, `{"proxy_url":"`+manualEgressB+`","concurrency":1,"country_code":"USA"}`), "", 400)
	// Unicode case folding must not turn a non-ASCII lookalike into an assigned code.
	f.patch(t, manualProxyFields(manualEntryA, `{"proxy_url":"`+manualEgressB+`","concurrency":1,"country_code":"ſg"}`), "", 400)
	if f.detail(t, manualDrainState{}) != before || f.h.store.FindByID(f.id).MultiProxyEnabled() {
		t.Fatal("invalid country changed egress")
	}
}

func TestProxyCountryFileImport(t *testing.T) {
	h, router, _ := newImportMultiProxyFixture(t)
	files := []string{`{"refresh_token":"fixture-country"}`}
	opts := map[string]string{
		"format":             "json",
		"proxy_url":          "http://fixed.invalid:8080",
		"proxy_country_code": " gb ",
		"multi_proxy":        `{"enabled":true,"proxies":[{"proxy_url":"` + manualEgressA + `","concurrency":1,"country_code":"fr"},` + manualEntryB + `]}`,
	}
	result := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, files, opts))
	if result.Success != 1 || len(result.CreatedIDs) != 1 {
		t.Fatal("expected one imported account")
	}
	id := result.CreatedIDs[0]
	row, err := h.db.GetAccountByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if row.ProxyURL != opts["proxy_url"] || row.GetCredential("proxy_country_code") != "GB" {
		t.Fatal("import lost fixed proxy country")
	}
	exits := proxyCountryExits(t, h, id)
	stored := gjson.Get(row.GetCredential(auth.MultiProxyCredentialKey), "proxies.0.country_code")
	if stored.String() != "FR" || exits[0].Get("country_code").String() != "FR" || exits[1].Get("country_code").String() != "" {
		t.Fatal("import lost or misapplied a multi-proxy country")
	}
}
