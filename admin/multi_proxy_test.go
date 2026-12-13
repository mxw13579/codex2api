package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func insertMultiProxyFixture(t *testing.T, db *database.DB, url string) int64 {
	t.Helper()
	id, err := db.InsertProxy(context.Background(), url, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func multiProxyFixture(t *testing.T, db *database.DB) string {
	t.Helper()
	first := insertMultiProxyFixture(t, db, "http://127.0.0.1:18081")
	second := insertMultiProxyFixture(t, db, "socks5://127.0.0.1:18082")
	return fmt.Sprintf(`{"enabled":true,"proxies":[{"proxy_id":%d,"concurrency":2},{"proxy_id":%d,"concurrency":5}]}`, second, first)
}

func postMultiProxyRequest(handler gin.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	handler(c)
	return recorder
}

func TestMultiProxyAddAccounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, field := range []string{"refresh_token", "session_token", "access_token"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", field, stream), func(t *testing.T) {
				db := newTestAdminDB(t)
				cfg := multiProxyFixture(t, db)
				h := &Handler{db: db}
				add := h.AddAccount
				path := "/api/admin/accounts"
				tokens := `synthetic-one\nsynthetic-two`
				if field == "access_token" {
					// 无 store 时跳过后台探测。两行分别覆盖纯 AT 和 OAuth 身份新增。
					add = h.AddATAccount
					path += "/at"
					tokens = `synthetic-opaque\n` + makeAdminTestJWT(t, map[string]interface{}{
						"exp":                            time.Now().Add(time.Hour).Unix(),
						"https://api.openai.com/profile": map[string]string{"email": "fixture@example.invalid"},
						"https://api.openai.com/auth":    map[string]string{"chatgpt_account_id": "workspace-1"},
					})
				} else {
					h.store = newAdminProxyTestStore(t, db)
				}
				path += "?stream=" + strconv.FormatBool(stream)
				body := fmt.Sprintf(`{"%s":"%s","skip_refresh":true,"proxy_url":"http://127.0.0.1:18080","proxy_country_code":" sg ","multi_proxy":%s}`, field, tokens, cfg)
				rec := postMultiProxyRequest(add, path, body)
				if rec.Code != http.StatusOK {
					t.Fatalf("add status = %d", rec.Code)
				}
				if stream && lastImportEvent(t, rec.Body.String()).Success != 2 {
					t.Fatal("stream did not report two new accounts")
				}
				rows, err := db.ListActive(context.Background())
				if err != nil || len(rows) != 2 {
					t.Fatalf("active rows = %d, err = %v", len(rows), err)
				}
				for _, row := range rows {
					if row.GetCredential("proxy_country_code") != "SG" {
						t.Fatalf("account %d lost its fixed country", row.ID)
					}
					if row.GetCredential(auth.MultiProxyCredentialKey) != cfg || row.ProxyURL != "http://127.0.0.1:18080" {
						t.Fatalf("account %d lost proxy settings", row.ID)
					}
					if h.store != nil {
						account := h.store.FindByID(row.ID)
						if account == nil || account.GetBaseConcurrencyEffective() != 7 {
							t.Fatalf("account %d did not publish the aggregate", row.ID)
						}
					}
				}
				if field == "access_token" {
					body = strings.Replace(body, cfg, `{"enabled":false}`, 1)
					rec = postMultiProxyRequest(add, path, body)
					if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"updated":1`) {
						t.Fatal("expected an existing OAuth identity update")
					}
					rows, err = db.ListActive(context.Background())
					if err != nil || len(rows) != 2 || rows[1].GetCredential(auth.MultiProxyCredentialKey) != cfg {
						t.Fatal("AT update changed the existing multi_proxy")
					}
				}
			})
		}
	}
}

func TestMultiProxyLegacyImportAndRevival(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	cfg := multiProxyFixture(t, db)
	tokens, err := parseImportJSONTokens([]byte(`{"refresh_token":"synthetic-import","multi_proxy":` + cfg + `}`))
	if err != nil || len(tokens) != 1 {
		t.Fatalf("import count = %d, err = %v", len(tokens), err)
	}
	if _, ok := h.newCodexAccountCredentials(importTokenSeed(tokens[0], nil))[auth.MultiProxyCredentialKey]; ok {
		t.Fatal("import set multi_proxy")
	}
	const path = "/api/admin/accounts"
	rec := postMultiProxyRequest(h.AddAccount, path, `{"refresh_token":"synthetic-legacy","skip_refresh":true}`)
	ctx := context.Background()
	rows, err := db.ListActive(ctx)
	if rec.Code != http.StatusOK || err != nil || len(rows) != 1 || rows[0].GetCredential(auth.MultiProxyCredentialKey) != "" {
		t.Fatal("legacy add should leave multi_proxy unset")
	}
	if err := db.SetError(ctx, rows[0].ID, "synthetic error"); err != nil {
		t.Fatal(err)
	}
	rec = postMultiProxyRequest(h.AddAccount, path+"?stream=true", `{"refresh_token":"synthetic-legacy","skip_refresh":true,"multi_proxy":`+cfg+`}`)
	if rec.Code != http.StatusOK || lastImportEvent(t, rec.Body.String()).Updated != 1 {
		t.Fatal("expected revival of existing account")
	}
	row, err := db.GetAccountByID(ctx, rows[0].ID)
	if err != nil || row.GetCredential(auth.MultiProxyCredentialKey) != "" {
		t.Fatal("revival set multi_proxy")
	}
}

func TestMultiProxySchedulerAndResponses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	cfg := multiProxyFixture(t, db)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	if err := store.LoadAccountByID(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db, store: store}
	patch := func(body string) {
		t.Helper()
		if rec := patchAccountScheduler(t, h, id, body); rec.Code != http.StatusOK {
			t.Fatalf("scheduler status = %d", rec.Code)
		}
	}
	patch(`{"proxy_url":"http://127.0.0.1:18080","base_concurrency_override":3}`)
	patch(`{"multi_proxy":` + cfg + `,"base_concurrency_override":7,"proxy_url":null}`)
	patch(`{"score_bias_override":11}`)
	if got := store.FindByID(id).GetBaseConcurrencyEffective(); got != 7 {
		t.Fatalf("runtime concurrency = %d, want 7", got)
	}
	page := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex")
	lite := invokeListAccounts(t, h, "/api/admin/accounts?view=lite&channel=codex")
	detail := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(detail)
	c.Params = gin.Params{{Key: "id", Value: strconv.FormatInt(id, 10)}}
	c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/admin/accounts/%d", id), nil)
	h.GetAccount(c)
	for name, rec := range map[string]*httptest.ResponseRecorder{"page": page, "lite": lite, "detail": detail} {
		item := gjson.ParseBytes(rec.Body.Bytes())
		if name != "detail" {
			item = item.Get("accounts.0")
		}
		if rec.Code != http.StatusOK || item.Get("multi_proxy").Raw != cfg || item.Get("proxy_url").String() != "http://127.0.0.1:18080" {
			t.Errorf("%s did not return both proxy settings", name)
		}
		if name != "lite" && (item.Get("base_concurrency_effective").Int() != 7 || item.Get("base_concurrency_override").Int() != 3) {
			t.Errorf("%s lost effective or manual concurrency", name)
		}
	}
	patch(`{"multi_proxy":{"enabled":false}}`)
	row, err := db.GetAccountByID(context.Background(), id)
	if err != nil || row.ProxyURL != "http://127.0.0.1:18080" || row.BaseConcurrencyOverride.Int64 != 3 || auth.ParseMultiProxyConfig(row.GetCredential(auth.MultiProxyCredentialKey)).Enabled {
		t.Fatal("disabling did not restore the manual settings")
	}
	if got := store.FindByID(id).GetBaseConcurrencyEffective(); got != 3 {
		t.Fatalf("runtime concurrency after disabling = %d, want 3", got)
	}
}

func TestMultiProxyCapacityAndBindingsAfterProxyChanges(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	cfg := multiProxyFixture(t, db)
	first := gjson.Get(cfg, "proxies.0.proxy_id").Int()
	second := gjson.Get(cfg, "proxies.1.proxy_id").Int()
	secondURL := findAdminProxyRow(t, db, second).URL
	h := &Handler{db: db, store: newAdminProxyTestStore(t, db)}
	body := fmt.Sprintf(`{"refresh_token":"synthetic-one\nsynthetic-two","skip_refresh":true,"proxy_url":%q,"multi_proxy":%s}`, secondURL, cfg)
	if rec := postMultiProxyRequest(h.AddAccount, "/api/admin/accounts", body); rec.Code != http.StatusOK {
		t.Fatalf("add status = %d", rec.Code)
	}
	// 同时覆盖有调度快照和仅有数据库记录的账号。
	h.store.RemoveAccount(accountRowByRefreshToken(t, db, "synthetic-two").ID)
	router := gin.New()
	router.GET("/accounts", h.ListAccounts)
	router.GET("/accounts/:id", h.GetAccount)
	router.GET("/proxies", h.ListProxies)
	router.PATCH("/proxies/:id", h.UpdateProxy)
	router.DELETE("/proxies/:id", h.DeleteProxy)
	request := func(method, path, body string) gjson.Result {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d", method, path, rec.Code)
		}
		return gjson.ParseBytes(rec.Body.Bytes())
	}
	checkCapacity := func(want int64) {
		t.Helper()
		page := request(http.MethodGet, "/accounts?view=page&channel=codex", "").Get("accounts").Array()
		if len(page) != 2 {
			t.Fatalf("page returned %d accounts", len(page))
		}
		for _, item := range page {
			id := item.Get("id").String()
			detail := request(http.MethodGet, "/accounts/"+id, "")
			for view, row := range map[string]gjson.Result{"page": item, "detail": detail} {
				got := row.Get("base_concurrency_effective")
				if !got.Exists() || got.Int() != want || row.Get("multi_proxy").Raw != cfg {
					t.Errorf("%s account %s capacity = %s, want %d with original bindings", view, id, got.Raw, want)
				}
			}
		}
	}
	checkCapacity(7)
	request(http.MethodPatch, fmt.Sprintf("/proxies/%d", first), `{"enabled":false}`)
	checkCapacity(5)
	request(http.MethodDelete, fmt.Sprintf("/proxies/%d", second), "")
	replacement := insertMultiProxyFixture(t, db, secondURL)
	checkCapacity(0)
	lite := request(http.MethodGet, "/accounts?view=lite&channel=codex", "").Get("accounts").Array()
	if len(lite) != 2 || lite[0].Get("multi_proxy").Raw != cfg || lite[1].Get("multi_proxy").Raw != cfg {
		t.Error("lite lost the original proxy IDs")
	}
	proxies := request(http.MethodGet, "/proxies", "").Get("proxies")
	for id, want := range map[int64]int64{first: 2, replacement: 0} {
		got := proxies.Get(fmt.Sprintf("#(id==%d).bound_count", id))
		if !got.Exists() || got.Int() != want {
			t.Errorf("proxy %d bound_count = %s, want %d", id, got.Raw, want)
		}
	}
}

func TestMultiProxyDrainingCapacity(t *testing.T) {
	db := newTestAdminDB(t)
	cfg := multiProxyFixture(t, db)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db, store: store}
	if rec := patchAccountScheduler(t, h, id, `{"multi_proxy":`+cfg+`}`); rec.Code != http.StatusOK {
		t.Fatalf("configure pool exits: status %d", rec.Code)
	}
	row, err := db.GetAccountByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	first := gjson.Get(cfg, "proxies.0.proxy_id").Int()
	for _, fields := range []string{`"draining_ids":null`, fmt.Sprintf(`"draining_ids":[%d,%d]`, first, first)} {
		body := fmt.Sprintf(`{%s,"expected_revision":%q}`, fields, row.EgressRevision())
		if rec := patchAccountScheduler(t, h, id, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid drain: status %d", rec.Code)
		}
	}
	body := fmt.Sprintf(`{"draining_ids":[%d],"expected_revision":%q}`, first, row.EgressRevision())
	if rec := patchAccountScheduler(t, h, id, body); rec.Code != http.StatusOK {
		t.Fatalf("drain pool exit: status %d", rec.Code)
	}
	for _, unloaded := range []bool{false, true} {
		if unloaded {
			store.RemoveAccount(id)
		}
		page := invokeListAccounts(t, h, "/api/admin/accounts?view=page&channel=codex")
		item := gjson.GetBytes(page.Body.Bytes(), "accounts.0")
		if page.Code != http.StatusOK || item.Get("multi_proxy").Raw != cfg || item.Get("base_concurrency_effective").Int() != 5 {
			t.Fatalf("unloaded=%t: draining exit counted or editable config changed", unloaded)
		}
	}
}

func TestMultiProxyMonitorEndpoint(t *testing.T) {
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	const address = "socks5h://synthetic:secret@example.invalid:9090"
	account := &auth.Account{DBID: 9001, AccessToken: "synthetic"}
	account.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{
		{ProxyURL: address, Concurrency: 3},
	}})
	store.AddAccount(account)
	store.AddAccount(&auth.Account{DBID: 9002, AccessToken: "other"})
	h := &Handler{store: store}
	lease := account.AcquireMultiProxy(t.Context(), "key", "", 0, false, nil)
	if lease == nil {
		t.Fatal("manual route unavailable")
	}
	defer lease.Release()
	lease.RecordResult(0, "dial_timeout")
	ids := make([]string, accountListPageMax+1)
	for i := range ids {
		ids[i] = strconv.Itoa(9001 + i)
	}
	for selection, want := range map[string]int{
		"9001,9002,9003": 200, "": 400, "x": 400, "0": 400,
		strings.Join(ids[:accountListPageMax], ","): 200,
		strings.Join(ids, ","):                      400,
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/accounts/proxy-monitor?ids="+selection, nil)
		h.GetAccountProxyMonitor(c)
		if w.Code != want || strings.Contains(w.Body.String(), "secret") {
			t.Fatalf("unexpected status %d or leaked credential", w.Code)
		}
		if want == 200 {
			items := gjson.Get(w.Body.String(), "accounts")
			exit := items.Get("9001.exits.0")
			if len(items.Map()) != 1 || exit.Get("total_dial_timeouts").Int() != 1 || exit.Get("occupied").Int() != 1 || exit.Get("endpoint").String() != "socks5h://example.invalid:9090" {
				t.Fatal("incorrect per-account snapshot")
			}
		}
	}
}

func TestMultiProxyManualExits(t *testing.T) {
	ctx := t.Context()
	db := newTestAdminDB(t)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	store.SetProxyPoolEnabled(true)
	if err := store.LoadAccountByID(ctx, id); err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db, store: store}
	const first = "socks5://first.invalid:1080"
	const second = "http://second.invalid:8080"
	const cfg = `{"enabled":true,"proxies":[{"proxy_url":"` + first + `","concurrency":1},{"proxy_url":"` + second + `","concurrency":2}]}`
	patch := func(config string) {
		t.Helper()
		rec := patchAccountScheduler(t, h, id, `{"multi_proxy":`+config+`}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("scheduler status %d", rec.Code)
		}
	}
	patch(cfg)
	account := store.FindByID(id)
	if account.GetBaseConcurrencyEffective() != 3 || store.ResolveProxyForAccount(account) != first {
		t.Fatal("manual routes did not take effect with an empty pool")
	}
	var leases []*auth.MultiProxyLease
	for _, url := range []string{first, second, second} {
		lease := account.AcquireMultiProxy(ctx, "manual", url, 0, true, nil)
		if lease == nil || lease.URL != url || lease.ProxyID >= 0 || account.MultiProxyURL(lease.ProxyID) != url {
			t.Fatal("manual lease lost its route")
		}
		leases = append(leases, lease)
	}
	row, err := db.GetAccountByID(ctx, id)
	if err != nil || row.GetCredential(auth.MultiProxyCredentialKey) != cfg {
		t.Fatal("manual entries did not round trip")
	}
	store.ApplyAccountMultiProxy(id, auth.ParseMultiProxyConfig(row.GetCredential(auth.MultiProxyCredentialKey)))
	if extra := account.AcquireMultiProxy(ctx, "overflow", "", 0, false, nil); extra != nil {
		extra.Release()
		t.Fatal("reload lost occupied slots")
	}
	const replacement = `{"enabled":true,"proxies":[{"proxy_url":"unparsed-address","concurrency":2}]}`
	if rec := patchAccountScheduler(t, h, id, `{"multi_proxy":`+replacement+`}`); rec.Code != http.StatusConflict {
		t.Fatal("quick edit replaced occupied exits")
	}
	for _, lease := range leases {
		lease.Release()
	}
	patch(replacement)
	if !account.MultiProxyEnabled() || store.AccountHasUsableEgress(account) {
		t.Fatal("unparseable manual exit must not dispatch directly")
	}
	if rows, err := db.ListProxies(ctx); err != nil || len(rows) != 0 {
		t.Fatal("manual exits registered in the shared pool")
	}
}

func TestMultiProxyRejectsInvalidRequestsBeforeWrite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	db := newTestAdminDB(t)
	h := &Handler{db: db}
	id := insertTestAccount(t, db)
	cfg := multiProxyFixture(t, db)
	disabledID := insertMultiProxyFixture(t, db, "http://127.0.0.1:18083")
	disabled := false
	if err := db.UpdateProxy(ctx, disabledID, nil, nil, &disabled); err != nil {
		t.Fatal(err)
	}
	const failedURL = "http://127.0.0.1:18084"
	failedID := insertMultiProxyFixture(t, db, failedURL)
	if err := db.UpdateProxyTestResult(ctx, failedID, failedURL, database.ProxyTestStatusError, "", "", 0); err != nil {
		t.Fatal(err)
	}
	invalidID := insertMultiProxyFixture(t, db, "invalid://fixture.invalid")
	for name, entries := range map[string]string{
		"empty":     `[]`,
		"bad-id":    `[{"proxy_id":0,"concurrency":1}]`,
		"both":      `[{"proxy_id":1,"proxy_url":"http://fixture.invalid:8080","concurrency":1}]`,
		"zero":      `[{"proxy_id":1,"concurrency":0}]`,
		"negative":  `[{"proxy_id":1,"concurrency":-1}]`,
		"duplicate": `[{"proxy_id":1,"concurrency":1},{"proxy_id":1,"concurrency":2}]`,
		"overflow":  `[{"proxy_id":1,"concurrency":9223372036854775807},{"proxy_id":2,"concurrency":1}]`,
		"missing":   `[{"proxy_id":999,"concurrency":1}]`,
		"disabled":  fmt.Sprintf(`[{"proxy_id":%d,"concurrency":1}]`, disabledID),
		"failed":    fmt.Sprintf(`[{"proxy_id":%d,"concurrency":1}]`, failedID),
		"bad-url":   fmt.Sprintf(`[{"proxy_id":%d,"concurrency":1}]`, invalidID),
	} {
		body := `{"base_concurrency_override":4,"multi_proxy":{"enabled":true,"proxies":` + entries + `}}`
		rec := patchAccountScheduler(t, h, id, body)
		if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "fixture.invalid") {
			t.Errorf("%s returned status %d or exposed proxy URL", name, rec.Code)
		}
	}
	for _, upstream := range []string{auth.UpstreamOpenAIResponses, auth.UpstreamClaude, "unknown"} {
		other, err := db.InsertAccountWithCredentials(ctx, "fixture", map[string]interface{}{"upstream_type": upstream}, "")
		if err != nil {
			t.Fatal(err)
		}
		if rec := patchAccountScheduler(t, h, other, `{"multi_proxy":`+cfg+`}`); rec.Code != http.StatusBadRequest {
			t.Errorf("accepted upstream %s", upstream)
		}
	}
	batch := fmt.Sprintf(`{"ids":[%d],"enabled":false,"multi_proxy":%s}`, id, cfg)
	if rec := postMultiProxyRequest(h.BatchUpdateAccounts, "/api/admin/accounts/batch-update", batch); rec.Code != http.StatusBadRequest {
		t.Fatal("batch accepted multi_proxy")
	}
	previous := auth.ResinEgressEnabled()
	auth.SetResinEgressEnabled(true)
	t.Cleanup(func() { auth.SetResinEgressEnabled(previous) })
	if rec := patchAccountScheduler(t, h, id, `{"multi_proxy":`+cfg+`}`); rec.Code != http.StatusBadRequest {
		t.Fatal("enabled multi_proxy while Resin controls egress")
	}
	for path, handler := range map[string]gin.HandlerFunc{"/api/admin/accounts": h.AddAccount, "/api/admin/accounts/at": h.AddATAccount} {
		body := `{"refresh_token":"synthetic-rt","access_token":"synthetic-opaque","skip_refresh":true,"multi_proxy":` + cfg + `}`
		rec := postMultiProxyRequest(handler, path+"?stream=true", body)
		if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "data:") {
			t.Errorf("%s started streaming before validation", path)
		}
	}
	rows, err := db.ListActive(ctx)
	if err != nil || len(rows) != 4 || !rows[0].Enabled || rows[0].BaseConcurrencyOverride.Valid || rows[0].GetCredential(auth.MultiProxyCredentialKey) != "" {
		t.Fatal("invalid request changed account state")
	}
}
