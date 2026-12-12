package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	manualEgressA = "http://a.invalid:8080"
	manualEgressB = "socks5://b.invalid:1080"
	manualEntryA  = `{"proxy_url":"` + manualEgressA + `","concurrency":1}`
	manualEntryB  = `{"proxy_url":"` + manualEgressB + `","concurrency":1}`
)

func manualProxyFields(entries ...string) string {
	return `"multi_proxy":{"enabled":true,"proxies":[` + strings.Join(entries, ",") + `]}`
}

type manualEgressFixture struct {
	h  *Handler
	id int64
}

func newManualEgressFixture(t *testing.T, db *database.DB) manualEgressFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	id := insertTestAccount(t, db)
	store := newAdminProxyTestStore(t, db)
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	return manualEgressFixture{h: &Handler{db: db, store: store}, id: id}
}

func (f manualEgressFixture) patch(t *testing.T, fields, revision string, want int) {
	t.Helper()
	if revision != "" {
		fields += fmt.Sprintf(`,"expected_revision":%q`, revision)
	}
	rec := patchAccountScheduler(t, f.h, f.id, `{`+fields+`}`)
	if rec.Code != want {
		t.Fatalf("PATCH scheduler returned %d, want %d", rec.Code, want)
	}
}

type manualDrainState struct {
	drainingIndexes  []int64
	removableIndexes []int64
	drainingIDs      []int64
	removableIDs     []int64
}

func (f manualEgressFixture) detail(t *testing.T, want manualDrainState) string {
	t.Helper()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	id := strconv.FormatInt(f.id, 10)
	c.Params = gin.Params{{Key: "id", Value: id}}
	c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/accounts/"+id, nil)
	f.h.GetAccount(c)
	item := gjson.ParseBytes(rec.Body.Bytes())
	runtime := item.Get("egress_runtime")
	revision := runtime.Get("revision")
	if rec.Code != http.StatusOK || revision.Type != gjson.String || revision.String() == "" {
		t.Fatalf("GET account returned %d or missing egress revision", rec.Code)
	}
	if item.Get("multi_proxy.draining_ids").Exists() || item.Get("multi_proxy.draining_indexes").Exists() {
		t.Fatal("drain state leaked into the editable multi_proxy config")
	}
	check := func(field string, expected []int64) {
		t.Helper()
		got := runtime.Get(field)
		values := got.Array()
		if !got.IsArray() || len(values) != len(expected) {
			t.Fatalf("egress_runtime.%s must be an array of length %d, got %d entries", field, len(expected), len(values))
		}
		for i, value := range values {
			if value.Raw != strconv.FormatInt(expected[i], 10) {
				t.Fatalf("egress_runtime.%s[%d] must be the integer %d", field, i, expected[i])
			}
		}
	}
	check("draining_indexes", want.drainingIndexes)
	check("removable_indexes", want.removableIndexes)
	check("draining_ids", want.drainingIDs)
	check("removable_ids", want.removableIDs)
	return revision.String()
}

func TestMultiProxyManualGuardedDrain(t *testing.T) {
	f := newManualEgressFixture(t, newTestAdminDB(t))
	store := f.h.store
	account := store.FindByID(f.id)
	f.patch(t, fmt.Sprintf(`"proxy_url":%q`, manualEgressA), "", 200)
	store.BindSessionAffinity("fixed", account, manualEgressA)
	var retired [][]string
	store.SetAccountConnectionRetirer(func(id int64, urls ...string) {
		if id != f.id {
			t.Errorf("retired connections for unexpected account %d", id)
		}
		retired = append(retired, urls)
	})
	fixed := f.detail(t, manualDrainState{})
	f.patch(t, manualProxyFields(manualEntryA, manualEntryB), fixed, 200)
	if len(retired) != 0 || store.SessionProxyForAccount("fixed", f.id) != manualEgressA {
		t.Fatal("promotion lost the fixed manual connection or its affinity")
	}
	onlyA := manualProxyFields(manualEntryA)
	current := f.detail(t, manualDrainState{})
	f.patch(t, onlyA, current, 409)

	lease := account.AcquireMultiProxy(t.Context(), "existing", manualEgressB, 0, true, nil)
	if lease == nil || lease.URL != manualEgressB {
		t.Fatal("failed to occupy B before drain")
	}
	defer lease.Release()
	if lease.ProxyID >= 0 {
		t.Fatal("manual route must have a negative runtime ID")
	}
	f.patch(t, fmt.Sprintf(`"draining_ids":[%d]`, lease.ProxyID), current, 400)
	f.patch(t, `"draining_indexes":[1]`, current, 200)
	beforeReorder := f.detail(t, manualDrainState{drainingIndexes: []int64{1}})
	if err := f.h.reloadTokenAccount(t.Context(), f.id, "import_test"); err != nil {
		t.Fatal(err)
	}
	if store.FindByID(f.id) != account {
		t.Fatal("credential reload replaced an account with a live route lease")
	}
	f.patch(t, onlyA, "", 409)
	f.patch(t, onlyA, beforeReorder, 409)
	f.patch(t, manualProxyFields(manualEntryB, manualEntryA), beforeReorder, 200)
	busy := manualDrainState{drainingIndexes: []int64{0}}
	reordered := f.detail(t, busy)
	f.patch(t, `"draining_indexes":[1]`, beforeReorder, 409)
	f.patch(t, onlyA, reordered, 409)
	if extra := account.AcquireMultiProxy(t.Context(), "existing", manualEgressB, 0, true, nil); extra != nil {
		extra.Release()
		t.Fatal("reordering released the occupied slot on B")
	}
	lease.Release()

	// B 已空闲，即使显式偏好 B，新流量也只能使用 A。占满 A 后不能回落到 B。
	fresh := account.AcquireMultiProxy(t.Context(), "fresh", manualEgressB, 0, false, nil)
	if fresh == nil || fresh.URL != manualEgressA {
		t.Fatal("drain did not follow B across reorder")
	}
	defer fresh.Release()
	if extra := account.AcquireMultiProxy(t.Context(), "overflow", "", 0, false, nil); extra != nil {
		extra.Release()
		t.Fatal("new traffic used B while A was full")
	}
	store.BindSessionAffinity("existing", account, manualEgressB)
	continuation := account.AcquireMultiProxy(t.Context(), "existing", manualEgressB, 0, true, nil)
	if continuation == nil || continuation.URL != manualEgressB {
		t.Fatal("draining B rejected strict continuation")
	}
	continuation.Release()
	f.patch(t, onlyA, f.detail(t, busy), 409)
	store.UnbindSessionAffinity("existing", f.id)
	idle := manualDrainState{drainingIndexes: []int64{0}, removableIndexes: []int64{0}}
	f.patch(t, `"draining_indexes":[]`, f.detail(t, idle), 200)
	cancelled := f.detail(t, manualDrainState{})
	resumed := account.AcquireMultiProxy(t.Context(), "resumed", "", 0, false, nil)
	if resumed == nil || resumed.URL != manualEgressB {
		t.Fatal("cancelling drain did not reopen B for new traffic")
	}
	resumed.Release()

	f.patch(t, `"draining_indexes":[0]`, cancelled, 200)
	removable := f.detail(t, idle)
	// 此时 B 确实可删，旧版本应仅因版本冲突而失败。
	f.patch(t, onlyA, beforeReorder, 409)
	if len(retired) != 0 || f.detail(t, idle) != removable {
		t.Fatal("drain, reorder or stale deletion changed retained connections or revision")
	}
	f.patch(t, onlyA, removable, 200)
	f.detail(t, manualDrainState{})
	if len(retired) != 1 || len(retired[0]) != 1 || retired[0][0] != manualEgressB {
		t.Fatal("removal must retire exactly B")
	}
	if account.MultiProxyURL(lease.ProxyID) != "" || account.MultiProxyURL(fresh.ProxyID) != manualEgressA {
		t.Fatal("removal left B configured or lost A")
	}
	if store.SessionProxyForAccount("fixed", f.id) != manualEgressA {
		t.Fatal("removal lost the fixed affinity on A")
	}
}

func TestMultiProxyManualDrainValidation(t *testing.T) {
	f := newManualEgressFixture(t, newTestAdminDB(t))
	both := manualProxyFields(manualEntryA, manualEntryB)
	f.patch(t, both, "", 200)
	revision := f.detail(t, manualDrainState{})
	f.patch(t, `"draining_indexes":[1]`, "", 400)
	for name, fields := range map[string]string{
		"null":          `"draining_indexes":null`,
		"negative":      `"draining_indexes":[-1]`,
		"out-of-range":  `"draining_indexes":[2]`,
		"duplicate":     `"draining_indexes":[1,1]`,
		"with-ids":      `"draining_indexes":[1],"draining_ids":[]`,
		"with-config":   `"draining_indexes":[1],` + both,
		"zero-proxy-id": `"draining_ids":[0]`,
	} {
		t.Run(name, func(t *testing.T) {
			f.patch(t, fields, revision, 400)
		})
	}
	if f.detail(t, manualDrainState{}) != revision {
		t.Fatal("invalid drain changed the persisted revision")
	}
}

func TestMultiProxyMixedDrainIndexesAndPoolIDs(t *testing.T) {
	db := newTestAdminDB(t)
	const poolURL = "http://pool.invalid:8080"
	poolID := insertMultiProxyFixture(t, db, poolURL)
	poolEntry := fmt.Sprintf(`{"proxy_id":%d,"concurrency":1}`, poolID)
	f := newManualEgressFixture(t, db)
	account := f.h.store.FindByID(f.id)
	f.patch(t, manualProxyFields(poolEntry, manualEntryB), "", 200)
	setPoolEnabled := func(enabled bool) {
		t.Helper()
		if err := db.UpdateProxy(t.Context(), poolID, nil, nil, &enabled); err != nil {
			t.Fatal(err)
		}
		if err := f.h.store.ReloadProxyPool(); err != nil {
			t.Fatal(err)
		}
	}
	// 池出口暂不可用时，B 是唯一运行时路由，持久化下标仍为 1。
	setPoolEnabled(false)
	if account.MultiProxyURL(poolID) != "" || account.GetBaseConcurrencyEffective() != 1 {
		t.Fatal("expected only the manual route to be available")
	}
	f.patch(t, `"draining_indexes":[1]`, f.detail(t, manualDrainState{}), 200)
	manual := manualDrainState{drainingIndexes: []int64{1}, removableIndexes: []int64{1}}
	f.detail(t, manual)
	if lease := account.AcquireMultiProxy(t.Context(), "fresh", "", 0, false, nil); lease != nil {
		lease.Release()
		t.Fatal("manual drain used the filtered route list as its index base")
	}
	setPoolEnabled(true)
	f.patch(t, `"draining_indexes":[]`, f.detail(t, manual), 200)

	lease := account.AcquireMultiProxy(t.Context(), "pool", poolURL, 0, true, nil)
	if lease == nil || lease.ProxyID != poolID {
		t.Fatal("pool route unavailable after reload")
	}
	defer lease.Release()
	f.patch(t, fmt.Sprintf(`"draining_ids":[%d]`, poolID), f.detail(t, manualDrainState{}), 200)
	pool := manualDrainState{drainingIndexes: []int64{0}, drainingIDs: []int64{poolID}}
	f.detail(t, pool)
	lease.Release()
	pool.removableIndexes = []int64{0}
	pool.removableIDs = []int64{poolID}
	f.patch(t, `"draining_ids":[]`, f.detail(t, pool), 200)
	f.patch(t, `"draining_indexes":[0]`, f.detail(t, manualDrainState{}), 200)
	f.patch(t, manualProxyFields(manualEntryB), f.detail(t, pool), 200)
	f.detail(t, manualDrainState{})
}
