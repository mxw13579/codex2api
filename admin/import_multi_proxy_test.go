package admin

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

func newImportMultiProxyFixture(t *testing.T) (*Handler, *gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := newTestAdminDB(t)
	const cfg = `{"enabled":true,"proxies":[{"proxy_url":"socks5://first.invalid:1080","concurrency":2},{"proxy_url":"http://second.invalid:8080","concurrency":5}]}`
	h := &Handler{db: db, store: newAdminProxyTestStore(t, db), adminSecretEnv: "import-fixture-admin"}
	// 只排队预热，核对入池后的账号，不启动换令牌或用量探测。
	h.importProbeWorkers = h.importProbeWorkerCapacity()
	return h, testFolderImportRouter(h), cfg
}

func TestImportMultiProxyFormats(t *testing.T) {
	const jsonFile = `[{"refresh_token":"fixture-rt-a","access_token":"fixture-at-a","multi_proxy":{"enabled":false}},
		{"refresh_token":"fixture-rt-b","access_token":"fixture-at-b"}]`
	const singleProxy = "http://single.invalid:8080"
	for _, tc := range []struct{ format, content string }{
		{"txt", "fixture-rt-a\nfixture-rt-b"},
		{"at_txt", "fixture-at-a\nfixture-at-b"},
		{"json", jsonFile},
		{"json_at", jsonFile},
	} {
		t.Run(tc.format, func(t *testing.T) {
			h, router, cfg := newImportMultiProxyFixture(t)
			opts := map[string]string{"format": tc.format, "proxy_url": singleProxy, "multi_proxy": cfg}
			files := []string{tc.content}
			result := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, files, opts))
			if result.Success != 2 || result.Failed != 0 {
				t.Fatalf("created = %d, failed = %d", result.Success, result.Failed)
			}
			opts["multi_proxy"] = `{"enabled":false}`
			replay := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, files, opts))
			if replay.Duplicate != 2 {
				t.Fatalf("duplicates = %d, want 2", replay.Duplicate)
			}
			rows, err := h.db.ListActive(context.Background())
			if err != nil || len(rows) != 2 {
				t.Fatalf("active accounts = %d, err = %v", len(rows), err)
			}
			for _, row := range rows {
				if row.GetCredential(auth.MultiProxyCredentialKey) != cfg || row.ProxyURL != singleProxy {
					t.Fatalf("account %d lost proxy settings", row.ID)
				}
				account := h.store.FindByID(row.ID)
				if account == nil || !account.MultiProxyEnabled() || account.GetBaseConcurrencyEffective() != 7 {
					t.Fatalf("account %d missing runtime multi_proxy", row.ID)
				}
			}
		})
	}
}

func TestImportMultiProxyIgnoresFileAndPreservesOAuthUpdate(t *testing.T) {
	h, router, cfg := newImportMultiProxyFixture(t)
	identity := makeOAuthTestIDToken("fixture@example.invalid", "fixture-workspace", "team")
	file := func(token string) string {
		return fmt.Sprintf(`{"accounts":[{"multi_proxy":%s,"credentials":{"multi_proxy":%s,"id_token":%q,"refresh_token":%q}}]}`, cfg, cfg, identity, token)
	}
	opts := map[string]string{"format": "json", "import_proxy": "true"}
	created := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, []string{file("fixture-rt-a")}, opts))
	if created.Success != 1 || len(created.CreatedIDs) != 1 {
		t.Fatal("expected one new OAuth account")
	}
	opts["multi_proxy"] = cfg
	updated := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "", "", 0, []string{file("fixture-rt-b")}, opts))
	if updated.Updated != 1 {
		t.Fatalf("updated = %d, want 1", updated.Updated)
	}
	row, err := h.db.GetAccountByID(context.Background(), created.CreatedIDs[0])
	if err != nil || row.GetCredential(auth.MultiProxyCredentialKey) != "" {
		t.Fatal("file metadata or OAuth update enabled multi_proxy")
	}
}

func TestImportMultiProxyFolderBatches(t *testing.T) {
	h, router, cfg := newImportMultiProxyFixture(t)
	opts := map[string]string{"format": "json_at", "multi_proxy": cfg}
	first := testFolderImportRequest(t, router, h.adminSecretEnv, "stage", "", 0, []string{`{"access_token":"fixture-at-a"}`}, opts)
	session := first.Header().Get(accountImportSessionHeader)
	if first.Code != http.StatusNoContent || session == "" {
		t.Fatalf("stage status = %d", first.Code)
	}
	last := testFolderImportRequest(t, router, h.adminSecretEnv, "stage-last", session, 1, []string{`{"access_token":"fixture-at-b"}`}, nil)
	if last.Code != http.StatusNoContent {
		t.Fatalf("stage-last status = %d", last.Code)
	}
	for i := range 2 {
		if w := testFolderImportRequest(t, router, h.adminSecretEnv, "prepare", session, i, nil, nil); w.Code != http.StatusNoContent {
			t.Fatalf("prepare %d status = %d", i, w.Code)
		}
	}
	for i := range 2 {
		result := testFolderImportResult(t, testFolderImportRequest(t, router, h.adminSecretEnv, "commit", session, i, nil, nil))
		if result.Success != 1 || len(result.CreatedIDs) != 1 {
			t.Fatalf("batch %d expected one new account", i)
		}
		row, err := h.db.GetAccountByID(context.Background(), result.CreatedIDs[0])
		if err != nil || row.GetCredential(auth.MultiProxyCredentialKey) != cfg {
			t.Fatalf("batch %d lost first-stage multi_proxy", i)
		}
	}
}

func TestImportMultiProxyInvalidBeforeWrite(t *testing.T) {
	h, router, _ := newImportMultiProxyFixture(t)
	files := []string{`[{"refresh_token":"fixture-rt-a"},{"refresh_token":"fixture-rt-b"}]`}
	opts := map[string]string{"format": "json", "multi_proxy": `{"enabled":true,"proxies":[]}`}
	for _, phase := range []string{"", "stage"} {
		w := testFolderImportRequest(t, router, h.adminSecretEnv, phase, "", 0, files, opts)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("phase %q status = %d, want 400", phase, w.Code)
		}
	}
	if rows, err := h.db.ListActive(context.Background()); err != nil || len(rows) != 0 {
		t.Fatalf("active accounts = %d, err = %v", len(rows), err)
	}
}
