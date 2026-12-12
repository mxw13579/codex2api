package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/codex2api/auth"
)

func TestMultiProxyRetireHTTPRoute(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	account := &auth.Account{DBID: 910876}
	defer RetireAccountHTTPClients(account.ID())
	const healthy = "http://healthy.invalid"
	const removed = "http://removed.invalid"
	keep := getPooledClient(account, healthy)
	old := getPooledClient(account, removed)
	RetireAccountHTTPClients(account.ID(), removed)
	if keep != getPooledClient(account, healthy) || old == getPooledClient(account, removed) {
		t.Fatal("retirement should replace only the removed HTTP route")
	}
}

func TestRetireAccountHTTPClients(t *testing.T) {
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	a := &auth.Account{DBID: 910874}
	b := &auth.Account{DBID: 910875}
	t.Cleanup(func() {
		RetireAccountHTTPClients(a.ID())
		RetireAccountHTTPClients(b.ID())
	})
	client := getPooledClient(a, "")
	bound := getPooledClientForRoute(a, "http://test.invalid", true)
	maintenance := getCodexMaintenanceClient(a, "")
	resin := getResinHTTPClient(a)
	other := getPooledClient(b, "")

	resume := make(chan struct{})
	finish := sync.OnceFunc(func() { close(resume) })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-resume
		_, _ = io.WriteString(w, "complete")
	}))
	defer upstream.Close()
	defer finish()
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	RetireAccountHTTPClients(a.ID())
	finish()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "complete" {
		t.Fatalf("in-flight body = %q, err = %v", body, err)
	}
	if getPooledClient(a, "") == client || getPooledClientForRoute(a, "http://test.invalid", true) == bound ||
		getCodexMaintenanceClient(a, "") == maintenance || getResinHTTPClient(a) == resin {
		t.Fatal("retired account still has a pooled client")
	}
	if getPooledClient(b, "") != other {
		t.Fatal("another account lost its pooled client")
	}
}
