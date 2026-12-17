package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/config"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func newMultiProxyTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "multi.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func registerMultiProxyEntry(t *testing.T, db *database.DB, route string, limit int64) auth.MultiProxyEntry {
	t.Helper()
	id, err := db.InsertProxy(t.Context(), route, "")
	if err != nil {
		t.Fatal(err)
	}
	return auth.MultiProxyEntry{ProxyID: id, Concurrency: limit}
}

func newMultiProxyTestStore(t *testing.T, settings *database.SystemSettings, limit int64, routes ...string) (*auth.Store, auth.MultiProxyConfig, *database.DB) {
	t.Helper()
	db := newMultiProxyTestDB(t)
	store := auth.NewStore(db, nil, settings)
	t.Cleanup(store.Stop)
	cfg := auth.MultiProxyConfig{Enabled: true}
	for _, route := range routes {
		cfg.Proxies = append(cfg.Proxies, registerMultiProxyEntry(t, db, route, limit))
	}
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	return store, cfg, db
}

func newMultiProxyResponsesStore(t *testing.T, a, b *spAcceptanceHarness) (*auth.Store, *auth.Account) {
	t.Helper()
	db := newMultiProxyTestDB(t)
	settings, err := json.Marshal(auth.MultiProxyConfig{
		Enabled: true,
		Proxies: []auth.MultiProxyEntry{registerMultiProxyEntry(t, db, a.proxyURL, 1), registerMultiProxyEntry(t, db, b.proxyURL, 2)},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A saturated request triggers dispatch reconciliation against SQLite.
	id, err := db.InsertAccountWithCredentials(t.Context(), "synthetic", map[string]any{
		"access_token": "synthetic-access", "plan_type": "pro", auth.MultiProxyCredentialKey: string(settings),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 1})
	t.Cleanup(store.Stop)
	store.SetMaxRetries(0)
	store.SetMaxRateLimitRetries(0)
	store.SetProxyPoolEnabled(true)
	store.SetAffinityMode(auth.AffinityModeStrict)
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	if err := store.LoadAccountByID(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	account := store.FindByID(id)
	seedMultiProxyTransports(t, account, a, b)
	return store, account
}

func seedMultiProxyTransports(t *testing.T, account *auth.Account, routes ...*spAcceptanceHarness) {
	t.Helper()
	seed := func(key string, entry *poolEntry) {
		old, existed := clientPool.Swap(key, entry)
		t.Cleanup(func() {
			if existed {
				clientPool.Store(key, old)
			} else {
				clientPool.Delete(key)
			}
		})
	}
	// Share the harness transports with the SQLite account. Catch even an
	// attempted direct send before any socket can be opened.
	deny := rootTurnRerollRoundTripper(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected direct request")
		return nil, errors.New("direct request denied")
	})
	for _, prefix := range []string{"", "account-bound|"} {
		for _, route := range routes {
			entry, ok := clientPool.Load(prefix + clientPoolKey(route.account, route.proxyURL, codexTransportModeStandard))
			if !ok {
				t.Fatal("missing loopback transport")
			}
			seed(prefix+clientPoolKey(account, route.proxyURL, codexTransportModeStandard), entry.(*poolEntry))
		}
		entry := &poolEntry{client: &http.Client{Transport: deny}}
		entry.touch()
		seed(prefix+clientPoolKey(account, "", codexTransportModeStandard), entry)
		seed(prefix+clientPoolKey(routes[0].account, "", codexTransportModeStandard), entry)
	}
}

func TestMultiProxyDispatchAfterUnauthorizedReimport(t *testing.T) {
	withResin(t, nil)
	ctx := t.Context()
	store, cfg, db := newMultiProxyTestStore(t, &database.SystemSettings{MaxConcurrency: 2}, 1,
		"http://127.0.0.1:18081", "http://127.0.0.1:18082")
	routes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.InsertAccountWithCredentials(ctx, "team", map[string]any{
		"access_token": "old", "plan_type": "self_serve_business_prolite", auth.MultiProxyCredentialKey: string(routes),
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LoadAccountByID(ctx, id); err != nil {
		t.Fatal(err)
	}
	account := store.FindByID(id)
	busy := account.AcquireMultiProxy(ctx, "existing", "", 0, false, nil)
	if busy == nil {
		t.Fatal("expected an in-flight route")
	}
	defer busy.Release()

	// The HTTP 401 path sets Disabled in addition to recording the cooldown.
	h := &Handler{store: store, db: db}
	h.applyCooldown(account, http.StatusUnauthorized, []byte(`{"error":{"code":"token_invalidated"}}`), nil)
	if err := store.ReloadTokenAccount(ctx, id); err != nil {
		t.Fatal(err)
	}
	if account.IsAvailable() {
		t.Fatal("reload cleared an unresolved authorization cooldown")
	}
	if err := db.UpdateOAuthAccountCredentials(ctx, id, map[string]any{"access_token": "fresh"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.ClearError(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := store.ReloadTokenAccount(ctx, id); err != nil {
		t.Fatal(err)
	}
	selected := store.Next()
	if selected != account || selected.GetAccessToken() != "fresh" {
		t.Fatal("reimport did not restore dispatch on the original account with the new credential")
	}
	defer store.Release(selected)
	debug := selected.GetSchedulerDebugSnapshot(2)
	if !debug.LastUnauthorizedAt.IsZero() || debug.Breakdown.UnauthorizedPenalty != 0 || debug.HealthTier != string(auth.HealthTierHealthy) {
		t.Fatalf("fresh credential still penalized for the old 401: tier=%s penalty=%.2f", debug.HealthTier, debug.Breakdown.UnauthorizedPenalty)
	}
	fresh := selected.AcquireMultiProxy(ctx, "new", "", 0, false, nil)
	if fresh == nil || fresh.ProxyID == busy.ProxyID {
		t.Fatal("expected new request on the free route while the original lease is held")
	}
	defer fresh.Release()
}

func TestMultiProxyOverflowSummary(t *testing.T) {
	withResin(t, nil)
	t.Setenv("CODEX_OVERFLOW_COMPACT_TAIL_KB", "1")
	unexpected := spAcceptanceNewHarness(t, 0, nil, func(w http.ResponseWriter, _ *http.Request, _ int) {
		t.Error("summary switched proxies")
		w.WriteHeader(http.StatusBadRequest)
	})
	selected := spAcceptanceNewHarness(t, 0, nil, func(w http.ResponseWriter, _ *http.Request, _ int) {
		spAcceptanceFlush(w, spAcceptanceFrame(`{"type":"response.completed","response":{"id":"resp_summary","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"synthetic summary"}]}]}}`))
	})
	store, account := newMultiProxyResponsesStore(t, unexpected, selected)
	h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	// Keep one of the two slots busy, so the other route looks more attractive.
	busy := account.AcquireMultiProxy(t.Context(), "busy", selected.proxyURL, 0, true, nil)
	if busy == nil {
		t.Fatal("missing selected route")
	}
	defer busy.Release()
	item := `{"type":"message","role":"user","content":"` + strings.Repeat("x", 1200) + `"}`
	body := []byte(`{"model":"gpt-5.5","input":[` + strings.Repeat(item+",", 3) + item + `]}`)
	compacted, ok := h.compactOverflowResponsesBodyForRequest(c, body, overflowProxyRoute{accountID: account.ID(), url: selected.proxyURL})
	if !ok || !strings.Contains(string(compacted), "synthetic summary") || selected.calls.Load() != 1 || account.GetOccupiedRequests() != 0 {
		t.Fatalf("summary did not complete on the parent route: calls=%d occupied=%d", selected.calls.Load(), account.GetOccupiedRequests())
	}
}

func TestMultiProxyStickyTransportRetry(t *testing.T) {
	unexpected := func(http.ResponseWriter, *http.Request, int) { t.Error("unexpected HTTP request") }
	a := spAcceptanceNewHarness(t, 0, nil, unexpected)
	b := spAcceptanceNewHarness(t, 0, nil, unexpected)
	store, account := newMultiProxyResponsesStore(t, a, b)
	store.SetMaxRetries(1)
	store.SetRetryIntervalMS(0)
	store.SetTransportRetryPolicy(transportRetryPolicySticky)
	settings := CurrentRuntimeSettings()
	settings.CodexSafePreflightRetry = false
	settings.CodexForceWebsocket = true
	settings.ContinuousRetryPolicy = database.ContinuousRetryPolicy{
		Enabled:    true,
		Categories: []string{database.ContinuousRetryCategoryResponseFailed},
	}
	ApplyRuntimeSettings(settings)

	busy := account.AcquireMultiProxy(t.Context(), "busy", a.proxyURL, 0, true, nil)
	if busy == nil {
		t.Fatal("missing bound route")
	}
	defer busy.Release()
	previous := WebsocketExecuteFunc
	t.Cleanup(func() { WebsocketExecuteFunc = previous })
	var firstID int64
	calls := 0
	WebsocketExecuteFunc = func(ctx context.Context, _ *auth.Account, _ []byte, _ string, url, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		calls++
		lease, _ := ctx.Value(multiProxyLeaseContextKey{}).(*auth.MultiProxyLease)
		if lease == nil || url != b.proxyURL || lease.URL != url {
			t.Errorf("attempt %d did not use the borrowed route", calls)
			return nil, errors.New("unexpected route")
		}
		if calls == 1 {
			firstID = lease.ProxyID
			busy.Release() // The bound route is free again before the retry.
			return nil, errors.New("connection reset by peer")
		}
		if lease.ProxyID != firstID {
			t.Error("sticky retry changed proxy ID")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(spAcceptanceCompleted("resp_multi_sticky"))),
		}, nil
	}

	h := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	body := `{"model":"gpt-5.5","input":"hello","stream":true}`
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set(downstreamAffinityHeader, "multi-sticky")
	key := sessionAffinityKey(resolveRequestSessionIdentity(c.Request.Header, []byte(body)).affinityID, 0)
	store.BindSessionAffinity(key, account, a.proxyURL)
	h.Responses(c)
	if calls != 2 || recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "response.completed") {
		t.Fatalf("sticky retry failed: calls=%d status=%d", calls, recorder.Code)
	}
	if store.SessionProxyForAccount(key, account.ID()) != a.proxyURL {
		t.Fatal("borrowed route replaced durable affinity")
	}

	t.Run("account switch consumes sticky route", func(t *testing.T) {
		attempt := multiProxyAttempt{lastProxyID: firstID}
		defer attempt.release()
		attempt.rememberStickyRetry(account.ID(), b.proxyURL, account.PreserveSessionAffinity())
		var guard auth.SessionAffinityGuard
		route := multiProxyRoute{key: key, preferred: a.proxyURL, guard: &guard}
		// Switch to the harness's single-proxy account, then select the original again.
		for _, selected := range []*auth.Account{a.account, account} {
			url, ok := attempt.acquire(h, c, selected, route)
			if !ok || url != a.proxyURL || guard.PreservesExisting() {
				t.Fatal("sticky route or guard survived account switch")
			}
			attempt.release()
		}
	})
}

func TestMultiProxyMonitorNativeWS(t *testing.T) {
	withResin(t, nil)
	t.Run("pool", func(t *testing.T) {
		const route = "socks5h://127.0.0.1:1080"
		store, cfg, _ := newMultiProxyTestStore(t, nil, 2, route)
		testMultiProxyMonitorNativeWS(t, store, cfg, route)
	})
	t.Run("manual", func(t *testing.T) {
		const route = "socks5h://manual.invalid:1080"
		store := auth.NewStore(nil, nil, nil)
		t.Cleanup(store.Stop)
		cfg := auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{{ProxyURL: route, Concurrency: 2}}}
		testMultiProxyMonitorNativeWS(t, store, cfg, route)
	})
}

func testMultiProxyMonitorNativeWS(t *testing.T, store *auth.Store, cfg auth.MultiProxyConfig, route string) {
	original := WebsocketExecuteFunc
	t.Cleanup(func() { WebsocketExecuteFunc = original })
	WebsocketExecuteFunc = func(_ context.Context, _ *auth.Account, _ []byte, _, proxyURL, _ string, _ *DeviceProfileConfig, _ http.Header, _ string) (*http.Response, error) {
		if proxyURL != route {
			t.Error("unexpected egress")
		}
		return nativeWSResponse("resp_monitor_success"), nil
	}
	account := &auth.Account{DBID: 940003, AccessToken: "synthetic", PlanType: "plus"}
	account.SetMultiProxyConfig(cfg)
	store.AddAccount(account)
	handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	handler.RegisterRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	fixture := nativeWSFixture{url: "ws" + strings.TrimPrefix(server.URL, "http") + "/v1/responses"}
	conn := fixture.connect(t)
	assertNativeWSSuccess(t, nativeWSTurn(t, conn, `{"input":[{"role":"user","content":"fixture"}]}`))
	deadline := time.Now().Add(2 * time.Second)
	for {
		exit := store.MultiProxySnapshots([]int64{account.DBID}, time.Now())[account.DBID].Exits[0]
		if exit.ProxyID != cfg.Proxies[0].ProxyID || exit.RouteURL != route {
			t.Fatal("WS result attributed to the wrong route")
		}
		if exit.TotalDispatches == 1 && exit.TotalSuccess == 1 && exit.Errors60s == 0 && exit.Occupied == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("WS result: dispatched=%d success=%d errors=%d occupied=%d", exit.TotalDispatches, exit.TotalSuccess, exit.Errors60s, exit.Occupied)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMultiProxyResponses(t *testing.T) {
	withResin(t, nil)
	// Each route has its own loopback CONNECT proxy and verified TLS upstream.
	gates := []*spAcceptanceGate{spAcceptanceNewGate(), spAcceptanceNewGate()}
	newRoute := func(name string, limit int) *spAcceptanceHarness {
		return spAcceptanceNewHarness(t, 0, nil, func(w http.ResponseWriter, r *http.Request, n int) {
			id := fmt.Sprintf("resp_multi_%s_%d", name, n)
			spAcceptanceFlush(w, spAcceptanceFrame(`{"type":"response.output_text.delta","delta":"`+name+`"}`))
			if round := (n - 1) / limit; round < len(gates) && !gates[round].wait(r.Context()) {
				return
			}
			spAcceptanceFlush(w, spAcceptanceCompleted(id))
		})
	}
	a, b := newRoute("a", 1), newRoute("b", 2)
	store, account := newMultiProxyResponsesStore(t, a, b)
	oldWait := dispatchAccountWaitTimeout
	dispatchAccountWaitTimeout = 20 * time.Millisecond
	t.Cleanup(func() { dispatchAccountWaitTimeout = oldWait })
	handler := NewHandler(store, nil, &config.Config{AllowAnonymousV1: true}, nil)
	router := gin.New()
	router.POST("/v1/responses", handler.Responses)
	h := &spAcceptanceHarness{client: a.client, downstream: httptest.NewServer(router)}
	t.Cleanup(h.downstream.Close)
	for _, gate := range gates {
		t.Cleanup(gate.open)
	}
	unavailable := func(session string) {
		t.Helper()
		before := a.calls.Load() + b.calls.Load()
		h.affinitySignal = session
		resp, _, _ := h.request(t)
		if resp.StatusCode != http.StatusServiceUnavailable || a.calls.Load()+b.calls.Load() != before {
			t.Fatalf("%s: expected 503 without upstream traffic, got %d", session, resp.StatusCode)
		}
	}
	start := func(session string) (string, *bufio.Reader) {
		t.Helper()
		h.affinitySignal = session
		resp, reader, _ := h.request(t)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d", session, resp.StatusCode)
		}
		return spAcceptanceReadEnvelope(t, reader), reader
	}

	sessions := []string{"multi-1", "multi-2", "multi-3"}
	for round, gate := range gates {
		var onA, onB []string
		var readers []*bufio.Reader
		for _, session := range sessions {
			first, reader := start(session)
			readers = append(readers, reader)
			switch {
			case strings.Contains(first, `"delta":"a"`):
				onA = append(onA, session)
			case strings.Contains(first, `"delta":"b"`):
				onB = append(onB, session)
			default:
				t.Fatal("missing upstream route marker")
			}
		}
		if len(onA) != 1 || len(onB) != 2 || account.GetOccupiedRequests() != 3 {
			t.Fatalf("round %d: a=%v b=%v occupied=%d", round, onA, onB, account.GetOccupiedRequests())
		}
		if round == 1 && onA[0] != sessions[2] {
			t.Fatalf("session changed proxy: a=%v, want %s", onA, sessions[2])
		}
		// Start both B sessions first next time. Without affinity the second
		// would prefer idle A over half-full B.
		sessions = append(onB, onA...)
		if lease := account.AcquireMultiProxy(t.Context(), "probe", "", 0, false, nil); lease != nil {
			lease.Release()
			t.Fatal("proxy slot released before stream completion")
		}
		unavailable("saturated")
		before := store.MultiProxySnapshots([]int64{account.ID()}, time.Now())[account.ID()].Exits
		for i, exit := range before {
			if exit.Occupied != int64(i+1) || exit.TotalSuccess != int64(round*(i+1)) {
				t.Fatalf("exit %d: pending streams counted as complete or not occupied", i)
			}
		}
		gate.open()
		for _, reader := range readers {
			spAcceptanceTerminal(t, spAcceptanceReadRest(t, reader), "response.completed", "")
		}
		after := store.MultiProxySnapshots([]int64{account.ID()}, time.Now())[account.ID()].Exits
		for i, exit := range after {
			want := int64((round + 1) * (i + 1))
			if exit.TotalDispatches != want || exit.Success60s != want || exit.Errors60s != 0 || exit.Occupied != 0 {
				t.Fatalf("exit %d: incorrect dispatch, success or release count", i)
			}
		}
		if account.GetOccupiedRequests() != 0 || account.GetActiveRequests() != 0 {
			t.Fatal("account still occupied after stream completion")
		}
	}

	t.Run("continuation overrides affinity", func(t *testing.T) {
		old := WebsocketContinuationProxy
		t.Cleanup(func() { WebsocketContinuationProxy = old })
		called := false
		WebsocketContinuationProxy = func(id string, accountID int64, key string) string {
			called = true
			if id != "resp_multi_previous" || accountID != account.ID() || key != "synthetic-key" {
				t.Fatal("wrong continuation scope")
			}
			return b.proxyURL
		}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		var attempt multiProxyAttempt
		defer attempt.release()
		url, ok := attempt.acquire(handler, c, account, multiProxyRoute{
			key: "multi", preferred: a.proxyURL, apiKey: "synthetic-key",
			codexBody: []byte(`{"previous_response_id":"resp_multi_previous"}`),
		})
		if !called || !ok || url != b.proxyURL {
			t.Fatal("continuation did not reuse original proxy")
		}
	})

	// A globally empty enabled pool would independently block direct egress.
	store.SetProxyPoolEnabled(false)
	store.RemoveProxyURLs([]string{a.proxyURL, b.proxyURL})
	unavailable("empty-routes")

	// The harness's original account only has a manual proxy.
	resp, reader, _ := a.request(t)
	if resp.StatusCode != http.StatusOK || !strings.Contains(spAcceptanceReadEnvelope(t, reader), `"delta":"a"`) {
		t.Fatal("legacy request did not use the account proxy")
	}
	spAcceptanceTerminal(t, spAcceptanceReadRest(t, reader), "response.completed", "")
	a.wait(t)
	for _, route := range []*spAcceptanceHarness{a, b} {
		if route.badRoute.Load() || route.connects.Load() == 0 {
			t.Fatal("expected verified loopback CONNECT traffic on both proxies")
		}
	}
}
