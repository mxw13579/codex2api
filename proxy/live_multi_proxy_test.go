package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func liveMultiProxyFixture(t *testing.T, proxyURLs ...string) (*Handler, *auth.Account, []auth.MultiProxyEntry, *database.DB) {
	t.Helper()
	withResin(t, nil)
	t.Setenv("CODEX_TRANSPORT_MODE", "standard")
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var entries []auth.MultiProxyEntry
	for _, proxyURL := range proxyURLs {
		id, err := db.InsertProxy(t.Context(), proxyURL, "loopback")
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, auth.MultiProxyEntry{ProxyID: id, Concurrency: 1})
	}
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	if err := store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	account := &auth.Account{DBID: 781, AccessToken: "synthetic", PlanType: "plus"}
	account.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: entries})
	store.AddAccount(account)
	h := NewHandler(store, nil, nil, nil)
	t.Cleanup(func() { RetireAccountHTTPClients(account.ID()) })
	mem := cache.NewMemory(1)
	t.Cleanup(func() { _ = mem.Close() })
	h.SetRuntimeCache(mem)
	return h, account, entries, db
}

func createLiveViaProxy(t *testing.T, h *Handler, target string) int {
	t.Helper()
	previous := liveCallsURLForTest
	defer func() { liveCallsURLForTest = previous }()
	liveCallsURLForTest = target
	c, rec := liveTestContext(t, http.MethodPost, "/v1/live", []byte(`{"sdp":"v=0","session":{}}`), &database.APIKeyRow{
		ID: 11, Limits: database.APIKeyLimits{AllowLive: true},
	})
	h.LiveCreate(c)
	return rec.Code
}

func TestLiveFixedProxyObservationLifetime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/v1/live/rtc_fixed")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("v=0"))
	}))
	t.Cleanup(server.Close)
	h, account, _, _ := liveMultiProxyFixture(t, server.URL)
	h.store.ApplyAccountMultiProxy(account.ID(), auth.MultiProxyConfig{})
	h.store.SetProxyURL(server.URL)
	if code := createLiveViaProxy(t, h, "http://127.0.0.1:1"); code != http.StatusOK {
		t.Fatalf("create status=%d", code)
	}
	calls := h.liveCalls()
	record, ok, err := calls.load(t.Context(), hashLiveCallID("rtc_fixed"))
	if err != nil || !ok || record.MultiProxy || record.UpstreamProxyID != 0 {
		t.Fatal("expected a persisted fixed-route call")
	}
	check := func(occupied int64) {
		t.Helper()
		snapshot := h.store.ProxyObservationSnapshots([]int64{account.ID()}, time.Now(), 0)[account.ID()]
		if !snapshot.Single || len(snapshot.Exits) != 1 {
			t.Fatal("missing fixed exit")
		}
		exit := snapshot.Exits[0]
		if exit.Occupied != occupied || exit.HTTPSent60s != 1 || exit.Accepted60s != 1 || exit.HTTPSuccess60s != 1 {
			t.Errorf("occupied=%d want %d, sent/accepted/success=%d/%d/%d", exit.Occupied, occupied, exit.HTTPSent60s, exit.Accepted60s, exit.HTTPSuccess60s)
		}
	}
	check(1)
	calls.finalize(record)
	check(0)
}

func TestLiveMultiProxyCallLifetime(t *testing.T) {
	var unexpected, creates, handshakes atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unexpected.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(other.Close)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshakes.Add(1)
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error("loopback websocket upgrade failed")
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _, _ = conn.ReadMessage()
	}))
	t.Cleanup(upstream.Close)
	selected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		creates.Add(1)
		w.Header().Set("Location", "/v1/live/rtc_bound")
		_, _ = w.Write([]byte("v=0"))
	}))
	t.Cleanup(selected.Close)
	h, account, entries, db := liveMultiProxyFixture(t, other.URL, selected.URL)
	ctx := t.Context()
	first := account.AcquireMultiProxy(ctx, "", other.URL, 0, true, nil)
	if first == nil {
		t.Fatal("could not occupy first proxy")
	}
	defer first.Release()
	if code := createLiveViaProxy(t, h, other.URL); code != http.StatusOK {
		t.Fatalf("create status=%d", code)
	}
	record, ok, err := h.liveCalls().load(ctx, hashLiveCallID("rtc_bound"))
	if err != nil || !ok || record.UpstreamProxyID != entries[1].ProxyID || !record.MultiProxy {
		t.Fatalf("missing shared proxy binding: %v", err)
	}
	local := h.liveCalls().localSession(record.CallHash)
	if local == nil {
		t.Fatal("missing local session")
	}
	defer h.liveCalls().finalize(local.record)
	raw, err := json.Marshal(record)
	if err != nil || bytes.Contains(raw, []byte(selected.URL)) {
		t.Fatal("invalid shared call record or proxy URL exposed")
	}
	if code := createLiveViaProxy(t, h, other.URL); code != http.StatusServiceUnavailable {
		t.Fatalf("busy status=%d", code)
	}
	if creates.Load() != 1 || account.ActiveRequests.Load() != 1 || h.APIKeyConcurrency(11) != 1 {
		t.Fatal("busy attempt did not preserve the original call reservations")
	}
	first.Release()
	// 同一个 ID 的地址发生变化，sideband 应按 ID 找到新地址。
	tunnelURL, connects := newCountingConnectProxy(t)
	if err := db.UpdateProxy(ctx, record.UpstreamProxyID, &tunnelURL, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	previous := liveSidebandUpstreamBaseURL
	defer func() { liveSidebandUpstreamBaseURL = previous }()
	liveSidebandUpstreamBaseURL = "ws" + strings.TrimPrefix(upstream.URL, "http")
	conn, err := h.dialLiveSideband(ctx, record)
	if err != nil {
		t.Fatalf("sideband via selected proxy (CONNECT=%d unexpected=%d): %v", connects.Load(), unexpected.Load(), err)
	}
	_ = conn.Close()
	if connects.Load() != 1 {
		t.Fatal("sideband did not use the selected proxy tunnel")
	}
	missingID := *record
	missingID.UpstreamProxyID = 0
	if _, err := h.dialLiveSideband(ctx, &missingID); err == nil {
		t.Fatal("missing proxy ID should prevent sideband")
	}
	h.store.RemoveAccount(account.ID())
	if conn, err := h.dialLiveSideband(ctx, record); err == nil {
		_ = conn.Close()
		t.Fatal("removed account retained its local sideband route")
	}
	h.store.AddAccount(account)
	h.store.RemoveProxyURLs([]string{tunnelURL})
	if _, err := h.dialLiveSideband(ctx, record); err == nil {
		t.Fatal("removed proxy should prevent sideband")
	}
	h.store.ApplyAccountMultiProxy(account.ID(), auth.MultiProxyConfig{})
	if _, err := h.dialLiveSideband(ctx, record); err == nil || unexpected.Load() != 0 || connects.Load() != 1 || handshakes.Load() != 1 {
		t.Fatal("sideband attempted another route after proxy removal or disablement")
	}
	// 从真实下游入口触发失效出口，确认侧带握手失败也会收回全部预留。
	router := gin.New()
	done := make(chan struct{})
	router.GET("/v1/live/:call_id", func(c *gin.Context) {
		defer close(done)
		c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 11, Limits: database.APIKeyLimits{AllowLive: true}})
		c.Set(contextAPIKeyID, int64(11))
		h.LiveSideband(c)
	})
	gateway := httptest.NewServer(router)
	t.Cleanup(gateway.Close)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(gateway.URL, "http")+"/v1/live/rtc_bound", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := client.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseInternalServerErr) {
		t.Fatal("disabled proxy did not close the downstream sideband")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("sideband did not finish after the proxy was disabled")
	}
	if err := h.store.ReloadProxyPool(); err != nil {
		t.Fatal(err)
	}
	h.store.ApplyAccountMultiProxy(account.ID(), auth.MultiProxyConfig{Enabled: true, Proxies: entries})
	lease := account.AcquireMultiProxy(ctx, "", tunnelURL, 0, true, nil)
	defer lease.Release()
	if lease == nil || account.ActiveRequests.Load() != 0 || h.APIKeyConcurrency(11) != 0 {
		t.Fatal("finalize did not release all reservations")
	}
}

func TestLiveMultiProxyRemoteClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/v1/live/rtc_remote")
	}))
	t.Cleanup(server.Close)
	h, account, _, _ := liveMultiProxyFixture(t, server.URL)
	if code := createLiveViaProxy(t, h, "http://127.0.0.1:1"); code != http.StatusOK {
		t.Fatalf("create status=%d", code)
	}
	ctx := t.Context()
	local := h.liveCalls()
	session := local.localSession(hashLiveCallID("rtc_remote"))
	if session == nil {
		t.Fatal("missing local session")
	}
	defer local.finalize(session.record)
	previousCache := h.cache
	h.SetRuntimeCache(liveFailingCache{previousCache})
	if _, claimed, err := local.claimProxy(ctx, session.record); err == nil || claimed {
		t.Fatal("failed sideband persistence should reject the claim")
	}
	h.SetRuntimeCache(previousCache)
	if session.record.Controller != liveControllerObserver {
		t.Error("failed sideband persistence left the call unavailable for retry")
	}
	remote := newLiveCallStore(h)
	record, _, err := remote.get(ctx, "rtc_remote")
	if err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := remote.claimProxy(ctx, record); err != nil || !claimed {
		t.Fatalf("remote claim failed: %v", err)
	}
	if _, claimed, err := local.claimProxy(ctx, session.record); err != nil || claimed {
		t.Fatal("creator reclaimed a remotely controlled sideband")
	}
	local.syncMultiProxyCall(ctx, session)
	if lease := account.AcquireMultiProxy(ctx, "", "", 0, false, nil); lease != nil {
		lease.Release()
		t.Fatal("slot released while remote sideband was active")
	}
	remote.finalize(record)
	local.syncMultiProxyCall(ctx, session)
	lease := account.AcquireMultiProxy(ctx, "", "", 0, false, nil)
	defer lease.Release()
	if lease == nil || account.ActiveRequests.Load() != 0 || h.APIKeyConcurrency(11) != 0 {
		t.Fatal("remote close did not release local reservations")
	}
}

type liveFailingCache struct{ cache.TokenCache }

func (liveFailingCache) SetRuntime(context.Context, string, string, json.RawMessage, time.Duration) error {
	return errors.New("synthetic mapping failure")
}

func TestLiveMultiProxyCreateFailures(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Location", "/v1/live/rtc_unsaved")
	}))
	t.Cleanup(server.Close)
	h, account, _, _ := liveMultiProxyFixture(t, server.URL)
	h.SetRuntimeCache(liveFailingCache{h.cache})
	for i, want := range []int{http.StatusBadGateway, http.StatusServiceUnavailable} {
		if code := createLiveViaProxy(t, h, "http://127.0.0.1:1"); code != want || attempts.Load() != int32(i+1) {
			t.Fatalf("attempt %d status=%d, want %d", i+1, code, want)
		}
		lease := account.AcquireMultiProxy(t.Context(), "", "", 0, false, nil)
		if lease == nil || account.ActiveRequests.Load() != 0 || h.APIKeyConcurrency(11) != 0 {
			t.Fatalf("attempt %d leaked a reservation", i+1)
		}
		lease.Release()
	}
}
