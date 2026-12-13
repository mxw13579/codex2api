package proxy

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codex2api/auth"
)

func TestHTTPConnStatsScope(t *testing.T) {
	var stats httpConnStats
	codex := &auth.Account{DBID: 11}
	relay := &auth.Account{DBID: 12, UpstreamType: auth.UpstreamOpenAIResponses, BaseURL: "https://relay.invalid", APIKey: "fixture"}
	const path = "/backend-api/codex/responses"
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		account *auth.Account
		want    bool
	}{
		{"responses", "POST", path, codex, true},
		{"compact", "POST", path + "/compact", codex, true},
		{"resin", "POST", "/fixture/platform/https/chatgpt.com" + path, codex, true},
		{"relay", "POST", path, relay, false},
		{"other endpoint", "POST", "/v1/responses", codex, false},
		{"other method", "GET", path, codex, false},
		{"missing account", "POST", path, nil, false},
		{"missing id", "POST", path, &auth.Account{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			traced, _ := stats.trace(req, tc.account)
			hook := httptrace.ContextClientTrace(traced.Context())
			if got := hook != nil && hook.GotConn != nil; got != tc.want {
				t.Fatalf("GotConn installed = %t, want %t", got, tc.want)
			}
			if !tc.want && traced != req {
				t.Fatal("excluded request was copied")
			}
		})
	}
	req := httptest.NewRequestWithContext(WithCodexDetectorRequest(t.Context()), http.MethodPost, path, nil)
	if traced, lease := stats.trace(req, codex); traced != req || lease != nil {
		t.Fatal("detector request was traced")
	}
	if stats.accounts != nil {
		t.Fatal("a request without GotConn started a window")
	}
}

func TestHTTPConnStatsNoTransportReport(t *testing.T) {
	account := &auth.Account{DBID: 901234567}
	client := &http.Client{Transport: errorLogMetadataTransport(func(req *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(req.Context())
		if trace == nil || trace.GotConn == nil {
			t.Fatal("Codex request reached transport without GotConn hook")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
	})}
	req, err := http.NewRequest(http.MethodPost, "https://fixture.invalid/backend-api/codex/responses", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := doTracedUpstreamRequest(client, req, account, "")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	codexHTTPConnStats.mu.Lock()
	_, counted := codexHTTPConnStats.accounts[account.ID()]
	codexHTTPConnStats.mu.Unlock()
	if counted {
		t.Fatal("successful response counted without GotConn")
	}
}

func TestHTTPConnStatsObservation(t *testing.T) {
	withResin(t, nil)
	const path = "/backend-api/codex/responses"
	for _, mode := range []string{"single", "multi", "manual"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, "fixture")
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 5 * time.Second
			var store *auth.Store
			var cfg auth.MultiProxyConfig
			account := &auth.Account{DBID: 901234568, ProxyURL: server.URL}
			if mode == "multi" {
				store, cfg, _ = newMultiProxyTestStore(t, nil, 1, server.URL)
			} else {
				store = auth.NewStore(nil, nil, nil)
				defer store.Stop()
				if mode == "manual" {
					cfg = auth.MultiProxyConfig{Enabled: true, Proxies: []auth.MultiProxyEntry{{ProxyURL: server.URL, Concurrency: 1}}}
				}
			}
			if cfg.Enabled {
				account.SetMultiProxyConfig(cfg)
			}
			store.AddAccount(account)
			var attempt multiProxyAttempt
			if cfg.Enabled {
				attempt.lease = account.AcquireMultiProxy(t.Context(), "", server.URL, 0, true, nil)
				if attempt.lease == nil || attempt.lease.ProxyID != cfg.Proxies[0].RouteID() {
					t.Fatal("missing HTTP lease for the configured proxy")
				}
			} else {
				attempt.single, _ = account.AcquireFixedProxy(server.URL, nil)
			}
			defer attempt.release()
			ctx := attempt.withLease(t.Context())
			check := func(sent, accepted, fresh, reused int64) {
				t.Helper()
				snapshot := store.ProxyObservationSnapshots([]int64{account.ID()}, time.Now(), 0)[account.ID()]
				if len(snapshot.Exits) != 1 {
					t.Fatal("missing fixture exit")
				}
				exit := snapshot.Exits[0]
				if exit.HTTPSent60s != sent || exit.Accepted60s != accepted || exit.HTTPNew60s != fresh || exit.HTTPReused60s != reused || exit.WSSent60s != 0 {
					t.Fatalf("HTTP sent/accepted/new/reused = %d/%d/%d/%d, want %d/%d/%d/%d, WS sent = %d", exit.HTTPSent60s, exit.Accepted60s, exit.HTTPNew60s, exit.HTTPReused60s, sent, accepted, fresh, reused, exit.WSSent60s)
				}
			}

			// 模拟复用连接写出失败，随后重新取连接发送。
			stats := httpConnStats{accounts: make(map[int64]httpConnCounts)}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil)
			traced, lease := stats.trace(req, account)
			hook := httptrace.ContextClientTrace(traced.Context())
			if lease == nil || hook == nil || hook.WroteRequest == nil || hook.GotConn == nil {
				t.Fatal("missing HTTP observation hooks")
			}
			hook.GotConn(httptrace.GotConnInfo{Reused: true})
			hook.WroteRequest(httptrace.WroteRequestInfo{Err: io.ErrClosedPipe})
			check(0, 0, 0, 1)

			post := func(suffix string, detector bool) *http.Response {
				t.Helper()
				requestCtx := ctx
				if detector {
					requestCtx = WithCodexDetectorRequest(ctx)
				}
				req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, server.URL+path+suffix, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := doTracedUpstreamRequest(client, req, account, server.URL)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			post("", false).Body.Close()
			check(1, 0, 1, 1)
			probe := post("/compact", true)
			_, err := io.Copy(io.Discard, probe.Body)
			probe.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			check(1, 0, 1, 1)
			resp := post("/compact", false)
			defer resp.Body.Close()
			check(2, 1, 1, 2)
		})
	}
}

func TestHTTPConnStatsUTLSObservation(t *testing.T) {
	server, conn := newIdleHTTP2ClientConn(t)
	defer server.Close()
	defer conn.Close()
	transport := NewUTLSTransport("").(*utlsRoundTripper)
	transport.connections["fixture.invalid"] = &utlsConn{conn: conn}
	store := auth.NewStore(nil, nil, nil)
	defer store.Stop()
	account := &auth.Account{DBID: 777}
	store.AddAccount(account)
	lease, _ := account.AcquireFixedProxy("", nil)
	defer lease.Release()
	attempt := multiProxyAttempt{single: lease}
	ctx := attempt.withLease(t.Context())
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fixture.invalid/backend-api/codex/responses", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := transport.RoundTrip(observeAuxiliaryHTTP(req))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	exit := store.ProxyObservationSnapshots([]int64{777}, time.Now(), 0)[777].Exits[0]
	if exit.HTTPSent60s != 2 || exit.HTTPReused60s != 2 || exit.HTTPNew60s != 0 {
		t.Fatalf("preloaded HTTP/2 connection: sent/reused/new = %d/%d/%d", exit.HTTPSent60s, exit.HTTPReused60s, exit.HTTPNew60s)
	}
}

func TestHTTPConnStatsHTTP2Reuse(t *testing.T) {
	resume := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("hold") {
			w.(http.Flusher).Flush()
			select {
			case <-resume:
			case <-r.Context().Done():
			}
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	if enableCodexHTTP2KeepAlive(client.Transport.(*http.Transport)) == nil {
		t.Fatal("could not configure HTTP/2")
	}
	stats := httpConnStats{accounts: make(map[int64]httpConnCounts)}
	account := &auth.Account{DBID: 11}
	post := func(query string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, server.URL+"/backend-api/codex/responses"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		traced, _ := stats.trace(req, account)
		resp, err := client.Do(traced)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 {
			resp.Body.Close()
			t.Fatal("HTTP/2 not negotiated")
		}
		return resp
	}
	finish := func(resp *http.Response) {
		t.Helper()
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
	}
	finish(post(""))
	held := post("?hold")
	defer held.Body.Close()
	finish(post(""))
	close(resume)
	finish(held)
	if got := stats.accounts[account.ID()]; got != (httpConnCounts{newConn: 1, idleReused: 1, activeReused: 1}) {
		t.Fatalf("HTTP/2 connection events = %+v", got)
	}
}

func TestHTTPConnStatsWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		stats := httpConnStats{logger: log.New(&output, "", 0)}
		var priorCalls int
		prior := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { priorCalls++ }}
		ctx := httptrace.WithClientTrace(t.Context(), prior)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, CodexBaseURL+"/responses?fixture=private", nil)
		req.Header.Set("X-Fixture", "private")
		traced, _ := stats.trace(req, &auth.Account{DBID: 11})
		if httptrace.ContextClientTrace(req.Context()) != prior {
			t.Fatal("original request trace changed")
		}
		gotConn := httptrace.ContextClientTrace(traced.Context()).GotConn
		gotConn(httptrace.GotConnInfo{})
		gotConn(httptrace.GotConnInfo{Reused: true, WasIdle: true})
		gotConn(httptrace.GotConnInfo{Reused: true})
		if priorCalls != 3 {
			t.Fatalf("prior GotConn calls = %d, want 3", priorCalls)
		}
		time.Sleep(59 * time.Second)
		if output.Len() != 0 {
			t.Fatal("logged before the minute elapsed")
		}
		stats.record(22, httptrace.GotConnInfo{})
		time.Sleep(time.Second)
		synctest.Wait()
		lines := strings.Split(strings.TrimSpace(output.String()), "\n")
		slices.Sort(lines)
		want := []string{
			"[HTTP-Stats] account=11 window_s=60 new=1 reused=2 idle_reused=1 active_reused=1 reuse_pct=66.67",
			"[HTTP-Stats] account=22 window_s=60 new=1 reused=0 idle_reused=0 active_reused=0 reuse_pct=0.00",
		}
		if !slices.Equal(lines, want) {
			t.Fatalf("first window = %q, want %q", lines, want)
		}
		if len(stats.accounts) != 0 {
			t.Fatal("flushed account entries retained")
		}
		output.Reset()
		gotConn(httptrace.GotConnInfo{Reused: true})
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if stats.accounts != nil {
			t.Fatal("idle window kept the reporting loop alive")
		}
		if output.String() != "[HTTP-Stats] account=11 window_s=60 new=0 reused=1 idle_reused=0 active_reused=1 reuse_pct=100.00\n" {
			t.Fatal("unexpected second window or idle output")
		}
	})
}

func TestHTTPConnStatsConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		stats := httpConnStats{logger: log.New(&output, "", 0)}
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				for range 100 {
					stats.record(33, httptrace.GotConnInfo{Reused: true, WasIdle: true})
				}
			})
		}
		wg.Wait()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if output.String() != "[HTTP-Stats] account=33 window_s=60 new=0 reused=1600 idle_reused=1600 active_reused=0 reuse_pct=100.00\n" {
			t.Fatalf("concurrent window = %q", output.String())
		}
	})
}
