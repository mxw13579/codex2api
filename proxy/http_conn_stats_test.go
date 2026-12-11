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
			traced := stats.trace(req, tc.account)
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
	if stats.trace(req, codex) != req {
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
		resp, err := client.Do(stats.trace(req, account))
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
		traced := stats.trace(req, &auth.Account{DBID: 11})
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
