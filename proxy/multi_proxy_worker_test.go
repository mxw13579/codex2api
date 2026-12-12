package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func newMultiProxyWorkerAccount(t *testing.T) *auth.Account {
	t.Helper()
	withResin(t, nil)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "worker.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var entries []auth.MultiProxyEntry
	for _, url := range []string{"http://127.0.0.1:18001", "http://127.0.0.1:18002"} {
		id, err := db.InsertProxy(t.Context(), url, "synthetic")
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, auth.MultiProxyEntry{ProxyID: id, Concurrency: 1})
	}
	previousClientID := auth.ConfiguredGrokOAuthClientID()
	t.Cleanup(func() { auth.SetConfiguredGrokOAuthClientID(previousClientID) })
	store := auth.NewStore(db, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	account := &auth.Account{DBID: 1, AccessToken: "synthetic", PlanType: "plus"}
	account.SetMultiProxyConfig(auth.MultiProxyConfig{Enabled: true, Proxies: entries})
	store.AddAccount(account)
	return account
}

type multiProxyLateBody struct {
	io.Reader
	closing bool
	finish  <-chan struct{}
}

func (b *multiProxyLateBody) Close() error {
	b.closing = true
	<-b.finish
	return nil
}

// Cancel only once the worker is in execute or Read. The independent worker
// context lets the test keep that operation blocked after the handler returns.
func cancelMultiProxyWorker(ctx, worker context.Context, phase string, sendResponse *spAcceptanceGate, late *multiProxyLateBody) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if phase == "headers" {
		_, err := executeHTTPWithContinuousRetryKeepalive(ctx, func() (*http.Response, error) {
			cancel()
			sendResponse.wait(worker)
			return &http.Response{Body: late}, nil
		})
		return err
	}
	started := make(chan struct{})
	body := &continuousRetryDeadlineBlockingBody{ctx: worker, started: started}
	defer body.Close()
	go func() {
		<-started
		cancel()
	}()
	if phase == "json" {
		_, err := readAllLimitedWithContinuousRetryKeepalive(ctx, body, 1024)
		return err
	}
	return readSSEStreamWithContinuousRetryKeepalive(ctx, body, func(string, []byte) bool { return true })
}

func TestMultiProxyWorkerCancellation(t *testing.T) {
	account := newMultiProxyWorkerAccount(t)
	for _, phase := range []string{"headers", "json", "sse"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := &gin.Context{Request: httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)}
				var attempt multiProxyAttempt
				defer attempt.release()
				first, ok := attempt.acquire(nil, c, account, multiProxyRoute{})
				if !ok {
					t.Fatal("missing initial proxy slot")
				}
				keepalive := &recordingContinuousRetryKeepalive{active: true}
				ctx := attempt.withLease(contextWithContinuousRetryKeepalive(keepalive))
				worker, finish := context.WithCancel(t.Context())
				defer finish()
				late := &multiProxyLateBody{Reader: http.NoBody, finish: worker.Done()}
				sendResponse := spAcceptanceNewGate()
				err := cancelMultiProxyWorker(ctx, worker, phase, sendResponse, late)
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("handler returned %v, want cancellation", err)
				}
				attempt.release()
				assertBusy := func(url string) {
					t.Helper()
					if lease := account.AcquireMultiProxy(t.Context(), "", url, 0, true, nil); lease != nil {
						lease.Release()
						t.Fatal("proxy slot released while still in use")
					}
				}
				assertBusy(first)
				retry, ok := attempt.acquire(nil, c, account, multiProxyRoute{})
				if !ok || retry == first {
					t.Fatal("retry did not acquire the other proxy")
				}
				if phase == "headers" {
					sendResponse.open()
					synctest.Wait()
					if !late.closing {
						t.Error("late response was not closed")
					}
					assertBusy(first)
				}
				finish()
				synctest.Wait()
				assertBusy(retry)
				reused := account.AcquireMultiProxy(t.Context(), "", first, 0, true, nil)
				if reused == nil {
					t.Fatal("worker finished but original proxy is still occupied")
				}
				reused.Release()
			})
		})
	}
}
