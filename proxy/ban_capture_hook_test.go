package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/bancapture"
	"github.com/gin-gonic/gin"
)

// installBanCaptureTestManager wires a real manager (with its worker) into the
// proxy hooks for one test and restores the previous one afterwards.
func installBanCaptureTestManager(t *testing.T, cfg bancapture.Settings) *bancapture.Manager {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mgr, err := bancapture.NewManager(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	prev := GetBanCaptureManager()
	SetBanCaptureManager(mgr)
	t.Cleanup(func() {
		SetBanCaptureManager(prev)
		mgr.Close()
	})
	return mgr
}

func banCaptureTestAccount(id int64) *auth.Account {
	return &auth.Account{DBID: id, Email: "seat@example.invalid", PlanType: "pro", AccountID: "ws-synthetic"}
}

// banCaptureArchiveLines returns the raw NDJSON lines of every archive of kind.
func banCaptureArchiveLines(t *testing.T, mgr *bancapture.Manager, kind string) [][]byte {
	t.Helper()
	mgr.Flush()
	archives, err := mgr.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	var lines [][]byte
	for _, a := range archives {
		if a.Kind != kind {
			continue
		}
		rc, _, _, err := mgr.OpenArchiveDownload(a.ID, true)
		if err != nil {
			t.Fatalf("OpenArchiveDownload(%s): %v", a.ID, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read archive %s: %v", a.ID, err)
		}
		for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
			if len(line) > 0 {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

func decodeBanCaptureLine(t *testing.T, line []byte) bancapture.PacketRecord {
	t.Helper()
	var rec bancapture.PacketRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	return rec
}

func patternedBanCaptureBody(n int, salt byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = 'a' + byte((i+int(salt))%26)
	}
	return out
}

// newBanCaptureIngressContext builds a gin context whose request carries the
// ban-capture ingress state, like authMiddleware + readRawRequestBody.
func newBanCaptureIngressContext(t *testing.T, headers http.Header, inBody []byte) *gin.Context {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses?trace=1", nil)
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	c.Request = req
	attachBanCaptureIngress(c)
	if inBody != nil {
		setBanCaptureInboundBody(c, inBody)
	}
	return c
}

// B2: moving body conversion to the worker must not change a single stored
// byte. Expected lines are built with the original request-path formula
// (BoundBody on the full slices) around the fields the record actually got.
func TestBanCaptureStoredRecordMatchesBoundBodyEncoding(t *testing.T) {
	big := bancapture.MaxCapturedBodyBytes + 777
	cases := []struct {
		name        string
		transport   string
		ingressBody []byte // nil: ingress body never captured
		frameBody   []byte // ws only; nil: executor failed before capture
		rawBody     []byte // ws fallback (executor rawBody)
		outBody     []byte // http only
		wantIn      []byte
		wantOut     []byte
	}{
		{name: "http_small", transport: "http", ingressBody: patternedBanCaptureBody(3000, 1), outBody: patternedBanCaptureBody(4000, 2)},
		{name: "http_oversized", transport: "http", ingressBody: patternedBanCaptureBody(big, 3), outBody: patternedBanCaptureBody(big+5, 4)},
		{name: "http_no_ingress_body", transport: "http", outBody: patternedBanCaptureBody(2048, 5)},
		{name: "ws_frame", transport: "ws", ingressBody: patternedBanCaptureBody(5000, 6), frameBody: patternedBanCaptureBody(6000, 7), rawBody: patternedBanCaptureBody(5500, 8)},
		{name: "ws_frame_oversized", transport: "ws", ingressBody: patternedBanCaptureBody(1000, 9), frameBody: patternedBanCaptureBody(big, 10), rawBody: patternedBanCaptureBody(900, 11)},
		{name: "ws_no_ingress_body", transport: "ws", frameBody: patternedBanCaptureBody(7000, 12), rawBody: patternedBanCaptureBody(6500, 13)},
		{name: "ws_all_fallback", transport: "ws", rawBody: patternedBanCaptureBody(big, 14)},
	}
	for i := range cases {
		tc := &cases[i]
		if tc.transport == "http" {
			tc.wantIn, tc.wantOut = tc.ingressBody, tc.outBody
		} else {
			tc.wantIn = tc.ingressBody
			if tc.wantIn == nil {
				tc.wantIn = tc.rawBody
			}
			tc.wantOut = tc.frameBody
			if tc.wantOut == nil {
				tc.wantOut = tc.rawBody
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := installBanCaptureTestManager(t, bancapture.DefaultSettings())
			if armed := mgr.Arm(10, "b2_golden"); !armed.Active {
				t.Fatalf("arm failed")
			}
			account := banCaptureTestAccount(501)
			c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"codex_cli_rs/0.118.0 (synthetic)"}}, tc.ingressBody)
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: http.NoBody}
			outHeaders := http.Header{"User-Agent": {"codex_cli_rs/0.118.0 (synthetic)"}, "Session_id": {"sess-b2"}}
			if tc.transport == "http" {
				req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
				req.Header = outHeaders
				observeUpstreamHTTPBanCapture(c.Request.Context(), account, req, [][]byte{tc.outBody}, resp, nil, 3*time.Millisecond)
			} else {
				ctx := c.Request.Context()
				wsCtx, wsState := withBanCaptureWSState(ctx)
				if tc.frameBody != nil {
					RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/responses", outHeaders, tc.frameBody)
				}
				observeUpstreamWSBanCapture(ctx, account, wsState, "sess-b2", "", outHeaders, tc.rawBody, resp, nil, 3*time.Millisecond)
			}

			lines := banCaptureArchiveLines(t, mgr, bancapture.ArchiveKindConditional)
			if len(lines) != 1 {
				t.Fatalf("archived lines = %d, want 1", len(lines))
			}
			want := decodeBanCaptureLine(t, lines[0])
			want.Inbound.Body, want.Inbound.BodyBytes, want.Inbound.BodyTruncated = bancapture.BoundBody(tc.wantIn, bancapture.MaxCapturedBodyBytes)
			want.Outbound.Body, want.Outbound.BodyBytes, want.Outbound.BodyTruncated = bancapture.BoundBody(tc.wantOut, bancapture.MaxCapturedBodyBytes)
			wantLine, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(lines[0], wantLine) {
				t.Fatalf("stored record differs from the BoundBody encoding (got %d bytes, want %d)", len(lines[0]), len(wantLine))
			}
		})
	}
}

func banCaptureAllocBytesPerOp(n int, f func()) float64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < n; i++ {
		f()
	}
	runtime.ReadMemStats(&after)
	return float64(after.TotalAlloc-before.TotalAlloc) / float64(n)
}

// B2: on the request goroutine each request body is copied at most once, and
// the captured WebSocket frame not at all. Measured with the worker hand-off
// stubbed out, so only request-goroutine allocations count.
func TestBanCaptureRequestPathCopiesEachBodyAtMostOnce(t *testing.T) {
	const size = 2 << 20
	const slack = 64 << 10 // headers, context, record bookkeeping
	env := newBanCaptureBenchEnv(t, size)
	inLen, outLen := float64(len(env.inBody)), float64(len(env.outBody))

	if got := banCaptureAllocBytesPerOp(20, func() { env.startRequest() }); got > inLen+slack {
		t.Fatalf("ingress capture allocates %.0f B/op, want <= one copy of the %d-byte body", got, len(env.inBody))
	}

	c := env.startRequest() // ingress body already captured for the attempts
	if got := banCaptureAllocBytesPerOp(20, func() { env.httpAttempt(c) }); got > outLen+slack {
		t.Fatalf("HTTP attempt allocates %.0f B/op, want <= one copy of the %d-byte outbound body", got, len(env.outBody))
	}
	if got := banCaptureAllocBytesPerOp(20, func() { env.wsAttempt(c, env.inBody) }); got > slack {
		t.Fatalf("WebSocket attempt allocates %.0f B/op, want no body copies (<= %d)", got, slack)
	}

	// Ingress body not captured: the WebSocket inbound falls back to the
	// executor's rawBody, copied once; the frame is still not copied.
	env.ginCtx.Request = env.ingressReq
	attachBanCaptureIngress(env.ginCtx)
	bare := env.ginCtx
	if got := banCaptureAllocBytesPerOp(20, func() { env.wsAttempt(bare, env.inBody) }); got > inLen+slack {
		t.Fatalf("WebSocket attempt without ingress body allocates %.0f B/op, want <= one copy", got)
	}

	// Oversized ingress bodies are copied only up to the capture limit.
	huge := syntheticBanCaptureBody(bancapture.MaxCapturedBodyBytes+(1<<20), 3)
	env.inBody = huge
	if got := banCaptureAllocBytesPerOp(5, func() { env.startRequest() }); got > float64(bancapture.MaxCapturedBodyBytes)+slack {
		t.Fatalf("oversized ingress capture allocates %.0f B/op, want <= %d", got, bancapture.MaxCapturedBodyBytes)
	}
	if env.recordsTaken == 0 {
		t.Fatalf("no records were handed to the manager")
	}
}

// B2: with capture disabled (nil manager or Enabled=false) every hook on the
// request path returns without copying or allocating.
func TestBanCaptureDisabledPathIsAllocationFree(t *testing.T) {
	gin.SetMode(gin.TestMode)
	body := syntheticBanCaptureBody(256<<10, 4)
	diagnostic := [][]byte{body}
	banBody := []byte(`{"error":{"code":"account_deactivated","message":"synthetic"}}`)
	frame := []byte(`{"type":"error","error":{"code":"account_deactivated","message":"synthetic"}}`)
	account := banCaptureTestAccount(601)
	headers := http.Header{"User-Agent": {"synthetic"}}
	outReq := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
	resp := &http.Response{StatusCode: http.StatusPaymentRequired, Header: http.Header{}, Body: http.NoBody}

	disabledCfg := bancapture.DefaultSettings()
	disabledCfg.Enabled = false
	disabledMgr, err := bancapture.NewManager(t.TempDir(), disabledCfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer disabledMgr.Close()
	prev := GetBanCaptureManager()
	defer SetBanCaptureManager(prev)

	for _, tc := range []struct {
		name string
		mgr  *bancapture.Manager
	}{{"nil_manager", nil}, {"disabled", disabledMgr}} {
		t.Run(tc.name, func(t *testing.T) {
			SetBanCaptureManager(tc.mgr)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			ctx := req.Context()
			allocs := testing.AllocsPerRun(50, func() {
				c.Request = req
				attachBanCaptureIngress(c)
				setBanCaptureInboundBody(c, body)
				wsCtx, wsState := withBanCaptureWSState(ctx)
				RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/responses", headers, body)
				observeUpstreamHTTPBanCapture(ctx, account, outReq, diagnostic, resp, nil, time.Millisecond)
				observeUpstreamWSBanCapture(ctx, account, wsState, "sess", "key", headers, body, resp, nil, time.Millisecond)
				ObserveCodexWebsocketErrorFrame(ctx, account, frame)
				NotifyBanCaptureFromUpstreamError(account, http.StatusPaymentRequired, banBody, "")
				NotifyBanCaptureFromWorkspaceDeactivation(account, nil, "synthetic")
			})
			if allocs != 0 {
				t.Fatalf("disabled capture path allocates %.1f times per request, want 0", allocs)
			}
			if c.Request != req {
				t.Fatalf("disabled capture must not replace the request")
			}
		})
	}
	if !strings.Contains(string(body), "synthetic benchmark") {
		t.Fatalf("unexpected synthetic body")
	}
}
