package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
	"weak"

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

// B2: the stored body is exactly what the request path handed over: bodies
// copied on the request path (ingress, HTTP outbound, WS fallback) keep their
// first MaxCapturedBodyBytes, the WebSocket frame retained by reference keeps
// up to MaxRetainedBodyBytes. These bodies hold no images or ciphertext, so
// the slimmed body equals the received bytes. Expected lines are built around
// the fields the record actually got.
func TestBanCaptureStoredRecordMatchesHandedOverBody(t *testing.T) {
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
		wantOutKeep int // bytes of wantOut kept (copy or retain limit)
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
		tc.wantOutKeep = bancapture.MaxCapturedBodyBytes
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
			} else {
				tc.wantOutKeep = bancapture.MaxRetainedBodyBytes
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
			setHandedOverSide(&want.Inbound, tc.wantIn, bancapture.MaxCapturedBodyBytes)
			setHandedOverSide(&want.Outbound, tc.wantOut, tc.wantOutKeep)
			wantLine, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(lines[0], wantLine) {
				t.Fatalf("stored record differs from the handed-over bodies (got %d bytes, want %d)", len(lines[0]), len(wantLine))
			}
		})
	}
}

// setHandedOverSide fills the body fields a side gets when full was handed
// over and its first keep bytes were stored (no images or ciphertext).
func setHandedOverSide(side *bancapture.PacketSide, full []byte, keep int) {
	kept := full[:min(len(full), keep)]
	sum := sha256.Sum256(kept)
	side.Body = string(kept)
	side.BodyBytes = len(full)
	side.BodyTruncated = len(full) > len(kept)
	side.RawSHA256 = hex.EncodeToString(sum[:])
	side.RawSHA256Bytes = len(kept)
	side.SlimBytes = len(kept)
	side.SlimSHA256 = side.RawSHA256
	side.OmittedImages, side.OmittedImageBytes, side.OmittedEncrypted, side.OmittedEncryptedBytes = 0, 0, 0, 0
	side.Integrity = bancapture.IntegrityOK
	if len(full) == 0 {
		side.RawSHA256, side.SlimSHA256 = "", ""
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

type banCaptureTrackedBody struct {
	r      io.Reader
	closed bool
}

func (b *banCaptureTrackedBody) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b *banCaptureTrackedBody) Close() error {
	b.closed = true
	return nil
}

// B3: after peeking an error body the caller must still read the exact
// original bytes, and its Close must reach the original body.
func TestBanCapturePeekedErrorBodyKeepsContentAndClose(t *testing.T) {
	installBanCaptureTestManager(t, bancapture.DefaultSettings())
	account := banCaptureTestAccount(701)
	for _, size := range []int{512, bancapture.MaxCapturedErrorBodyBytes, bancapture.MaxCapturedErrorBodyBytes + 40000} {
		original := append([]byte(`{"error":{"code":"server_error","message":"`), patternedBanCaptureBody(size, 21)...)
		original = append(original, []byte(`"}}`)...)
		tracked := &banCaptureTrackedBody{r: bytes.NewReader(original)}
		resp := &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{}, Body: tracked}
		req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
		observeUpstreamHTTPBanCapture(req.Context(), account, req, [][]byte{[]byte(`{"model":"synthetic"}`)}, resp, nil, time.Millisecond)

		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("size %d: read wrapped body: %v", size, err)
		}
		if !bytes.Equal(got, original) {
			t.Fatalf("size %d: wrapped body returned %d bytes, want the original %d bytes", size, len(got), len(original))
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatalf("size %d: close: %v", size, err)
		}
		if !tracked.closed {
			t.Fatalf("size %d: Close did not reach the original response body", size)
		}
	}
}

// B3: on the WebSocket path the original body is an io.Pipe reader. Closing
// the wrapped body without reading past the peek must release the writer.
func TestBanCapturePeekedErrorBodyCloseReleasesPipeWriter(t *testing.T) {
	installBanCaptureTestManager(t, bancapture.DefaultSettings())
	account := banCaptureTestAccount(702)
	pr, pw := io.Pipe()
	writerDone := make(chan error, 1)
	go func() {
		payload := append([]byte(`{"error":{"code":"server_error","message":"`), patternedBanCaptureBody(3*bancapture.MaxCapturedErrorBodyBytes, 22)...)
		_, err := pw.Write(payload)
		writerDone <- err
	}()
	resp := &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}, Body: pr}
	ctx, wsState := withBanCaptureWSState(httptest.NewRequest(http.MethodPost, "/v1/responses", nil).Context())
	observeUpstreamWSBanCapture(ctx, account, wsState, "sess", "", http.Header{}, []byte(`{"model":"synthetic"}`), resp, nil, time.Millisecond)

	prefix := make([]byte, 16)
	if _, err := io.ReadFull(resp.Body, prefix); err != nil || !bytes.HasPrefix([]byte(`{"error":{"code":"server_error"`), prefix) {
		t.Fatalf("wrapped body prefix = %q err=%v", prefix, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-writerDone:
		if err == nil {
			t.Fatalf("writer finished without error; the pipe was drained instead of closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("pipe writer still blocked after Close: Close did not reach the pipe reader")
	}
}

func banCaptureHeaderValues(entries []bancapture.HeaderEntry, key string) []string {
	var out []string
	for _, e := range entries {
		if strings.EqualFold(e.Key, key) {
			out = append(out, e.Value)
		}
	}
	return out
}

func assertBanCaptureHeaderRedacted(t *testing.T, side string, entries []bancapture.HeaderEntry, key, secret, wantPrefix string) {
	t.Helper()
	values := banCaptureHeaderValues(entries, key)
	if len(values) == 0 {
		t.Fatalf("%s header %s missing from record", side, key)
	}
	for _, v := range values {
		if strings.Contains(v, secret) || !strings.HasPrefix(v, wantPrefix) {
			t.Fatalf("%s header %s = %q, want redacted value starting %q", side, key, v, wantPrefix)
		}
	}
}

// B4: HTTP attempt record — credentials redacted on every side, body, status
// and error code kept.
func TestBanCaptureHTTPRecordRedactsCredentialsAndKeepsPayload(t *testing.T) {
	mgr := installBanCaptureTestManager(t, bancapture.DefaultSettings())
	if armed := mgr.Arm(10, "b4_http"); !armed.Active {
		t.Fatalf("arm failed")
	}
	const (
		downstreamKey   = "sk-synthetic-downstream-0123456789abcdef"
		downstreamXKey  = "sk-synthetic-xapikey-fedcba9876543210"
		downstreamCook  = "session=synthetic-downstream-cookie-value"
		upstreamToken   = "synthetic-upstream-access-token-abcdefghijklmnop"
		upstreamCookie  = "__cf_bm=synthetic-upstream-cookie-value"
		upstreamXKey    = "sk-synthetic-upstream-xapikey-0000000000"
		responseCookie  = "oai-session=synthetic-set-cookie-value; Path=/; HttpOnly"
		responseErrBody = `{"error":{"code":"usage_limit_reached","message":"synthetic limit"}}`
	)
	inBody := []byte(`{"model":"gpt-5-codex","input":"synthetic inbound"}`)
	outBody := []byte(`{"model":"gpt-5-codex","input":"synthetic outbound","prompt_cache_key":"pck-1"}`)
	c := newBanCaptureIngressContext(t, http.Header{
		"Authorization": {"Bearer " + downstreamKey},
		"X-Api-Key":     {downstreamXKey},
		"Cookie":        {downstreamCook},
		"User-Agent":    {"codex_cli_rs/0.118.0 (synthetic)"},
	}, inBody)
	req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/backend-api/codex/responses", nil)
	req.Header.Set("Authorization", "Bearer "+upstreamToken)
	req.Header.Set("Cookie", upstreamCookie)
	req.Header.Set("X-Api-Key", upstreamXKey)
	req.Header.Set("User-Agent", "codex_cli_rs/0.118.0 (upstream synthetic)")
	req.Header.Set("Session_id", "sess-b4")
	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Set-Cookie": {responseCookie}, "Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(responseErrBody)),
	}
	observeUpstreamHTTPBanCapture(c.Request.Context(), banCaptureTestAccount(801), req, [][]byte{outBody}, resp, nil, 5*time.Millisecond)
	_ = resp.Body.Close()

	lines := banCaptureArchiveLines(t, mgr, bancapture.ArchiveKindConditional)
	if len(lines) != 1 {
		t.Fatalf("archived lines = %d, want 1", len(lines))
	}
	for _, secret := range []string{downstreamKey, downstreamXKey, downstreamCook, upstreamToken, upstreamCookie, upstreamXKey, "synthetic-set-cookie-value"} {
		if bytes.Contains(lines[0], []byte(secret)) {
			t.Fatalf("serialized record leaks %q", secret)
		}
	}
	rec := decodeBanCaptureLine(t, lines[0])
	assertBanCaptureHeaderRedacted(t, "inbound", rec.Inbound.Headers, "Authorization", downstreamKey, "Bearer [REDACTED")
	assertBanCaptureHeaderRedacted(t, "inbound", rec.Inbound.Headers, "X-Api-Key", downstreamXKey, "[REDACTED")
	assertBanCaptureHeaderRedacted(t, "inbound", rec.Inbound.Headers, "Cookie", downstreamCook, "[REDACTED_COOKIE")
	assertBanCaptureHeaderRedacted(t, "outbound", rec.Outbound.Headers, "Authorization", upstreamToken, "Bearer [REDACTED")
	assertBanCaptureHeaderRedacted(t, "outbound", rec.Outbound.Headers, "Cookie", upstreamCookie, "[REDACTED_COOKIE")
	assertBanCaptureHeaderRedacted(t, "outbound", rec.Outbound.Headers, "X-Api-Key", upstreamXKey, "[REDACTED")
	assertBanCaptureHeaderRedacted(t, "response", rec.Response.Headers, "Set-Cookie", "synthetic-set-cookie-value", "[REDACTED_COOKIE")

	if rec.Transport != "http" || rec.AccountID != 801 || rec.Endpoint != "/v1/responses" || rec.Model != "gpt-5-codex" || rec.SessionID != "sess-b4" {
		t.Fatalf("unexpected record metadata: transport=%q account=%d endpoint=%q model=%q session=%q",
			rec.Transport, rec.AccountID, rec.Endpoint, rec.Model, rec.SessionID)
	}
	if rec.Inbound.Body != string(inBody) || rec.Inbound.BodyBytes != len(inBody) {
		t.Fatalf("inbound body = %q (%d), want %q", rec.Inbound.Body, rec.Inbound.BodyBytes, inBody)
	}
	if rec.Outbound.Body != string(outBody) || rec.Outbound.BodyBytes != len(outBody) || rec.Outbound.Method != http.MethodPost ||
		rec.Outbound.URL != "https://upstream.example.invalid/backend-api/codex/responses" {
		t.Fatalf("outbound side = %+v", rec.Outbound)
	}
	if rec.Response.StatusCode != http.StatusTooManyRequests || rec.Response.ErrorCode != "usage_limit_reached" || rec.Response.ErrorBody != responseErrBody {
		t.Fatalf("response = status %d code %q body %q", rec.Response.StatusCode, rec.Response.ErrorCode, rec.Response.ErrorBody)
	}
	if strings.Contains(rec.DownstreamKeyHint, downstreamKey) || rec.DownstreamKeyHint == "" {
		t.Fatalf("downstream key hint = %q", rec.DownstreamKeyHint)
	}
	if archives, _ := mgr.ListArchives(); len(archives) != 1 {
		t.Fatalf("a 429 must not freeze a ban archive, archives=%+v", archives)
	}
}

// B4: WebSocket attempt record carries the handshake headers and frame body
// handed over by RecordCodexWebsocketOutboundCapture.
func TestBanCaptureWebsocketRecordUsesCapturedHandshakeAndFrame(t *testing.T) {
	mgr := installBanCaptureTestManager(t, bancapture.DefaultSettings())
	if armed := mgr.Arm(10, "b4_ws"); !armed.Active {
		t.Fatalf("arm failed")
	}
	const upstreamToken = "synthetic-ws-access-token-zyxwvutsrqponm"
	frame := []byte(`{"type":"response.create","model":"gpt-5-codex","input":"synthetic frame","prompt_cache_key":"pck-ws"}`)
	rawBody := []byte(`{"model":"gpt-5-codex","input":"synthetic raw"}`)
	handshake := http.Header{
		"Authorization":      {"Bearer " + upstreamToken},
		"Chatgpt-Account-Id": {"ws-synthetic"},
		"Openai-Beta":        {"responses_websockets=2026-02-06"},
		"User-Agent":         {"codex_cli_rs/0.118.0 (ws synthetic)"},
		"Session_id":         {"sess-ws-handshake"},
	}
	c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"codex_cli_rs/0.118.0 (synthetic)"}}, nil)
	ctx := c.Request.Context()
	wsCtx, wsState := withBanCaptureWSState(ctx)
	RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/backend-api/codex/responses", handshake, frame)
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: http.NoBody}
	observeUpstreamWSBanCapture(ctx, banCaptureTestAccount(802), wsState, "sess-ws", "sk-synthetic-ws-downstream", http.Header{"User-Agent": {"fallback"}}, rawBody, resp, nil, 2*time.Millisecond)

	lines := banCaptureArchiveLines(t, mgr, bancapture.ArchiveKindConditional)
	if len(lines) != 1 {
		t.Fatalf("archived lines = %d, want 1", len(lines))
	}
	if bytes.Contains(lines[0], []byte(upstreamToken)) {
		t.Fatalf("serialized WS record leaks the handshake token")
	}
	rec := decodeBanCaptureLine(t, lines[0])
	if rec.Transport != "websocket" || rec.Outbound.Method != http.MethodGet || rec.Outbound.URL != "wss://upstream.example.invalid/backend-api/codex/responses" {
		t.Fatalf("unexpected WS outbound side: transport=%q %+v", rec.Transport, rec.Outbound)
	}
	if rec.Outbound.Body != string(frame) || rec.Outbound.BodyBytes != len(frame) {
		t.Fatalf("outbound body = %q, want the captured response.create frame", rec.Outbound.Body)
	}
	if got := banCaptureHeaderValues(rec.Outbound.Headers, "Openai-Beta"); len(got) != 1 || got[0] != "responses_websockets=2026-02-06" {
		t.Fatalf("handshake header Openai-Beta = %v", got)
	}
	if got := banCaptureHeaderValues(rec.Outbound.Headers, "Session_id"); len(got) != 1 || got[0] != "sess-ws-handshake" {
		t.Fatalf("handshake header Session_id = %v", got)
	}
	if rec.Outbound.UserAgent != "codex_cli_rs/0.118.0 (ws synthetic)" {
		t.Fatalf("outbound UA = %q, want the handshake UA", rec.Outbound.UserAgent)
	}
	assertBanCaptureHeaderRedacted(t, "outbound", rec.Outbound.Headers, "Authorization", upstreamToken, "Bearer [REDACTED")
	// Ingress body was not captured: the inbound side falls back to rawBody.
	if rec.Inbound.Body != string(rawBody) || rec.SessionID != "sess-ws" || rec.Model != "gpt-5-codex" {
		t.Fatalf("inbound=%q session=%q model=%q", rec.Inbound.Body, rec.SessionID, rec.Model)
	}
}

// The WS state hangs on the request ctx, which outlives the attempt (the
// read-stream goroutines and a pooled connection's handshake response hold
// it). Once observeUpstreamWSBanCapture has handed the frame to the record,
// that state must no longer pin the frame, and the stored record must still
// carry the whole frame.
func TestBanCaptureWebsocketStateReleasesFrameAfterObserve(t *testing.T) {
	mgr := installBanCaptureTestManager(t, bancapture.DefaultSettings())
	if armed := mgr.Arm(10, "ws_frame_release"); !armed.Active {
		t.Fatalf("arm failed")
	}
	frame := syntheticBanCaptureBody(8<<20, 21)
	want := bytes.Clone(frame)
	frameRef := weak.Make(&frame[0])
	handshake := http.Header{
		"User-Agent": {"codex_cli_rs/0.118.0 (ws synthetic)"},
		"Session_id": {"sess-ws-release"},
	}
	c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"codex_cli_rs/0.118.0 (synthetic)"}}, nil)
	ctx := c.Request.Context()
	wsCtx, wsState := withBanCaptureWSState(ctx)
	RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/backend-api/codex/responses", handshake, frame)
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: http.NoBody}
	observeUpstreamWSBanCapture(ctx, banCaptureTestAccount(803), wsState, "sess-ws-release", "", http.Header{"User-Agent": {"fallback"}}, []byte(`{"model":"gpt-5-codex"}`), resp, nil, time.Millisecond)

	frame = nil
	mgr.Flush()
	runtime.GC()
	runtime.GC()
	// The request ctx (and the WS state on it) is still held at this point.
	runtime.KeepAlive(wsCtx)
	if frameRef.Value() != nil {
		t.Error("the WS state on the request ctx still pins the response.create frame after it was handed to the record")
	}
	wsState.mu.RLock()
	stateBody, stateHeaders := wsState.body, wsState.headers
	wsState.mu.RUnlock()
	if stateBody != nil || stateHeaders != nil {
		t.Errorf("WS state still holds body (%d bytes) / headers (%d) after observe", len(stateBody), len(stateHeaders))
	}

	lines := banCaptureArchiveLines(t, mgr, bancapture.ArchiveKindConditional)
	if len(lines) != 1 {
		t.Fatalf("archived lines = %d, want 1", len(lines))
	}
	rec := decodeBanCaptureLine(t, lines[0])
	if rec.Outbound.Body != string(want) || rec.Outbound.BodyBytes != len(want) || rec.Outbound.BodyTruncated {
		t.Fatalf("stored outbound body = %d bytes (BodyBytes %d, truncated %v), want the whole %d-byte frame",
			len(rec.Outbound.Body), rec.Outbound.BodyBytes, rec.Outbound.BodyTruncated, len(want))
	}
	if got := banCaptureHeaderValues(rec.Outbound.Headers, "Session_id"); len(got) != 1 || got[0] != "sess-ws-release" {
		t.Fatalf("stored handshake header Session_id = %v", got)
	}
}

// Capture can be turned off (or the manager swapped out) after the WS state
// was attached and filled. observe then records nothing, but it must still
// clear the state on the request ctx so the ctx no longer pins the frame.
func TestBanCaptureWebsocketStateReleasedWhenObserveSkipsRecord(t *testing.T) {
	cases := []struct {
		name    string
		turnOff func(t *testing.T, mgr *bancapture.Manager)
		account *auth.Account
	}{
		{name: "capture_disabled", account: banCaptureTestAccount(804), turnOff: func(t *testing.T, mgr *bancapture.Manager) {
			settings := mgr.Settings()
			settings.Enabled = false
			if mgr.UpdateSettings(settings).Enabled || mgr.Enabled() {
				t.Fatal("capture still enabled")
			}
		}},
		{name: "manager_removed", account: banCaptureTestAccount(805), turnOff: func(*testing.T, *bancapture.Manager) {
			SetBanCaptureManager(nil)
		}},
		{name: "no_account", turnOff: func(*testing.T, *bancapture.Manager) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := installBanCaptureTestManager(t, bancapture.DefaultSettings())
			frame := syntheticBanCaptureBody(1<<20, 22)
			frameRef := weak.Make(&frame[0])
			c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"codex_cli_rs/0.118.0 (synthetic)"}}, nil)
			ctx := c.Request.Context()
			wsCtx, wsState := withBanCaptureWSState(ctx)
			if wsState == nil {
				t.Fatal("WS capture state was not attached while capture is enabled")
			}
			RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/backend-api/codex/responses", http.Header{"Session_id": {"sess-ws-off"}}, frame)
			tc.turnOff(t, mgr)
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
			observeUpstreamWSBanCapture(ctx, tc.account, wsState, "sess-ws-off", "", http.Header{}, []byte(`{"model":"gpt-5-codex"}`), resp, nil, time.Millisecond)

			frame = nil
			mgr.Flush()
			runtime.GC()
			runtime.GC()
			// The request ctx (and the WS state on it) is still held at this point.
			runtime.KeepAlive(wsCtx)
			if frameRef.Value() != nil {
				t.Error("the WS state on the request ctx still pins the frame after observe skipped the record")
			}
			wsState.mu.RLock()
			stateBody, stateHeaders := wsState.body, wsState.headers
			wsState.mu.RUnlock()
			if stateBody != nil || stateHeaders != nil {
				t.Errorf("WS state still holds body (%d bytes) / headers (%d) after observe", len(stateBody), len(stateHeaders))
			}
		})
	}
}

func banCaptureBanArchives(t *testing.T, mgr *bancapture.Manager) []bancapture.ArchiveMeta {
	t.Helper()
	mgr.Flush()
	archives, err := mgr.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	var out []bancapture.ArchiveMeta
	for _, a := range archives {
		if a.Kind == bancapture.ArchiveKindBanFreeze {
			out = append(out, a)
		}
	}
	return out
}

// B4: only confirmed account / workspace bans freeze an archive.
func TestBanCaptureFreezesOnlyOnConfirmedBan(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		status    int
		body      string
		wantCode  string // empty: must not freeze
	}{
		{"account_deactivated_401", "http", 401, `{"error":{"message":"Your OpenAI account has been deactivated","type":"invalid_request_error","code":"account_deactivated"}}`, "account_deactivated"},
		{"deactivated_workspace_402", "http", 402, `{"detail":{"code":"deactivated_workspace","message":"synthetic workspace deactivated"}}`, "deactivated_workspace"},
		{"deactivated_workspace_ws_handshake", "ws", 402, `{"detail":{"code":"deactivated_workspace"}}`, "deactivated_workspace"},
		{"token_revoked_401", "http", 401, `{"error":{"message":"Encountered invalidated oauth token for user, failing request","type":"invalid_request_error","code":"token_revoked"}}`, "token_revoked"},
		{"token_revoked_ws_handshake", "ws", 401, `{"error":{"code":"token_revoked","message":"synthetic"}}`, "token_revoked"},
		{"token_expired_401", "http", 401, `{"error":{"code":"token_expired","message":"Provided authentication token is expired."}}`, ""},
		{"token_invalidated_401", "http", 401, `{"error":{"code":"token_invalidated","message":"Your authentication token has been invalidated."}}`, ""},
		{"refresh_token_revoked_401", "http", 401, `{"error":{"code":"refresh_token_revoked","message":"synthetic"}}`, ""},
		{"empty_401", "http", 401, ``, ""},
		{"empty_401_ws", "ws", 401, ``, ""},
		{"usage_limit_429", "http", 429, `{"error":{"code":"usage_limit_reached","message":"synthetic"}}`, ""},
		{"rate_limit_429_ws", "ws", 429, `{"error":{"code":"rate_limit_exceeded","message":"synthetic"}}`, ""},
		{"cyber_policy_400", "http", 400, `{"error":{"code":"cyber_policy","message":"synthetic policy refusal"}}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := bancapture.DefaultSettings()
			cfg.AutoArmOnBan = false
			mgr := installBanCaptureTestManager(t, cfg)
			account := banCaptureTestAccount(900)
			c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"synthetic"}}, []byte(`{"model":"gpt-5-codex","input":"synthetic"}`))
			resp := &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}
			if tc.transport == "http" {
				req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
				observeUpstreamHTTPBanCapture(c.Request.Context(), account, req, [][]byte{[]byte(`{"model":"gpt-5-codex"}`)}, resp, nil, time.Millisecond)
			} else {
				ctx := c.Request.Context()
				_, wsState := withBanCaptureWSState(ctx)
				observeUpstreamWSBanCapture(ctx, account, wsState, "sess", "", http.Header{}, []byte(`{"model":"gpt-5-codex"}`), resp, nil, time.Millisecond)
			}
			_ = resp.Body.Close()

			bans := banCaptureBanArchives(t, mgr)
			if tc.wantCode == "" {
				if len(bans) != 0 {
					t.Fatalf("status %d %q must not freeze, got %+v", tc.status, tc.body, bans)
				}
				return
			}
			if len(bans) != 1 {
				t.Fatalf("expected one ban archive, got %+v", bans)
			}
			if bans[0].BanCode != tc.wantCode || bans[0].AccountID != 900 || bans[0].RecordCount != 1 || bans[0].StatusCode != tc.status {
				t.Fatalf("ban archive = %+v, want code %q status %d with the triggering record", bans[0], tc.wantCode, tc.status)
			}
		})
	}
}

// A token_revoked error frame in the middle of a WebSocket stream freezes
// the account's window like the HTTP and handshake paths.
func TestObserveCodexWebsocketErrorFrameTokenRevoked(t *testing.T) {
	cfg := bancapture.DefaultSettings()
	mgr := installBanCaptureTestManager(t, cfg)
	account := banCaptureTestAccount(960)
	c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"synthetic"}}, []byte(`{"model":"gpt-5-codex","input":"synthetic"}`))
	ctx := c.Request.Context()
	req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
	ok := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	observeUpstreamHTTPBanCapture(ctx, account, req, [][]byte{[]byte(`{"model":"gpt-5-codex"}`)}, ok, nil, time.Millisecond)

	ObserveCodexWebsocketErrorFrame(ctx, account, []byte(`{"type":"response.failed","response":{"id":"resp_1","status":"failed","error":{"code":"token_revoked","message":"Encountered invalidated oauth token for user"}}}`))
	bans := banCaptureBanArchives(t, mgr)
	if len(bans) != 1 || bans[0].BanCode != "token_revoked" || bans[0].AccountID != 960 || bans[0].RecordCount != 1 {
		t.Fatalf("token_revoked error frame must freeze once, got %+v", bans)
	}
	if st := mgr.Status(); st.Armed.Active {
		t.Fatalf("token_revoked must not arm a conditional capture")
	}
}

// With "auto clean 401" on, a token_revoked 401 removes the account from the
// pool at once; its rolling records are still saved (the freeze event is
// queued before the removal and the recorder keys records by account id).
func TestBanCaptureTokenRevokedAutoCleanStillSavesWindow(t *testing.T) {
	cfg := bancapture.DefaultSettings()
	mgr := installBanCaptureTestManager(t, cfg)
	store := auth.NewStore(nil, nil, nil)
	store.SetAutoCleanUnauthorized(true)
	account := &auth.Account{DBID: 970, Email: "seat@example.invalid", PlanType: "pro", AccountID: "ws-synthetic",
		AccessToken: "synthetic-token", Status: auth.StatusReady, HealthTier: auth.HealthTierHealthy}
	store.AddAccount(account)
	handler := &Handler{store: store}

	c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"synthetic"}}, []byte(`{"model":"gpt-5-codex","input":"synthetic"}`))
	req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
	for i := 0; i < 2; i++ {
		ok := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
		observeUpstreamHTTPBanCapture(c.Request.Context(), account, req, [][]byte{[]byte(`{"model":"gpt-5-codex"}`)}, ok, nil, time.Millisecond)
	}
	body := []byte(`{"error":{"message":"Encountered invalidated oauth token for user, failing request","type":"invalid_request_error","code":"token_revoked"}}`)
	handler.applyCooldownForModel(account, http.StatusUnauthorized, body, &http.Response{Header: make(http.Header)}, "gpt-5-codex")
	if store.FindByID(970) != nil {
		t.Fatalf("auto clean did not remove the account")
	}
	bans := banCaptureBanArchives(t, mgr)
	if len(bans) != 1 || bans[0].BanCode != "token_revoked" || bans[0].AccountID != 970 || bans[0].RecordCount != 2 {
		t.Fatalf("ban archives = %+v, want the account's 2 records saved as token_revoked", bans)
	}
	if st := mgr.Status(); st.Armed.Active {
		t.Fatalf("token_revoked must not arm a conditional capture")
	}
}

// B4: model output that merely mentions "deactivated" / "suspended" in a
// normal streaming frame must not freeze; a real error frame does.
func TestObserveCodexWebsocketErrorFrameIgnoresModelText(t *testing.T) {
	cfg := bancapture.DefaultSettings()
	cfg.AutoArmOnBan = false
	mgr := installBanCaptureTestManager(t, cfg)
	account := banCaptureTestAccount(950)
	// Give the account rolling data so a wrongful freeze would leave an archive.
	c := newBanCaptureIngressContext(t, http.Header{"User-Agent": {"synthetic"}}, []byte(`{"model":"gpt-5-codex","input":"synthetic"}`))
	ctx := c.Request.Context()
	req := httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/responses", nil)
	ok := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	observeUpstreamHTTPBanCapture(ctx, account, req, [][]byte{[]byte(`{"model":"gpt-5-codex"}`)}, ok, nil, time.Millisecond)

	modelFrames := []string{
		`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"If your account has been deactivated or suspended, contact support."}`,
		`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"The codes \"account_deactivated\" and \"deactivated_workspace\" mean the seat was suspended."}`,
		`{"type":"response.output_text.done","item_id":"msg_1","output_index":0,"content_index":0,"text":"Workspace has been deactivated; user has been suspended (example text)."}`,
		`{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"{\"status\":\"deactivated\",\"reason\":\"suspended\"}"}`,
		`{"type":"response.reasoning_summary_text.delta","item_id":"rs_1","output_index":0,"summary_index":0,"delta":"Considering why an account has been suspended..."}`,
	}
	for _, frame := range modelFrames {
		ObserveCodexWebsocketErrorFrame(ctx, account, []byte(frame))
	}
	if bans := banCaptureBanArchives(t, mgr); len(bans) != 0 {
		t.Fatalf("model text frames froze a ban archive: %+v", bans)
	}

	ObserveCodexWebsocketErrorFrame(ctx, account, []byte(`{"type":"error","status":401,"error":{"type":"invalid_request_error","code":"account_deactivated","message":"synthetic deactivation"}}`))
	bans := banCaptureBanArchives(t, mgr)
	if len(bans) != 1 || bans[0].BanCode != "account_deactivated" || bans[0].Endpoint != "/v1/responses" {
		t.Fatalf("a real error frame must freeze once, got %+v", bans)
	}
}
