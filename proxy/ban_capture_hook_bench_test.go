package proxy

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/internal/bancapture"
	"github.com/gin-gonic/gin"
)

var banCaptureBenchSizes = []struct {
	name string
	size int
}{
	{"64KB", 64 * 1024},
	{"512KB", 512 * 1024},
	{"2MB", 2 * 1024 * 1024},
}

// syntheticBanCaptureBody builds a deterministic Codex-like request body of
// roughly size bytes from harmless filler words.
func syntheticBanCaptureBody(size int, seed uint64) []byte {
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
		"india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo"}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var b strings.Builder
	b.Grow(size + 256)
	b.WriteString(`{"model":"gpt-5-codex","instructions":"synthetic benchmark","stream":true,"input":[`)
	first := true
	for b.Len() < size {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(`{"type":"message","role":"user","content":[{"type":"input_text","text":"`)
		for i := 0; i < 64; i++ {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(words[rng.IntN(len(words))])
		}
		b.WriteString(`"}]}`)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

type banCaptureBenchEnv struct {
	account      *auth.Account
	ingressReq   *http.Request
	outReq       *http.Request
	wsHeaders    http.Header
	inBody       []byte
	outBody      []byte
	resp         *http.Response
	ginCtx       *gin.Context
	recordsTaken int
}

var banCaptureBenchSink bancapture.PacketRecord

func newBanCaptureBenchEnv(tb testing.TB, size int) *banCaptureBenchEnv {
	tb.Helper()
	gin.SetMode(gin.TestMode)
	mgr, err := bancapture.NewManager(tb.TempDir(), bancapture.DefaultSettings())
	if err != nil {
		tb.Fatalf("NewManager: %v", err)
	}
	prevMgr := GetBanCaptureManager()
	prevRecord := banCaptureRecordFunc
	SetBanCaptureManager(mgr)
	env := &banCaptureBenchEnv{}
	// Keep the background worker out of the measurement: the request goroutine
	// work ends when the record is handed to the manager.
	banCaptureRecordFunc = func(_ *bancapture.Manager, rec bancapture.PacketRecord) {
		banCaptureBenchSink = rec
		env.recordsTaken++
	}
	tb.Cleanup(func() {
		banCaptureRecordFunc = prevRecord
		SetBanCaptureManager(prevMgr)
		mgr.Close()
	})

	env.account = &auth.Account{DBID: 4242, Email: "bench@example.invalid", PlanType: "pro", AccountID: "ws-bench"}
	env.inBody = syntheticBanCaptureBody(size, 1)
	env.outBody = syntheticBanCaptureBody(size, 2)

	env.ingressReq = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	env.ingressReq.Header.Set("Authorization", "Bearer sk-synthetic-downstream-key-0000")
	env.ingressReq.Header.Set("User-Agent", "codex_cli_rs/0.118.0 (synthetic)")
	env.ingressReq.Header.Set("Content-Type", "application/json")
	env.ingressReq.Header.Set("Session_id", "sess-synthetic")

	env.outReq = httptest.NewRequest(http.MethodPost, "https://upstream.example.invalid/backend-api/codex/responses", nil)
	env.outReq.Header.Set("Authorization", "Bearer synthetic-upstream-access-token")
	env.outReq.Header.Set("User-Agent", "codex_cli_rs/0.118.0 (synthetic)")
	env.outReq.Header.Set("Session_id", "sess-synthetic")
	env.outReq.Header.Set("Content-Type", "application/json")

	env.wsHeaders = env.outReq.Header.Clone()
	env.resp = &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: http.NoBody}

	env.ginCtx, _ = gin.CreateTestContext(httptest.NewRecorder())
	return env
}

// startRequest runs the per-request ingress work (attach + inbound body) and
// returns the request context an upstream attempt would see.
func (e *banCaptureBenchEnv) startRequest() *gin.Context {
	e.ginCtx.Request = e.ingressReq
	attachBanCaptureIngress(e.ginCtx)
	setBanCaptureInboundBody(e.ginCtx, e.inBody)
	return e.ginCtx
}

func (e *banCaptureBenchEnv) httpAttempt(c *gin.Context) {
	observeUpstreamHTTPBanCapture(c.Request.Context(), e.account, e.outReq, [][]byte{e.outBody}, e.resp, nil, time.Millisecond)
}

func (e *banCaptureBenchEnv) wsAttempt(c *gin.Context, rawBody []byte) {
	ctx := c.Request.Context()
	wsCtx, wsState := withBanCaptureWSState(ctx)
	RecordCodexWebsocketOutboundCapture(wsCtx, "wss://upstream.example.invalid/backend-api/codex/responses", e.wsHeaders, e.outBody)
	observeUpstreamWSBanCapture(ctx, e.account, wsState, "sess-synthetic", "sk-synthetic-downstream-key-0000", e.ingressReq.Header, rawBody, e.resp, nil, time.Millisecond)
}

// BenchmarkBanCaptureRequestPath measures request-goroutine work for one
// request with a single upstream attempt: ingress attach + inbound body +
// one HTTP or WebSocket attempt, up to handing the record to the manager.
func BenchmarkBanCaptureRequestPath(b *testing.B) {
	for _, transport := range []string{"http", "ws"} {
		for _, sz := range banCaptureBenchSizes {
			b.Run(fmt.Sprintf("%s/%s", transport, sz.name), func(b *testing.B) {
				env := newBanCaptureBenchEnv(b, sz.size)
				b.ReportAllocs()
				b.SetBytes(int64(len(env.inBody) + len(env.outBody)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					c := env.startRequest()
					if transport == "http" {
						env.httpAttempt(c)
					} else {
						env.wsAttempt(c, env.inBody)
					}
				}
				b.StopTimer()
				if env.recordsTaken != b.N {
					b.Fatalf("records = %d, want %d", env.recordsTaken, b.N)
				}
			})
		}
	}
}

// BenchmarkBanCaptureAttemptNoIngressBody measures one upstream attempt when
// the ingress body was not captured (raw_body pre-set by the request-size
// middleware, so readRawRequestBody never reaches setBanCaptureInboundBody).
// WebSocket attempts then record the executor's rawBody as the inbound side.
func BenchmarkBanCaptureAttemptNoIngressBody(b *testing.B) {
	for _, transport := range []string{"http", "ws"} {
		for _, sz := range banCaptureBenchSizes {
			b.Run(fmt.Sprintf("%s/%s", transport, sz.name), func(b *testing.B) {
				env := newBanCaptureBenchEnv(b, sz.size)
				env.ginCtx.Request = env.ingressReq
				attachBanCaptureIngress(env.ginCtx)
				c := env.ginCtx
				b.ReportAllocs()
				b.SetBytes(int64(len(env.inBody) + len(env.outBody)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if transport == "http" {
						env.httpAttempt(c)
					} else {
						env.wsAttempt(c, env.inBody)
					}
				}
				b.StopTimer()
				if env.recordsTaken != b.N {
					b.Fatalf("records = %d, want %d", env.recordsTaken, b.N)
				}
			})
		}
	}
}
