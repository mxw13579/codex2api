package bancapture

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func syntheticWorkerBody(size int, seed uint64) []byte {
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

func newWorkerBenchManager(b *testing.B) *Manager {
	b.Helper()
	m, err := newManager(b.TempDir(), DefaultSettings())
	if err != nil {
		b.Fatalf("newManager: %v", err)
	}
	b.Cleanup(func() {
		m.closeArmedLocked()
		m.closeAllSegments()
		m.encoder.Close()
		_ = os.RemoveAll(m.rollingDir)
	})
	return m
}

var workerBenchSizes = []struct {
	name string
	size int
}{
	{"64KB", 64 * 1024},
	{"512KB", 512 * 1024},
	{"2MB", 2 * 1024 * 1024},
}

func workerBenchHeaders() []HeaderEntry {
	return SanitizeHeaders(http.Header{
		"Authorization": {"Bearer synthetic-token"},
		"User-Agent":    {"codex_cli_rs/0.118.0 (synthetic)"},
		"Session_id":    {"sess-synthetic"},
	})
}

// BenchmarkWorkerHandleRecord measures the background worker processing one
// record (slimming, splitting, hashing, fragment compression and the segment
// append). Every iteration repeats the same bodies, so after the first one all
// fragments are served by the rolling index.
func BenchmarkWorkerHandleRecord(b *testing.B) {
	for _, sz := range workerBenchSizes {
		b.Run(sz.name, func(b *testing.B) {
			m := newWorkerBenchManager(b)
			in := syntheticWorkerBody(sz.size, 1)
			out := syntheticWorkerBody(sz.size, 2)
			tmpl := benchWorkerRecordTemplate(in, out)
			b.ReportAllocs()
			b.SetBytes(int64(len(in) + len(out)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rec := tmpl
				rec.ID = fmt.Sprintf("pkt-bench-%d", i)
				rec.CapturedAt = time.Now().UTC()
				m.handleRecord(rec)
			}
		})
	}
}

func benchWorkerRecordTemplate(in, out []byte) PacketRecord {
	h := workerBenchHeaders()
	// Bodies arrive as RawBody; the worker slims and stores them.
	return PacketRecord{
		AccountID: 4242, AccountEmail: "bench@example.invalid", Endpoint: "/v1/responses", Transport: "http", Model: "gpt-5-codex",
		Inbound:  PacketSide{Method: "POST", URL: "/v1/responses", Headers: h, RawBody: RetainBody(in), BodyBytes: len(in)},
		Outbound: PacketSide{Method: "POST", URL: "https://upstream.example.invalid/responses", Headers: h, RawBody: RetainBody(out), BodyBytes: len(out)},
		Response: PacketResponse{StatusCode: 200},
	}
}
