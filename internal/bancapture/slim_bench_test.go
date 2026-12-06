package bancapture

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
)

// slimBenchSession builds Codex-like request bodies whose bytes are about half
// base64 images, ~13% encrypted_content and the rest text, all synthetic. Both
// sides (inbound and outbound) carry the same input items with different
// top-level fields, like the WebSocket path in production.
type slimBenchSession struct {
	rng        *rand.Rand
	items      [][]byte
	tools      string
	instr      string
	imageBytes int
	encBytes   int
}

const slimBenchSeqDigits = 12

func newSlimBenchSession(seed uint64) *slimBenchSession {
	s := &slimBenchSession{rng: rand.New(rand.NewPCG(seed, seed^0x51ab5eed))}
	s.instr = s.words(2048)
	var tools strings.Builder
	tools.WriteByte('[')
	for i := 0; i < 10; i++ {
		if i > 0 {
			tools.WriteByte(',')
		}
		fmt.Fprintf(&tools, `{"type":"function","name":"tool_%d","description":%q,"parameters":{"type":"object","properties":{"arg":{"type":"string"}}}}`, i, s.words(240))
	}
	tools.WriteByte(']')
	s.tools = tools.String()
	return s
}

func (s *slimBenchSession) words(n int) string {
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
		"india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo"}
	var b strings.Builder
	b.Grow(n + 16)
	for b.Len() < n {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(words[s.rng.IntN(len(words))])
	}
	return b.String()
}

func (s *slimBenchSession) randomBase64(n int) string {
	raw := make([]byte, n*3/4+3)
	for i := range raw {
		raw[i] = byte(s.rng.Uint32())
	}
	return base64.StdEncoding.EncodeToString(raw)[:n]
}

func seqField() string {
	return `,"bench_seq":"` + strings.Repeat("0", slimBenchSeqDigits) + `"`
}

// addItem appends the next synthetic input item. kind cycles so that 240 items
// come out at roughly 50% image / 13% encrypted / 37% text bytes.
func (s *slimBenchSession) addItem() {
	i := len(s.items)
	var item string
	switch {
	case i%10 == 3:
		img := s.randomBase64(60 * 1024)
		s.imageBytes += len(img)
		item = `{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,` + img + `"}]` + seqField() + `}`
	case i%3 == 1:
		enc := s.randomBase64(4800)
		s.encBytes += len(enc)
		item = `{"type":"reasoning","summary":[],"encrypted_content":"` + enc + `"` + seqField() + `}`
	case i%3 == 0:
		item = `{"type":"function_call_output","call_id":"call_` + strconv.Itoa(i) + `","output":"` + s.words(7600) + `"` + seqField() + `}`
	default:
		item = `{"type":"message","role":"user","content":[{"type":"input_text","text":"` + s.words(7600) + `"}]` + seqField() + `}`
	}
	s.items = append(s.items, []byte(item))
}

type slimBenchBodies struct {
	in, out []byte
	// seqAt[i] is the offset of item i's bench_seq digits in in and out.
	seqIn, seqOut []int
}

func (s *slimBenchSession) build() slimBenchBodies {
	build := func(prefix, suffix string) ([]byte, []int) {
		size := len(prefix) + len(suffix) + 2
		for _, it := range s.items {
			size += len(it) + 1
		}
		out := make([]byte, 0, size)
		out = append(out, prefix...)
		seq := make([]int, len(s.items))
		marker := []byte(`"bench_seq":"`)
		for i, it := range s.items {
			if i > 0 {
				out = append(out, ',')
			}
			start := len(out)
			out = append(out, it...)
			seq[i] = start + strings.LastIndex(string(it), string(marker)) + len(marker)
		}
		out = append(out, suffix...)
		return out, seq
	}
	var b slimBenchBodies
	b.out, b.seqOut = build(`{"type":"response.create","model":"gpt-5-codex","instructions":"`+s.instr+`","tools":`+s.tools+`,"input":[`,
		`],"prompt_cache_key":"pck-bench","stream":true,"store":false}`)
	b.in, b.seqIn = build(`{"model":"gpt-5-codex","instructions":"`+s.instr+`","tools":`+s.tools+`,"input":[`,
		`],"stream":true,"store":false,"include":["reasoning.encrypted_content"]}`)
	return b
}

// stamp writes seq into the bench_seq digits of items [from, len) on both
// sides, making exactly those items new content.
func (b *slimBenchBodies) stamp(from int, seq uint64) {
	digits := []byte(fmt.Sprintf("%0*d", slimBenchSeqDigits, seq%1_000_000_000_000))
	for i := from; i < len(b.seqIn); i++ {
		copy(b.in[b.seqIn[i]:], digits)
		copy(b.out[b.seqOut[i]:], digits)
	}
}

func slimBenchRecord(b slimBenchBodies, at time.Time, id string) PacketRecord {
	h := workerBenchHeaders()
	return PacketRecord{
		ID: id, CapturedAt: at,
		AccountID: 4242, AccountEmail: "bench@example.invalid", Endpoint: "/v1/responses", Transport: "websocket", Model: "gpt-5-codex",
		Inbound:  PacketSide{Method: "POST", URL: "/v1/responses", Headers: h, RawBody: RetainBody(b.in), BodyBytes: len(b.in)},
		Outbound: PacketSide{Method: "GET", URL: "wss://upstream.example.invalid/responses", Headers: h, RawBody: RetainBody(b.out), BodyBytes: len(b.out)},
		Response: PacketResponse{StatusCode: 200},
	}
}

func rollingSegmentBytes(m *Manager) int64 {
	var total int64
	for _, seg := range m.segments {
		total += seg.size
	}
	return total
}

// BenchmarkWorkerSlimRecord measures the worker handling one record whose two
// 3 MB sides carry 240 items (about half image bytes, 13% encrypted_content):
// "first" makes every item new content, "plus3" repeats a previous request
// with 3 new items appended, the steady state of a running session.
func BenchmarkWorkerSlimRecord(b *testing.B) {
	sess := newSlimBenchSession(7)
	for len(sess.items) < 240 {
		sess.addItem()
	}
	for _, mode := range []string{"first", "plus3"} {
		b.Run(mode, func(b *testing.B) {
			m := newWorkerBenchManager(b)
			bodies := sess.build()
			from := 0
			if mode == "plus3" {
				from = len(sess.items) - 3
			}
			at := time.Now().UTC()
			seq := uint64(1)
			// Warm up: the previous request already stored the history.
			bodies.stamp(0, seq)
			m.handleRecord(slimBenchRecord(bodies, at, "pkt-warm"))
			b.ReportAllocs()
			b.SetBytes(int64(len(bodies.in) + len(bodies.out)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				seq++
				bodies.stamp(from, seq)
				rec := slimBenchRecord(bodies, at, "pkt-bench-"+strconv.Itoa(i))
				b.StartTimer()
				m.handleRecord(rec)
			}
		})
	}
}

// BenchmarkRollingDiskBytesMultiTurn feeds one 40-round session (3 new items
// per round, 15 s apart, history starting at 60 items) through the worker and
// reports the rolling segment bytes written against the raw request bytes.
func BenchmarkRollingDiskBytesMultiTurn(b *testing.B) {
	for i := 0; i < b.N; i++ {
		m := newWorkerBenchManager(b)
		sess := newSlimBenchSession(11)
		for len(sess.items) < 60 {
			sess.addItem()
		}
		start := time.Now().UTC().Truncate(time.Minute)
		m.nowFunc = func() time.Time { return start }
		var raw int64
		for round := 0; round < 40; round++ {
			for k := 0; k < 3; k++ {
				sess.addItem()
			}
			bodies := sess.build()
			at := start.Add(time.Duration(round) * 15 * time.Second)
			raw += int64(len(bodies.in) + len(bodies.out))
			m.handleRecord(slimBenchRecord(bodies, at, "pkt-turn-"+strconv.Itoa(round)))
		}
		disk := rollingSegmentBytes(m)
		b.ReportMetric(float64(raw), "raw_bytes")
		b.ReportMetric(float64(disk), "disk_bytes")
		b.ReportMetric(float64(disk)/float64(raw)*100, "disk_pct_of_raw")
	}
}
