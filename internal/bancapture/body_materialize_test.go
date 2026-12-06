package bancapture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

func patternedBody(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[i%36]
	}
	return out
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RetainBody hands bodies up to MaxRetainedBodyBytes over by reference;
// CopyBody keeps its 8 MB bound so the request path never copies more.
func TestRetainAndCopyBodyLimits(t *testing.T) {
	sizes := []int{1, 17, 64 * 1024, MaxCapturedBodyBytes, MaxCapturedBodyBytes + 1, MaxRetainedBodyBytes, MaxRetainedBodyBytes + 1}
	for _, n := range sizes {
		full := patternedBody(n)
		retained := RetainBody(full)
		if n <= MaxRetainedBodyBytes {
			if len(retained) != n || &retained[0] != &full[0] {
				t.Fatalf("RetainBody(%d) must return the body itself", n)
			}
		} else if len(retained) != MaxCapturedBodyBytes || &retained[0] == &full[0] {
			t.Fatalf("RetainBody(%d) must fall back to a private %d-byte copy, got %d bytes", n, MaxCapturedBodyBytes, len(retained))
		}
		copied := CopyBody(full)
		if len(copied) != min(n, MaxCapturedBodyBytes) || &copied[0] == &full[0] || !bytes.Equal(copied, full[:len(copied)]) {
			t.Fatalf("CopyBody(%d) = %d bytes, want a private copy of %d", n, len(copied), min(n, MaxCapturedBodyBytes))
		}
	}
	if RetainBody(nil) != nil || CopyBody(nil) != nil || CopyBody([]byte{}) != nil {
		t.Fatalf("empty bodies must stay nil")
	}
}

// End to end through the worker: bodies handed over as RawBody come back as
// received (no images or ciphertext here, so the slimmed body is the body),
// with the original length, the truncation flag and verifiable hashes.
func TestRecordWithRawBodyStoredAsReceived(t *testing.T) {
	m, err := NewManager(t.TempDir(), DefaultSettings())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close()
	if armed := m.Arm(10, "materialize_test"); !armed.Active {
		t.Fatalf("arm failed")
	}

	in := patternedBody(3000)
	out := patternedBody(MaxCapturedBodyBytes + 10)
	frame := patternedBody(MaxCapturedBodyBytes + 4096) // retained whole by reference
	at := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	m.Record(PacketRecord{
		ID: "pkt-materialize", CapturedAt: at, AccountID: 9, Endpoint: "/v1/responses", Transport: "http",
		Inbound:  PacketSide{Method: "POST", RawBody: RetainBody(in), BodyBytes: len(in)},
		Outbound: PacketSide{Method: "POST", RawBody: CopyBody(out), BodyBytes: len(out), ContentEncoding: "zstd"},
		Response: PacketResponse{StatusCode: 200},
	})
	m.Record(PacketRecord{
		ID: "pkt-retained", CapturedAt: at, AccountID: 9, Endpoint: "/v1/responses", Transport: "websocket",
		Inbound:  PacketSide{RawBody: RetainBody(in), BodyBytes: len(in)},
		Outbound: PacketSide{RawBody: RetainBody(frame), BodyBytes: len(frame)},
	})
	m.Flush()

	archives, err := m.ListArchives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %d err=%v", len(archives), err)
	}
	rec, err := m.ReadArchiveRecord(archives[0].ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != "pkt-materialize" || rec.Outbound.ContentEncoding != "zstd" || rec.Response.StatusCode != 200 {
		t.Fatalf("metadata changed: %+v", rec)
	}
	checkSide := func(name string, got PacketSide, received []byte, total int) {
		t.Helper()
		if got.Body != string(received) || got.BodyBytes != total || got.BodyTruncated != (total > len(received)) {
			t.Fatalf("%s: body %d bytes total %d truncated %v, want %d bytes total %d", name, len(got.Body), got.BodyBytes, got.BodyTruncated, len(received), total)
		}
		if got.RawSHA256 != sha256Hex(received) || got.RawSHA256Bytes != len(received) {
			t.Fatalf("%s: raw sha %s over %d bytes, want %s over %d", name, got.RawSHA256, got.RawSHA256Bytes, sha256Hex(received), len(received))
		}
		if got.SlimSHA256 != got.RawSHA256 || got.SlimBytes != len(received) || got.Integrity != IntegrityOK {
			t.Fatalf("%s: slim %d %s integrity %q", name, got.SlimBytes, got.SlimSHA256, got.Integrity)
		}
	}
	checkSide("inbound", rec.Inbound, in, len(in))
	checkSide("outbound", rec.Outbound, out[:MaxCapturedBodyBytes], len(out))

	rec2, err := m.ReadArchiveRecord(archives[0].ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	checkSide("retained frame", rec2.Outbound, frame, len(frame))

	rc, _, _, err := m.OpenArchiveDownload(archives[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if bytes.Contains(data, []byte("RawBody")) || bytes.Contains(data, []byte("raw_body")) {
		t.Fatalf("RawBody leaked into the stored record")
	}
}
