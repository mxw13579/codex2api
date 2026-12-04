package bancapture

import (
	"bytes"
	"encoding/json"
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

// The worker must produce exactly what BoundBody produced on the request path
// before bodies were handed over as RawBody.
func TestMaterializeRawBodyMatchesBoundBody(t *testing.T) {
	sizes := []int{1, 17, 64 * 1024, MaxCapturedBodyBytes - 1, MaxCapturedBodyBytes, MaxCapturedBodyBytes + 1, MaxCapturedBodyBytes + 4096}
	for _, n := range sizes {
		full := patternedBody(n)
		wantBody, wantTotal, wantTrunc := BoundBody(full, MaxCapturedBodyBytes)
		for name, raw := range map[string][]byte{"retain": RetainBody(full), "copy": CopyBody(full)} {
			if len(raw) > MaxCapturedBodyBytes {
				t.Fatalf("%s(%d) kept %d bytes, want <= %d", name, n, len(raw), MaxCapturedBodyBytes)
			}
			side := PacketSide{RawBody: raw, BodyBytes: len(full)}
			side.materializeRawBody()
			if side.Body != wantBody || side.BodyBytes != wantTotal || side.BodyTruncated != wantTrunc {
				t.Fatalf("%s(%d): body len %d total %d trunc %v, want len %d total %d trunc %v",
					name, n, len(side.Body), side.BodyBytes, side.BodyTruncated, len(wantBody), wantTotal, wantTrunc)
			}
			if side.RawBody != nil {
				t.Fatalf("%s(%d): RawBody not released after materialize", name, n)
			}
		}
		copied := CopyBody(full)
		if &copied[0] == &full[0] {
			t.Fatalf("CopyBody(%d) aliases its input", n)
		}
		retained := RetainBody(full)
		if n <= MaxCapturedBodyBytes && &retained[0] != &full[0] {
			t.Fatalf("RetainBody(%d) copied a body that fits", n)
		}
		if n > MaxCapturedBodyBytes && &retained[0] == &full[0] {
			t.Fatalf("RetainBody(%d) pinned an oversized body", n)
		}
	}
	if RetainBody(nil) != nil || CopyBody(nil) != nil || CopyBody([]byte{}) != nil {
		t.Fatalf("empty bodies must stay nil")
	}
	// A side without RawBody is left as the caller filled it.
	side := PacketSide{Body: "already", BodyBytes: 7}
	side.materializeRawBody()
	if side.Body != "already" || side.BodyBytes != 7 {
		t.Fatalf("pre-filled side changed: %+v", side)
	}
}

// End to end through the worker: a record handed over with RawBody is stored
// byte-for-byte like the same record with BoundBody strings.
func TestRecordWithRawBodyStoredLikeBoundBody(t *testing.T) {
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
	at := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	rec := PacketRecord{
		ID: "pkt-materialize", CapturedAt: at, AccountID: 9, Endpoint: "/v1/responses", Transport: "http",
		Inbound:  PacketSide{Method: "POST", RawBody: RetainBody(in), BodyBytes: len(in)},
		Outbound: PacketSide{Method: "POST", RawBody: CopyBody(out), BodyBytes: len(out), ContentEncoding: "zstd"},
		Response: PacketResponse{StatusCode: 200},
	}
	m.Record(rec)
	m.Flush()

	want := rec
	want.Inbound.RawBody, want.Outbound.RawBody = nil, nil
	want.Inbound.Body, want.Inbound.BodyBytes, want.Inbound.BodyTruncated = BoundBody(in, MaxCapturedBodyBytes)
	want.Outbound.Body, want.Outbound.BodyBytes, want.Outbound.BodyTruncated = BoundBody(out, MaxCapturedBodyBytes)
	wantLine, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}

	archives, err := m.ListArchives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %d err=%v", len(archives), err)
	}
	rc, _, _, err := m.OpenArchiveDownload(archives[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if got := bytes.TrimSuffix(data, []byte("\n")); !bytes.Equal(got, wantLine) {
		t.Fatalf("stored record differs from BoundBody encoding (got %d bytes, want %d)", len(got), len(wantLine))
	}
	if bytes.Contains(data, []byte("RawBody")) || bytes.Contains(data, []byte("raw_body")) {
		t.Fatalf("RawBody leaked into the stored record")
	}
}
