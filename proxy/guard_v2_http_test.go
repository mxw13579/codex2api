package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const guardV2WireResponse = `{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1","coverage":{"rules":"pass","business":"missing","text":"pass","images":"pass","images_covered":2}}`

func guardV2WireFixture() guardV2Request {
	return guardV2Request{
		Header: guardV2Header{guardV2Protocol, "local-v2-1", "fixture-1"},
		Rules:  guardV2Required, Business: guardV2Observe,
		Segments: []guardV2Segment{{"current_user", "日历示例"}}, Images: [][]byte{{0xfb, 0xff}, {1}},
	}
}

func TestGuardV2HTTPCheck(t *testing.T) {
	for _, tc := range []struct {
		name, verdict string
		covered       int
		want          guardV2Action
	}{
		{"complete", "pass", 2, guardV2Allow},
		{"partial", "missing", 1, guardV2Incomplete},
		{"short pass", "pass", 1, guardV2Incomplete},
		{"early violation", "violation", 1, guardV2Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "POST" || r.URL.RequestURI() != "/v1/guard/v2/check" || r.Header.Get("Authorization") != "Bearer fixture-token" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("unexpected HTTP request")
				}
				var got, want any
				const payload = `{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1","rules":"required","business":"observe","segments":[{"source":"current_user","text":"日历示例"}],"images":["+/8=","AQ=="]}`
				if json.NewDecoder(r.Body).Decode(&got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) {
					t.Error("unexpected wire payload")
				}
				body := strings.Replace(guardV2WireResponse, `"images":"pass"`, `"images":"`+tc.verdict+`"`, 1)
				if tc.covered == 1 {
					body = strings.Replace(body, `:2}`, `:1}`, 1)
				}
				io.WriteString(w, body)
			}))
			defer s.Close()
			r := guardV2WireFixture()
			result := runGuardV2(t.Context(), guardV2Policy{r.Header.PolicyVersion, time.Second, r.Rules, r.Business},
				guardV2Input{r.Header.RequestID, r.Segments, r.Images}, newGuardV2HTTPCheck(s.URL+"/", "fixture-token"))
			if result.Action != tc.want || result.Coverage.ImagesCovered != tc.covered || calls.Load() != 1 {
				t.Fatalf("unexpected result %+v, calls %d", result, calls.Load())
			}
		})
	}
}

func TestGuardV2HTTPInvalidReply(t *testing.T) {
	for _, pair := range [][2]string{
		{"guard-v2", "other"}, {"local-v2-1", "other"}, {"fixture-1", "other"},
		{`"coverage":`, `"coverage":{},"coverage":`}, {`"rules":`, `"ru\u006ces":"pass","rules":`},
		{`"rules"`, `"Rules"`}, {`"rules":"pass",`, ""}, {`"text":"pass"`, `"text":null`},
		{`"missing"`, `"unknown"`}, {`"images_covered":2`, `"extra":0,"images_covered":2`},
		{`:2}`, `:true}`}, {`:2}`, `:null}`}, {`:2}`, `:2.0}`}, {`:2}`, `:-1}`}, {`:2}`, `:3}`},
		{`"images":"pass","images_covered":2`, `"images":"violation","images_covered":0`},
		{`}}`, `}} {}`}, {`}}`, `}`},
	} {
		body := strings.Replace(guardV2WireResponse, pair[0], pair[1], 1)
		if reply, err := guardV2Decode([]byte(body), guardV2WireFixture()); err != errGuardV2HTTP || reply != (guardV2Reply{}) {
			t.Errorf("accepted invalid replacement %q", pair)
		}
	}
}

func TestGuardV2HTTPModalities(t *testing.T) {
	for _, textOnly := range []bool{true, false} {
		r := guardV2WireFixture()
		body := guardV2WireResponse
		empty := `"segments":[]`
		if textOnly {
			r.Images = nil
			empty = `"images":[]`
			body = strings.Replace(body, `"images":"pass","images_covered":2`, `"images":"missing","images_covered":0`, 1)
		} else {
			r.Segments = nil
			body = strings.Replace(body, `"text":"pass"`, `"text":"missing"`, 1)
		}
		if data, err := guardV2Encode(r); err != nil || !strings.Contains(string(data), empty) {
			t.Error("absent modality must encode as empty array")
		}
		if _, err := guardV2Decode([]byte(body), r); err != nil {
			t.Error("valid single modality failed")
		}
		if _, err := guardV2Decode([]byte(guardV2WireResponse), r); err == nil {
			t.Error("accepted absent modality pass")
		}
	}
}

func TestGuardV2HTTPInvalidInput(t *testing.T) {
	for i, mutate := range []func(*guardV2Request){
		func(r *guardV2Request) { r.Header.Protocol = "other" },
		func(r *guardV2Request) { r.Header.PolicyVersion = "other" },
		func(r *guardV2Request) { r.Header.RequestID = "bad id" },
		func(r *guardV2Request) { r.Header.RequestID = strings.Repeat("a", 129) },
		func(r *guardV2Request) { r.Business = 3 },
		func(r *guardV2Request) { r.Images, r.Segments = nil, nil },
		func(r *guardV2Request) { r.Segments[0].Source = "other" },
		func(r *guardV2Request) { r.Segments[0].Text = "\xff" },
		func(r *guardV2Request) { r.Segments = make([]guardV2Segment, 257) },
		func(r *guardV2Request) { r.Segments[0].Text = strings.Repeat("日", (1<<20)/3+1) },
		func(r *guardV2Request) { r.Images = make([][]byte, 9) },
		func(r *guardV2Request) { r.Images[0] = nil },
		func(r *guardV2Request) { r.Images[0] = make([]byte, 4<<20) },
		func(r *guardV2Request) {
			r.Images = [][]byte{make([]byte, 4<<20)}
			r.Segments[0].Text = strings.Repeat("\x00", 1<<20)
		},
	} {
		r := guardV2WireFixture()
		mutate(&r)
		if _, err := guardV2Encode(r); err == nil {
			t.Errorf("accepted invalid request %d", i)
		}
	}
}

func TestGuardV2HTTPConfig(t *testing.T) {
	// An already canceled context distinguishes a configured adapter from a
	// rejected configuration without ever dialing a destination.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		base, token string
		want        error
	}{
		{"http://127.0.0.1", "fixture", context.Canceled},
		{"http://[::1]:8080/", "fixture", context.Canceled},
		{"http://localhost", "fixture", context.Canceled},
		{"http://example.invalid", "fixture", errGuardV2HTTP},
		{"http://192.0.2.1", "fixture", errGuardV2HTTP},
		{"http://127.0.0.1@localhost", "fixture", errGuardV2HTTP},
		{"http://localhost/path", "fixture", errGuardV2HTTP},
		{"http://localhost:0", "fixture", errGuardV2HTTP},
		{"http://localhost:65536", "fixture", errGuardV2HTTP},
		{"http://localhost:", "fixture", errGuardV2HTTP},
		{"http://localhost#", "fixture", errGuardV2HTTP},
		{"http://localhost", "", errGuardV2HTTP},
		{"http://localhost", "fixture\r\n", errGuardV2HTTP},
	} {
		if _, err := newGuardV2HTTPCheck(tc.base, tc.token)(ctx, guardV2WireFixture()); err != tc.want {
			t.Errorf("unexpected configuration result for %s", tc.base)
		}
	}
}

func TestGuardV2HTTPNoReplay(t *testing.T) {
	for _, status := range []int{200, 201, 307, 400, 401, 403, 422, 429, 500, 503, 599, 600, 0} {
		var calls atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if status == 0 {
				panic(http.ErrAbortHandler)
			}
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(status)
			io.WriteString(w, guardV2WireResponse)
			if status == 200 {
				io.WriteString(w, strings.Repeat(" ", 16<<10))
			}
		}))
		_, err := newGuardV2HTTPCheck(s.URL, "fixture-token")(t.Context(), guardV2WireFixture())
		s.Close()
		want := errGuardV2HTTP
		if status == 0 || status == 429 || status/100 == 5 {
			want = errGuardV2Unavailable
		}
		if err != want || calls.Load() != 1 {
			t.Errorf("status %d: calls %d, error %v", status, calls.Load(), err)
		}
	}
}

func TestGuardV2HTTPContext(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		want := context.Canceled
		if timeout {
			cancel()
			ctx, cancel = context.WithTimeout(t.Context(), 150*time.Millisecond)
			want = context.DeadlineExceeded
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			if !timeout {
				cancel()
			}
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				t.Error("client did not cancel")
			}
		}))
		_, err := newGuardV2HTTPCheck(s.URL, "fixture-token")(ctx, guardV2WireFixture())
		cancel()
		s.Close()
		if !errors.Is(err, want) {
			t.Errorf("got %v, want %v", err, want)
		}
	}
}
