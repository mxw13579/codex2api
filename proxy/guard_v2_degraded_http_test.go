package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGuardV2UnavailableProtocol(t *testing.T) {
	r := guardV2WireFixture()
	policy := guardV2Policy{r.Header.PolicyVersion, time.Second, r.Rules, r.Business}
	in := guardV2Input{r.Header.RequestID, r.Segments, r.Images}
	for _, tc := range []struct {
		name, field, rules, text, images string
		count                            int
		want                             guardV2Action
	}{
		{"old missing", ``, "pass", "missing", "missing", 0, guardV2Incomplete},
		{"provider", `,"unavailable":"provider"`, "pass", "missing", "missing", 0, guardV2Degraded},
		{"rules", `,"unavailable":"rules"`, "missing", "pass", "pass", 2, guardV2Degraded},
		{"both", `,"unavailable":"both"`, "missing", "missing", "missing", 0, guardV2Degraded},
		{"provider missing rules", `,"unavailable":"provider"`, "missing", "missing", "missing", 0, guardV2Incomplete},
		{"rules missing text", `,"unavailable":"rules"`, "missing", "missing", "pass", 2, guardV2Incomplete},
		{"rules short pass", `,"unavailable":"rules"`, "missing", "pass", "pass", 1, guardV2Incomplete},
		{"rules partial images", `,"unavailable":"rules"`, "missing", "pass", "missing", 1, guardV2Incomplete},
		{"provider rule block", `,"unavailable":"provider"`, "violation", "missing", "missing", 0, guardV2Block},
		{"rules text block", `,"unavailable":"rules"`, "missing", "violation", "missing", 0, guardV2Block},
		{"rules image block", `,"unavailable":"rules"`, "missing", "missing", "violation", 1, guardV2Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1"%s,"coverage":{"rules":%q,"business":"missing","text":%q,"images":%q,"images_covered":%d}}`, tc.field, tc.rules, tc.text, tc.images, tc.count)
			check := func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
				reply, err := guardV2Decode([]byte(body), req)
				if err != nil {
					t.Fatal("valid response rejected")
				}
				return reply, nil
			}
			if got := runGuardV2(t.Context(), policy, in, check); got.Action != tc.want || got.Coverage.ImagesCovered != tc.count {
				t.Fatalf("got %+v; want action %d", got, tc.want)
			}
			if tc.name == "provider" {
				p := policy
				p.Business = guardV2Required
				if got := runGuardV2(t.Context(), p, in, check); got.Action != guardV2Incomplete {
					t.Fatal("lost required business coverage")
				}
			}
		})
	}
}

func TestGuardV2UnavailableInvalid(t *testing.T) {
	const valid = `{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":"fixture-1","unavailable":"both","coverage":{"rules":"missing","business":"missing","text":"missing","images":"missing","images_covered":0}}`
	for _, pair := range [][2]string{
		{`"both"`, `null`}, {`"both"`, `true`}, {`"both"`, `""`}, {`"both"`, `"Provider"`}, {`"both"`, `"other"`},
		{`"both"`, `"provider","unavail\u0061ble":"both"`}, {`"unavailable"`, `"Unavailable"`},
		{`"both"`, `"both","extra":0`}, {`"coverage":{`, `"coverage":{"unavailable":"both",`},
		{`"text":"missing",`, ``}, {`"images_covered":0`, `"images_covered":1`},
		{`"rules":"missing"`, `"rules":"pass"`}, {`"text":"missing"`, `"text":"violation"`},
		{`"images":"missing"`, `"images":"pass"`}, {`guard-v2`, `guard-v1`}, {`fixture-1`, `other`}, {`local-v2-1`, `other`},
	} {
		body := strings.Replace(valid, pair[0], pair[1], 1)
		if reply, err := guardV2Decode([]byte(body), guardV2WireFixture()); err != errGuardV2HTTP || reply != (guardV2Reply{}) {
			t.Errorf("accepted conflicting or ambiguous %q", pair)
		}
	}
	r := guardV2WireFixture()
	r.Rules = guardV2Off
	if _, err := guardV2Decode([]byte(valid), r); err != errGuardV2HTTP {
		t.Fatal("off rules cannot fail")
	}
}

func TestGuardV2TransportClassification(t *testing.T) {
	for _, response := range []string{
		"not http\r\n\r\n", "HTTP/1.1 200 OK\r\ninvalid header\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{}",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nwrong\r\n",
		"HTTP/1.1 200 OK\r\n\r\nprivate fixture error",
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			rw.WriteString(response)
			rw.Flush()
		}))
		check := newGuardV2HTTPCheck(s.URL, "fixture-token")
		_, err := check(t.Context(), guardV2WireFixture())
		s.Close()
		if err != errGuardV2HTTP {
			t.Errorf("malformed response classified as %v", err)
		}
		if _, err := check(t.Context(), guardV2WireFixture()); err != errGuardV2Unavailable {
			t.Errorf("closed listener classified as %v", err)
		}
	}
}

func TestGuardV2ReviewDeadline(t *testing.T) {
	p, in := guardV2Fixture()
	p.Timeout = 25 * time.Millisecond
	for _, tc := range []struct {
		coverage guardV2Coverage
		err      error
		want     guardV2Action
	}{
		{guardV2Coverage{}, context.DeadlineExceeded, guardV2Degraded},
		{guardV2Coverage{}, errGuardV2HTTP, guardV2Incomplete},
		{guardV2Coverage{}, nil, guardV2Incomplete},
		{guardV2Coverage{Rules: guardV2Violation}, nil, guardV2Block},
	} {
		got := runGuardV2(t.Context(), p, in, func(ctx context.Context, req guardV2Request) (guardV2Reply, error) {
			<-ctx.Done()
			return guardV2Reply{Header: req.Header, Coverage: tc.coverage}, tc.err
		})
		if got.Action != tc.want {
			t.Fatalf("deadline result %+v; want action %d", got, tc.want)
		}
	}
}

func TestGuardV2ServiceVsCancellation(t *testing.T) {
	p, in := guardV2Fixture()
	for _, tc := range []struct {
		err    error
		cancel bool
		want   guardV2Action
	}{
		{errGuardV2Unavailable, false, guardV2Degraded}, {context.DeadlineExceeded, false, guardV2Degraded},
		{errGuardV2Unavailable, true, guardV2Incomplete}, {context.DeadlineExceeded, true, guardV2Incomplete},
		{context.Canceled, false, guardV2Incomplete}, {errGuardV2HTTP, false, guardV2Incomplete},
		{errors.New("private fixture"), false, guardV2Incomplete},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		got := runGuardV2(ctx, p, in, func(context.Context, guardV2Request) (guardV2Reply, error) {
			if tc.cancel {
				cancel()
			}
			return guardV2Reply{}, tc.err
		})
		cancel()
		if got.Action != tc.want || strings.Contains(got.Failure, "fixture") {
			t.Errorf("unexpected result %+v", got)
		}
	}
}
