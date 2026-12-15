package proxy

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Also run as a standalone file pair: the executor must compile and work
// without any other proxy files, legacy engines, caches or provider clients.
func guardV2Fixture() (guardV2Policy, guardV2Input) {
	return guardV2Policy{Version: "p1", Timeout: time.Second, Rules: guardV2Required, Business: guardV2Required}, guardV2Input{
		RequestID: "synthetic-1",
		Segments:  []guardV2Segment{{"system", "garden"}, {"current_user", strings.Repeat("flower ", 24000)}},
		Images:    [][]byte{{1}, {2}},
	}
}

func TestGuardV2CoreCoverage(t *testing.T) {
	const pass, reject, missing = guardV2Pass, guardV2Violation, guardV2Missing
	for _, tc := range []struct {
		name     string
		coverage guardV2Coverage
		want     guardV2Action
	}{
		{"complete", guardV2Coverage{pass, pass, pass, pass, 2}, guardV2Allow},
		{"rules missing", guardV2Coverage{missing, pass, pass, pass, 2}, guardV2Incomplete},
		{"business missing", guardV2Coverage{pass, missing, pass, pass, 2}, guardV2Incomplete},
		{"text missing", guardV2Coverage{pass, pass, missing, pass, 2}, guardV2Incomplete},
		{"unknown", guardV2Coverage{pass, pass, 99, pass, 2}, guardV2Incomplete},
		{"image verdict missing", guardV2Coverage{pass, pass, pass, missing, 2}, guardV2Incomplete},
		{"partial", guardV2Coverage{pass, pass, pass, pass, 1}, guardV2Incomplete},
		{"overcount", guardV2Coverage{pass, pass, pass, pass, 3}, guardV2Incomplete},
		{"unverified violation", guardV2Coverage{pass, pass, pass, reject, 0}, guardV2Incomplete},
		{"rules", guardV2Coverage{reject, pass, pass, pass, 2}, guardV2Block},
		{"business", guardV2Coverage{pass, reject, pass, pass, 2}, guardV2Block},
		{"text before images", guardV2Coverage{pass, pass, reject, missing, 0}, guardV2Block},
		{"image despite missing text", guardV2Coverage{missing, pass, missing, reject, 1}, guardV2Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, in := guardV2Fixture()
			calls := 0
			check := func(ctx context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if req.Header != (guardV2Header{"guard-v2", p.Version, in.RequestID}) || req.Rules != p.Rules || req.Business != p.Business || !reflect.DeepEqual(req.Segments, in.Segments) || !reflect.DeepEqual(req.Images, in.Images) {
					t.Fatal("changed request")
				}
				return guardV2Reply{Header: req.Header, Coverage: tc.coverage}, nil
			}
			for i := 1; i <= 2; i++ {
				got := runGuardV2(t.Context(), p, in, check)
				if calls != i || got.Action != tc.want || (got.Failure != "") != (tc.want == guardV2Incomplete) {
					t.Fatalf("calls=%d result=%+v", calls, got)
				}
				if tc.name == "partial" && (got.Coverage.ImagesCovered != 1 || got.Coverage.Images != missing) {
					t.Fatal("lost partial coverage")
				}
			}
		})
	}
}

func TestGuardV2CoreObserveAndModalities(t *testing.T) {
	p, in := guardV2Fixture()
	p.Business, p.Rules = guardV2Observe, guardV2Off
	for _, imageOnly := range []bool{false, true} {
		input := in
		c := guardV2Coverage{Business: guardV2Violation}
		if imageOnly {
			input.Segments = nil
			c.Images, c.ImagesCovered = guardV2Pass, 2
		} else {
			input.Images = nil
			c.Text = guardV2Pass
		}
		got := runGuardV2(t.Context(), p, input, func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
			return guardV2Reply{Header: req.Header, Coverage: c}, nil
		})
		if got.Action != guardV2Allow || got.Coverage != c {
			t.Fatalf("observation changed action or was lost: %+v", got)
		}
	}
}

func TestGuardV2CoreFailures(t *testing.T) {
	for _, tc := range []struct{ name, failure string }{
		{"protocol", "reply_mismatch"}, {"policy", "reply_mismatch"}, {"id", "reply_mismatch"},
		{"transport", "unavailable"}, {"cancel", "canceled"}, {"timeout", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, in := guardV2Fixture()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "timeout" {
				p.Timeout = 20 * time.Millisecond
			}
			calls := 0
			got := runGuardV2(ctx, p, in, func(child context.Context, req guardV2Request) (guardV2Reply, error) {
				calls++
				if deadline, ok := child.Deadline(); !ok || time.Until(deadline) > p.Timeout {
					t.Fatal("missing deadline")
				}
				var err error
				switch tc.name {
				case "protocol":
					req.Header.Protocol = "other"
				case "policy":
					req.Header.PolicyVersion = "old"
				case "id":
					req.Header.RequestID = "other"
				case "transport":
					err = errors.New("synthetic flower")
				case "cancel":
					cancel()
				case "timeout":
					<-child.Done()
				}
				return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{guardV2Pass, guardV2Pass, guardV2Pass, guardV2Pass, 2}}, err
			})
			want := guardV2Result{Failure: tc.failure}
			if tc.name == "timeout" {
				want.Action = guardV2Degraded
			}
			if calls != 1 || got != want {
				t.Fatalf("calls=%d unexpected failure result", calls)
			}
		})
	}
}

func TestGuardV2CoreNoDispatch(t *testing.T) {
	p, in := guardV2Fixture()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	unexpected := func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("unexpected dispatch")
		return guardV2Reply{}, nil
	}
	for _, result := range []guardV2Result{
		runGuardV2(ctx, p, in, unexpected),
		runGuardV2(t.Context(), p, in, nil),
		runGuardV2(t.Context(), guardV2Policy{}, in, unexpected),
		runGuardV2(t.Context(), p, guardV2Input{RequestID: "empty"}, unexpected),
		runGuardV2(t.Context(), p, guardV2Input{RequestID: "missing", Images: [][]byte{nil}}, unexpected),
	} {
		if result.Action != guardV2Incomplete || result.Failure == "" {
			t.Fatal("invalid request did not fail closed")
		}
	}
}
