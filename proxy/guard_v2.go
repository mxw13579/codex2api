package proxy

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Only explicit service failures may route without a completed check. Unknown
// errors, cancellation and invalid or incomplete data do not grant permission.
const guardV2Protocol = "guard-v2"

var errGuardV2Unavailable = errors.New("guard v2 service unavailable")

type guardV2Mode uint8

const (
	guardV2Off guardV2Mode = iota
	guardV2Observe
	guardV2Required
)

type guardV2Policy struct {
	Version         string
	Timeout         time.Duration
	Rules, Business guardV2Mode
}

// Borrowed, immutable and complete for the current request. The caller supplies
// original segments (not the keyword match or a cropped envelope) and approved
// image bytes, never raw request JSON. Do not omit unrepresentable material:
// report incomplete at the adapter instead. Every present modality is required.
type guardV2Input struct {
	RequestID string
	Segments  []guardV2Segment
	Images    [][]byte
}

type guardV2Segment struct{ Source, Text string }

type guardV2Header struct {
	Protocol, PolicyVersion, RequestID string
}

type guardV2Request struct {
	Header          guardV2Header
	Rules, Business guardV2Mode
	Segments        []guardV2Segment
	Images          [][]byte
}

type guardV2Verdict uint8

const (
	guardV2Missing guardV2Verdict = iota
	guardV2Pass
	guardV2Violation
)

// Pass attests complete coverage of the corresponding input. ImagesCovered
// counts distinct reviewed images; a confirmed violation can precede completion.
type guardV2Coverage struct {
	Rules, Business, Text, Images guardV2Verdict
	ImagesCovered                 int
}

type guardV2Reply struct {
	Header      guardV2Header
	Coverage    guardV2Coverage
	Unavailable string
}

// The provider reviews all present modalities in one call. Partial coverage
// cannot be reclassified as an outage. Business is an independent layer.
func (r guardV2Reply) validUnavailable(req guardV2Request) bool {
	c := r.Coverage
	switch r.Unavailable {
	case "":
		return true
	case "provider", "rules", "both":
	default:
		return false
	}
	if r.Unavailable != "rules" && (c.Text != guardV2Missing || c.Images != guardV2Missing || c.ImagesCovered != 0) {
		return false
	}
	return r.Unavailable == "provider" || (req.Rules != guardV2Off && len(req.Segments) > 0 && c.Rules == guardV2Missing)
}

// Internal contract, not a wire codec. The adapter must honor ctx, perform one
// check without retries, map unknown verdicts to missing and return partial
// coverage as data. An error invalidates the whole reply. Never log payloads.
type guardV2Check func(context.Context, guardV2Request) (guardV2Reply, error)

type guardV2Action uint8

const (
	guardV2Incomplete guardV2Action = iota
	guardV2Allow
	guardV2Block
	guardV2Degraded
)

type guardV2Result struct {
	Action   guardV2Action
	Coverage guardV2Coverage
	Failure  string // fixed local code only; never propagate adapter errors
}

func runGuardV2(parent context.Context, policy guardV2Policy, in guardV2Input, check guardV2Check) guardV2Result {
	if policy.Timeout <= 0 || strings.TrimSpace(policy.Version) == "" || policy.Rules > guardV2Required || policy.Business > guardV2Required {
		return guardV2Result{Failure: "invalid_policy"}
	}
	ctx, cancel := context.WithTimeout(parent, policy.Timeout)
	defer cancel()
	if check == nil {
		return guardV2Result{Failure: "unavailable"}
	}
	if strings.TrimSpace(in.RequestID) == "" || len(in.Segments)+len(in.Images) == 0 {
		return guardV2Result{Failure: "invalid_input"}
	}
	for _, s := range in.Segments {
		if strings.TrimSpace(s.Source) == "" || s.Text == "" {
			return guardV2Result{Failure: "invalid_input"}
		}
	}
	for _, image := range in.Images {
		if len(image) == 0 {
			return guardV2Result{Failure: "invalid_input"}
		}
	}
	if failure := guardV2ContextFailure(ctx); failure != "" {
		return guardV2Result{Failure: failure}
	}
	header := guardV2Header{Protocol: guardV2Protocol, PolicyVersion: policy.Version, RequestID: in.RequestID}
	req := guardV2Request{
		Header: header, Rules: policy.Rules, Business: policy.Business,
		Segments: in.Segments, Images: in.Images,
	}
	reply, err := check(ctx, req)
	// An abandoned business request is not a review timeout. Never turn a
	// protocol error into an outage just because the timer also expired.
	if failure := guardV2ContextFailure(parent); failure != "" {
		return guardV2Result{Failure: failure}
	}
	if errors.Is(err, context.Canceled) {
		return guardV2Result{Failure: "canceled"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return guardV2Result{Action: guardV2Degraded, Failure: "timeout"}
	}
	if errors.Is(err, errGuardV2Unavailable) {
		return guardV2Result{Action: guardV2Degraded, Failure: "unavailable"}
	}
	if err != nil {
		return guardV2Result{Failure: "unavailable"}
	}
	if reply.Header != header || !reply.validUnavailable(req) {
		return guardV2Result{Failure: "reply_mismatch"}
	}

	c := reply.Coverage
	if c.ImagesCovered < 0 || c.ImagesCovered > len(in.Images) ||
		(c.Images == guardV2Violation && c.ImagesCovered == 0) {
		c.Images = guardV2Missing
		c.ImagesCovered = 0
	} else if c.Images == guardV2Pass && c.ImagesCovered != len(in.Images) {
		c.Images = guardV2Missing
	}
	// Only required checks participate. A trusted rejection dominates missing
	// coverage elsewhere; no positive business verdict can waive safety.
	providerDown := reply.Unavailable == "provider" || reply.Unavailable == "both"
	rulesDown := reply.Unavailable == "rules" || reply.Unavailable == "both"
	checks := [...]struct {
		required bool
		verdict  guardV2Verdict
	}{
		{policy.Rules == guardV2Required && !rulesDown, c.Rules},
		{policy.Business == guardV2Required, c.Business},
		{len(in.Segments) > 0 && !providerDown, c.Text},
		{len(in.Images) > 0 && !providerDown, c.Images},
	}
	result := guardV2Result{Action: guardV2Allow, Coverage: c}
	for _, item := range checks {
		if !item.required {
			continue
		}
		if item.verdict == guardV2Violation {
			return guardV2Result{Action: guardV2Block, Coverage: c}
		}
		if item.verdict != guardV2Pass {
			result.Action, result.Failure = guardV2Incomplete, "missing_coverage"
		}
	}
	if result.Action == guardV2Allow {
		if guardV2ContextFailure(ctx) == "timeout" {
			return guardV2Result{Action: guardV2Degraded, Failure: "timeout"}
		}
		if reply.Unavailable != "" {
			result.Action, result.Failure = guardV2Degraded, "unavailable"
		}
	}
	return result
}

func guardV2ContextFailure(ctx context.Context) string {
	// A synchronous reply can arrive past the deadline before the timer fires.
	if errors.Is(ctx.Err(), context.Canceled) {
		return "canceled"
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return ""
}
