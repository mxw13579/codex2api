package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Preserve the gateway's one-second margin even for a 30s Sidecar profile.
const guardV2MaxCheckTimeout = 31 * time.Second

var (
	errGuardV2HTTP = errors.New("invalid guard v2 exchange")
	guardV2WireID  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

func newGuardV2HTTPCheck(baseURL, token string) guardV2Check {
	invalid := func(context.Context, guardV2Request) (guardV2Reply, error) {
		return guardV2Reply{}, errGuardV2HTTP
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(baseURL, "?#") || u.RawPath != "" || strings.HasSuffix(u.Host, ":") || token == "" ||
		strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return invalid
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return invalid
		}
	}
	// Never resolve names or consult environment proxies, even for localhost.
	if u.Hostname() == "localhost" {
		u.Host = strings.Replace(u.Host, "localhost", "127.0.0.1", 1)
	}
	if !net.ParseIP(u.Hostname()).IsLoopback() {
		return invalid
	}
	u.Path, u.RawPath = "/v1/guard/v2/check", ""
	endpoint := u.String()
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	return func(ctx context.Context, input guardV2Request) (guardV2Reply, error) {
		if err := ctx.Err(); err != nil {
			return guardV2Reply{}, err
		}
		body, err := guardV2Encode(input)
		if err != nil {
			return guardV2Reply{}, errGuardV2HTTP
		}
		ctx, cancel := context.WithTimeout(ctx, guardV2MaxCheckTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return guardV2Reply{}, errGuardV2HTTP
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		// A single fresh connection and RoundTrip: no replay or redirect handling.
		resp, err := transport.RoundTrip(req)
		if err != nil {
			return guardV2Reply{}, guardV2WireFailure(ctx, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode/100 == 5 {
			return guardV2Reply{}, errGuardV2Unavailable
		}
		if resp.StatusCode != http.StatusOK {
			return guardV2Reply{}, errGuardV2HTTP
		}
		const limit = 16 << 10
		if resp.ContentLength > limit {
			return guardV2Reply{}, errGuardV2HTTP
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if len(data) > limit {
			return guardV2Reply{}, errGuardV2HTTP
		}
		if err != nil {
			return guardV2Reply{}, guardV2WireFailure(ctx, err)
		}
		return guardV2Decode(data, input)
	}
}

func guardV2WireFailure(ctx context.Context, err error) error {
	// RoundTrip also reports malformed HTTP as an error. Only an explicit
	// connection failure (including a peer closing before any response), or
	// a review deadline is an outage. Truncated 200s are not valid replies.
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var op *net.OpError
	if errors.As(err, &op) || errors.Is(err, io.EOF) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errGuardV2Unavailable
	}
	return errGuardV2HTTP
}

func guardV2Encode(in guardV2Request) ([]byte, error) {
	h := in.Header
	if h.Protocol != guardV2Protocol || h.PolicyVersion != "local-v2-1" || !guardV2WireID.MatchString(h.RequestID) ||
		in.Rules > guardV2Required || in.Business > guardV2Required || len(in.Segments) > 256 || len(in.Images) > 8 ||
		len(in.Segments)+len(in.Images) == 0 {
		return nil, errGuardV2HTTP
	}
	type segment struct {
		Source string `json:"source"`
		Text   string `json:"text"`
	}
	segments := make([]segment, len(in.Segments))
	remaining := 1 << 20
	for i, s := range in.Segments {
		switch s.Source {
		case "current_user", "system", "instructions", "developer", "prompt", "style":
		default:
			return nil, errGuardV2HTTP
		}
		if len(s.Text) > remaining || !utf8.ValidString(s.Text) || strings.TrimSpace(s.Text) == "" {
			return nil, errGuardV2HTTP
		}
		remaining -= len(s.Text)
		segments[i] = segment{s.Source, s.Text}
	}
	remaining = 4 << 20
	for _, image := range in.Images {
		if len(image) == 0 || len(image) > remaining {
			return nil, errGuardV2HTTP
		}
		remaining -= len(image)
	}
	images := in.Images
	if images == nil {
		images = [][]byte{}
	}
	modes := [...]string{"off", "observe", "required"}
	body, err := json.Marshal(map[string]any{
		"protocol": h.Protocol, "policy_version": h.PolicyVersion, "request_id": h.RequestID,
		"rules": modes[in.Rules], "business": modes[in.Business], "segments": segments, "images": images,
	})
	if err != nil || len(body) > 8<<20 {
		return nil, errGuardV2HTTP
	}
	return body, nil
}

// Struct decoding accepts duplicate and case-insensitive keys, and null into
// scalar fields. Require each exact field once before trusting any verdict.
func guardV2WireObject(data []byte, fields map[string]any, optional string) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		dst, known := fields[key]
		var raw json.RawMessage
		if err != nil || !ok || !known || d.Decode(&raw) != nil || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
			return false
		}
		delete(fields, key)
	}
	tok, err := d.Token()
	delete(fields, optional)
	return err == nil && tok == json.Delim('}') && len(fields) == 0 && d.Decode(new(any)) == io.EOF
}

func guardV2Decode(data []byte, in guardV2Request) (guardV2Reply, error) {
	var reply guardV2Reply
	var coverage json.RawMessage
	h, c := &reply.Header, &reply.Coverage
	var rules, business, text, images string
	var unavailable *string
	if !guardV2WireObject(data, map[string]any{
		"protocol": &h.Protocol, "policy_version": &h.PolicyVersion, "request_id": &h.RequestID, "coverage": &coverage,
		"unavailable": &unavailable,
	}, "unavailable") || *h != in.Header || !guardV2WireObject(coverage, map[string]any{
		"rules": &rules, "business": &business, "text": &text, "images": &images, "images_covered": &c.ImagesCovered,
	}, "") || h.Protocol != guardV2Protocol || h.PolicyVersion != "local-v2-1" || !guardV2WireID.MatchString(h.RequestID) {
		return guardV2Reply{}, errGuardV2HTTP
	}
	verdicts := map[string]guardV2Verdict{"missing": guardV2Missing, "pass": guardV2Pass, "violation": guardV2Violation}
	for _, value := range []string{rules, business, text, images} {
		if _, ok := verdicts[value]; !ok {
			return guardV2Reply{}, errGuardV2HTTP
		}
	}
	c.Rules, c.Business = verdicts[rules], verdicts[business]
	c.Text, c.Images = verdicts[text], verdicts[images]
	if (in.Rules == guardV2Off && c.Rules != guardV2Missing) || (in.Business == guardV2Off && c.Business != guardV2Missing) ||
		(len(in.Segments) == 0 && c.Text != guardV2Missing) || (len(in.Images) == 0 && c.Images != guardV2Missing) ||
		c.ImagesCovered < 0 || c.ImagesCovered > len(in.Images) || (c.Images == guardV2Violation && c.ImagesCovered == 0) {
		return guardV2Reply{}, errGuardV2HTTP
	}
	if unavailable != nil {
		reply.Unavailable = *unavailable
		if *unavailable == "" || !reply.validUnavailable(in) {
			return guardV2Reply{}, errGuardV2HTTP
		}
	}
	if c.Images == guardV2Pass && c.ImagesCovered < len(in.Images) {
		c.Images = guardV2Missing
	}
	return reply, nil
}
