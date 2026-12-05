package proxy

import (
	"context"

	"github.com/codex2api/api"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/gin-gonic/gin"
)

// requestBodyFieldsKey carries the per-request *jsonbody.Fields. One downstream
// request (or one WebSocket turn) shares a single snapshot cache, so the many
// top-level lookups made on the same body version along the request path skip
// the long input array only once. See jsonbody.Fields for the aliasing rules.
//
// Invariant this snapshot depends on: a request body slice is never modified in
// place. Every rewrite must produce a new slice (sjson.SetBytes / DeleteBytes /
// SetRawBytes without options already do), because a snapshot is keyed by the
// body slice identity (first byte address + length) and its cached values alias
// the body's memory. An in-place rewrite keeps that identity while changing the
// bytes, so later lookups would silently return stale values. Do not use
// sjson.Options{ReplaceInPlace: true} or Optimistic (or the *Options setter
// variants) on request bodies; TestRequestBodyNoInPlaceSJSONRewrites guards
// proxy/, security/ and internal/ against it.
type requestBodyFieldsKey struct{}

// withNewRequestBodyFields installs a fresh snapshot cache. Use it where one
// logical request begins, so bodies of an earlier request (or turn) are never
// retained by a later one.
func withNewRequestBodyFields(ctx context.Context) (context.Context, *jsonbody.Fields) {
	if ctx == nil {
		ctx = context.Background()
	}
	fields := &jsonbody.Fields{}
	return context.WithValue(ctx, requestBodyFieldsKey{}, fields), fields
}

// ensureRequestBodyFields reuses the request's snapshot cache, installing one
// for direct callers that did not.
func ensureRequestBodyFields(ctx context.Context) (context.Context, *jsonbody.Fields) {
	return EnsureRequestBodyFields(ctx)
}

// EnsureRequestBodyFields is ensureRequestBodyFields for the WebSocket executor.
func EnsureRequestBodyFields(ctx context.Context) (context.Context, *jsonbody.Fields) {
	if fields := RequestBodyFields(ctx); fields != nil {
		return ctx, fields
	}
	return withNewRequestBodyFields(ctx)
}

// installRequestBodyFields starts a new snapshot cache for the gin request.
//
// The entry's depth check already ran jsondepth's validity scan over raw_body
// (api.JSONBodyValidity). When that record is for the very slice raw_body still
// holds, the snapshot of that slice takes the result instead of scanning the
// same bytes again. A replaced raw_body (different slice) is never seeded.
func installRequestBodyFields(c *gin.Context) *jsonbody.Fields {
	ctx, fields := withNewRequestBodyFields(c.Request.Context())
	c.Request = c.Request.WithContext(ctx)
	if record, ok := api.GetJSONBodyValidity(c); ok && sameRequestBodySlice(record.Body, api.GetRawBody(c)) {
		fields.Seed(record.Body, record.Valid)
	}
	return fields
}

// sameRequestBodySlice reports whether a and b are the same non-empty slice
// (same first byte address and length), the identity snapshots are keyed by.
func sameRequestBodySlice(a, b []byte) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

// RequestBodyFields returns the request's snapshot cache, or nil. A nil
// *jsonbody.Fields performs plain gjson lookups.
func RequestBodyFields(ctx context.Context) *jsonbody.Fields {
	if ctx == nil {
		return nil
	}
	fields, _ := ctx.Value(requestBodyFieldsKey{}).(*jsonbody.Fields)
	return fields
}

func requestBodyFieldsFromGin(c *gin.Context) *jsonbody.Fields {
	if c == nil || c.Request == nil {
		return nil
	}
	return RequestBodyFields(c.Request.Context())
}
