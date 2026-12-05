package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/internal/jsondepth"
	"github.com/gin-gonic/gin"
)

func seedTestContext(raw []byte, record any) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if raw != nil {
		c.Set("raw_body", raw)
	}
	if record != nil {
		// The key api.JSONDepthGuardMiddleware records under. If it changes,
		// the "same slice" case below fails instead of passing vacuously.
		c.Set("json_body_validity", record)
	}
	return c
}

// The records below deliberately claim a valid body is invalid, so taking the
// record is observable through Valid.
func TestInstallRequestBodyFieldsSeedsOnlyRawBodySlice(t *testing.T) {
	gin.SetMode(gin.TestMode)
	body := []byte(`{"model":"m","input":[]}`)

	c := seedTestContext(body, api.JSONBodyValidity{Body: body, Valid: false})
	if installRequestBodyFields(c).Valid(body) {
		t.Fatal("entry record for the raw_body slice was not used")
	}

	// raw_body replaced by an equal copy: the record no longer describes it.
	replaced := bytes.Clone(body)
	c = seedTestContext(replaced, api.JSONBodyValidity{Body: body, Valid: false})
	fields := installRequestBodyFields(c)
	if !fields.Valid(replaced) || !fields.Valid(body) {
		t.Fatal("entry record applied to a different slice")
	}

	// A shorter view of the recorded slice is not the same slice.
	c = seedTestContext(body[:len(body)-1], api.JSONBodyValidity{Body: body, Valid: true})
	fields = installRequestBodyFields(c)
	if got, want := fields.Valid(body[:len(body)-1]), jsondepth.ValidBytes(body[:len(body)-1]); got != want {
		t.Fatalf("record applied to a shorter view: %v want %v", got, want)
	}

	// No record, no raw_body, or a foreign value under the key: plain scans.
	for _, c := range []*gin.Context{
		seedTestContext(body, nil),
		seedTestContext(nil, api.JSONBodyValidity{Body: body, Valid: false}),
		seedTestContext(body, "not a record"),
	} {
		if !installRequestBodyFields(c).Valid(body) {
			t.Fatal("valid body reported invalid without a matching record")
		}
	}
}

// Through the real entry middleware, the snapshot-backed validity checks give
// the same answers as the plain ValidBytes path they replaced.
func TestRequestBodyValidityChecksMatchWithEntryRecord(t *testing.T) {
	gin.SetMode(gin.TestMode)
	bodies := []string{
		`{"input":[],"model":"m"}`,
		`{"input":[],"input":[{"a":1}]}`,
		`{"input":[],"Input":[]}`,
		`{"input":[],"previous_response_id":"r","previous_response_id":"s"}`,
		`{"input":[],"input":[]}`,
		`[{"input":[]},{"input":[]}]`,
		`"input"`,
		`{"input":[],"model":"m"`,
		`{"input":[],"model":"gpt-5.5"} "input":[]`,
		`{"input":[],"input":[]} trailing`,
	}
	for _, raw := range bodies {
		body := []byte(raw)
		router := gin.New()
		router.Use(func(c *gin.Context) { c.Set("raw_body", body); c.Next() })
		router.Use(api.JSONDepthGuardMiddleware())
		router.POST("/v1/responses", func(c *gin.Context) {
			record, ok := api.GetJSONBodyValidity(c)
			if !ok || record.Valid != jsondepth.ValidBytes(body) {
				t.Errorf("%s: entry record %+v ok=%v", raw, record, ok)
			}
			fields := installRequestBodyFields(c)
			wantEnvelope := responsesHTTPContextEnvelopeError(nil, body)
			gotEnvelope := responsesHTTPContextEnvelopeError(fields, body)
			if (wantEnvelope == nil) != (gotEnvelope == nil) {
				t.Errorf("%s: envelope error %v, plain path %v", raw, gotEnvelope, wantEnvelope)
			}
			plain, _ := gin.CreateTestContext(httptest.NewRecorder())
			want := rejectDuplicateJSONField(plain, body, "input")
			if got := rejectDuplicateJSONField(c, body, "input"); got != want {
				t.Errorf("%s: duplicate-field rejection %v, plain path %v", raw, got, want)
			}
			if !c.Writer.Written() {
				c.Status(http.StatusNoContent)
			}
		})
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body)))
	}
}
