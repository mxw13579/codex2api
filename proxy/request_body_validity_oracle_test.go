package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/internal/jsondepth"
	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The three validity checks that now ask the request's body snapshot
// (rejectDuplicateJSONField, responsesHTTPContextEnvelopeError,
// applyPayloadRulesToBodyWith) are compared against their implementations
// before that change, which called jsondepth.ValidBytes directly. In
// particular a body that is not valid JSON must pass through all three
// untouched: never rejected, never rewritten.

// rejectDuplicateJSONFieldValidBytes is rejectDuplicateJSONField as of b562b353.
func rejectDuplicateJSONFieldValidBytes(c *gin.Context, rawBody []byte, field string) bool {
	if c == nil || len(rawBody) == 0 || !jsondepth.ValidBytes(rawBody) {
		return false
	}
	root := jsonbody.View(rawBody)
	if !root.IsObject() {
		return false
	}
	seen := false
	duplicate := false
	nonCanonical := false
	root.ForEach(func(key, _ gjson.Result) bool {
		name := key.String()
		if !strings.EqualFold(name, field) {
			return true
		}
		if name != field {
			nonCanonical = true
			return false
		}
		if seen {
			duplicate = true
			return false
		}
		seen = true
		return true
	})
	if !duplicate && !nonCanonical {
		return false
	}
	message := fmt.Sprintf("duplicate top-level field %q is not allowed", field)
	if nonCanonical {
		message = fmt.Sprintf("top-level field %q must use its canonical spelling", field)
	}
	api.SendError(c, api.NewAPIError(
		api.ErrCodeInvalidRequest,
		message,
		api.ErrorTypeInvalidRequest,
	))
	return true
}

// responsesHTTPContextEnvelopeErrorValidBytes is responsesHTTPContextEnvelopeError
// as of b562b353.
func responsesHTTPContextEnvelopeErrorValidBytes(raw []byte) *api.APIError {
	if !jsondepth.ValidBytes(raw) {
		return nil // The normal request validator owns malformed JSON errors.
	}
	root := jsonbody.View(raw)
	if !root.IsObject() {
		return nil
	}
	seen := make(map[string]bool, 2)
	duplicate := ""
	root.ForEach(func(key, _ gjson.Result) bool {
		name := key.String() // Includes JSON-escaped spellings of the same key.
		if name != "input" && name != "previous_response_id" {
			return true
		}
		if seen[name] {
			duplicate = strings.Clone(name)
			return false
		}
		seen[name] = true
		return true
	})
	if duplicate == "" {
		return nil
	}
	return api.NewAPIErrorWithDetails(api.ErrCodeInvalidRequest,
		"Duplicate top-level Responses context fields are not allowed", api.ErrorTypeInvalidRequest,
		api.ErrorDetail{Field: duplicate})
}

// applyPayloadRulesToBodyWithValidBytes is applyPayloadRulesToBodyWith as of
// b562b353, copied whole so that the oracle does not depend on the code under
// test; the rule matchers and helpers it calls are unchanged since.
func applyPayloadRulesToBodyWithValidBytes(fields *jsonbody.Fields, body []byte, model string, headers http.Header, identity *PayloadRuleIdentity) []byte {
	rs := CurrentPayloadRules()
	if rs.IsEmpty() || len(body) == 0 || !jsondepth.ValidBytes(body) {
		return body
	}
	out := body

	applyMapRules := func(rules []PayloadRule, onlyIfMissing bool) {
		for i := range rules {
			rule := &rules[i]
			if !payloadRuleMatchesWith(fields, rule, out, model, headers, identity) {
				continue
			}
			var params map[string]any
			if json.Unmarshal(rule.Params, &params) != nil {
				continue
			}
			for path, value := range params {
				if isProtectedPayloadPath(path) {
					continue
				}
				if onlyIfMissing && fields.Get(out, path).Exists() {
					continue
				}
				if updated, err := sjson.SetBytes(out, path, value); err == nil {
					out = updated
				}
			}
		}
	}
	applyRawRules := func(rules []PayloadRule, onlyIfMissing bool) {
		for i := range rules {
			rule := &rules[i]
			if !payloadRuleMatchesWith(fields, rule, out, model, headers, identity) {
				continue
			}
			var params map[string]string
			if json.Unmarshal(rule.Params, &params) != nil {
				continue
			}
			for path, value := range params {
				if isProtectedPayloadPath(path) || !json.Valid([]byte(value)) {
					continue
				}
				if onlyIfMissing && fields.Get(out, path).Exists() {
					continue
				}
				if updated, err := sjson.SetRawBytes(out, path, []byte(value)); err == nil {
					out = updated
				}
			}
		}
	}

	applyMapRules(rs.Default, true)
	applyRawRules(rs.DefaultRaw, true)
	applyMapRules(rs.Override, false)
	applyRawRules(rs.OverrideRaw, false)

	for i := range rs.Append {
		rule := &rs.Append[i]
		if !payloadRuleMatchesWith(fields, rule, out, model, headers, identity) {
			continue
		}
		var params map[string]string
		if json.Unmarshal(rule.Params, &params) != nil {
			continue
		}
		for path, text := range params {
			if isProtectedPayloadPath(path) || text == "" {
				continue
			}
			existing := fields.Get(out, path)
			// 只对缺失或字符串字段追加；非字符串字段跳过，避免破坏结构。
			if existing.Exists() && existing.Type != gjson.String {
				continue
			}
			value := text
			if prev := existing.String(); strings.TrimSpace(prev) != "" {
				// 幂等保护：重试/续想等路径可能带着已改写的 body 重入规则引擎，
				// 已作为完整追加块存在的文本不再重复拼接，否则请求体随重入次数
				// 膨胀且改变提示词语义。
				if payloadAppendAlreadyApplied(prev, text) {
					continue
				}
				value = prev + "\n\n" + text
			}
			if updated, err := sjson.SetBytes(out, path, value); err == nil {
				out = updated
			}
		}
	}

	for i := range rs.Filter {
		rule := &rs.Filter[i]
		if !payloadRuleMatchesWith(fields, rule, out, model, headers, identity) {
			continue
		}
		var paths []string
		if json.Unmarshal(rule.Params, &paths) != nil {
			continue
		}
		for _, path := range paths {
			if isProtectedPayloadPath(path) {
				continue
			}
			if updated, err := sjson.DeleteBytes(out, path); err == nil {
				out = updated
			}
		}
	}
	return out
}

func applyPayloadRulesValidBytes(body []byte, model string) []byte {
	return applyPayloadRulesToBodyWithValidBytes(nil, body, model, nil, nil)
}

func requestBodyValidityOracleBodies() [][]byte {
	base := []string{
		`{"input":[],"model":"m"}`,
		`{"input":[],"input":[{"a":1}]}`,
		`{"input":[],"Input":[]}`,
		`{"input":[],"\u0069nput":[]}`,
		`{"input":[],"previous_response_id":"a","previous_response_id":"b"}`,
		`{"messages":[],"messages":[{"role":"user"}]}`,
		`{"Messages":[],"messages":[]}`,
		`{"model":"gpt-5.5","input":[{"type":"message","content":"x"}],"stream":true,"user":"u","reasoning":{"effort":"low"},"tools":[{"type":"web_search"}]}`,
		// The background counterexample and variants: the entry depth check
		// passes them, gjson.GetBytes and ForEach disagree on what follows.
		`{"model":"gpt-5.5","input":"hi"} "service_tier":"priority"`,
		`{"input":[],"model":"gpt-5.5"} "input":[]`,
		`{"input":[],"model":"gpt-5.5"}, "input":[1]`,
		`{"input":[]} "Input":[]`,
		`{"messages":[]} "messages":[]`,
		`{"input":[],"previous_response_id":"a"} "previous_response_id":"b"`,
		// Truncated, trailing garbage, two objects, BOM.
		`{"input":[],"input":[`,
		`{"input":[],"model":"m"`,
		`{"input":[],"input":[]} x`,
		`{"input":[],"input":[]}}`,
		`{"input":[],"model":"m"}{"input":[],"model":"n"}`,
		"\xef\xbb\xbf{\"input\":[],\"input\":[]}",
		` {"input":[],"input":[]} `,
		// Top-level arrays and scalars: valid JSON, not objects.
		`[{"input":[]},{"input":[]}]`, `[]`, `[1,2]`,
		`"input"`, `1`, `true`, `null`,
		// Not JSON at all.
		``, ` `, `input`, `{`, `}`,
	}
	for _, tc := range outboundBaselineCases() {
		if len(tc.body) < 4096 {
			base = append(base, tc.body)
		}
	}
	base = append(base, imageGenerationScanCorpus()...)
	out := [][]byte{nil}
	for _, body := range base {
		out = append(out, []byte(body))
	}
	rng := rand.New(rand.NewSource(1205))
	alphabet := []byte(`{}[]",: inputmesagIM01\`)
	for _, body := range base {
		if body == "" {
			continue
		}
		for n := 0; n < 40; n++ {
			mutated := []byte(body)
			switch n % 3 {
			case 0:
				mutated = mutated[:rng.Intn(len(mutated))]
			case 1:
				mutated = bytes.Clone(mutated)
				mutated[rng.Intn(len(mutated))] = alphabet[rng.Intn(len(alphabet))]
			default:
				i := rng.Intn(len(mutated) + 1)
				mutated = append(append(append([]byte{}, mutated[:i]...), alphabet[rng.Intn(len(alphabet))]), mutated[i:]...)
			}
			out = append(out, mutated)
		}
	}
	return out
}

type snapshotState struct {
	name string
	// context returns a gin context writing to w whose request carries the
	// state's snapshot cache for body, and that cache (nil for the nil state).
	context func(body []byte, w http.ResponseWriter) (*gin.Context, *jsonbody.Fields)
}

func ginContextWithFields(fields *jsonbody.Fields, w http.ResponseWriter) *gin.Context {
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if fields != nil {
		req = req.WithContext(context.WithValue(req.Context(), requestBodyFieldsKey{}, fields))
	}
	c.Request = req
	return c
}

var requestBodySnapshotStates = []snapshotState{
	{"nil", func(_ []byte, w http.ResponseWriter) (*gin.Context, *jsonbody.Fields) {
		return ginContextWithFields(nil, w), nil
	}},
	{"fresh", func(_ []byte, w http.ResponseWriter) (*gin.Context, *jsonbody.Fields) {
		fields := &jsonbody.Fields{}
		return ginContextWithFields(fields, w), fields
	}},
	{"prebuilt", func(body []byte, w http.ResponseWriter) (*gin.Context, *jsonbody.Fields) {
		fields := &jsonbody.Fields{}
		fields.Get(body, "model")
		return ginContextWithFields(fields, w), fields
	}},
	// As in production: the entry's record for this raw_body slice seeds
	// the request's cache (no record when the entry would have rejected).
	{"seeded", func(body []byte, w http.ResponseWriter) (*gin.Context, *jsonbody.Fields) {
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		c.Set("raw_body", body)
		if status, valid := jsondepth.CheckValid(body); len(body) > 0 && status == jsondepth.StatusOK {
			c.Set("json_body_validity", api.JSONBodyValidity{Body: body, Valid: valid})
		}
		return c, installRequestBodyFields(c)
	}},
}

func TestRequestBodyValidityChecksMatchValidBytesImplementation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldRules := CurrentPayloadRules()
	t.Cleanup(func() { currentPayloadRuleSet.Store(oldRules) })
	if err := SetPayloadRulesJSON(outboundBaselinePayloadRules); err != nil {
		t.Fatal(err)
	}
	bodies := requestBodyValidityOracleBodies()
	invalid, rejected, envelopeErrors, rewritten := 0, 0, 0, 0
	for _, body := range bodies {
		valid := jsondepth.ValidBytes(body)
		if !valid {
			invalid++
		}
		wantEnvelope := responsesHTTPContextEnvelopeErrorValidBytes(body)
		if wantEnvelope != nil {
			envelopeErrors++
		}
		wantRules := applyPayloadRulesValidBytes(body, "gpt-5.5")
		if len(body) > 0 && !sameRequestBodySlice(wantRules, body) {
			rewritten++
		}
		for _, state := range requestBodySnapshotStates {
			label := fmt.Sprintf("%s state, body %q", state.name, body)

			for _, field := range []string{"input", "messages"} {
				plainRec := httptest.NewRecorder()
				plain, _ := gin.CreateTestContext(plainRec)
				want := rejectDuplicateJSONFieldValidBytes(plain, body, field)
				if want && state.name == "nil" {
					rejected++
				}
				rec := httptest.NewRecorder()
				c, _ := state.context(body, rec)
				got := rejectDuplicateJSONField(c, body, field)
				if got != want || rec.Code != plainRec.Code || rec.Body.String() != plainRec.Body.String() {
					t.Fatalf("%s field %s: rejected=%v (%d %s), ValidBytes implementation %v (%d %s)",
						label, field, got, rec.Code, rec.Body, want, plainRec.Code, plainRec.Body)
				}
				if !valid && (got || rec.Body.Len() > 0) {
					t.Fatalf("%s field %s: invalid JSON rejected", label, field)
				}
			}

			_, fields := state.context(body, httptest.NewRecorder())
			gotEnvelope := responsesHTTPContextEnvelopeError(fields, body)
			if (gotEnvelope == nil) != (wantEnvelope == nil) ||
				(gotEnvelope != nil && (gotEnvelope.Message != wantEnvelope.Message || fmt.Sprint(gotEnvelope.Details) != fmt.Sprint(wantEnvelope.Details))) {
				t.Fatalf("%s: envelope error %v, ValidBytes implementation %v", label, gotEnvelope, wantEnvelope)
			}
			if !valid && gotEnvelope != nil {
				t.Fatalf("%s: invalid JSON rejected by the envelope check", label)
			}

			_, fields = state.context(body, httptest.NewRecorder())
			gotRules := applyPayloadRulesToBodyWith(fields, body, "gpt-5.5", nil, nil)
			if !bytes.Equal(gotRules, wantRules) || sameRequestBodySlice(gotRules, body) != sameRequestBodySlice(wantRules, body) {
				t.Fatalf("%s: payload rules gave %q, ValidBytes implementation %q", label, gotRules, wantRules)
			}
			if !valid && len(body) > 0 && !sameRequestBodySlice(gotRules, body) {
				t.Fatalf("%s: payload rules rewrote invalid JSON into %q", label, gotRules)
			}
		}
	}
	if invalid < len(bodies)/4 || invalid == len(bodies) {
		t.Fatalf("corpus has %d invalid of %d bodies; both kinds must be well represented", invalid, len(bodies))
	}
	// The comparison must cover both outcomes of every check.
	if rejected == 0 || envelopeErrors == 0 || rewritten == 0 {
		t.Fatalf("corpus exercises too little: %d duplicate-field rejections, %d envelope errors, %d rule rewrites", rejected, envelopeErrors, rewritten)
	}
	t.Logf("%d bodies (%d invalid): %d duplicate-field rejections, %d envelope errors, %d rule rewrites", len(bodies), invalid, rejected, envelopeErrors, rewritten)
}

// Payload rules count any valid JSON, not only objects (Valid, not
// ValidObject): a top-level array or scalar is rewritten exactly as before,
// also when the request has a snapshot cache.
func TestPayloadRulesRewriteValidNonObjectBodiesWithSnapshot(t *testing.T) {
	oldRules := CurrentPayloadRules()
	t.Cleanup(func() { currentPayloadRuleSet.Store(oldRules) })
	if err := SetPayloadRulesJSON(`{"override":[{"models":["*"],"params":{"0.tag":"x"}}]}`); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`[{"a":1}]`, `[1,2]`, ` [] `, `"s"`} {
		body := []byte(raw)
		want := applyPayloadRulesValidBytes(body, "gpt-5.5")
		if bytes.Equal(want, body) {
			t.Fatalf("%s: the rule must rewrite this body for the test to mean anything", raw)
		}
		for _, state := range requestBodySnapshotStates[1:] { // every non-nil snapshot state
			_, fields := state.context(body, httptest.NewRecorder())
			if got := applyPayloadRulesToBodyWith(fields, body, "gpt-5.5", nil, nil); !bytes.Equal(got, want) {
				t.Fatalf("%s state, body %s: got %s, want %s", state.name, raw, got, want)
			}
		}
	}
}
