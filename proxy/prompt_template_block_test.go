package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	templateTestMarker    = "synthetic-private-marker"
	templateTestBlock     = `{"tier":"TEMPLATE","action":"block"}`
	templateTestAllow     = `{"tier":"TEMPLATE","action":"allow"}`
	templateTestMalformed = `{"reason":"` + templateTestMarker + `"`
)

func templateTestText() string {
	return templateTestMarker + strings.Repeat("x", 3348-len(templateTestMarker))
}

func templateTestBody() []byte {
	return []byte(`{"model":"gpt-5.5","input":"` + templateTestText() + `"}`)
}

func templateTestConfig() promptfilter.Config {
	cfg := promptGuardTestConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.Enabled = false
	cfg.Advanced.Sidecar.FailClosed = true
	cfg.Review.Enabled = false
	return cfg
}

func newTemplateTestServer(t *testing.T, wantCalls int, status int, response string) string {
	t.Helper()
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	sum := sha256.Sum256([]byte(templateTestText()))
	want := []string{hex.EncodeToString(sum[:])}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.RequestURI != "/v1/guard/templates/check" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("expected a JSON POST to /v1/guard/templates/check")
		}
		body, err := io.ReadAll(r.Body)
		var payload map[string][]string
		if err != nil || json.Unmarshal(body, &payload) != nil || len(payload) != 1 || !slices.Equal(payload["digests"], want) {
			t.Error("template request must contain only the expected SHA-256 digest")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(func() {
		server.Close()
		if got := int(calls.Load()); got != wantCalls {
			t.Errorf("template checks = %d, want %d", got, wantCalls)
		}
	})
	return server.URL
}

func TestPromptTemplateBlockSignedHTTPRejectsOnlyCurrentRequest(t *testing.T) {
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.LogMatches = true
		cfg.Advanced.TemplateBlockEnabled = true
		cfg.Advanced.Guard.Mode = promptfilter.GuardModeShadow
		cfg.Advanced.Sidecar.Enabled = false
		cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, 1, http.StatusOK, templateTestBlock)
		cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
		cfg.Advanced.Enforcement.LocalBlockMessage = "Request rejected"
	})
	body := templateTestBody()
	c, recorder := promptLockSigned(t, "template-block-signed", promptLockSessionA, body)
	if !handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
		t.Fatal("template decision allowed forwarding")
	}
	if promptRequestEnvelopeBuildCount(c) != 0 {
		t.Fatal("template rejection reached the ordinary guard pipeline")
	}
	metadata := policyDecisionMetadataFromHeaders(recorder.Header())
	if recorder.Code != http.StatusBadRequest || metadata.ReasonCode != "prompt_policy_template_block" || metadata.StrikeEligible {
		t.Fatalf("status=%d reason=%q strike=%v", recorder.Code, metadata.ReasonCode, metadata.StrikeEligible)
	}
	if !strings.Contains(recorder.Body.String(), "Request rejected") || strings.Contains(recorder.Body.String(), templateTestMarker) {
		t.Fatal("expected only the configured local block message")
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatalf("template rejection created restrictions: locks=%d users=%d fingerprints=%d", locks, users, fingerprints)
	}
	waitPromptFilterAuditIdle(t, db)
	logs, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 1})
	if err != nil || total != 1 || len(logs) != 1 {
		t.Fatalf("expected one template audit record, got %d, err=%v", total, err)
	}
	row := logs[0]
	if row.Source != "template_block" || row.ReasonCode != metadata.ReasonCode || row.NewAPIDecisionID != metadata.DecisionID || row.StrikeEligible {
		t.Fatal("audit record did not match the signed template rejection")
	}
	if row.FullText != "" || row.TextPreview != "" || row.MatchContext != "" {
		t.Fatal("template audit record retained prompt text")
	}
}

func TestPromptTemplateMissBuildsSingleEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name       string
		text       string
		wantCalls  int
		failClosed bool
		response   string
	}{
		{"short", templateTestText()[:3347], 0, true, templateTestBlock},
		{"miss", templateTestText(), 1, true, templateTestAllow},
		{"fail open", templateTestText(), 1, false, templateTestMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, tc.wantCalls, http.StatusOK, tc.response)
			cfg.Advanced.Sidecar.FailClosed = tc.failClosed
			handler := newPromptGuardTestHandler(cfg)
			body := []byte(`{"model":"gpt-5.5","input":"` + tc.text + `"}`)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			if handler.inspectPromptFilterOpenAI(c, body, "/v1/responses", "gpt-5.5") {
				t.Fatal("ordinary request rejected")
			}
			if count := promptRequestEnvelopeBuildCount(c); count != 1 {
				t.Fatalf("built %d envelopes for a template miss, want 1", count)
			}
		})
	}
}

func TestPromptTemplateUnavailableSignedHTTP(t *testing.T) {
	handler, db := newPromptConversationLockTestHandler(t)
	setPromptLockConfig(handler, func(cfg *promptfilter.Config) {
		cfg.LogMatches = true
		cfg.Advanced.TemplateBlockEnabled = true
		cfg.Advanced.Sidecar.Enabled = false
		cfg.Advanced.Sidecar.FailClosed = true
		cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, 1, http.StatusBadGateway,
			`{"tier":"TEMPLATE","action":"allow","reason":"`+templateTestMarker+`"}`)
	})
	body := templateTestBody()
	c, recorder := promptLockSigned(t, "template-unavailable", promptLockSessionA, body)
	c.Set(promptRequestRecordID, int64(1))
	if !handler.inspectPromptFilterOpenAIWithBlockWriter(c, body, "/v1/responses", "gpt-5.5", func(*gin.Context, string) {
		t.Fatal("review error used the policy rejection writer")
	}) {
		t.Fatal("fail-closed request was forwarded")
	}
	assertTemplateUnavailableHTTP(t, recorder, false)
	if policyDecisionMetadataFromHeaders(recorder.Header()).DecisionID != "" || c.GetString(promptRequestAction) != "error" || promptRequestEnvelopeBuildCount(c) != 0 {
		t.Fatal("review error produced a policy decision or reached the ordinary guard")
	}
	if locks, users, fingerprints := promptContextBlockRuntimeCounts(handler); locks != 0 || users != 0 || fingerprints != 0 {
		t.Fatal("review error created restrictions")
	}
	waitPromptFilterAuditIdle(t, db)
	_, total, err := db.ListPromptFilterLogsPage(t.Context(), database.PromptFilterLogQuery{Page: 1, PageSize: 1})
	if err != nil || total != 0 {
		t.Fatalf("expected no template audit records, got %d, err=%v", total, err)
	}
}

func assertTemplateUnavailableHTTP(t *testing.T, recorder *httptest.ResponseRecorder, anthropic bool) {
	t.Helper()
	body := recorder.Body.String()
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "1" ||
		!gjson.Valid(body) || gjson.Get(body, "error.message").String() != promptTemplateUnavailableMessage || strings.Contains(body, templateTestMarker) {
		t.Fatal("expected a redacted retryable 503 error")
	}
	if anthropic {
		if gjson.Get(body, "type").String() != "error" || gjson.Get(body, "error.type").String() != "api_error" {
			t.Fatal("unexpected Anthropic error envelope")
		}
	} else if gjson.Get(body, "error.type").String() != "server_error" || gjson.Get(body, "error.code").String() != "service_unavailable" {
		t.Fatal("unexpected OpenAI error envelope")
	}
}

func TestPromptTemplateUnavailableOtherHTTP(t *testing.T) {
	cfg := templateTestConfig()
	cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, 3, http.StatusOK, templateTestMalformed)
	handler := newPromptGuardTestHandler(cfg)
	for _, endpoint := range []string{"/v1/images/edits", "/v1/messages", "/v1/responses"} {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
		var handled bool
		switch endpoint {
		case "/v1/images/edits":
			handled = handler.inspectPromptFilterTextOpenAI(c, templateTestText(), endpoint, "gpt-image-2")
		case "/v1/messages":
			body := []byte(`{"messages":[{"role":"user","content":"` + templateTestText() + `"}]}`)
			handled = handler.inspectPromptFilterAnthropic(c, body, endpoint, "claude-sonnet-4")
		case "/v1/responses":
			c.Set("prompt_intelligence_internal", true)
			handled = handler.inspectPromptFilterOpenAI(c, templateTestBody(), endpoint, "gpt-5.5")
		}
		if !handled {
			t.Errorf("%s: fail-closed request was forwarded", endpoint)
		}
		assertTemplateUnavailableHTTP(t, recorder, endpoint == "/v1/messages")
	}
}

func TestPromptTemplateAdminReview(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		template bool
		response string
	}{
		{"filter off", false, true, templateTestBlock},
		{"template off", true, false, templateTestBlock},
		{"blocked", true, true, templateTestBlock},
		{"unavailable", true, true, templateTestMalformed},
		{"wrong tier", true, true, `{"tier":"MODEL","action":"block"}`},
		{"invalid action", true, true, `{"tier":"TEMPLATE","action":"warn"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantCalls := 0
			if tc.enabled && tc.template {
				wantCalls = 1
			}
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, wantCalls, http.StatusOK, tc.response)
			cfg.Enabled = tc.enabled
			cfg.Advanced.TemplateBlockEnabled = tc.template
			handler := newPromptGuardTestHandler(cfg)
			result := handler.EvaluatePromptGuardTextForTest(nil, cfg, templateTestText(), "", "")
			if wantCalls == 0 {
				if result.Decision.ReasonCode == promptTemplateBlockReasonCode {
					t.Fatal("disabled check returned a template rejection")
				}
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
				c.Set("prompt_intelligence_internal", true)
				if handler.inspectPromptFilterOpenAI(c, templateTestBody(), "/v1/responses", "gpt-5.5") {
					t.Fatal("internal request ignored a disabled switch")
				}
				return
			}
			encoded, err := json.Marshal(result)
			if err != nil || strings.Contains(string(encoded), templateTestMarker) {
				t.Fatal("administrative response failed redaction")
			}
			if tc.response != templateTestBlock {
				if result.Decision.ReasonCode != promptTemplateUnavailableReasonCode || result.Decision.Action == promptfilter.ActionBlock ||
					result.Verdict.ReviewError != promptTemplateUnavailableMessage || !slices.Equal(result.Decision.Errors, []string{promptTemplateUnavailableMessage}) {
					t.Fatal("missing distinct administrative review error")
				}
			} else if result.Decision.ReasonCode != promptTemplateBlockReasonCode || result.Decision.Action != promptfilter.ActionBlock {
				t.Fatal("missing administrative template rejection")
			}
		})
	}
}

func TestPromptTemplateWebSocketKeepsConnection(t *testing.T) {
	server, client, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	for _, tc := range []struct {
		name     string
		response string
		status   int64
		code     string
		action   string
	}{
		{"unavailable", templateTestMalformed, http.StatusServiceUnavailable, "service_unavailable", "error"},
		{"blocked", templateTestBlock, http.StatusBadRequest, "prompt_blocked", "block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := templateTestConfig()
			cfg.Advanced.Sidecar.BaseURL = newTemplateTestServer(t, 1, http.StatusOK, tc.response)
			handler := newPromptGuardTestHandler(cfg)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
			c.Set(promptRequestRecordID, int64(1))
			handled, keepOpen := handler.inspectPromptFilterOpenAIForWebSocket(c, server, templateTestBody(), "/v1/responses", "gpt-5.5", tc.name)
			if !handled || !keepOpen || c.GetString(promptRequestAction) != tc.action {
				t.Fatal("unexpected frame disposition or recording action")
			}
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, payload, err := client.ReadMessage()
			if err != nil || !gjson.ValidBytes(payload) || gjson.GetBytes(payload, "type").String() != "error" ||
				gjson.GetBytes(payload, "status").Int() != tc.status ||
				gjson.GetBytes(payload, "error.code").String() != tc.code || strings.Contains(string(payload), templateTestMarker) {
				t.Fatal("unexpected WebSocket error or disclosure")
			}
			if tc.status == http.StatusServiceUnavailable && (gjson.GetBytes(payload, "error.type").String() != "server_error" ||
				gjson.GetBytes(payload, "error.message").String() != promptTemplateUnavailableMessage) {
				t.Fatal("unexpected WebSocket service error")
			}
		})
	}
}
