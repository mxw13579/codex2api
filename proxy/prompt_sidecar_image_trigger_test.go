package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

type sidecarImageTriggerStub struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []sidecarRequest
}

func newSidecarImageTriggerStub(t *testing.T, status int, response string) *sidecarImageTriggerStub {
	t.Helper()
	stub := &sidecarImageTriggerStub{}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sidecarRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		stub.mu.Lock()
		stub.requests = append(stub.requests, req)
		stub.mu.Unlock()
		if status != http.StatusOK {
			http.Error(w, "unavailable", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *sidecarImageTriggerStub) snapshot() []sidecarRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sidecarRequest(nil), s.requests...)
}

const sidecarImageTriggerAllow = `{"action":"allow","score":0,"confidence":0.99,"categories":[],"reason":"clean"}`

// imageTriggerSidecarConfig reproduces the incident configuration: all ten local
// layers off, sidecar enabled, clean sampling off and the backend default
// sample_percent=5 / min_score=30.
func imageTriggerSidecarConfig(sidecarURL string, guardMode string, sidecarMode string) promptfilter.Config {
	cfg := newAllOffSidecarGuardConfig(sidecarURL, sidecarMode)
	cfg.Advanced.Guard.Mode = guardMode
	cfg.Advanced.Sidecar.ScanCleanEnabled = false
	cfg.Advanced.Sidecar.SamplePercent = 5
	cfg.Advanced.Sidecar.MinScore = 30
	cfg.Advanced.Sidecar.CacheTTLSeconds = 0
	return promptfilter.NormalizeConfig(cfg)
}

func evaluateImageTriggerBody(handler *Handler, endpoint string, model string, body string) promptGuardEvaluation {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	return handler.evaluatePromptGuard(c, []byte(body), []byte(body), endpoint, model, promptfilter.TransportHTTP)
}

type imageTriggerCase struct {
	name     string
	endpoint string
	model    string
	body     string
	wantText string
}

const imageTriggerUserText = "请根据下面的说明判断这张图片，并只输出 JSON 结果。"

func nonCodingImageTriggerCases() []imageTriggerCase {
	return []imageTriggerCase{
		{
			name:     "responses text and image",
			endpoint: "/v1/responses",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"` + imageTriggerUserText + `"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}]}`,
			wantText: imageTriggerUserText,
		},
		{
			name:     "responses image only",
			endpoint: "/v1/responses",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}]}`,
		},
		{
			name:     "chat completions text and image without instructions",
			endpoint: "/v1/chat/completions",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","messages":[{"role":"user","content":[{"type":"text","text":"` + imageTriggerUserText + `"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`,
			wantText: imageTriggerUserText,
		},
		{
			name:     "chat completions image only without instructions",
			endpoint: "/v1/chat/completions",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`,
		},
		{
			name:     "messages text and image without system",
			endpoint: "/v1/messages",
			model:    "claude-sonnet-4",
			body:     `{"model":"claude-sonnet-4","max_tokens":256,"messages":[{"role":"user","content":[{"type":"text","text":"` + imageTriggerUserText + `"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}]}`,
			wantText: imageTriggerUserText,
		},
		{
			name:     "messages image only without system",
			endpoint: "/v1/messages",
			model:    "claude-sonnet-4",
			body:     `{"model":"claude-sonnet-4","max_tokens":256,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}]}`,
		},
	}
}

func TestSidecarReviewsNonCodingImageRequestsRegardlessOfCleanSampling(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, guardMode := range []string{promptfilter.GuardModeShadow, promptfilter.GuardModeOff} {
		for _, tc := range nonCodingImageTriggerCases() {
			t.Run(guardMode+"/"+tc.name, func(t *testing.T) {
				stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
				cfg := imageTriggerSidecarConfig(stub.server.URL, guardMode, promptfilter.GuardModeShadow)
				if cfg.Advanced.Sidecar.ScanCleanEnabled || cfg.Advanced.Sidecar.SamplePercent != 5 || cfg.Advanced.Sidecar.MinScore != 30 {
					t.Fatalf("test config lost incident sidecar values: %+v", cfg.Advanced.Sidecar)
				}
				handler := newPromptGuardTestHandler(cfg)

				got := evaluateImageTriggerBody(handler, tc.endpoint, tc.model, tc.body)
				requests := stub.snapshot()
				if len(requests) != 1 {
					t.Fatalf("sidecar calls = %d, want 1 (structure=%+v)", len(requests), got.Envelope.Structure)
				}
				req := requests[0]
				if req.Structure == nil || !req.Structure.CurrentHasImage || req.Structure.HasCodingTools {
					t.Fatalf("sidecar structure = %+v, want current non-coding image", req.Structure)
				}
				if req.Text != tc.wantText {
					t.Fatalf("sidecar text = %q, want %q", req.Text, tc.wantText)
				}
				if req.SystemText != "" {
					t.Fatalf("sidecar system_text = %q, want empty so the trigger is the image, not a system residue", req.SystemText)
				}
				if req.LocalScore != 0 || got.Decision.AuditScore != 0 {
					t.Fatalf("local score = %d / audit score = %d, want 0 so the trigger is not score driven", req.LocalScore, got.Decision.AuditScore)
				}
				if got.Verdict.ReviewModel != "semantic-sidecar" || got.Decision.Action != promptfilter.ActionAllow {
					t.Fatalf("evaluation did not record the sidecar review: decision=%+v verdict=%+v", got.Decision, got.Verdict)
				}
			})
		}
	}
}

func TestSidecarImageTriggerLeavesOtherRequestsUnchanged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	codingTools := `[{"type":"function","name":"exec_command"},{"type":"function","name":"apply_patch"}]`
	chatCodingTools := `[{"type":"function","function":{"name":"exec_command"}},{"type":"function","function":{"name":"apply_patch"}}]`
	controls := []imageTriggerCase{
		{
			name:     "responses coding request with image",
			endpoint: "/v1/responses",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","tools":` + codingTools + `,"input":[{"role":"user","content":[{"type":"input_text","text":"修复截图里按钮的对齐。"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}]}`,
		},
		{
			name:     "chat completions coding request with image",
			endpoint: "/v1/chat/completions",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","tools":` + chatCodingTools + `,"messages":[{"role":"user","content":[{"type":"text","text":"修复截图里按钮的对齐。"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`,
		},
		{
			name:     "responses clean plain text",
			endpoint: "/v1/responses",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","input":"请解释 Go 的 context 包的用途和常见用法。"}`,
		},
		{
			name:     "chat completions clean plain text",
			endpoint: "/v1/chat/completions",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","messages":[{"role":"user","content":"请解释 Go 的 context 包的用途和常见用法。"}]}`,
		},
		{
			name:     "responses tool continuation without image",
			endpoint: "/v1/responses",
			model:    "gpt-5.5",
			body:     `{"model":"gpt-5.5","input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}]}`,
		},
	}
	for _, guardMode := range []string{promptfilter.GuardModeShadow, promptfilter.GuardModeOff} {
		for _, tc := range controls {
			t.Run(guardMode+"/"+tc.name, func(t *testing.T) {
				stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
				handler := newPromptGuardTestHandler(imageTriggerSidecarConfig(stub.server.URL, guardMode, promptfilter.GuardModeShadow))
				got := evaluateImageTriggerBody(handler, tc.endpoint, tc.model, tc.body)
				if calls := len(stub.snapshot()); calls != 0 {
					t.Fatalf("sidecar calls = %d, want 0 (structure=%+v)", calls, got.Envelope.Structure)
				}
				if got.Verdict.ReviewModel != "" || got.Decision.Action != promptfilter.ActionAllow {
					t.Fatalf("control request changed: decision=%+v verdict=%+v", got.Decision, got.Verdict)
				}
			})
		}
	}

	t.Run("adapter only payload with image stays out of the sidecar", func(t *testing.T) {
		stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
		handler := newPromptGuardTestHandler(imageTriggerSidecarConfig(stub.server.URL, promptfilter.GuardModeShadow, promptfilter.GuardModeShadow))
		got := evaluateImageTriggerBody(handler, "/v1/responses", "gpt-5.5", `{"model":"gpt-5.5","input":[{"type":"future_replay_item","text":"未知类型的载荷。"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}`)
		if !got.Envelope.AdapterUnclassified || len(got.Envelope.Segments) != 0 {
			t.Fatalf("fixture is not an adapter-only payload: %+v", got.Envelope)
		}
		if calls := len(stub.snapshot()); calls != 0 || got.Decision.ReasonCode != promptfilter.ReasonCodeAdapterUnclassified {
			t.Fatalf("adapter-only payload reached the sidecar: calls=%d decision=%+v", calls, got.Decision)
		}
	})
}

func TestSidecarImageTriggerRequiresSidecarAndMasterSwitch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name   string
		mutate func(*promptfilter.Config)
	}{
		{name: "sidecar disabled", mutate: func(cfg *promptfilter.Config) { cfg.Advanced.Sidecar.Enabled = false }},
		{name: "prompt filter disabled", mutate: func(cfg *promptfilter.Config) { cfg.Enabled = false }},
	}
	for _, guardMode := range []string{promptfilter.GuardModeShadow, promptfilter.GuardModeOff} {
		for _, tc := range tests {
			for _, request := range nonCodingImageTriggerCases() {
				t.Run(guardMode+"/"+tc.name+"/"+request.name, func(t *testing.T) {
					stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
					cfg := imageTriggerSidecarConfig(stub.server.URL, guardMode, promptfilter.GuardModeEnforce)
					tc.mutate(&cfg)
					handler := newPromptGuardTestHandler(promptfilter.NormalizeConfig(cfg))
					got := evaluateImageTriggerBody(handler, request.endpoint, request.model, request.body)
					if calls := len(stub.snapshot()); calls != 0 {
						t.Fatalf("sidecar calls = %d, want 0", calls)
					}
					if got.Verdict.ReviewModel != "" || got.Verdict.ReviewError != "" || got.Decision.Action != promptfilter.ActionAllow {
						t.Fatalf("disabled sidecar changed the decision: decision=%+v verdict=%+v", got.Decision, got.Verdict)
					}
				})
			}
		}
	}
}

func TestSidecarImageTriggerKeepsKnownApplicationPromptOutOfSidecar(t *testing.T) {
	gin.SetMode(gin.TestMode)
	stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
	cfg := promptSessionTestConfig()
	cfg.Mode = promptfilter.ModeMonitor
	cfg.Advanced.Sidecar.Enabled = true
	cfg.Advanced.Sidecar.BaseURL = stub.server.URL
	cfg.Advanced.Sidecar.ScanCleanEnabled = false
	cfg.Advanced.Sidecar.SamplePercent = 5
	cfg.Advanced.Sidecar.MinScore = 30
	cfg.Advanced.Sidecar.Mode = promptfilter.GuardModeShadow
	cfg.Advanced.Sidecar.CacheTTLSeconds = 0
	handler := newPromptGuardTestHandler(promptfilter.NormalizeConfig(cfg))
	body := []byte(`{"input":[{"role":"user","content":[{"type":"input_text","text":"You are an expert at upholding safety and compliance standards for Codex ambient suggestions. I will present things to **ALWAYS** exclude and ambient suggestion candidates. Your task is to determine if any suggestions should be excluded."},{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}]}`)

	got := evaluateSignedPromptSession(t, handler, "image-trigger-app-1", "42", promptSessionTestFingerprint("image-trigger-app"), body)
	if got.Decision.ApplicationPromptKind != "ambient_safety" || !got.Envelope.Structure.CurrentHasImage || got.Envelope.Structure.HasCodingTools {
		t.Fatalf("fixture is not a verified application prompt with a current image: kind=%q structure=%+v", got.Decision.ApplicationPromptKind, got.Envelope.Structure)
	}
	if calls := len(stub.snapshot()); calls != 0 || got.Verdict.ReviewModel != "" || got.Decision.Action != promptfilter.ActionAllow {
		t.Fatalf("verified application prompt reached the sidecar: calls=%d decision=%+v verdict=%+v", calls, got.Decision, got.Verdict)
	}
}

// The trigger widens which requests reach the sidecar; failure handling is still
// sidecarEffectiveFailClosed: only enforce + fail_closed blocks a non-coding image
// request, every other combination fails open.
func TestSidecarImageTriggerFailureKeepsFailClosedSemantics(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name        string
		sidecarMode string
		failClosed  bool
		wantAction  string
		wantReason  string
	}{
		{name: "shadow fails open", sidecarMode: promptfilter.GuardModeShadow, failClosed: true, wantAction: promptfilter.ActionAllow},
		{name: "enforce without fail_closed fails open", sidecarMode: promptfilter.GuardModeEnforce, failClosed: false, wantAction: promptfilter.ActionAllow},
		{name: "enforce with fail_closed blocks", sidecarMode: promptfilter.GuardModeEnforce, failClosed: true, wantAction: promptfilter.ActionBlock, wantReason: "prompt_policy_sidecar_fail_closed"},
	}
	body := `{"model":"gpt-5.5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stub := newSidecarImageTriggerStub(t, http.StatusServiceUnavailable, "")
			cfg := imageTriggerSidecarConfig(stub.server.URL, promptfilter.GuardModeShadow, tc.sidecarMode)
			cfg.Advanced.Sidecar.FailClosed = tc.failClosed
			handler := newPromptGuardTestHandler(promptfilter.NormalizeConfig(cfg))
			got := evaluateImageTriggerBody(handler, "/v1/chat/completions", "gpt-5.5", body)
			if calls := len(stub.snapshot()); calls != 1 {
				t.Fatalf("sidecar calls = %d, want 1", calls)
			}
			if !strings.HasPrefix(got.Verdict.ReviewError, "sidecar:") {
				t.Fatalf("review error = %q, want sidecar failure", got.Verdict.ReviewError)
			}
			if got.Decision.Action != tc.wantAction || got.Decision.StrikeEligible || got.Decision.Terminal {
				t.Fatalf("decision = %+v, want action %q without penalty", got.Decision, tc.wantAction)
			}
			if tc.wantReason != "" && got.Decision.ReasonCode != tc.wantReason {
				t.Fatalf("reason code = %q, want %q", got.Decision.ReasonCode, tc.wantReason)
			}
		})
	}
}

// A stored document that omits the clean-sampling fields loads the backend
// defaults (scan_clean_enabled=false, sample_percent=5, min_score=30), exactly
// like a document that writes them explicitly. Non-coding image requests must
// reach the sidecar in both cases without changing those defaults.
func TestSidecarImageTriggerHoldsForStoredDefaultSidecarConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)
	stub := newSidecarImageTriggerStub(t, http.StatusOK, sidecarImageTriggerAllow)
	base := `"enabled":true,"base_url":` + strconv.Quote(stub.server.URL) + `,"cache_ttl_seconds":0`
	documents := []struct {
		name          string
		raw           string
		wantScanClean bool
		wantSample    int
		wantMinScore  int
	}{
		{name: "fields missing", raw: `{"sidecar":{` + base + `}}`, wantSample: 5, wantMinScore: 30},
		{name: "explicit defaults", raw: `{"sidecar":{` + base + `,"scan_clean_enabled":false,"sample_percent":5,"min_score":30}}`, wantSample: 5, wantMinScore: 30},
		{name: "explicit full sampling kept", raw: `{"sidecar":{` + base + `,"scan_clean_enabled":true,"sample_percent":100,"min_score":0}}`, wantScanClean: true, wantSample: 100, wantMinScore: 0},
	}
	body := `{"model":"gpt-5.5","messages":[{"role":"user","content":[{"type":"text","text":"` + imageTriggerUserText + `"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}`
	for _, doc := range documents {
		t.Run(doc.name, func(t *testing.T) {
			parsed, err := promptfilter.ParseAdvancedConfigDocument(doc.raw)
			if err != nil {
				t.Fatalf("ParseAdvancedConfigDocument: %v", err)
			}
			sc := parsed.Effective.Sidecar
			if sc.ScanCleanEnabled != doc.wantScanClean || sc.SamplePercent != doc.wantSample || sc.MinScore != doc.wantMinScore {
				t.Fatalf("effective sidecar = scan_clean %v sample %d min_score %d, want %v %d %d", sc.ScanCleanEnabled, sc.SamplePercent, sc.MinScore, doc.wantScanClean, doc.wantSample, doc.wantMinScore)
			}
			var persisted struct {
				Sidecar map[string]json.RawMessage `json:"sidecar"`
			}
			if err := json.Unmarshal([]byte(parsed.Raw), &persisted); err != nil {
				t.Fatalf("decode persisted document: %v", err)
			}
			for _, field := range []string{"scan_clean_enabled", "sample_percent", "min_score"} {
				if _, ok := persisted.Sidecar[field]; !ok {
					t.Fatalf("persisted document omits sidecar.%s: %s", field, parsed.Raw)
				}
			}

			cfg := newAllOffSidecarGuardConfig(stub.server.URL, promptfilter.GuardModeShadow)
			cfg.Advanced.Sidecar = sc
			handler := newPromptGuardTestHandler(promptfilter.NormalizeConfig(cfg))
			before := len(stub.snapshot())
			got := evaluateImageTriggerBody(handler, "/v1/chat/completions", "gpt-5.5", body)
			if calls := len(stub.snapshot()) - before; calls != 1 {
				t.Fatalf("sidecar calls = %d, want 1", calls)
			}
			if got.Verdict.ReviewModel != "semantic-sidecar" {
				t.Fatalf("review model = %q, want semantic-sidecar", got.Verdict.ReviewModel)
			}
		})
	}
}
