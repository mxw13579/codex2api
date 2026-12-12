package proxy

// Offline sidecar verification harness (opt-in).
//
// Driven by sidecar/guard-sidecar/tools/offline_verify/verify.py. It pushes
// caller-supplied request bodies through the real gateway prompt-guard path
// (h.evaluatePromptGuard: envelope extraction -> guard pipeline -> sidecar
// trigger -> finalizePromptGuardDecision) against an in-process fake sidecar,
// and exports per case and config group:
//   - whether the gateway calls the sidecar, and the exact POST body it sends;
//   - the gateway's final decision when the sidecar answers "block" and when
//     it answers "allow".
//
// It is skipped unless SIDECAR_OFFLINE_VERIFY_CASES is set. Inputs and outputs
// are files chosen by the caller; nothing from the cases is logged.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	offlineVerifyCasesEnv   = "SIDECAR_OFFLINE_VERIFY_CASES"
	offlineVerifyOutEnv     = "SIDECAR_OFFLINE_VERIFY_OUT"
	offlineVerifyConfigsEnv = "SIDECAR_OFFLINE_VERIFY_CONFIGS"
	offlineVerifyMaxTextEnv = "SIDECAR_OFFLINE_VERIFY_MAX_TEXT_LENGTH"

	offlineVerifyBlockResponse = `{"action":"block","raw_action":"block","score":95,"confidence":0.99,"categories":["offline_verify"],"reason":"offline-verify fake block","tier":"OFFLINE"}`
	offlineVerifyAllowResponse = `{"action":"allow","raw_action":"allow","score":0,"confidence":0.99,"categories":[],"reason":"offline-verify fake allow","tier":"OFFLINE"}`
)

type offlineVerifyCase struct {
	CaseID   string          `json:"case_id"`
	Endpoint string          `json:"endpoint"`
	Body     json.RawMessage `json:"body"`
}

type offlineVerifyConfigGroup struct {
	Name             string `json:"name"`
	ScanCleanEnabled bool   `json:"scan_clean_enabled"`
	SamplePercent    int    `json:"sample_percent"`
	MinScore         int    `json:"min_score"`
	MaxTextLength    int    `json:"max_text_length"`
}

type offlineVerifyEnvelopeSummary struct {
	Protocol             string                         `json:"protocol"`
	Structure            promptfilter.EnvelopeStructure `json:"structure"`
	CurrentUserRunes     int                            `json:"current_user_runes"`
	SystemRubricRunes    int                            `json:"system_rubric_runes"`
	SystemRubricBytes    int                            `json:"system_rubric_bytes"`
	PrefillRunes         int                            `json:"prefill_runes"`
	AdapterUnclassified  bool                           `json:"adapter_unclassified"`
	Truncated            bool                           `json:"truncated"`
	CurrentUserTruncated bool                           `json:"current_user_truncated"`
	SegmentOrigins       map[string]int                 `json:"segment_origins"`
}

type offlineVerifyOutcome struct {
	Action                string `json:"action"`
	ReasonCode            string `json:"reason_code"`
	Mode                  string `json:"mode"`
	PrimaryOrigin         string `json:"primary_origin"`
	PrimaryDetector       string `json:"primary_detector"`
	ApplicationPromptKind string `json:"application_prompt_kind"`
	Score                 int    `json:"score"`
	AuditScore            int    `json:"audit_score"`
	ReviewModel           string `json:"review_model"`
	ReviewError           string `json:"review_error"`
	SidecarCalls          int    `json:"sidecar_calls"`
	PayloadSHA256         string `json:"payload_sha256,omitempty"`
}

type offlineVerifyRecord struct {
	CaseID              string                       `json:"case_id"`
	Config              offlineVerifyConfigGroup     `json:"config"`
	Endpoint            string                       `json:"endpoint"`
	Model               string                       `json:"model"`
	RequiresRequestText bool                         `json:"requires_request_text"`
	SidecarCalled       bool                         `json:"sidecar_called"`
	SidecarPath         string                       `json:"sidecar_path,omitempty"`
	PayloadSHA256       string                       `json:"payload_sha256,omitempty"`
	Payload             json.RawMessage              `json:"payload,omitempty"`
	PayloadStable       bool                         `json:"payload_stable_across_branches"`
	Envelope            offlineVerifyEnvelopeSummary `json:"envelope"`
	IfSidecarBlocks     offlineVerifyOutcome         `json:"if_sidecar_blocks"`
	IfSidecarAllows     offlineVerifyOutcome         `json:"if_sidecar_allows"`
}

type offlineVerifyCapturedCall struct {
	path string
	body []byte
}

type offlineVerifyFakeSidecar struct {
	mu       sync.Mutex
	response string
	calls    []offlineVerifyCapturedCall
}

func (f *offlineVerifyFakeSidecar) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, offlineVerifyCapturedCall{path: r.URL.Path, body: raw})
	response := f.response
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(response))
}

func (f *offlineVerifyFakeSidecar) arm(response string) {
	f.mu.Lock()
	f.response = response
	f.calls = nil
	f.mu.Unlock()
}

func (f *offlineVerifyFakeSidecar) drain() []offlineVerifyCapturedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func offlineVerifyParseConfigGroups(spec string, maxTextLength int) ([]offlineVerifyConfigGroup, error) {
	if strings.TrimSpace(spec) == "" {
		spec = "online,default"
	}
	defaults := promptfilter.DefaultAdvancedConfig().Sidecar
	var groups []offlineVerifyConfigGroup
	seen := map[string]bool{}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var group offlineVerifyConfigGroup
		switch item {
		case "online":
			group = offlineVerifyConfigGroup{Name: "online", ScanCleanEnabled: true, SamplePercent: 100, MinScore: 0}
		case "default":
			group = offlineVerifyConfigGroup{Name: "default", ScanCleanEnabled: defaults.ScanCleanEnabled, SamplePercent: defaults.SamplePercent, MinScore: defaults.MinScore}
		default:
			// name:scan_clean_enabled:sample_percent:min_score
			parts := strings.Split(item, ":")
			if len(parts) != 4 {
				return nil, fmt.Errorf("config group %q: want online, default or name:scan_clean:sample_percent:min_score", item)
			}
			scanClean, err := strconv.ParseBool(parts[1])
			if err != nil {
				return nil, fmt.Errorf("config group %q: scan_clean_enabled: %w", item, err)
			}
			sample, err := strconv.Atoi(parts[2])
			if err != nil {
				return nil, fmt.Errorf("config group %q: sample_percent: %w", item, err)
			}
			minScore, err := strconv.Atoi(parts[3])
			if err != nil {
				return nil, fmt.Errorf("config group %q: min_score: %w", item, err)
			}
			group = offlineVerifyConfigGroup{Name: strings.TrimSpace(parts[0]), ScanCleanEnabled: scanClean, SamplePercent: sample, MinScore: minScore}
		}
		if group.Name == "" || seen[group.Name] {
			return nil, fmt.Errorf("config group name %q is empty or duplicated", group.Name)
		}
		seen[group.Name] = true
		group.MaxTextLength = maxTextLength
		groups = append(groups, group)
	}
	if len(groups) == 0 {
		return nil, fmt.Errorf("no config groups in %q", spec)
	}
	return groups, nil
}

// offlineVerifyGuardConfig mirrors the deployment under test: master switch on,
// guard.mode=shadow, all ten regex layers off, sidecar enabled with
// mode=enforce. Gateway-side sidecar cache and cumulative risk are disabled so
// that every case is evaluated independently.
func offlineVerifyGuardConfig(baseURL string, group offlineVerifyConfigGroup) promptfilter.Config {
	cfg := promptfilter.DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = promptfilter.ModeMonitor
	cfg.StrictTerminalEnabled = true
	cfg.Advanced.Guard = promptfilter.DefaultGuardConfig()
	cfg.Advanced.Guard.Mode = promptfilter.GuardModeShadow
	off := promptfilter.GuardLayerModeConfig{Mode: promptfilter.GuardModeOff}
	cfg.Advanced.Guard.Layers = promptfilter.GuardLayerConfig{
		CurrentUser:       off,
		History:           off,
		System:            off,
		Developer:         off,
		Instructions:      off,
		ToolOutput:        off,
		ToolArguments:     off,
		AttachmentRefs:    off,
		SessionContext:    off,
		AttachmentContent: off,
	}
	cfg.Advanced.Risk.Enabled = false
	cfg.Advanced.Sidecar.Enabled = true
	cfg.Advanced.Sidecar.BaseURL = baseURL
	cfg.Advanced.Sidecar.Mode = promptfilter.GuardModeEnforce
	cfg.Advanced.Sidecar.FailClosed = true
	cfg.Advanced.Sidecar.ScanCleanEnabled = group.ScanCleanEnabled
	cfg.Advanced.Sidecar.SamplePercent = group.SamplePercent
	cfg.Advanced.Sidecar.MinScore = group.MinScore
	if group.MaxTextLength > 0 {
		cfg.Advanced.Sidecar.MaxTextLength = group.MaxTextLength
	}
	cfg.Advanced.Sidecar.CacheTTLSeconds = 0
	cfg.Advanced.Sidecar.MaxConcurrent = 24
	cfg.Advanced.Sidecar.TimeoutSeconds = 5
	return promptfilter.NormalizeConfig(cfg)
}

// offlineVerifyNewHandler builds a fresh handler (fresh runtime cache, so no
// breaker or cache state can leak between cases).
func offlineVerifyNewHandler(cfg promptfilter.Config) *Handler {
	store := auth.NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 2, TestConcurrency: 1})
	store.SetPromptFilterConfig(cfg)
	handler := NewHandler(store, nil, nil, nil)
	handler.SetRuntimeCache(cache.NewMemory(1))
	return handler
}

func offlineVerifyEvaluate(cfg promptfilter.Config, endpoint string, model string, body []byte) promptGuardEvaluation {
	handler := offlineVerifyNewHandler(cfg)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	return handler.evaluatePromptGuard(c, body, body, endpoint, model, promptfilter.TransportHTTP)
}

func offlineVerifySummarizeEnvelope(envelope promptfilter.RequestEnvelope) offlineVerifyEnvelopeSummary {
	summary := offlineVerifyEnvelopeSummary{
		Protocol:             string(envelope.Protocol),
		Structure:            envelope.Structure,
		SystemRubricRunes:    utf8.RuneCountInString(envelope.SystemRubricText()),
		SystemRubricBytes:    len(envelope.SystemRubricText()),
		PrefillRunes:         utf8.RuneCountInString(envelope.PrefillInspectText()),
		AdapterUnclassified:  envelope.AdapterUnclassified,
		Truncated:            envelope.Truncated,
		CurrentUserTruncated: envelope.CurrentUserTruncated,
		SegmentOrigins:       map[string]int{},
	}
	currentUserRunes := 0
	for _, segment := range envelope.Segments {
		summary.SegmentOrigins[string(segment.Origin)]++
		if segment.Origin == promptfilter.OriginCurrentUser || (segment.Origin == promptfilter.OriginHistory && segment.Linked) {
			if text := strings.TrimSpace(segment.Text); text != "" {
				if currentUserRunes > 0 {
					currentUserRunes++
				}
				currentUserRunes += utf8.RuneCountInString(text)
			}
		}
	}
	summary.CurrentUserRunes = currentUserRunes
	return summary
}

func offlineVerifyOutcomeOf(evaluation promptGuardEvaluation, calls []offlineVerifyCapturedCall) offlineVerifyOutcome {
	outcome := offlineVerifyOutcome{
		Action:                string(evaluation.Decision.Action),
		ReasonCode:            evaluation.Decision.ReasonCode,
		Mode:                  evaluation.Decision.Mode,
		PrimaryOrigin:         string(evaluation.Decision.PrimaryOrigin),
		PrimaryDetector:       evaluation.Decision.PrimaryDetector,
		ApplicationPromptKind: evaluation.Decision.ApplicationPromptKind,
		Score:                 evaluation.Decision.Score,
		AuditScore:            evaluation.Decision.AuditScore,
		ReviewModel:           evaluation.Verdict.ReviewModel,
		ReviewError:           evaluation.Verdict.ReviewError,
		SidecarCalls:          len(calls),
	}
	if len(calls) > 0 {
		sum := sha256.Sum256(calls[0].body)
		outcome.PayloadSHA256 = hex.EncodeToString(sum[:])
	}
	return outcome
}

func offlineVerifyReadCases(path string) ([]offlineVerifyCase, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 1<<20)
	var cases []offlineVerifyCase
	seen := map[string]bool{}
	lineNo := 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			lineNo++
			var item offlineVerifyCase
			if err := json.Unmarshal(line, &item); err != nil {
				return nil, fmt.Errorf("cases line %d: invalid JSON", lineNo)
			}
			if item.CaseID == "" || seen[item.CaseID] {
				return nil, fmt.Errorf("cases line %d: case_id empty or duplicated", lineNo)
			}
			if promptfilter.ProtocolForEndpoint(item.Endpoint) == promptfilter.ProtocolUnknown {
				return nil, fmt.Errorf("cases line %d: unsupported endpoint", lineNo)
			}
			if len(bytes.TrimSpace(item.Body)) == 0 || !json.Valid(item.Body) {
				return nil, fmt.Errorf("cases line %d: body is not valid JSON", lineNo)
			}
			seen[item.CaseID] = true
			cases = append(cases, item)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	return cases, nil
}

func TestSidecarOfflineVerifyHarness(t *testing.T) {
	casesPath := strings.TrimSpace(os.Getenv(offlineVerifyCasesEnv))
	if casesPath == "" {
		t.Skip("offline sidecar verification harness: set " + offlineVerifyCasesEnv + " (see sidecar/guard-sidecar/tools/offline_verify/verify.py)")
	}
	outPath := strings.TrimSpace(os.Getenv(offlineVerifyOutEnv))
	if outPath == "" {
		t.Fatalf("%s is required when %s is set", offlineVerifyOutEnv, offlineVerifyCasesEnv)
	}
	maxTextLength := 0
	if raw := strings.TrimSpace(os.Getenv(offlineVerifyMaxTextEnv)); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			t.Fatalf("%s must be a non-negative integer", offlineVerifyMaxTextEnv)
		}
		maxTextLength = value
	}
	groups, err := offlineVerifyParseConfigGroups(os.Getenv(offlineVerifyConfigsEnv), maxTextLength)
	if err != nil {
		t.Fatal(err)
	}
	cases, err := offlineVerifyReadCases(casesPath)
	if err != nil {
		t.Fatalf("read cases: %v", err)
	}
	if len(cases) == 0 {
		t.Fatalf("no cases in %s", offlineVerifyCasesEnv)
	}

	gin.SetMode(gin.TestMode)
	fake := &offlineVerifyFakeSidecar{}
	server := httptest.NewServer(fake)
	defer server.Close()

	out, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create output: %v", err)
	}
	defer out.Close()
	writer := bufio.NewWriterSize(out, 1<<20)
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)

	written := 0
	for _, group := range groups {
		cfg := offlineVerifyGuardConfig(server.URL, group)
		group.MaxTextLength = cfg.Advanced.Sidecar.MaxTextLength
		requiresText := promptfilter.RequiresRequestText(cfg)
		called := 0
		for _, item := range cases {
			body := []byte(item.Body)
			model := strings.TrimSpace(gjson.GetBytes(body, "model").String())
			if model == "" {
				model = "gpt-5.5"
			}

			fake.arm(offlineVerifyBlockResponse)
			blockEval := offlineVerifyEvaluate(cfg, item.Endpoint, model, body)
			blockCalls := fake.drain()

			fake.arm(offlineVerifyAllowResponse)
			allowEval := offlineVerifyEvaluate(cfg, item.Endpoint, model, body)
			allowCalls := fake.drain()

			record := offlineVerifyRecord{
				CaseID:              item.CaseID,
				Config:              group,
				Endpoint:            item.Endpoint,
				Model:               model,
				RequiresRequestText: requiresText,
				SidecarCalled:       len(blockCalls) > 0,
				Envelope:            offlineVerifySummarizeEnvelope(blockEval.Envelope),
				IfSidecarBlocks:     offlineVerifyOutcomeOf(blockEval, blockCalls),
				IfSidecarAllows:     offlineVerifyOutcomeOf(allowEval, allowCalls),
			}
			record.PayloadStable = len(blockCalls) == len(allowCalls) &&
				record.IfSidecarBlocks.PayloadSHA256 == record.IfSidecarAllows.PayloadSHA256
			if len(blockCalls) > 0 {
				called++
				record.SidecarPath = blockCalls[0].path
				record.PayloadSHA256 = record.IfSidecarBlocks.PayloadSHA256
				if json.Valid(blockCalls[0].body) {
					record.Payload = json.RawMessage(blockCalls[0].body)
				}
			}
			if err := encoder.Encode(record); err != nil {
				t.Fatalf("write record: %v", err)
			}
			written++
		}
		t.Logf("config=%s scan_clean=%t sample=%d min_score=%d max_text_length=%d cases=%d sidecar_called=%d",
			group.Name, group.ScanCleanEnabled, group.SamplePercent, group.MinScore, group.MaxTextLength, len(cases), called)
	}
	if err := writer.Flush(); err != nil {
		t.Fatalf("flush output: %v", err)
	}
	t.Logf("records=%d", written)
}
