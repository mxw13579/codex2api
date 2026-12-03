package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func newPromptGuardPreviewTestHandler(t *testing.T, withDB bool) (*Handler, *database.DB) {
	t.Helper()
	store := auth.NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency:               2,
		TestConcurrency:              1,
		PromptFilterEnabled:          true,
		PromptFilterMode:             promptfilter.ModeBlock,
		PromptFilterThreshold:        50,
		PromptFilterStrictThreshold:  90,
		PromptFilterLogMatches:       true,
		PromptFilterMaxTextLength:    promptfilter.DefaultMaxTextLength,
		PromptFilterCustomPatterns:   `[{"name":"custom_preview_block","pattern":"synthetic-blocked-marker","weight":100,"strict":true,"category":"test"}]`,
		PromptFilterDisabledPatterns: "[]",
	})
	t.Cleanup(store.Stop)
	cfg := store.GetPromptFilterConfig()
	cfg.Advanced.Enforcement.ConversationLockEnabled = false
	store.SetPromptFilterConfig(cfg)
	var db *database.DB
	if withDB {
		var err error
		db, err = database.New("sqlite", filepath.Join(t.TempDir(), "codex2api.db"))
		if err != nil {
			t.Fatalf("database.New: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
	}
	return NewHandler(store, db, nil, nil), db
}

func evaluatePromptGuardPreviewRequest(t *testing.T, h *Handler, prompt string) promptGuardEvaluation {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	body := []byte(`{"model":"gpt-5.5","input":` + strconvQuote(prompt) + `}`)
	return h.evaluatePromptGuardWithConfig(c, h.promptFilterConfigForRequest(c), body, nil, "/v1/responses", "gpt-5.5", promptfilter.TransportHTTP)
}

func strconvQuote(value string) string {
	var builder strings.Builder
	builder.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			builder.WriteString(`\"`)
		case '\\':
			builder.WriteString(`\\`)
		case '\n':
			builder.WriteString(`\n`)
		default:
			builder.WriteRune(r)
		}
	}
	builder.WriteByte('"')
	return builder.String()
}

func TestPromptGuardCleanAllowSkipsPreviewRedaction(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _ := newPromptGuardPreviewTestHandler(t, true)
	prompt := strings.Repeat("请帮我整理这段普通的构建日志并给出重构建议。", 200) + " api_key=sk-SYNTHETICPREVIEW1234567890"
	evaluation := evaluatePromptGuardPreviewRequest(t, h, prompt)
	if evaluation.Verdict.Action != promptfilter.ActionAllow || len(evaluation.Verdict.Matched) != 0 {
		t.Fatalf("fixture must be a clean allow: action=%s matched=%v", evaluation.Verdict.Action, evaluation.Verdict.Matched)
	}
	if evaluation.Verdict.TextPreview != "" {
		t.Fatalf("clean allow without audit generated a preview: %q", evaluation.Verdict.TextPreview)
	}
	if evaluation.Verdict.FullText == "" || evaluation.Verdict.ExtractedChars != utf8.RuneCountInString(evaluation.Verdict.FullText) {
		t.Fatalf("full text/extracted chars changed: chars=%d", evaluation.Verdict.ExtractedChars)
	}
}

func TestPromptGuardLoggedVerdictKeepsIdenticalPreview(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _ := newPromptGuardPreviewTestHandler(t, true)
	prompt := "synthetic-blocked-marker " + strings.Repeat("附带的普通上下文 ", 900) + " token: ghp_SYNTHETICPREVIEWTOKEN0123456789ABCD"
	evaluation := evaluatePromptGuardPreviewRequest(t, h, prompt)
	if evaluation.Verdict.Action != promptfilter.ActionBlock {
		t.Fatalf("fixture must be blocked: action=%s", evaluation.Verdict.Action)
	}
	want := promptfilter.RedactedPreview(evaluation.Verdict.FullText, 500)
	if evaluation.Verdict.TextPreview != want {
		t.Fatalf("logged preview differs from full redaction\n got=%q\nwant=%q", evaluation.Verdict.TextPreview, want)
	}
	if strings.Contains(evaluation.Verdict.TextPreview, "ghp_SYNTHETIC") {
		t.Fatal("preview leaked a credential")
	}
}

func TestPromptGuardPreviewPersistedForBlockedRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, db := newPromptGuardPreviewTestHandler(t, true)
	prompt := "please process synthetic-blocked-marker now; password: hunter2-synthetic"
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if blocked := h.inspectPromptFilterOpenAI(c, []byte(`{"model":"gpt-5.5","input":`+strconvQuote(prompt)+`}`), "/v1/responses", "gpt-5.5"); !blocked {
		t.Fatal("fixture was not blocked")
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !db.WaitPromptFilterAuditIdle(waitCtx) {
		t.Fatal("prompt filter audit queue did not drain")
	}
	logs, total, err := db.ListPromptFilterLogsPage(context.Background(), database.PromptFilterLogQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("ListPromptFilterLogsPage: %v", err)
	}
	if total != 1 || len(logs) != 1 {
		t.Fatalf("logs total=%d len=%d", total, len(logs))
	}
	want := promptfilter.RedactedPreview(promptfilter.RedactedPreview(prompt, 500), 500)
	if logs[0].TextPreview != want {
		t.Fatalf("persisted preview = %q, want %q", logs[0].TextPreview, want)
	}
}

func TestPromptGuardPreviewDoesNotDependOnAuditSink(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _ := newPromptGuardPreviewTestHandler(t, false)
	blocked := evaluatePromptGuardPreviewRequest(t, h, "synthetic-blocked-marker and more context")
	if blocked.Verdict.Action != promptfilter.ActionBlock || blocked.Verdict.TextPreview != promptfilter.RedactedPreview(blocked.Verdict.FullText, 500) {
		t.Fatalf("action=%s preview=%q, want block evidence with full preview", blocked.Verdict.Action, blocked.Verdict.TextPreview)
	}
	if blocked.localGuardElapsed <= 0 {
		t.Fatal("local guard elapsed time was not recorded for stats")
	}
	clean := evaluatePromptGuardPreviewRequest(t, h, "请帮我把这个函数改成表驱动测试。")
	if clean.Verdict.Action != promptfilter.ActionAllow || len(clean.Verdict.Matched) != 0 || clean.Verdict.TextPreview != "" {
		t.Fatalf("clean allow action=%s matched=%v preview=%q", clean.Verdict.Action, clean.Verdict.Matched, clean.Verdict.TextPreview)
	}
}

func TestPromptGuardAdminTestEvaluationReturnsFullPreview(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, _ := newPromptGuardPreviewTestHandler(t, false)
	cfg := h.store.GetPromptFilterConfig()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/admin/prompt-filter/test", nil)
	for _, prompt := range []string{
		"一段普通的需求描述，secret=synthetic-admin-secret",
		"synthetic-blocked-marker " + strings.Repeat("context ", 1200),
	} {
		result := h.EvaluatePromptGuardTextForTest(c, cfg, prompt, "/v1/responses", "gpt-5.5")
		if want := promptfilter.RedactedPreview(result.Verdict.FullText, 500); result.Verdict.TextPreview != want || want == "" {
			t.Fatalf("admin preview = %q, want %q", result.Verdict.TextPreview, want)
		}
	}
}
