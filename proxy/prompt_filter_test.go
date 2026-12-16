package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// Historical review records are still readable; no reviewer is invoked here.
func TestCleanModelReviewIsPersistedForReviewHistory(t *testing.T) {
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "codex2api.db"))
	if err != nil {
		t.Fatalf("database.New: %v", err)
	}
	defer db.Close()
	store := auth.NewStore(nil, nil, &database.SystemSettings{PromptFilterEnabled: true, PromptFilterLogMatches: true})
	defer store.Stop()
	handler := NewHandler(store, db, nil, nil)
	ginCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ginCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	confidence := 0.04
	threshold := 0.70
	latencyMS := int64(88)
	handler.logPromptFilterVerdictWithDecision(ginCtx, "/v1/responses", "gpt-5.6-sol", "local_filter", "", promptfilter.Verdict{
		Enabled: true, Action: promptfilter.ActionAllow, Mode: promptfilter.ModeBlock, Reviewed: true,
		ReviewModel: "review-model", ReviewConfidence: &confidence, ReviewThreshold: &threshold,
		ReviewEndpoint: "https://review.example/chat/completions", ReviewRequestMode: promptfilter.ReviewRequestModeChatCompletions,
		ReviewLatencyMS: &latencyMS, TextPreview: "普通会议纪要",
	}, nil, nil)
	waitPromptFilterAuditIdle(t, db)
	logs, total, err := db.ListPromptFilterLogsPage(context.Background(), database.PromptFilterLogQuery{Page: 1, PageSize: 10, ReviewState: "reviewed"})
	if err != nil {
		t.Fatalf("ListPromptFilterLogsPage: %v", err)
	}
	if total != 1 || len(logs) != 1 || !logs[0].Reviewed || logs[0].ReviewModel != "review-model" {
		t.Fatalf("review history total=%d logs=%+v", total, logs)
	}
}

func TestCleanModelReviewWithoutReturnedModelStillBuildsHistoryLog(t *testing.T) {
	handler := &Handler{}
	input := handler.buildPromptFilterLogInput(promptFilterAuditContext{}, "/v1/responses", "gpt-5.6-sol", "local_filter", "",
		promptfilter.Verdict{Enabled: true, Action: promptfilter.ActionAllow, Mode: promptfilter.ModeBlock, Reviewed: true}, nil, nil, true)
	if input == nil || !input.Reviewed {
		t.Fatalf("reviewed verdict without returned model was dropped: %+v", input)
	}
}

func newConfiguredLocalBlockMessageHandler(message string) *Handler {
	cfg := keywordGatewayConfig()
	cfg.Advanced.KeywordPreblock.Phrases = append(cfg.Advanced.KeywordPreblock.Phrases, "blocked-content")
	cfg.Advanced.Enforcement.LocalBlockMessage = message
	return newPromptGuardTestHandler(cfg)
}

func TestPromptFilterConfiguredLocalBlockMessage(t *testing.T) {
	h := newConfiguredLocalBlockMessageHandler("Blocked by Example Gateway")
	defer h.store.Stop()
	for _, path := range []string{"/v1/responses", "/v1/images/edits", "/v1/messages"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, path, nil)
			var blocked bool
			switch path {
			case "/v1/messages":
				blocked = h.inspectPromptFilterAnthropic(c, []byte(`{"model":"gpt-5.5","messages":[{"role":"user","content":"`+keywordFixture+`"}]}`), path, "gpt-5.5")
			case "/v1/images/edits":
				blocked = h.inspectPromptFilterTextOpenAI(c, keywordFixture, path, "gpt-image-2")
			default:
				blocked = h.inspectPromptFilterOpenAI(c, []byte(`{"model":"gpt-5.5","input":"`+keywordFixture+`"}`), path, "gpt-5.5")
			}
			if !blocked || w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"message":"Blocked by Example Gateway"`) || strings.Contains(w.Body.String(), keywordFixture) {
				t.Fatalf("blocked=%v status=%d response=%s", blocked, w.Code, w.Body.String())
			}
		})
	}
}

func TestPromptFilterEmptyLocalBlockMessageKeepsDefault(t *testing.T) {
	cfg := promptfilter.DefaultConfig()
	cfg.Advanced.Enforcement.LocalBlockMessage = "  "
	if got := localPromptBlockMessage(cfg); got != "Request contains content blocked by prompt filter" {
		t.Fatalf("message = %q", got)
	}
}
