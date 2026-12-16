package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/cache"
	"github.com/codex2api/database"
	"github.com/codex2api/proxy"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

const imageTemplateMarker = "synthetic-private-marker"

func imageTemplateFixture() string {
	return imageTemplateMarker + strings.Repeat("x", 3348-len(imageTemplateMarker))
}

// Bind once, only in the admin test binary. The real image path must produce
// this exact SHA before the compiled matcher can count a synthetic hit.
func init() {
	fixtureSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(imageTemplateFixture())))
	matchImageTemplates = func(digests []string) bool {
		if len(digests) == 1 && digests[0] == fixtureSHA {
			digests = []string{"3f2af2f14bd2c1f0eb3ee3e3758ed14925dcba6b4f7ccf56684ab189caaf5001"}
		}
		return promptfilter.MatchBlockedTemplates(digests)
	}
}

func TestImageStudioPromptTemplateCheck(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("PROMPT_FILTER_SIDECAR_API_KEY", "")
	t.Setenv("PROMPT_GUARD_V2_ENABLED", "false")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	t.Setenv("PROMPT_GUARD_V2_SIDECAR_URL", server.URL)
	const (
		jobs       = "/api/admin/images/jobs"
		edit       = "/api/admin/images/edit-jobs"
		portal     = "/api/image-studio/jobs"
		portalEdit = "/api/image-studio/edit-jobs"
		template   = "template_block"
		keyword    = "keyword_block"
		phrase     = "orchid poster demo"
		key        = "sk-synthetic-image-test-only"
	)
	text := imageTemplateFixture()
	// AC needs an ASCII word boundary. Template normalization strips this
	// space, so the overlap and template-only cases have the same SHA.
	overlap := imageTemplateMarker + " " + text[len(imageTemplateMarker):]
	for _, tc := range []struct {
		name, path, prompt, style, scope string
		filterOff, templateOff, review   bool
		shadow, noLog                    bool
		wantDigest                       bool
		wantSource                       string
	}{
		{name: "template only", path: jobs, prompt: text, wantDigest: true, wantSource: template},
		{name: "template precedes AC and review", path: jobs, prompt: overlap, review: true, wantDigest: true, wantSource: template},
		{name: "edit before partial review", path: edit, prompt: text, review: true, wantDigest: true, wantSource: template},
		{name: "portal edit local only", path: portalEdit, prompt: text, scope: database.PromptFilterScopeLocalOnly, wantDigest: true, wantSource: template},
		{name: "portal normalized input", path: portal, prompt: imageTemplateMarker + "\n\t" + text[len(imageTemplateMarker):], noLog: true, wantDigest: true, wantSource: template},
		{name: "one byte miss", path: jobs, prompt: text[:len(text)-1] + "y", wantDigest: true},
		{name: "edit miss without external review", path: edit, prompt: text + "y", wantDigest: true},
		{name: "style changes joined candidate", path: jobs, prompt: text, style: "watercolor", wantDigest: true},
		{name: "style not a separate template", path: jobs, prompt: "poster", style: text, wantDigest: true},
		{name: "style AC after template miss", path: edit, prompt: text, style: phrase, review: true, wantDigest: true, wantSource: keyword},
		{name: "prompt AC before review", path: portal, prompt: phrase, review: true, wantSource: keyword},
		{name: "AC shadow", path: jobs, prompt: phrase, shadow: true},
		{name: "normal short input", path: jobs, prompt: "draw a Go request flow diagram"},
		{name: "master off", path: jobs, prompt: overlap, filterOff: true, review: true},
		{name: "template off", path: jobs, prompt: text, templateOff: true},
		{name: "AC independent", path: jobs, prompt: overlap, templateOff: true, wantSource: keyword},
		{name: "key off", path: jobs, prompt: overlap, scope: database.PromptFilterScopeOff, review: true},
		{name: "local only miss", path: jobs, prompt: text + "y", scope: database.PromptFilterScopeLocalOnly, review: true, wantDigest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestAdminDB(t)
			keyID, err := db.InsertAPIKey(t.Context(), "fixture", key)
			if err != nil {
				t.Fatal(err)
			}
			mem := cache.NewMemory(1)
			t.Cleanup(func() { _ = mem.Close() })
			store := auth.NewStore(db, mem, nil)
			t.Cleanup(store.Stop)
			cfg := promptfilter.DefaultConfig()
			cfg.Enabled, cfg.LogMatches = !tc.filterOff, !tc.noLog
			cfg.Advanced.TemplateBlockEnabled = !tc.templateOff
			cfg.Advanced.Sidecar.Enabled = true
			cfg.Advanced.Sidecar.FailClosed = true
			cfg.Advanced.Sidecar.BaseURL = server.URL
			cfg.Advanced.Enforcement.LocalBlockMessage = "synthetic rejection"
			cfg.Advanced.KeywordPreblock = promptfilter.KeywordPreblockConfig{Mode: "block", Phrases: []string{phrase, imageTemplateMarker}}
			if tc.shadow {
				cfg.Advanced.KeywordPreblock.Mode = "shadow"
			}
			store.SetPromptFilterConfig(cfg)
			if tc.scope != "" {
				store.UpsertPromptFilterNewAPIBinding(database.PromptFilterNewAPIBinding{APIKeyID: keyID, Enabled: true, PromptFilterScope: tc.scope})
			}
			h := NewHandler(store, db, mem, nil, "fixture-admin")
			// Queue only, without any workers: a miss can reach real admission
			// but a block must neither insert a job nor access a reference.
			h.imageQueue = &imageJobQueue{intake: make(chan struct{}, 1)}
			if tc.review {
				ctrl := proxy.NewGuardV2Control()
				if err := ctrl.Activate(server.URL, "synthetic", 1, "off", time.Second); err != nil {
					t.Fatal(err)
				}
				h.SetGuardV2Control(ctrl)
			}
			r := gin.New()
			h.RegisterRoutes(r)
			input := imageGenerationJobPayload{Prompt: tc.prompt, Style: tc.style, APIKeyID: keyID}
			if strings.HasSuffix(tc.path, "/edit-jobs") {
				input.InputImages = []string{server.URL + "/synthetic.png"}
			}
			body, _ := json.Marshal(input)
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if strings.HasPrefix(tc.path, "/api/admin/") {
				req.Header.Set("X-Admin-Key", "fixture-admin")
			} else {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			wantTemplates := promptfilter.LocalTemplateStats()
			wantAC := promptfilter.KeywordPreblockStatsSnapshot()
			if tc.wantDigest {
				wantTemplates.Checks++
			}
			if tc.wantSource == template {
				wantTemplates.Blocks++
			} else if cfg.Enabled && tc.scope != database.PromptFilterScopeOff {
				wantAC.Checks++
				if tc.wantSource == keyword {
					wantAC.Blocks++
				} else if tc.shadow {
					wantAC.ShadowHits++
				}
			}
			before := proxy.GuardV2DegradedCount()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if calls.Load() != 0 || proxy.GuardV2DegradedCount() != before || w.Header().Get("Retry-After") != "" {
				t.Fatal("unexpected outgoing request, degradation or retry")
			}
			if got := promptfilter.LocalTemplateStats(); got != wantTemplates {
				t.Fatalf("template stats = %+v, want %+v (status %d)", got, wantTemplates, w.Code)
			}
			if got := promptfilter.KeywordPreblockStatsSnapshot(); got != wantAC {
				t.Fatalf("keyword stats = %+v, want %+v", got, wantAC)
			}
			page, err := db.ListImageGenerationJobs(t.Context(), 1, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantSource == "" {
				if w.Code != http.StatusOK || page.Total != 1 || db.PromptFilterAuditStats().Enqueued != 0 {
					t.Fatalf("miss: status=%d jobs=%d, want one queued job and no audit", w.Code, page.Total)
				}
				return
			}
			if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"synthetic rejection"}` || page.Total != 0 {
				t.Fatalf("block: status=%d jobs=%d, want generic rejection before queueing", w.Code, page.Total)
			}
			if tc.noLog {
				if db.PromptFilterAuditStats().Enqueued != 0 {
					t.Fatal("audit disabled")
				}
				return
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if !db.WaitPromptFilterAuditIdle(ctx) {
				t.Fatal("audit not flushed")
			}
			logs, err := db.ListPromptFilterLogs(ctx, 2)
			if err != nil || len(logs) != 1 {
				t.Fatal("expected a single audit")
			}
			entry := logs[0]
			if entry.Source != tc.wantSource || entry.ReasonCode != "prompt_policy_"+tc.wantSource || entry.Endpoint != tc.path || entry.APIKeyID != keyID || entry.Action != promptfilter.ActionBlock || entry.Score != 0 || entry.AuditScore != 0 || entry.StrikeEligible {
				t.Fatal("wrong reason, attribution or request-only policy")
			}
			if entry.TextPreview != "" || entry.MatchContext != "" || entry.FullText != "" || entry.MatchedPatterns != "[]" || entry.APIKeyMasked == key {
				t.Fatal("sensitive image audit")
			}
		})
	}
}
