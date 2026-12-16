package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func TestGuardV2GatewaySkippedReview(t *testing.T) {
	const endpoint = "/v1/responses"
	body := []byte(`{"input":"calendar fixture"}`)
	cfg := keywordGatewayConfig()
	cfg.Enabled = false
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	for _, name := range []string{"disabled", "internal", "text", "messages", "no-store"} {
		t.Run(name, func(t *testing.T) {
			for _, selected := range []bool{false, true} {
				handler := h
				if name == "no-store" {
					handler = &Handler{}
				}
				handler.guardV2 = nil
				if selected {
					handler.guardV2 = fixtureV2Executor(nil)
				}
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
				c.Set("prompt_intelligence_internal", name == "internal")
				var stopped bool
				switch name {
				case "text":
					stopped = handler.inspectPromptFilterTextOpenAI(c, "calendar fixture", endpoint, "fixture")
				case "messages":
					stopped = handler.inspectPromptFilterAnthropic(c, body, "/v1/messages", "fixture")
				default:
					stopped = handler.inspectPromptFilterOpenAI(c, body, endpoint, "fixture")
				}
				wantStop := selected && name == "no-store"
				if stopped != wantStop || wantStop && (w.Code != 503 || w.Header().Get("Retry-After") != "1" || strings.Contains(w.Body.String(), "fixture")) || !wantStop && (w.Code != 200 || w.Body.Len() != 0) || promptRequestEnvelopeBuildCount(c) != 0 {
					t.Fatalf("selected=%v stopped=%v status=%d", selected, stopped, w.Code)
				}
			}
		})
	}
}

func TestGuardV2GatewayPerKeyScope(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Advanced.TemplateBlockEnabled = true
	cfg.Advanced.Sidecar.BaseURL = templateNoOutbound(t)
	h := newPromptGuardTestHandler(cfg)
	h.matchTemplates = matchTemplateFixture
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("scope allowed external dispatch")
		return guardV2Reply{}, nil
	})
	for _, scope := range []string{database.PromptFilterScopeLocalOnly, database.PromptFilterScopeOff} {
		h.store.ReplacePromptFilterNewAPIBindings([]*database.PromptFilterNewAPIBinding{{
			APIKeyID: 101, PlatformCode: "test-platform", Secret: "integration-secret", Enabled: true, PromptFilterScope: scope,
		}})
		before := promptfilter.LocalTemplateStats()
		for _, input := range []string{"calendar", keywordFixture, templateTestText(), templateMissText()} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
			c.Set(contextAPIKeyID, int64(101))
			got := h.inspectPromptFilterOpenAI(c, []byte(`{"input":"`+input+`"}`), "/v1/responses", "fixture")
			want := scope == database.PromptFilterScopeLocalOnly && (input == keywordFixture || input == templateTestText())
			if got != want || (want && w.Code != 400) || (!want && w.Code != 200) || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatalf("scope=%s blocked=%v status=%d", scope, got, w.Code)
			}
		}
		if scope == database.PromptFilterScopeLocalOnly {
			assertTemplateDelta(t, before, 2, 1)
		} else {
			assertTemplateDelta(t, before, 0, 0)
		}
	}
}

func TestGuardV2GatewayUnsupportedFrameInput(t *testing.T) {
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("unexpected dispatch")
		return guardV2Reply{}, nil
	})
	server, client, cleanup := newDownstreamWSPair(t)
	defer cleanup()
	for _, enabled := range []bool{false, true} {
		cfg := keywordGatewayConfig()
		cfg.Enabled = enabled
		h.store.SetPromptFilterConfig(cfg)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
		handled, keep := h.inspectPromptFilterOpenAIForWebSocket(c, server, []byte(`{"type":"response.create","model":"fixture","input":[{"type":"input_file","file_id":"calendar"}]}`), "/v1/responses", "fixture", "event")
		if !enabled {
			if handled || keep || promptRequestEnvelopeBuildCount(c) != 0 {
				t.Fatal("disabled checks intercepted a frame")
			}
			continue
		}
		if !handled || !keep || promptRequestEnvelopeBuildCount(c) != 0 {
			t.Fatal("unsupported frame forwarded or entered legacy guard")
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, payload, err := client.ReadMessage()
		if err != nil || gjson.GetBytes(payload, "status").Int() != 503 || strings.Contains(string(payload), "calendar") {
			t.Fatal("unexpected frame error")
		}
	}
}

func TestGuardV2GatewayChangedMessagesNeverRedispatch(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		cfg := keywordGatewayConfig()
		cfg.Enabled = enabled
		h := newPromptGuardTestHandler(cfg)
		defer h.store.Stop()
		calls := 0
		h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
			calls++
			return guardV2Reply{Header: req.Header, Coverage: guardV2Coverage{Text: guardV2Pass}}, nil
		})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		original := []byte(`{"messages":[{"role":"user","content":"calendar"}]}`)
		changed := []byte(`{"messages":[{"role":"user","content":"calendar changed"}]}`)
		capturePromptConversationSessionBody(c, original, true)
		if h.inspectPromptFilterAnthropic(c, original, "/v1/messages", "fixture") {
			t.Fatal("initial turn rejected")
		}
		if stopped := h.stopChangedMessagesPrompt(c, changed, "fixture"); stopped != enabled {
			t.Fatalf("enabled=%v stopped=%v", enabled, stopped)
		}
		if enabled {
			assertReviewUnavailableHTTP(t, w, true)
			if calls != 1 {
				t.Fatalf("dispatched %d times", calls)
			}
		} else if calls != 0 || w.Body.Len() != 0 {
			t.Fatal("disabled Messages review dispatched or interrupted a retry")
		}
	}
}

func TestGuardV2GatewayOriginalBody(t *testing.T) {
	cfg := keywordGatewayConfig()
	cfg.Advanced.Enforcement.ConversationLockEnabled = false
	h := newPromptGuardTestHandler(cfg)
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("unexpected review of a partial projection")
		return guardV2Reply{}, nil
	})
	const review = `{"input":"calendar"}`
	const result = `{"input":[{"type":"function_call_output","call_id":"call_1","output":"ok"}]}`
	for _, tc := range []struct{ name, original, rewritten string }{
		{"lost-file", `{"input":[{"role":"user","content":"calendar"},{"type":"input_file","file_id":"fixture"}],"tools":[]}`, review},
		{"lost-instructions", `{"instructions":"policy","input":"calendar","tools":[]}`, review},
		{"lost-user", review, result},
		{"added-user", result, review},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		setIngressRequestBodyIfAbsent(c, []byte(tc.original))
		if !h.InspectPromptFilterOpenAI(c, []byte(tc.rewritten), "/v1/responses", "fixture", func(*gin.Context) {
			t.Fatal("unavailable must not invoke the violation callback")
		}) || w.Code != 503 || promptRequestEnvelopeBuildCount(c) != 0 {
			t.Errorf("%s: changed or incomplete projection not stopped", tc.name)
		}
	}
}
