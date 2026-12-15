package proxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestGuardV2ImageBoundaries(t *testing.T) {
	const endpoint = "/v1/responses"
	block := guardV2InputImageBlock(endpoint, guardV2InputPNG(t, 1))
	body := `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"calendar"},` + block + `]}]}`
	if _, ok := guardV2WSInput([]byte(`{"type":"response.create",`+body[1:]), endpoint); ok {
		t.Fatal("accepted image frame")
	}
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	h.guardV2 = fixtureV2Executor(func(context.Context, guardV2Request) (guardV2Reply, error) {
		t.Fatal("unexpected review")
		return guardV2Reply{}, nil
	})
	for _, path := range []string{endpoint, endpoint + "/compact"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		if path == endpoint {
			// An internal caller without captured ingress cannot attest image provenance.
			h.inspectPromptFilterOpenAI(c, []byte(body), path, "gpt-5.5")
		} else {
			h.ResponsesCompact(c)
		}
		if w.Code != 503 || promptRequestEnvelopeBuildCount(c) != 0 {
			t.Fatalf("%s: unexpected status=%d", path, w.Code)
		}
	}
}

func TestGuardV2MultimodalHandlers(t *testing.T) {
	legacy := templateNoOutbound(t)
	a, b := guardV2InputPNG(t, 32), guardV2InputPNG(t, 2)
	for _, p := range []struct {
		endpoint, prefix, kind string
		handle                 func(*Handler, *gin.Context)
	}{
		{"/v1/responses", `{"model":"gpt-5.5","input":`, "input_text", (*Handler).Responses},
		{"/v1/chat/completions", `{"model":"gpt-5.5","messages":`, "text", (*Handler).ChatCompletions},
		{"/v1/messages", `{"model":"claude-sonnet-4-5","max_tokens":32,"messages":`, "text", (*Handler).Messages},
	} {
		first, second := guardV2InputImageBlock(p.endpoint, a), guardV2InputImageBlock(p.endpoint, b)
		body := func(parts ...string) string {
			return p.prefix + `[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`
		}
		text := `{"type":"` + p.kind + `","text":"` + templateMissText() + `"}`
		mixed := body(text, first, second)
		pass := guardV2Coverage{Text: guardV2Pass, Images: guardV2Pass, ImagesCovered: 2}
		for _, tc := range []struct {
			name, input, original string
			coverage              guardV2Coverage
			status, calls         int // zero status means proceed beyond the guard
		}{
			{"complete", mixed, strings.Replace(mixed, `"model":"`, `"model":"mapped-`, 1), pass, 0, 1},
			{"images-only", body(first, second), "", guardV2Coverage{Images: guardV2Pass, ImagesCovered: 2}, 0, 1},
			{"partial", mixed, "", guardV2Coverage{Text: guardV2Pass, Images: guardV2Pass, ImagesCovered: 1}, 503, 1},
			{"missing-text", mixed, "", guardV2Coverage{Images: guardV2Pass, ImagesCovered: 2}, 503, 1},
			{"missing-images", mixed, "", guardV2Coverage{Text: guardV2Pass}, 503, 1},
			{"image-block", mixed, "", guardV2Coverage{Images: guardV2Violation, ImagesCovered: 1}, 400, 1},
			{"text-block", mixed, "", guardV2Coverage{Text: guardV2Violation, Images: guardV2Pass, ImagesCovered: 2}, 400, 1},
			{"lost", body(text), mixed, pass, 503, 0},
			{"added", mixed, body(text), pass, 503, 0},
			{"changed", mixed, body(text, first, first), pass, 503, 0},
			{"swapped", mixed, body(text, second, first), pass, 503, 0},
			{"invalid", body(text, guardV2InputImageBlock(p.endpoint, []byte("invalid"))), "", pass, 503, 0},
		} {
			t.Run(p.endpoint+"/"+tc.name, func(t *testing.T) {
				cfg := keywordGatewayConfig()
				cfg.Advanced.Enforcement.ConversationLockEnabled = false
				cfg.Advanced.Enforcement.LocalSevereStrikeEnabled = true
				cfg.Advanced.KeywordPreblock.Phrases = []string{"iVBORw0KGgo"}
				cfg.Advanced.TemplateBlockEnabled = true
				cfg.Advanced.Sidecar.Enabled = true
				segments := []guardV2Segment{{"current_user", templateMissText()}}
				if tc.name == "images-only" {
					segments = nil
				}
				cfg.Advanced.Sidecar.BaseURL = legacy
				h := newPromptGuardTestHandler(cfg)
				defer h.store.Stop()
				calls := 0
				h.guardV2 = fixtureV2Executor(func(_ context.Context, req guardV2Request) (guardV2Reply, error) {
					calls++
					if !slices.Equal(req.Segments, segments) || !slices.EqualFunc(req.Images, [][]byte{a, b}, bytes.Equal) {
						t.Fatal("unexpected text or image projection")
					}
					return guardV2Reply{Header: req.Header, Coverage: tc.coverage}, nil
				})
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, strings.NewReader(tc.input))
				c.Request.Header.Set("Content-Type", "application/json")
				if tc.original != "" {
					setIngressRequestBodyIfAbsent(c, []byte(tc.original))
				}
				before := promptfilter.LocalTemplateStats()
				p.handle(h, c)
				assertTemplateDelta(t, before, uint64(len(segments)), 0)
				// With no accounts configured, observe entry into post-guard routing, not upstream success.
				_, proceeded := c.Get(continuousRetryPolicyRequestContextKey)
				if proceeded != (tc.status == 0) || tc.status != 0 && w.Code != tc.status || calls != tc.calls || promptRequestEnvelopeBuildCount(c) != 0 {
					t.Fatalf("status=%d proceeded=%v calls=%d envelopes=%d", w.Code, proceeded, calls, promptRequestEnvelopeBuildCount(c))
				}
				if tc.status == 503 && w.Header().Get("Retry-After") != "1" || strings.Contains(w.Body.String(), templateTestMarker) || strings.Contains(w.Body.String(), "iVBORw0KGgo") {
					t.Fatal("unexpected error response")
				}
				if locks, users, fingerprints := promptContextBlockRuntimeCounts(h); locks+users+fingerprints != 0 {
					t.Fatal("unexpected restrictions")
				}
			})
		}
	}
}
