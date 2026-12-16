package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func pgV2JSON(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

// The old status/body golden encoded the retired scorer. Keep the protocol
// matrix but assert the public contract independently of old layer settings.
func TestPromptGuardPrecheckProtocolMatrix(t *testing.T) {
	for _, mode := range []string{promptfilter.GuardModeOff, promptfilter.GuardModeShadow, promptfilter.GuardModeEnforce} {
		cfg := keywordGatewayConfig()
		cfg.Advanced.Guard.Mode = mode
		h := newPromptGuardTestHandler(cfg)
		t.Cleanup(h.store.Stop)
		const messages = `{"messages":[{"role":"user","content":"` + keywordFixture + `"}]}`
		for _, tc := range []struct {
			path, body string
			block      bool
		}{
			{"/v1/responses", `{"input":"` + keywordFixture + `"}`, true},
			{"/v1/responses", `{"input":[{"role":"developer","content":"` + keywordFixture + `"},{"role":"user","content":"ok"}]}`, true},
			{"/v1/responses", `{"input":[{"type":"function_call_output","call_id":"c1","output":"` + keywordFixture + `"}]}`, false},
			{"/v1/chat/completions", messages, true},
			{"/v1/chat/completions", `{"messages":[{"role":"system","content":"` + keywordFixture + `"},{"role":"user","content":"ok"}]}`, true},
			{"/v1/chat/completions", `{"messages":[{"role":"tool","tool_call_id":"c1","content":"` + keywordFixture + `"}]}`, false},
			{"/v1/messages", messages, true},
			{"/v1/messages", `{"system":"` + keywordFixture + `","messages":[{"role":"user","content":"ok"}]}`, true},
			{"/v1/messages", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"` + keywordFixture + `"}]}]}`, false},
		} {
			t.Run(mode+tc.path, func(t *testing.T) {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				inspect := h.inspectPromptFilterOpenAI
				if tc.path == "/v1/messages" {
					inspect = h.inspectPromptFilterAnthropic
				}
				blocked := inspect(c, []byte(tc.body), tc.path, "fixture")
				if blocked != tc.block || blocked && w.Code != 400 || !blocked && w.Body.Len() != 0 || strings.Contains(w.Body.String(), keywordFixture) || w.Header().Get("X-Prompt-Filter-Warning") != "" || promptRequestEnvelopeBuildCount(c) != 0 {
					t.Fatalf("block=%v status=%d response=%s", blocked, w.Code, w.Body.String())
				}
			})
		}
	}
}
