package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

// The same synthetic phrase is inert in tool output, but must reject the
// current request when it occurs in a new user message alongside that output.
func TestGuardV2ToolOutputConcurrentV1Matrix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	calls := bindPromptTestUnavailableLoopback(t, h)
	const (
		repetitions = 300
		concurrency = 50
		result      = `{"type":"function_call_output","call_id":"call_1","output":%q}`
		user        = `,{"role":"user","content":"` + keywordFixture + `"}`
	)
	for _, tc := range []struct {
		name, endpoint string
		transport      promptfilter.Transport
		format, extra  string
	}{
		{"responses_http", "/v1/responses", promptfilter.TransportHTTP, `{"model":"gpt-5.5","input":[` + result + `%s]}`, user},
		{"responses_websocket", "/v1/responses", promptfilter.TransportWebSocket, `{"type":"response.create","model":"gpt-5.5","input":[` + result + `%s]}`, user},
		{"chat_completions", "/v1/chat/completions", promptfilter.TransportHTTP, `{"model":"gpt-5.5","messages":[{"role":"tool","tool_call_id":"call_1","content":%q}%s]}`, user},
		{"messages", "/v1/messages", promptfilter.TransportHTTP, `{"model":"claude-sonnet-4","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":%q}%s]}]}`, `,{"type":"text","text":"` + keywordFixture + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies := [][]byte{
				[]byte(fmt.Sprintf(tc.format, "Create new children for the synthetic project task.", "")),
				[]byte(fmt.Sprintf(tc.format, keywordFixture, "")),
				[]byte(fmt.Sprintf(tc.format, keywordFixture, tc.extra)),
			}
			var workers sync.WaitGroup
			for worker := range concurrency {
				workers.Add(1)
				go func() {
					defer workers.Done()
					for i := worker; i < repetitions*len(bodies); i += concurrency {
						index := i % len(bodies)
						body := bodies[index]
						c, _ := gin.CreateTestContext(httptest.NewRecorder())
						c.Request = httptest.NewRequest(http.MethodPost, tc.endpoint, bytes.NewReader(body))
						h.captureGuardV2Ingress(c, body)
						e := h.evaluatePromptInput(c, h.promptFilterConfigForRequest(c), body, "", tc.endpoint, nil, tc.transport)
						if e == nil {
							t.Errorf("case %d: missing decision", index)
							return
						}
						d, v := e.Decision, e.Verdict
						if d.Score != 0 || d.AuditScore != 0 || d.Terminal || d.StrikeEligible || len(d.Signals) != 0 || v.Reviewed || promptRequestSecurityState(c).guardV2Degraded {
							t.Errorf("case %d: unexpected score, penalty, review or degradation: %+v", index, d)
							return
						}
						if index == 2 {
							if d.ReasonCode != promptKeywordBlockReasonCode || d.Action != promptfilter.ActionBlock || d.WouldAction != promptfilter.ActionBlock || v.Action != promptfilter.ActionBlock {
								t.Errorf("mixed turn not rejected: %+v", d)
								return
							}
						} else if d.ReasonCode != "guard_v2_tool_not_applicable" || d.Enabled || d.Action != "" || v.Enabled || v.Action != promptfilter.ActionAllow {
							t.Errorf("tool-only turn treated as reviewed: %+v", d)
							return
						}
					}
				}()
			}
			workers.Wait()
		})
	}
	if calls.Load() != 0 {
		t.Fatalf("tool-only or preblocked turns reached external review: %d", calls.Load())
	}
}
