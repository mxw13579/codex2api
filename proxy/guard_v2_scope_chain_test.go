package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestGuardV2ScopeHTTPChain(t *testing.T) {
	const history = `{"role":"user","content":"history_marker"},{"role":"assistant","content":"assistant_marker"},{"role":"user","content":"Inspect parser.go"},`
	const definition = `"name":"read_file","description":"definition_marker"`
	const args = `"arguments":"{\"path\":\"argument_marker\"}"`
	const resultBlock = `{"type":"tool_result","tool_use_id":"call_1","content":"output_marker"}`
	user := func(blocks string) string { return `{"role":"user","content":[` + blocks + `]}` }
	png := guardV2InputPNG(t, 2)
	h := newPromptGuardTestHandler(keywordGatewayConfig())
	defer h.store.Stop()
	for _, p := range []struct {
		path                       string
		serve                      gin.HandlerFunc
		tool, call, result, source string
	}{
		{"/v1/responses", h.Responses,
			`{"type":"function",` + definition + `,"parameters":{"type":"object"}}`,
			`{"type":"function_call","call_id":"call_1","name":"read_file",` + args + `}`,
			`{"type":"function_call_output","call_id":"call_1","output":"output_marker"}`, "instructions"},
		{"/v1/chat/completions", h.ChatCompletions,
			`{"type":"function","function":{` + definition + `,"parameters":{"type":"object"}}}`,
			`{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read_file",` + args + `}}]}`,
			`{"role":"tool","tool_call_id":"call_1","content":"output_marker"}`, "developer"},
		{"/v1/messages", h.Messages,
			`{` + definition + `,"input_schema":{"type":"object"}}`,
			`{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"read_file","input":{"path":"argument_marker"}}]}`,
			user(resultBlock), "system"},
	} {
		t.Run(p.path, func(t *testing.T) {
			key, text := "messages", "text"
			if p.path == "/v1/responses" {
				key, text = "input", "input_text"
			}
			body := func(instruct bool, tail string) string {
				prefix, first := "", ""
				if instruct {
					if p.source == "developer" {
						first = `{"role":"developer","content":"Use Go"},`
					} else {
						prefix = `"` + p.source + `":"Use Go",`
					}
				}
				return `{"model":"gpt-5.5","max_tokens":128,"tools":[` + p.tool + `],` + prefix + `"` + key + `":[` + first + history + p.call + `,` + tail + `]}`
			}
			parts := `{"type":"` + text + `","text":"Refactor Parse"},{"type":"` + text + `","text":"  Add tests"}`
			mixed := func(blocks string) string {
				if p.path == "/v1/messages" {
					return user(resultBlock + `,` + blocks)
				}
				return user(blocks) + `,` + p.result
			}
			prefix := guardV2Segment{p.source, "Use Go"}
			current := []guardV2Segment{{"current_user", "Refactor Parse"}, {"current_user", "  Add tests"}}
			follow := body(false, p.result+`,{"role":"assistant","content":"assistant_marker"},`+user(parts))
			// A synthetic model restriction after prompt inspection is our business-chain
			// witness. No request needs an account or reaches a model upstream.
			for _, tc := range []struct {
				name, input, reply string
				want               []guardV2Segment
				image              bool
				status             int
			}{
				{"tool_only", body(false, p.result), "", nil, false, 403},
				{"followup", follow, "pass", current, false, 403},
				{"instruction_only", body(true, p.result), "pass", []guardV2Segment{prefix}, false, 403},
				{"mixed", body(true, mixed(parts)), "violation", append([]guardV2Segment{prefix}, current...), false, 400},
				{"uncovered_image", body(false, mixed(parts+`,`+guardV2InputImageBlock(p.path, png))), "pass", current, true, 503},
				{"failure", follow, "fault", current, false, 403},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var calls atomic.Int32
					sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						var wire struct {
							ID       string `json:"request_id"`
							Segments []guardV2Segment
							Images   [][]byte
						}
						raw, err := io.ReadAll(r.Body)
						if r.Method != "POST" || r.URL.RequestURI() != "/v1/guard/v2/check" || err != nil || json.Unmarshal(raw, &wire) != nil || wire.ID == "" {
							t.Error("invalid V2 check")
							w.WriteHeader(400)
							return
						}
						for _, excluded := range []string{"definition_marker", "read_file", "argument_marker", "output_marker", "history_marker", "assistant_marker", "Inspect parser.go"} {
							if bytes.Contains(raw, []byte(excluded)) {
								t.Error("non-review material reached sidecar")
							}
						}
						if !slices.Equal(wire.Segments, tc.want) || (!tc.image && len(wire.Images) != 0) || (tc.image && (len(wire.Images) != 1 || !bytes.Equal(wire.Images[0], png))) {
							t.Error("unexpected segments or image coverage request")
						}
						if tc.reply == "fault" {
							http.Error(w, "sidecar_fault_marker", http.StatusBadGateway)
							return
						}
						fmt.Fprintf(w, `{"protocol":"guard-v2","policy_version":"local-v2-1","request_id":%q,"coverage":{"rules":"pass","business":"missing","text":%q,"images":"missing","images_covered":0}}`, wire.ID, tc.reply)
					}))
					defer sidecar.Close()
					h.guardV2 = fixtureV2Executor(newGuardV2HTTPCheck(sidecar.URL, "fixture"))
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					c.Request = httptest.NewRequest(http.MethodPost, p.path, strings.NewReader(tc.input))
					c.Request.Header.Set("Content-Type", "application/json")
					c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 1, Enabled: true, Limits: database.APIKeyLimits{ModelAllow: []string{"other-model"}}})
					wantDegraded := GuardV2DegradedCount()
					if tc.reply == "fault" {
						wantDegraded++
					}
					p.serve(c)
					if got := GuardV2DegradedCount(); got != wantDegraded {
						t.Errorf("degraded count=%d, want %d", got, wantDegraded)
					}
					if tc.reply == "fault" && (w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), "sidecar_fault_marker")) {
						t.Error("sidecar failure leaked into business response")
					}
					wantCalls := int32(1)
					if tc.want == nil {
						wantCalls = 0
					}
					t.Logf("checks=%d status=%d", calls.Load(), w.Code)
					if calls.Load() != wantCalls || w.Code != tc.status || (w.Code == 403 && !strings.Contains(w.Body.String(), "not allowed for this API key")) || (w.Code == 503 && w.Header().Get("Retry-After") != "1") {
						t.Fatalf("expected checks=%d status=%d with corresponding terminal response", wantCalls, tc.status)
					}
				})
			}
		})
	}
}
