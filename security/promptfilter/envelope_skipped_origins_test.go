package promptfilter

import (
	"encoding/json"
	"testing"
)

// SkippedOffOrigins drives the upstream-CYB evidence re-extraction in the
// proxy. For tool_arguments, tool_output and history it must say "this
// request carried content of that layer and extraction skipped it", never
// merely "the layer is off".
func TestEnvelopeSkippedOffOriginsRecordsOnlyPresentEvidenceLayers(t *testing.T) {
	offLayers := DefaultConfig()
	offLayers.Enabled = true
	offLayers.Mode = ModeBlock
	offLayers.Advanced.Guard = DefaultGuardConfig()
	offLayers = NormalizeConfig(offLayers)

	productionLayers := RecommendedConfig()
	productionLayers.Enabled = true
	productionLayers.Mode = ModeMonitor
	productionLayers.Advanced.Guard.Mode = GuardModeEnforce
	productionLayers.Advanced.Guard.Layers = GuardLayerConfig{
		CurrentUser:       GuardLayerModeConfig{Mode: GuardModeEnforce},
		History:           GuardLayerModeConfig{Mode: GuardModeShadow},
		System:            GuardLayerModeConfig{Mode: GuardModeShadow},
		Developer:         GuardLayerModeConfig{Mode: GuardModeShadow},
		Instructions:      GuardLayerModeConfig{Mode: GuardModeShadow},
		ToolOutput:        GuardLayerModeConfig{Mode: GuardModeShadow},
		ToolArguments:     GuardLayerModeConfig{Mode: GuardModeShadow},
		SessionContext:    GuardLayerModeConfig{Mode: GuardModeShadow},
		AttachmentRefs:    GuardLayerModeConfig{Mode: GuardModeOff},
		AttachmentContent: GuardLayerModeConfig{Mode: GuardModeOff},
	}
	productionLayers = NormalizeConfig(productionLayers)

	marshal := func(value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	toolTurn := marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []any{
			map[string]any{"type": "function_call", "call_id": "call_1", "name": "shell", "arguments": `{"command":["cat","notes.txt"]}`},
			map[string]any{"type": "function_call_output", "call_id": "call_1", "output": "synthetic tool output"},
		},
	})
	evidenceLayers := []SegmentOrigin{OriginToolArguments, OriginToolOutput, OriginHistory}
	cases := []struct {
		name     string
		cfg      Config
		endpoint string
		body     []byte
		want     []SegmentOrigin
	}{
		{"plain_prompt", offLayers, "/v1/responses", marshal(map[string]any{
			"model": "gpt-5.5",
			"input": []any{map[string]any{"role": "user", "content": "Please add unit tests for the HTTP handler."}},
		}), nil},
		{"blank_tool_items", offLayers, "/v1/responses", marshal(map[string]any{
			"model": "gpt-5.5",
			"input": []any{
				map[string]any{"type": "function_call", "call_id": "call_1", "name": "shell", "arguments": "  "},
				map[string]any{"type": "function_call_output", "call_id": "call_1", "output": ""},
				map[string]any{"type": "output_text", "text": " "},
				map[string]any{"role": "user", "content": "Please add unit tests for the HTTP handler."},
			},
		}), nil},
		{"tool_turn", offLayers, "/v1/responses", toolTurn, []SegmentOrigin{OriginToolArguments, OriginToolOutput}},
		{"history_and_prompt", offLayers, "/v1/responses", marshal(map[string]any{
			"model": "gpt-5.5",
			"input": []any{
				map[string]any{"role": "user", "content": "Earlier synthetic question."},
				map[string]any{"type": "output_text", "text": "Earlier synthetic answer."},
				map[string]any{"role": "user", "content": "Please add unit tests for the HTTP handler."},
			},
		}), []SegmentOrigin{OriginHistory}},
		{"chat_plain_messages", offLayers, "/v1/chat/completions", marshal(map[string]any{
			"model": "gpt-5.5",
			"messages": []any{
				map[string]any{"role": "system", "content": "You are a helpful assistant."},
				map[string]any{"role": "user", "content": "Please add unit tests for the HTTP handler."},
			},
		}), nil},
		{"chat_tool_calls", offLayers, "/v1/chat/completions", marshal(map[string]any{
			"model": "gpt-5.5",
			"messages": []any{
				map[string]any{"role": "user", "content": "List the files."},
				map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
					map[string]any{"id": "call_1", "type": "function", "function": map[string]any{"name": "ls", "arguments": `{"path":"."}`}},
				}},
				map[string]any{"role": "tool", "tool_call_id": "call_1", "content": "main.go"},
			},
			// The tool continuation closes the direct prompt, so the earlier user
			// message is history content; the blank assistant content is not.
		}), []SegmentOrigin{OriginToolArguments, OriginToolOutput, OriginHistory}},
		{"chat_blank_assistant", offLayers, "/v1/chat/completions", marshal(map[string]any{
			"model": "gpt-5.5",
			"messages": []any{
				map[string]any{"role": "assistant", "content": ""},
				map[string]any{"role": "user", "content": "Please add unit tests for the HTTP handler."},
			},
		}), nil},
		{"production_layers_tool_turn", productionLayers, "/v1/responses", toolTurn, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			envelope := BuildEnvelopeWithModelsAndConfig(tc.body, tc.endpoint, "gpt-5.5", "gpt-5.5", TransportHTTP, tc.cfg)
			want := GuardOriginSet(0)
			for _, origin := range tc.want {
				want = want.With(origin)
			}
			for _, origin := range evidenceLayers {
				if got := envelope.SkippedOffOrigins.Has(origin); got != want.Has(origin) {
					t.Fatalf("SkippedOffOrigins.Has(%q) = %t, want %t (segments %+v)", origin, got, want.Has(origin), envelope.Segments)
				}
			}
		})
	}
}
