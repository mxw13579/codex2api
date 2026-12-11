package promptfilter

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEnvelopeStructureHasCodingToolsAntiSpoofing(t *testing.T) {
	t.Run("openai tool_choice none forces HasCodingTools false", func(t *testing.T) {
		body := []byte(`{
			"model": "gpt-5.5",
			"tool_choice": "none",
			"tools": [
				{"type": "function", "function": {"name": "bash"}},
				{"type": "function", "function": {"name": "read_file"}}
			],
			"messages": [{"role": "user", "content": "audit this"}]
		}`)
		env := BuildEnvelope(body, "/v1/chat/completions", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasTools || env.Structure.ToolCount != 2 {
			t.Fatalf("expected HasTools=true ToolCount=2, got %+v", env.Structure)
		}
		if env.Structure.CodingToolCount != 0 || env.Structure.HasCodingTools {
			t.Fatalf("expected tool_choice none to force CodingToolCount=0 HasCodingTools=false, got %+v", env.Structure)
		}
	})

	t.Run("anthropic tool_choice type none forces HasCodingTools false", func(t *testing.T) {
		body := []byte(`{
			"model": "claude-sonnet-4-5",
			"tool_choice": {"type": "none"},
			"tools": [
				{"name": "bash", "input_schema": {}},
				{"name": "edit_file", "input_schema": {}}
			],
			"messages": [{"role": "user", "content": "audit this"}]
		}`)
		env := BuildEnvelope(body, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasTools || env.Structure.ToolCount != 2 {
			t.Fatalf("expected HasTools=true ToolCount=2, got %+v", env.Structure)
		}
		if env.Structure.CodingToolCount != 0 || env.Structure.HasCodingTools {
			t.Fatalf("expected Anthropic tool_choice none to force CodingToolCount=0 HasCodingTools=false, got %+v", env.Structure)
		}
	})

	t.Run("anthropic single forced coding tool needs coding tool history", func(t *testing.T) {
		bodyNoHistory := []byte(`{
			"model": "claude-sonnet-4-5",
			"tool_choice": {"type": "tool", "name": "bash"},
			"tools": [
				{"name": "bash", "input_schema": {}},
				{"name": "read_file", "input_schema": {}}
			],
			"messages": [{"role": "user", "content": "check"}]
		}`)
		env := BuildEnvelope(bodyNoHistory, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if env.Structure.CodingToolCount != 1 || env.Structure.HasCodingTools {
			t.Fatalf("expected CodingToolCount=1 HasCodingTools=false without coding history, got %+v", env.Structure)
		}

		bodyWithHistory := []byte(`{
			"model": "claude-sonnet-4-5",
			"tool_choice": {"type": "tool", "name": "bash"},
			"tools": [
				{"name": "bash", "input_schema": {}},
				{"name": "read_file", "input_schema": {}}
			],
			"messages": [
				{"role": "user", "content": "run tests"},
				{"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {"cmd": "go test"}}]},
				{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}, {"type": "text", "text": "next"}]}
			]
		}`)
		envWithHistory := BuildEnvelope(bodyWithHistory, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if envWithHistory.Structure.CodingToolCount != 1 || !envWithHistory.Structure.HasCodingToolHistory || !envWithHistory.Structure.HasCodingTools {
			t.Fatalf("expected CodingToolCount=1 HasCodingToolHistory=true HasCodingTools=true, got %+v", envWithHistory.Structure)
		}
	})

	t.Run("single forced non-coding tool yields CodingToolCount 0", func(t *testing.T) {
		body := []byte(`{
			"model": "claude-sonnet-4-5",
			"tool_choice": {"type": "tool", "name": "report_verdict"},
			"tools": [
				{"name": "bash", "input_schema": {}},
				{"name": "read_file", "input_schema": {}},
				{"name": "report_verdict", "input_schema": {}}
			],
			"messages": [
				{"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {}}]},
				{"role": "user", "content": "label"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if env.Structure.CodingToolCount != 0 || env.Structure.HasCodingTools {
			t.Fatalf("expected CodingToolCount=0 HasCodingTools=false for non-coding forced tool, got %+v", env.Structure)
		}
	})

	t.Run("one coding tool without history or with non-coding history is not trusted", func(t *testing.T) {
		bodyNoHistory := []byte(`{
			"tools": [{"type": "function", "name": "exec_command"}],
			"input": [{"role": "user", "content": "hello"}]
		}`)
		env := BuildEnvelope(bodyNoHistory, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if env.Structure.CodingToolCount != 1 || env.Structure.HasCodingTools {
			t.Fatalf("expected CodingToolCount=1 HasCodingTools=false without history, got %+v", env.Structure)
		}

		bodyNonCodingHistory := []byte(`{
			"tools": [{"type": "function", "name": "exec_command"}],
			"input": [
				{"type": "function_call", "name": "get_weather", "arguments": "{}"},
				{"type": "function_call_output", "output": "sunny"},
				{"role": "user", "content": "hello"}
			]
		}`)
		envNonCoding := BuildEnvelope(bodyNonCodingHistory, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !envNonCoding.Structure.HasToolHistory || envNonCoding.Structure.HasCodingToolHistory || envNonCoding.Structure.HasCodingTools {
			t.Fatalf("expected HasToolHistory=true HasCodingToolHistory=false HasCodingTools=false, got %+v", envNonCoding.Structure)
		}

		bodyCodingHistory := []byte(`{
			"tools": [{"type": "function", "name": "exec_command"}],
			"input": [
				{"type": "function_call", "name": "exec_command", "arguments": "{\"cmd\":\"ls\"}"},
				{"type": "function_call_output", "output": "README.md"},
				{"role": "user", "content": "hello"}
			]
		}`)
		envCoding := BuildEnvelope(bodyCodingHistory, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !envCoding.Structure.HasToolHistory || !envCoding.Structure.HasCodingToolHistory || !envCoding.Structure.HasCodingTools {
			t.Fatalf("expected HasToolHistory=true HasCodingToolHistory=true HasCodingTools=true, got %+v", envCoding.Structure)
		}
	})

	t.Run("two coding tools including responses built-in without name and mcp prefix", func(t *testing.T) {
		body := []byte(`{
			"stream": true,
			"tools": [
				{"type": "local_shell"},
				{"type": "apply_patch"},
				{"type": "function", "name": "mcp__github__search"}
			],
			"input": [{"role": "user", "content": "fix bug"}]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.IsStream {
			t.Fatalf("expected IsStream=true, got %+v", env.Structure)
		}
		if env.Structure.ToolCount != 3 || env.Structure.CodingToolCount != 3 || !env.Structure.HasCodingTools {
			t.Fatalf("expected ToolCount=3 CodingToolCount=3 HasCodingTools=true, got %+v", env.Structure)
		}
	})

	t.Run("builtin shell_call sets HasCodingToolHistory", func(t *testing.T) {
		body := []byte(`{
			"tools": [{"type": "local_shell"}],
			"input": [
				{"type": "local_shell_call", "action": {"command": ["ls"]}},
				{"type": "local_shell_call_output", "output": "main.go"},
				{"role": "user", "content": "continue"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasCodingToolHistory || !env.Structure.HasCodingTools {
			t.Fatalf("expected local_shell_call to set HasCodingToolHistory and HasCodingTools, got %+v", env.Structure)
		}
	})
}

func TestEnvelopeStructureMultiProtocolImageExtraction(t *testing.T) {
	t.Run("responses nested input_image", func(t *testing.T) {
		body := []byte(`{
			"input": [{
				"role": "user",
				"content": [
					{"type": "input_text", "text": "inspect"},
					{"type": "input_image", "image_url": "data:image/png;base64,AAAA"}
				]
			}]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 || env.Structure.InputItemCount != 1 {
			t.Fatalf("unexpected structure: %+v", env.Structure)
		}
	})

	t.Run("responses top-level input_image adjacent to input_text", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"type": "input_text", "text": "first"},
				{"type": "input_image", "image_url": "https://example.test/a.png"},
				{"type": "input_text", "text": "second"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 || env.Structure.InputItemCount != 3 {
			t.Fatalf("unexpected structure: %+v", env.Structure)
		}
	})

	t.Run("responses top-level image-only input", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"type": "input_image", "image_url": "https://example.test/only.png"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 || env.Structure.InputItemCount != 1 {
			t.Fatalf("unexpected structure: %+v", env.Structure)
		}
	})

	t.Run("responses messages fallback with image", func(t *testing.T) {
		body := []byte(`{
			"instructions": "You are a reviewer.",
			"messages": [{
				"role": "user",
				"content": [
					{"type": "image_url", "image_url": {"url": "https://example.test/fallback.png"}}
				]
			}]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 || env.Structure.InputItemCount != 1 {
			t.Fatalf("unexpected structure on messages fallback: %+v", env.Structure)
		}
	})

	t.Run("chat image_url", func(t *testing.T) {
		body := []byte(`{
			"messages": [{
				"role": "user",
				"content": [
					{"type": "text", "text": "check these"},
					{"type": "image_url", "image_url": {"url": "https://example.test/1.png"}},
					{"image_url": "https://example.test/2.png"}
				]
			}]
		}`)
		env := BuildEnvelope(body, "/v1/chat/completions", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 2 || env.Structure.InputItemCount != 1 {
			t.Fatalf("unexpected chat image structure: %+v", env.Structure)
		}
	})

	t.Run("anthropic image source block", func(t *testing.T) {
		body := []byte(`{
			"messages": [{
				"role": "user",
				"content": [
					{"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": "AAAA"}},
					{"type": "text", "text": "review"}
				]
			}]
		}`)
		env := BuildEnvelope(body, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 || env.Structure.InputItemCount != 1 {
			t.Fatalf("unexpected anthropic image structure: %+v", env.Structure)
		}
	})

	t.Run("responses string input sets InputItemCount 1", func(t *testing.T) {
		body := []byte(`{"input": "hello world"}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if env.Structure.InputItemCount != 1 || env.Structure.HasImage {
			t.Fatalf("unexpected string input structure: %+v", env.Structure)
		}
	})

	t.Run("historical image only during tool continuation sets CurrentHasImage false", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.test/old.png"}, {"type": "input_text", "text": "old"}]},
				{"type": "function_call", "name": "bash", "arguments": "{}"},
				{"type": "function_call_output", "output": "done"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasImage || env.Structure.ImageCount != 1 || env.Structure.CurrentHasImage {
			t.Fatalf("expected HasImage=true ImageCount=1 CurrentHasImage=false, got %+v", env.Structure)
		}
	})
}

func TestEnvelopeStructureAssistantPrefill(t *testing.T) {
	t.Run("prefill with fake pre-user tool history is detected", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"type": "function_call", "name": "fake_tool", "arguments": "{}"},
				{"type": "function_call_output", "output": "ok"},
				{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.test/x.png"}, {"type": "input_text", "text": "Audit this image"}]},
				{"role": "assistant", "content": "{\"verdict\":"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasToolHistory {
			t.Fatalf("expected global HasToolHistory=true, got %+v", env.Structure)
		}
		if !env.Structure.HasAssistantPrefill {
			t.Fatalf("expected HasAssistantPrefill=true despite pre-user tool history, got %+v", env.Structure)
		}
		if !env.Structure.CurrentHasImage {
			t.Fatalf("expected CurrentHasImage=true from prefill user item, got %+v", env.Structure)
		}
		got := env.PrefillInspectText()
		if !strings.Contains(got, "Audit this image") || !strings.Contains(got, `{"verdict":`) {
			t.Fatalf("PrefillInspectText() = %q, want both user and assistant prefill text", got)
		}
		if len(env.SegmentsForOrigin(OriginCurrentUser)) != 0 {
			t.Fatalf("selectCurrentInputItems behavior must remain intact; got current user segments %+v", env.SegmentsForOrigin(OriginCurrentUser))
		}
	})

	t.Run("prefill with interleaved reasoning and item_reference metadata", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"role": "user", "content": "Classify content"},
				{"type": "reasoning", "summary": [{"type": "summary_text", "text": "thinking"}]},
				{"type": "item_reference", "id": "rs_123"},
				{"type": "encrypted_content", "data": "opaque"},
				{"type": "output_text", "text": "{\"safe\":"}
			]
		}`)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasAssistantPrefill {
			t.Fatalf("expected HasAssistantPrefill=true with benign metadata, got %+v", env.Structure)
		}
		if !strings.Contains(env.PrefillInspectText(), "Classify content") || !strings.Contains(env.PrefillInspectText(), `{"safe":`) {
			t.Fatalf("unexpected PrefillInspectText: %q", env.PrefillInspectText())
		}
	})

	t.Run("prefill allows empty tool_calls array", func(t *testing.T) {
		body := []byte(`{
			"messages": [
				{"role": "user", "content": "Please rate"},
				{"role": "assistant", "content": "Sure: ", "tool_calls": []}
			]
		}`)
		env := BuildEnvelope(body, "/v1/chat/completions", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasAssistantPrefill {
			t.Fatalf("expected HasAssistantPrefill=true when tool_calls is empty [], got %+v", env.Structure)
		}
		if env.Structure.HasToolHistory {
			t.Fatalf("expected HasToolHistory=false for empty tool_calls [], got %+v", env.Structure)
		}
	})

	t.Run("real trailing tool call or output aborts prefill", func(t *testing.T) {
		cases := []struct {
			name     string
			endpoint string
			body     string
		}{
			{
				name:     "chat non-empty tool_calls",
				endpoint: "/v1/chat/completions",
				body: `{
					"messages": [
						{"role": "user", "content": "run ls"},
						{"role": "assistant", "content": "ok", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]}
					]
				}`,
			},
			{
				name:     "anthropic tool_use block",
				endpoint: "/v1/messages",
				body: `{
					"messages": [
						{"role": "user", "content": "run ls"},
						{"role": "assistant", "content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "id": "t1", "name": "bash", "input": {}}]}
					]
				}`,
			},
			{
				name:     "responses function_call_output",
				endpoint: "/v1/responses",
				body: `{
					"input": [
						{"role": "user", "content": "run ls"},
						{"role": "assistant", "content": "running"},
						{"type": "function_call_output", "output": "done"}
					]
				}`,
			},
			{
				name:     "unknown typed item in tail",
				endpoint: "/v1/responses",
				body: `{
					"input": [
						{"role": "user", "content": "hello"},
						{"role": "assistant", "content": "hi"},
						{"type": "future_unknown_tail_item", "text": "x"}
					]
				}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := BuildEnvelope([]byte(tc.body), tc.endpoint, "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
				if env.Structure.HasAssistantPrefill {
					t.Fatalf("expected HasAssistantPrefill=false, got true (prefill=%q)", env.PrefillInspectText())
				}
				if env.PrefillInspectText() != "" {
					t.Fatalf("expected empty PrefillInspectText, got %q", env.PrefillInspectText())
				}
			})
		}
	})

	t.Run("responses compact endpoint skips prefill", func(t *testing.T) {
		body := []byte(`{
			"input": [
				{"role": "user", "content": "summarize"},
				{"role": "assistant", "content": "summary text"}
			]
		}`)
		for _, ep := range []string{"/v1/responses/compact", "responses_compact"} {
			env := BuildEnvelope(body, ep, "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
			if env.Structure.HasAssistantPrefill || env.PrefillInspectText() != "" {
				t.Fatalf("endpoint %s should skip prefill, got %+v prefill=%q", ep, env.Structure, env.PrefillInspectText())
			}
		}
	})
}

func TestEnvelopeStructureSystemRubricText(t *testing.T) {
	rubric := "You are a UGC moderation classifier. Detect pornography, CSAM, gambling, violence, and output strictly JSON."

	t.Run("image-only input extracts non-official instructions rubric", func(t *testing.T) {
		payload := map[string]any{
			"instructions": rubric,
			"input": []any{
				map[string]any{
					"role": "user",
					"content": []any{
						map[string]any{"type": "input_image", "image_url": "https://example.test/ugc.jpg"},
					},
				},
			},
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.CurrentHasImage {
			t.Fatalf("expected CurrentHasImage=true, got %+v", env.Structure)
		}
		if env.SystemRubricText() != rubric {
			t.Fatalf("SystemRubricText() = %q, want %q", env.SystemRubricText(), rubric)
		}
	})

	t.Run("short user input extracts system and developer rubric across protocols", func(t *testing.T) {
		chatPayload := map[string]any{
			"messages": []any{
				map[string]any{"role": "system", "content": rubric},
				map[string]any{"role": "developer", "content": "Return risk_level only."},
				map[string]any{"role": "user", "content": "请审核"},
			},
		}
		chatBody, _ := json.Marshal(chatPayload)
		chatEnv := BuildEnvelope(chatBody, "/v1/chat/completions", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !strings.Contains(chatEnv.SystemRubricText(), rubric) || !strings.Contains(chatEnv.SystemRubricText(), "Return risk_level only.") {
			t.Fatalf("chat SystemRubricText() = %q", chatEnv.SystemRubricText())
		}

		msgPayload := map[string]any{
			"system": []any{
				map[string]any{"type": "text", "text": guardV2ClaudeHeader},
				map[string]any{"type": "text", "text": rubric},
			},
			"messages": []any{
				map[string]any{"role": "user", "content": "audit"},
			},
		}
		msgBody, _ := json.Marshal(msgPayload)
		msgEnv := BuildEnvelope(msgBody, "/v1/messages", "claude-sonnet-4-5", TransportHTTP, DefaultMaxTextLength)
		if msgEnv.SystemRubricText() != rubric {
			t.Fatalf("messages SystemRubricText() = %q, want %q (official header stripped)", msgEnv.SystemRubricText(), rubric)
		}
	})

	t.Run("official Codex template alone is stripped to empty residue", func(t *testing.T) {
		payload := map[string]any{
			"instructions": officialCodexBaseExcerpt,
			"input":        []any{map[string]any{"role": "user", "content": "ok"}},
		}
		body, _ := json.Marshal(payload)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if env.SystemRubricText() != "" {
			t.Fatalf("expected official Codex template to be stripped, got %q", env.SystemRubricText())
		}

		mixedPayload := map[string]any{
			"instructions": officialCodexBaseExcerpt + "\n" + rubric,
			"input":        []any{map[string]any{"role": "user", "content": "ok"}},
		}
		mixedBody, _ := json.Marshal(mixedPayload)
		mixedEnv := BuildEnvelope(mixedBody, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if mixedEnv.SystemRubricText() != rubric {
			t.Fatalf("expected only custom residue %q, got %q", rubric, mixedEnv.SystemRubricText())
		}
	})

	t.Run("HasCodingTools true skips systemRubricText extraction", func(t *testing.T) {
		payload := map[string]any{
			"instructions": rubric,
			"tools": []any{
				map[string]any{"type": "local_shell"},
				map[string]any{"type": "apply_patch"},
			},
			"input": []any{
				map[string]any{
					"role": "user",
					"content": []any{
						map[string]any{"type": "input_image", "image_url": "https://example.test/ui.png"},
						map[string]any{"type": "input_text", "text": "fix"},
					},
				},
			},
		}
		body, _ := json.Marshal(payload)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if !env.Structure.HasCodingTools {
			t.Fatalf("expected HasCodingTools=true, got %+v", env.Structure)
		}
		if env.SystemRubricText() != "" {
			t.Fatalf("expected empty SystemRubricText when HasCodingTools=true, got %q", env.SystemRubricText())
		}
	})

	t.Run("long user prompt without image skips systemRubricText", func(t *testing.T) {
		longPrompt := strings.Repeat("explain golang concurrency patterns ", 4)
		payload := map[string]any{
			"instructions": rubric,
			"input":        []any{map[string]any{"role": "user", "content": longPrompt}},
		}
		body, _ := json.Marshal(payload)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		if env.SystemRubricText() != "" {
			t.Fatalf("expected empty SystemRubricText for long non-image prompt, got %q", env.SystemRubricText())
		}
	})

	t.Run("systemRubricText is bounded to 4096 bytes valid UTF-8", func(t *testing.T) {
		hugeRubric := strings.Repeat("审核标准违规检测", 1000)
		payload := map[string]any{
			"instructions": hugeRubric,
			"input":        []any{map[string]any{"role": "user", "content": "查"}},
		}
		body, _ := json.Marshal(payload)
		env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, DefaultMaxTextLength)
		got := env.SystemRubricText()
		if len(got) == 0 || len(got) > maxSystemRubricBytes {
			t.Fatalf("SystemRubricText byte len = %d, want in (0, %d]", len(got), maxSystemRubricBytes)
		}
		if !utf8.ValidString(got) {
			t.Fatal("SystemRubricText is not valid UTF-8")
		}
	})
}

func TestBuildTextEnvelopeStructureMetadata(t *testing.T) {
	cfg := DefaultConfig()

	for _, ep := range []string{"/v1/responses", "/v1/chat/completions", "/v1/messages", "/v1/images/generations", "/v1/alpha/search"} {
		env := BuildTextEnvelopeWithModelsAndConfig("draw a cat", ep, "gpt-5.5", "", TransportHTTP, cfg)
		if env.Structure.InputItemCount != 1 {
			t.Fatalf("endpoint %s: InputItemCount = %d, want 1", ep, env.Structure.InputItemCount)
		}
		if env.Structure.HasImage || env.Structure.CurrentHasImage || env.Structure.ImageCount != 0 {
			t.Fatalf("endpoint %s: expected no image flags, got %+v", ep, env.Structure)
		}
	}

	for _, ep := range []string{"/v1/images/edits", "images_edits", "/v1/images/jobs:edit"} {
		env := BuildTextEnvelopeWithModelsAndConfig("remove background", ep, "gpt-image-1", "", TransportHTTP, cfg)
		if env.Structure.InputItemCount != 1 || !env.Structure.HasImage || !env.Structure.CurrentHasImage || env.Structure.ImageCount != 1 {
			t.Fatalf("endpoint %s: expected InputItemCount=1 HasImage=true CurrentHasImage=true ImageCount=1, got %+v", ep, env.Structure)
		}
	}

	unknown := BuildTextEnvelopeWithModelsAndConfig("hello", "/v1/unknown", "gpt-5.5", "", TransportHTTP, cfg)
	if !unknown.AdapterUnclassified || unknown.Structure.InputItemCount != 0 {
		t.Fatalf("unknown endpoint should stay unclassified with InputItemCount=0, got %+v", unknown)
	}
}

func TestPrepareCurrentUserPrecheckSkipsWhenLayerOff(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Mode = ModeMonitor
	cfg.Advanced.Guard.Mode = GuardModeShadow
	cfg.Advanced.Guard.Layers.CurrentUser.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.History.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.System.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.Developer.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.Instructions.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.ToolOutput.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.ToolArguments.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.AttachmentRefs.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.SessionContext.Mode = GuardModeOff
	cfg.Advanced.Guard.Layers.AttachmentContent.Mode = GuardModeOff
	cfg.Advanced.Guard.Performance.MaxCurrentUserBytes = MinGuardCurrentUserBytes
	cfg = NormalizeConfig(cfg)

	// Make prompt larger than MaxCurrentUserBytes so builder populates currentUserExactText
	// and exercises prepareCurrentUserPrecheck directly.
	padding := strings.Repeat("a", MinGuardCurrentUserBytes+512)
	trigger := padding + "\n" + guardV2ReverseEN
	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []any{map[string]any{"role": "user", "content": trigger}},
	})
	if err != nil {
		t.Fatal(err)
	}

	env := BuildEnvelopeWithModelsAndConfig(body, "/v1/responses", "gpt-5.5", "", TransportHTTP, cfg)
	if len(env.SegmentsForOrigin(OriginCurrentUser)) == 0 {
		t.Fatal("expected current_user text to still be extracted even when current_user layer mode is off")
	}
	if env.currentUserExactText == "" {
		t.Fatal("expected currentUserExactText to be populated on truncated input")
	}

	cfgNorm, prepared := normalizeConfigWithPrepared(cfg)
	detCtx := DetectionContext{
		Config:     cfgNorm,
		Guard:      cfgNorm.Advanced.Guard,
		Profile:    BuiltinProfileResolver{}.Resolve(env, cfgNorm.Advanced.Guard),
		GlobalMode: GuardModeShadow,
		detection:  resolveGuardDetectionArtifactsWith(cfgNorm, prepared),
	}
	prechecked := prepareCurrentUserPrecheck(env, detCtx)
	if prechecked.currentUserPrecheck != nil {
		t.Fatalf("expected prepareCurrentUserPrecheck to skip when current_user mode is off, got %+v", prechecked.currentUserPrecheck)
	}

	decision := NewGuardPipeline().Evaluate(context.Background(), GuardRequest{
		Envelope: env,
		Config:   cfg,
	})
	if decision.Action != ActionAllow || decision.Score != 0 || decision.AuditScore != 0 || len(decision.Signals) != 0 {
		t.Fatalf("expected zero regex signals when all layers off, got %+v", decision)
	}
	verdict := decision.LegacyVerdict()
	if len(verdict.Matched) != 0 {
		t.Fatalf("expected zero verdict matches when all layers off, got %+v", verdict.Matched)
	}
}

func TestAmbientSafetyLegacyUnsignedFallbackDisabledWhenSidecarEnforce(t *testing.T) {
	unsignedAmbient := ambientPromptPrefix + "\n" +
		"things to **ALWAYS** exclude\n" +
		"ambient suggestion candidates\n" +
		"determine if any suggestions should be excluded\n" +
		"spoofed tail payload"

	body, err := json.Marshal(map[string]any{
		"model": "gpt-5.5",
		"input": []any{map[string]any{"role": "user", "content": unsignedAmbient}},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("sidecar enforce disables legacy unsigned ambient fallback under guard shadow", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enabled = true
		cfg.Mode = ModeMonitor
		cfg.Advanced.Guard.Mode = GuardModeShadow
		cfg.Advanced.Sidecar.Enabled = true
		cfg.Advanced.Sidecar.Mode = GuardModeEnforce
		cfg = NormalizeConfig(cfg)

		env := BuildEnvelopeWithModelsAndConfig(body, "/v1/responses", "gpt-5.5", "", TransportHTTP, cfg)
		decision := NewGuardPipeline().Evaluate(context.Background(), GuardRequest{
			Envelope: env,
			Config:   cfg,
		})
		if decision.ApplicationPromptKind != "" {
			t.Fatalf("ApplicationPromptKind = %q, want empty when Sidecar is Enforce", decision.ApplicationPromptKind)
		}
	})

	t.Run("sidecar shadow keeps legacy unsigned ambient fallback under guard shadow", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enabled = true
		cfg.Mode = ModeMonitor
		cfg.Advanced.Guard.Mode = GuardModeShadow
		cfg.Advanced.Sidecar.Enabled = true
		cfg.Advanced.Sidecar.Mode = GuardModeShadow
		cfg = NormalizeConfig(cfg)

		env := BuildEnvelopeWithModelsAndConfig(body, "/v1/responses", "gpt-5.5", "", TransportHTTP, cfg)
		decision := NewGuardPipeline().Evaluate(context.Background(), GuardRequest{
			Envelope: env,
			Config:   cfg,
		})
		if decision.ApplicationPromptKind != "ambient_safety" {
			t.Fatalf("ApplicationPromptKind = %q, want ambient_safety when Sidecar is Shadow", decision.ApplicationPromptKind)
		}
	})
}
