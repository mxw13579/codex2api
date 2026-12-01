package proxy

import (
	"encoding/json"
	"testing"
)

func TestPrepareResponsesBodyStripsStreamOptions(t *testing.T) {
	raw := []byte(`{"model":"gpt-5","input":[],"stream_options":{"reasoning_summary_delivery":"sequential_cutoff","include_usage":true}}`)
	result, _ := prepareResponsesBodyWithOptions(raw, responsesBodyPrepareOptions{skipExpandedInput: true})
	var got map[string]any
	if err := json.Unmarshal([]byte(result), &got); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if _, exists := got["stream_options"]; exists {
		t.Fatalf("stream_options must be stripped to align with sub2api: %s", result)
	}

	rawNoDelivery := []byte(`{"model":"gpt-5","input":[],"stream_options":{"include_usage":true}}`)
	result, _ = prepareResponsesBodyWithOptions(rawNoDelivery, responsesBodyPrepareOptions{skipExpandedInput: true})
	got = nil
	if err := json.Unmarshal([]byte(result), &got); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if _, exists := got["stream_options"]; exists {
		t.Fatalf("stream_options should be dropped: %s", result)
	}
}

func TestValidateCodexRelayResponsesCompatibilityRejectsStreamOptions(t *testing.T) {
	raw := []byte(`{"model":"gpt-5","stream_options":{"reasoning_summary_delivery":"sequential_cutoff"}}`)
	if err := validateCodexRelayResponsesCompatibility(raw); err == nil {
		t.Fatalf("stream_options should be flagged in strict mode when stripped")
	}
	raw = []byte(`{"model":"gpt-5","stream_options":{"reasoning_summary_delivery":"sequential_cutoff","include_usage":true}}`)
	if err := validateCodexRelayResponsesCompatibility(raw); err == nil {
		t.Fatalf("unsupported stream_options subfields must still fail strict validation")
	}
}
