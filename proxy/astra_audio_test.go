package proxy

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/api"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/tidwall/gjson"
)

func TestChatAudioConversionAndNativePreservation(t *testing.T) {
	raw := []byte(`{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[
		{"type":"text","text":"listen"},
		{"type":"input_audio","input_audio":{"format":"wav","data":"AQID"}},
		{"type":"input_audio","input_audio":{"format":" MP3 ","data":"Zg=="}}
	]}]}`)
	for _, translate := range []func([]byte) ([]byte, error){TranslateRequest, TranslateChatToResponsesForGrok} {
		got, err := translate(raw)
		if err != nil {
			t.Fatal(err)
		}
		parts := gjson.GetBytes(got, "input.0.content").Array()
		if len(parts) != 3 || parts[0].Get("text").String() != "listen" {
			t.Fatal("lost or reordered mixed content")
		}
		for i, want := range []string{"data:audio/wav;base64,AQID", "data:audio/mpeg;base64,Zg=="} {
			part := parts[i+1]
			if part.Get("type").String() != "input_audio" || part.Get("audio_url").String() != want || part.Get("input_audio").Exists() {
				t.Fatalf("incorrect audio conversion at part %d", i+1)
			}
		}
	}

	body := []byte(`{"model":"gpt-6.3-astra","input":[{"role":"user","content":[{"type":"input_audio","file_id":"file-local"},{"type":"input_audio","audio_url":"data:audio/wav;base64,AQID"}]}]}`)
	codex, _ := PrepareResponsesBody(body)
	for _, got := range [][]byte{codex, PrepareOpenAIResponsesBody(body)} {
		if gjson.GetBytes(got, "input.0.content.0.file_id").String() != "file-local" || gjson.GetBytes(got, "input.0.content.1.audio_url").String() != "data:audio/wav;base64,AQID" {
			t.Fatal("lost native Responses audio")
		}
	}
}

func TestChatAudioHandler(t *testing.T) {
	chain := newDevPromptChain(t, `{}`, 847302, 0, false)
	const path = "/v1/chat/completions"
	const body = `{"model":"gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"text","text":"Describe both."},{"type":"image_url","image_url":{"url":"data:image/png;base64,YQ=="}},{"type":"input_audio","input_audio":{"format":"wav","data":"AQID"}}]}]}`
	if code, resp := chain.post(t, path, body, nil); code != 200 {
		t.Fatalf("%d %s", code, resp)
	}
	parts := gjson.GetBytes(chain.takeHTTP(t, 1)[0], "input.0.content")
	if parts.Get("1.image_url").String() != "data:image/png;base64,YQ==" || parts.Get("2.audio_url").String() != "data:audio/wav;base64,AQID" {
		t.Fatal("lost media in outbound Chat request")
	}
	if code, _ := chain.post(t, path, strings.Replace(body, "AQID", "!!??", 1), nil); code != 400 {
		t.Fatalf("invalid inline audio: got %d, want 400", code)
	}
	chain.takeHTTP(t, 0)
}

func TestChatAudioRejectsInvalidInputAudio(t *testing.T) {
	const valid = `{"type":"input_audio","input_audio":{"format":"wav","data":"AQID"}}`
	for _, tc := range []struct{ name, role, content string }{
		{"missing", "user", `[{"type":"input_audio"}]`},
		{"empty", "user", `[{"type":"input_audio","input_audio":{"format":"wav","data":""}}]`},
		{"base64", "user", `[{"type":"text","text":"listen"},{"type":"input_audio","input_audio":{"format":"wav","data":"bad!data"}}]`},
		{"format", "user", `[{"type":"input_audio","input_audio":{"format":"aac","data":"AQID"}}]`},
		{"wrong type", "user", `[{"type":"input_audio","input_audio":{"format":"mp3","data":42}}]`},
		{"not an array", "user", valid},
		{"assistant", "assistant", `[` + valid + `]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(fmt.Sprintf(`{"model":"gpt-6.3-astra","messages":[{"role":%q,"content":%s}]}`, tc.role, tc.content))
			for _, translate := range []func([]byte) ([]byte, error){TranslateRequest, TranslateChatToResponsesForGrok} {
				got, err := translate(raw)
				if got != nil || err == nil || !strings.Contains(err.Error(), "input_audio") || strings.Contains(err.Error(), "bad!data") {
					t.Fatal("expected an audio conversion error without a partial request or audio data")
				}
			}
		})
	}
}

func TestChatAudioRejectsInputAudioInToolHistory(t *testing.T) {
	const audio = `[{"type":"input_audio","input_audio":{"format":"wav","data":"AQID"}}]`
	for _, content := range [][2]string{{audio, `"ok"`}, {`null`, audio}} {
		raw := []byte(fmt.Sprintf(`{"model":"gpt-6.3-astra","messages":[
			{"role":"assistant","content":%s,"tool_calls":[{"id":"call1","type":"function","function":{"name":"demo","arguments":"{}"}}]},
			{"role":"tool","tool_call_id":"call1","content":%s}
		]}`, content[0], content[1]))
		if got, err := TranslateRequest(raw); got != nil || err == nil || !strings.Contains(err.Error(), "input_audio") {
			t.Fatal("tool history must not flatten audio into text")
		}
	}
}

func TestAstraManifestAudioScope(t *testing.T) {
	const model = "gpt-6.3-astra"
	ctx := context.Background()
	db := newTestModelRegistryDB(t)
	store := auth.NewStore(nil, nil, nil)
	t.Cleanup(store.Stop)
	store.AddAccount(&auth.Account{DBID: 1, AccessToken: "fixture", PlanType: "plus"})
	relay := &auth.Account{DBID: 2, UpstreamType: auth.UpstreamOpenAIResponses, APIKey: "fixture", BaseURL: "https://relay.example", Models: []string{model}}
	relay.SetAllowedAPIKeyIDs([]int64{2})
	store.AddAccount(relay)
	h := NewHandler(store, db, nil, nil)
	scoped, err := buildScopedCodexManifest([]api.Model{{ID: model, OwnedBy: "openai"}})
	if err != nil {
		t.Fatal(err)
	}
	live := []byte(`{"models":[{"slug":"gpt-6.3-astra","input_modalities":["text","image","audio"]}]}`)
	for _, id := range []int64{1, 2} {
		key := &database.APIKeyRow{ID: id}
		upstream := h.applyUpstreamModelCapabilities(ctx, key, live)
		for _, manifest := range [][]byte{upstream, h.applyStoredModelCapabilities(ctx, key, scoped)} {
			have := gjson.GetBytes(manifest, `models.0.input_modalities.#(=="audio")`).Exists()
			if have != (id == 1) {
				t.Fatalf("unexpected audio eligibility for key %d", id)
			}
		}
		if !gjson.GetBytes(upstream, `models.0.input_modalities.#(=="image")`).Exists() {
			t.Fatal("audio eligibility narrowed unrelated live modalities")
		}
	}
	narrow := []byte(`{"models":[{"slug":"gpt-6.3-astra","input_modalities":["text"]}]}`)
	got := h.applyUpstreamModelCapabilities(ctx, &database.APIKeyRow{ID: 1}, narrow)
	if gjson.GetBytes(got, "models.0.input_modalities").Raw != `["text"]` {
		t.Fatal("audio default widened the upstream descriptor")
	}
}

func TestAstraManifestAudioDefaults(t *testing.T) {
	official := &auth.Account{UpstreamType: auth.UpstreamOpenAIResponses, APIKey: "fixture", BaseURL: "https://api.openai.com/v1"}
	if !astraDefaultAudio(official, "gpt-6.3-astra-2026-12-11") || astraDefaultAudio(official, "gpt-6-astra") || astraDefaultAudio(official, "gpt-6.3-astra-preview") {
		t.Fatal("unexpected Astra model match")
	}
	for _, base := range []string{"https://api.openai.com.example/v1", "http://api.openai.com/v1"} {
		relay := &auth.Account{UpstreamType: auth.UpstreamOpenAIResponses, APIKey: "fixture", BaseURL: base}
		if astraDefaultAudio(relay, "gpt-6.3-astra") {
			t.Fatal("unverified relay inherited an audio default")
		}
	}
}
