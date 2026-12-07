package wsrelay

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/tidwall/gjson"
)

// developer_prompt 分组在完整 handler 链路（gin handler -> proxy.ExecuteRequest -> 真实
// WebSocket 执行器 / HTTP 上游）上的出站字节变体。同一套用例、同一个 harness，只换
// "rules" 变体的规则 JSON；outbound_handler_chain_baseline_test.go 的摘要表一个都不改。
//
//   - 变体一：现有规则 + 一条模型不匹配的 developer_prompt，摘要必须等于现有表。
//   - 变体一 b：命中的 developer_prompt、codex_user_agent_is_codex 缺省 true；下游头是
//     codex_cli_rs UA，请求算 Codex 请求，摘要也必须等于现有表。
//   - 变体二：命中的 developer_prompt、codex_user_agent_is_codex=false，记在独立的表里。
//
// 重新生成变体二的表（只在有意改变出站时）：
// DEVELOPER_PROMPT_BASELINE_PRINT=1 go test ./proxy/wsrelay -run TestHandlerOutboundChainDeveloperPromptHit -v

const chainDeveloperPromptText = "You are Codex, a placeholder prompt for the handler chain baseline.\nUse <tools> & keep \"quotes\"."

func chainRulesWithDeveloperPrompt(t *testing.T, models []string, extraParams map[string]any) string {
	t.Helper()
	var groups map[string]json.RawMessage
	if err := json.Unmarshal([]byte(chainPayloadRules), &groups); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"text": chainDeveloperPromptText}
	for key, value := range extraParams {
		params[key] = value
	}
	rule, err := json.Marshal([]map[string]any{{"models": models, "params": params}})
	if err != nil {
		t.Fatal(err)
	}
	groups["developer_prompt"] = rule
	merged, err := json.Marshal(groups)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.ParsePayloadRulesJSON(string(merged)); err != nil {
		t.Fatal(err)
	}
	return string(merged)
}

func TestHandlerOutboundChainDeveloperPromptUnmatchedEqualsBaseline(t *testing.T) {
	rules := chainRulesWithDeveloperPrompt(t, []string{"gpt-6.2-sol", "gpt-6.2-astra"}, nil)
	got, order := runHandlerOutboundChain(t, handlerOutboundChainRun{payloadRules: rules})
	checkHandlerOutboundChainDigests(t, got, order)
}

func TestHandlerOutboundChainDeveloperPromptCodexUAEqualsBaseline(t *testing.T) {
	rules := chainRulesWithDeveloperPrompt(t, []string{"gpt-5.5*"}, nil)
	got, order := runHandlerOutboundChain(t, handlerOutboundChainRun{payloadRules: rules})
	checkHandlerOutboundChainDigests(t, got, order)
}

// chainDeveloperPromptCodexSignalCases 是带其它 Codex 信号、任何变体都不该加的用例：
// metadata（client_metadata 带 Codex 键，还自带 instructions）和 input 里有
// additional_tools 的两个。其余用例在每个 "rules" 变体里都该加。
var chainDeveloperPromptCodexSignalCases = map[string]bool{
	"responses-metadata":               true,
	"responses-input-image-tools":      true,
	"responses-input-image-tools-only": true,
}

// chainDeveloperPromptItem 是 chainDeveloperPromptText 预编码后的注入项字节。
func chainDeveloperPromptItem(t *testing.T) string {
	t.Helper()
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(chainDeveloperPromptText); err != nil {
		t.Fatal(err)
	}
	return `{"type":"message","role":"developer","content":[{"type":"input_text","text":` + strings.TrimSuffix(buf.String(), "\n") + `}]}`
}

// chainCapturePayload 返回上游请求体（HTTP 的 zstd 先解压；WS 是帧本身）。
func chainCapturePayload(t *testing.T, capture chainCapture) []byte {
	t.Helper()
	if capture.headers.Get("Content-Encoding") != "zstd" {
		return capture.payload
	}
	decoder, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	decoded, err := decoder.DecodeAll(capture.payload, nil)
	if err != nil {
		t.Fatalf("decode %s payload: %v", capture.transport, err)
	}
	return decoded
}

func TestHandlerOutboundChainDeveloperPromptHit(t *testing.T) {
	rules := chainRulesWithDeveloperPrompt(t, []string{"gpt-5.5*"}, map[string]any{"codex_user_agent_is_codex": false})
	item := chainDeveloperPromptItem(t)
	marker := chainDeveloperPromptText[:strings.Index(chainDeveloperPromptText, "\n")]
	inspected := map[string]bool{}
	// 逐个变体、逐个用例看出站请求本身：该加的每一步都在 input[0] 有且只有一条
	// （带 previous_response_id 的续接步除外，它不加）；不该加的每一步都没有。
	onCase := func(t *testing.T, key string, captures []chainCapture) {
		if !strings.Contains(key, "/rules/") {
			return
		}
		inspected[key] = true
		name := key[strings.LastIndex(key, "/")+1:]
		injectedSteps := 0
		for i, capture := range captures {
			payload := chainCapturePayload(t, capture)
			count := strings.Count(string(payload), marker)
			if chainDeveloperPromptCodexSignalCases[name] {
				if count != 0 {
					t.Errorf("%s step %d: Codex-signal case must not carry the prompt", key, i)
				}
				continue
			}
			if strings.TrimSpace(gjson.GetBytes(payload, "previous_response_id").String()) != "" {
				if count != 0 {
					t.Errorf("%s step %d: continuation step with previous_response_id must not carry the prompt", key, i)
				}
				continue
			}
			if count != 1 || gjson.GetBytes(payload, "input.0").Raw != item {
				t.Errorf("%s step %d: want exactly one injected item at input[0], got count=%d input[0]=%.200s", key, i, count, gjson.GetBytes(payload, "input.0").Raw)
				continue
			}
			injectedSteps++
		}
		if !chainDeveloperPromptCodexSignalCases[name] && injectedSteps == 0 {
			t.Errorf("%s: no step carried the developer prompt", key)
		}
	}
	got, order := runHandlerOutboundChain(t, handlerOutboundChainRun{payloadRules: rules, onCase: onCase})
	if os.Getenv("DEVELOPER_PROMPT_BASELINE_PRINT") != "" {
		var b strings.Builder
		for _, key := range order {
			if strings.Contains(key, "/rules/") {
				fmt.Fprintf(&b, "\t%q: %q,\n", key, got[key])
			}
		}
		t.Logf("digests:\n%s", b.String())
		return
	}
	rulesKeys := 0
	for _, key := range order {
		if !strings.Contains(key, "/rules/") {
			if got[key] != outboundChainBaselineDigests[key] {
				t.Errorf("%s: digest %s, baseline %s", key, got[key], outboundChainBaselineDigests[key])
			}
			continue
		}
		rulesKeys++
		if !inspected[key] {
			t.Errorf("%s: outbound requests were not inspected", key)
		}
		want, ok := chainDeveloperPromptHitDigests[key]
		if !ok {
			t.Errorf("%s: no developer_prompt digest recorded", key)
			continue
		}
		if got[key] != want {
			t.Errorf("%s: outbound request changed: digest %s, recorded %s", key, got[key], want)
		}
		// 逐个变体对照现有摘要：该加的用例摘要都变了，不该加的都没变。
		name := key[strings.LastIndex(key, "/")+1:]
		changed := got[key] != outboundChainBaselineDigests[key]
		if chainDeveloperPromptCodexSignalCases[name] && changed {
			t.Errorf("%s: Codex-signal case must equal the baseline digest", key)
		}
		if !chainDeveloperPromptCodexSignalCases[name] && !changed {
			t.Errorf("%s: expected the developer prompt to change the outbound request", key)
		}
	}
	if rulesKeys != len(chainDeveloperPromptHitDigests) {
		t.Errorf("rules variant cases = %d, recorded %d", rulesKeys, len(chainDeveloperPromptHitDigests))
	}
}

// TestDeveloperPromptRealWebsocketFrame 走真实 WebSocket 执行器：response.create 帧的
// input[0] 就是预编码的注入项（逐字节），帧准备阶段不动它；续接轮不加。
func TestDeveloperPromptRealWebsocketFrame(t *testing.T) {
	t.Setenv("CODEX_DISABLE_GENERATED_ATTESTATION", "true")
	t.Setenv("CODEX_SESSION_HEADER_MODE", "native")
	previousResin := proxy.GetResinConfig()
	previousWS := proxy.WebsocketExecuteFunc
	t.Cleanup(func() {
		proxy.SetResinConfig(previousResin)
		proxy.WebsocketExecuteFunc = previousWS
		_ = proxy.SetPayloadRulesJSON("")
	})
	frames := make(chan []byte, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			frames <- frame
			if conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_dp_frame","status":"completed","output":[]}}`)) != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	proxy.SetResinConfig(&proxy.ResinConfig{BaseURL: server.URL, PlatformName: "developer-prompt-frame"})
	manager := NewManager()
	t.Cleanup(manager.Stop)
	manager.probeFunc = func(*WsConnection) bool { return true }
	executor := NewExecutorWithManager(manager)
	proxy.WebsocketExecuteFunc = func(ctx context.Context, account *auth.Account, requestBody []byte, sessionID, proxyOverride, apiKey string, deviceCfg *proxy.DeviceProfileConfig, headers http.Header, poolRouteKey string) (*http.Response, error) {
		response, err := executor.ExecuteRequestViaWebsocket(ctx, account, requestBody, sessionID, proxyOverride, apiKey, deviceCfg, headers, poolRouteKey)
		if err != nil {
			return nil, err
		}
		return websocketResponseToHTTP(ctx, response, http.StatusOK, nil), nil
	}
	if err := proxy.SetPayloadRulesJSON(chainRulesWithDeveloperPrompt(t, []string{"gpt-5.5"}, nil)); err != nil {
		t.Fatal(err)
	}
	textJSON, _ := json.Marshal(chainDeveloperPromptText)
	wantItem := `{"type":"message","role":"developer","content":[{"type":"input_text","text":` + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(string(textJSON), `\u003c`, "<"), `\u003e`, ">"), `\u0026`, "&") + `}]}`
	account := &auth.Account{DBID: 9401, AccountID: "acct-dp-frame", AccessToken: "fixture-token", PlanType: "pro"}
	headers := http.Header{"User-Agent": {"third-party-chat/2.1"}}
	send := func(body string, session string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := proxy.ExecuteRequest(ctx, account, []byte(body), session, "", "fixture-key", nil, headers.Clone(), true)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		select {
		case frame := <-frames:
			return frame
		case <-ctx.Done():
			t.Fatal("no upstream frame")
			return nil
		}
	}
	frame := send(`{"model":"gpt-5.5","stream":true,"input":[{"role":"user","content":"hello"}]}`, "0192f0a0-0000-7000-8000-00000000f001")
	if gjson.GetBytes(frame, "type").String() != "response.create" {
		t.Fatalf("not a response.create frame: %.300s", frame)
	}
	if got := gjson.GetBytes(frame, "input.0").Raw; got != wantItem {
		t.Fatalf("frame input[0] = %s\nwant %s", got, wantItem)
	}
	if n := strings.Count(string(frame), "You are Codex, a placeholder prompt"); n != 1 {
		t.Fatalf("prompt appears %d times in the frame", n)
	}
	frame = send(`{"model":"gpt-5.5","stream":true,"previous_response_id":"resp_dp_frame","input":[{"role":"user","content":"again"}]}`, "0192f0a0-0000-7000-8000-00000000f001")
	if strings.Contains(string(frame), "You are Codex, a placeholder prompt") {
		t.Fatalf("continuation frame must not carry the prompt: %.300s", frame)
	}
}

// 变体二的摘要：codex_user_agent_is_codex=false 时命中的 developer_prompt。
var chainDeveloperPromptHitDigests = map[string]string{
	"ws/plain/rules/off/responses-plain":                                   "211dcae14b28a2fa43aabafe",
	"ws/plain/rules/off/responses-large-nonstream":                         "b61a1d19085cfe7d9939ec6e",
	"ws/plain/rules/off/responses-image-tools":                             "dfed70c145b16b3de787f8dd",
	"ws/plain/rules/off/responses-input-image-tools":                       "0c0edcb07e9979ac57a47ef8",
	"ws/plain/rules/off/responses-input-image-tools-only":                  "40955845afa427e9da1d4d57",
	"ws/plain/rules/off/responses-snake-tier-after-input":                  "cb57008e7ed0ddef2029fb2f",
	"ws/plain/rules/off/responses-camel-tier-before-input":                 "cb57008e7ed0ddef2029fb2f",
	"ws/plain/rules/off/responses-both-tiers":                              "c4797026b016b6ae407cff59",
	"ws/plain/rules/off/responses-priority-tier":                           "034801e55e091a5334a54122",
	"ws/plain/rules/off/responses-metadata":                                "57f3006b6817f9abdd92955b",
	"ws/plain/rules/off/responses-metadata-session-b":                      "112e838c94fe97dcb81c49f8",
	"ws/plain/rules/off/responses-continuation":                            "2c8771a28348e2ce2536fea5",
	"ws/plain/rules/off/chat-plain":                                        "43197a48ee9f3020e1e52ca1",
	"ws/plain/rules/off/chat-nonstream-tools-tier":                         "e4e1b1e6006f3897b3d2aea6",
	"ws/plain/rules/off/chat-response-format":                              "9a26b61d957d737290d23940",
	"ws/single-machine/rules/off/responses-plain":                          "8757020e9dcb5e3b1de026a4",
	"ws/single-machine/rules/off/responses-large-nonstream":                "0749726b8cc6b8d7352f17d9",
	"ws/single-machine/rules/off/responses-image-tools":                    "ee07c108e255509e1cb30e35",
	"ws/single-machine/rules/off/responses-input-image-tools":              "56af9d8516271f9fd448e2b0",
	"ws/single-machine/rules/off/responses-input-image-tools-only":         "dac49c1d805173297b312822",
	"ws/single-machine/rules/off/responses-snake-tier-after-input":         "937ef0372a58e431a202fe9e",
	"ws/single-machine/rules/off/responses-camel-tier-before-input":        "937ef0372a58e431a202fe9e",
	"ws/single-machine/rules/off/responses-both-tiers":                     "cd43d84e50b966bdee289234",
	"ws/single-machine/rules/off/responses-priority-tier":                  "844773999b0d12d3d2ca77bc",
	"ws/single-machine/rules/off/responses-metadata":                       "ad1bcb78a77f42ef2a8bc4e9",
	"ws/single-machine/rules/off/responses-metadata-session-b":             "e0b9456f3a2113588798ec4a",
	"ws/single-machine/rules/off/responses-continuation":                   "13e3c8610f97651ff8a6146d",
	"ws/single-machine/rules/off/chat-plain":                               "a0f25820c29f9f6a51afe1c3",
	"ws/single-machine/rules/off/chat-nonstream-tools-tier":                "6332a050f83211cac6e315f2",
	"ws/single-machine/rules/off/chat-response-format":                     "b8c71e655ac89bc33914c4b8",
	"ws/promax/rules/off/responses-plain":                                  "e5d6cd71ab3d07927520f652",
	"ws/promax/rules/off/responses-large-nonstream":                        "f40b73c792391b34cd6b7e7f",
	"ws/promax/rules/off/responses-image-tools":                            "7788db09a03a31ddc6e3c134",
	"ws/promax/rules/off/responses-input-image-tools":                      "9d936becd3632bd264e0b6d3",
	"ws/promax/rules/off/responses-input-image-tools-only":                 "d4c9d85971168d7e3f43c951",
	"ws/promax/rules/off/responses-snake-tier-after-input":                 "40de6f8b461065a85f26f418",
	"ws/promax/rules/off/responses-camel-tier-before-input":                "40de6f8b461065a85f26f418",
	"ws/promax/rules/off/responses-both-tiers":                             "642a0ec173f94898f2f366f7",
	"ws/promax/rules/off/responses-priority-tier":                          "48d7434a11588562c848827b",
	"ws/promax/rules/off/responses-metadata":                               "2a43e21139c262cc6c8ddb9f",
	"ws/promax/rules/off/responses-metadata-session-b":                     "37b92a053b8d3a3952e681d3",
	"ws/promax/rules/off/responses-continuation":                           "8c984c6bec7688c9bd226590",
	"ws/promax/rules/off/chat-plain":                                       "d8d472e41ce084c1223e684e",
	"ws/promax/rules/off/chat-nonstream-tools-tier":                        "ed71562ef99cbe4ab2870982",
	"ws/promax/rules/off/chat-response-format":                             "76e76977f4c52973bcd9a1bd",
	"ws/promax/rules/off/responses-ultrafast-snake":                        "803250cc4cc01a23dbf74b52",
	"ws/promax/rules/off/responses-ultrafast-camel":                        "3674a3ee2ee98bf3496823fb",
	"ws/promax/rules/off/responses-daybreak-alias":                         "c47c97ed5f199897af328497",
	"ws/promax/rules/off/responses-daybreak-explicit":                      "76f7e5c4d65ab89a78a769eb",
	"http/plain/rules/off/responses-plain":                                 "a8a2028b868030636366f687",
	"http/plain/rules/off/responses-large-nonstream":                       "f3dce1296637b5632d942777",
	"http/plain/rules/off/responses-image-tools":                           "32dde690b20b2aca5ac4b5d7",
	"http/plain/rules/off/responses-input-image-tools":                     "0c0edcb07e9979ac57a47ef8",
	"http/plain/rules/off/responses-input-image-tools-only":                "7eb76eecda496cb836109502",
	"http/plain/rules/off/responses-snake-tier-after-input":                "e0524862a2d0c0ec0d17a723",
	"http/plain/rules/off/responses-camel-tier-before-input":               "e0524862a2d0c0ec0d17a723",
	"http/plain/rules/off/responses-both-tiers":                            "c8b2ac6f0f415f4b827da8b3",
	"http/plain/rules/off/responses-priority-tier":                         "034801e55e091a5334a54122",
	"http/plain/rules/off/responses-metadata":                              "440f53290fc547b611d30de0",
	"http/plain/rules/off/responses-metadata-session-b":                    "6d5491bbe3093750db58127d",
	"http/plain/rules/off/responses-continuation":                          "080dfb2da4f159d5c882c109",
	"http/plain/rules/off/chat-plain":                                      "5ea4aa9c916ea155db85dc9a",
	"http/plain/rules/off/chat-nonstream-tools-tier":                       "27352c3f883e0cf56a308274",
	"http/plain/rules/off/chat-response-format":                            "c609922502e29ccb6669325e",
	"http/single-machine/rules/off/responses-plain":                        "d1f1f3720d3457a6cc4191fc",
	"http/single-machine/rules/off/responses-large-nonstream":              "dc872f66c0bf6c75dc44db92",
	"http/single-machine/rules/off/responses-image-tools":                  "fcf0c6a1a8c7ce99d7406a90",
	"http/single-machine/rules/off/responses-input-image-tools":            "56af9d8516271f9fd448e2b0",
	"http/single-machine/rules/off/responses-input-image-tools-only":       "8958d7403d2b38f83ed1e252",
	"http/single-machine/rules/off/responses-snake-tier-after-input":       "759542639eff59cde7e9b9cc",
	"http/single-machine/rules/off/responses-camel-tier-before-input":      "759542639eff59cde7e9b9cc",
	"http/single-machine/rules/off/responses-both-tiers":                   "cb9aacdb7259fb957108b469",
	"http/single-machine/rules/off/responses-priority-tier":                "844773999b0d12d3d2ca77bc",
	"http/single-machine/rules/off/responses-metadata":                     "319c0ca310fef222c83bd775",
	"http/single-machine/rules/off/responses-metadata-session-b":           "cb863de2b2e7ee9f15b292cf",
	"http/single-machine/rules/off/responses-continuation":                 "1fe0781cacf632cd3e8edcf2",
	"http/single-machine/rules/off/chat-plain":                             "1c890ca7a94785b28879feae",
	"http/single-machine/rules/off/chat-nonstream-tools-tier":              "686fb7c1fe616b7e7330d717",
	"http/single-machine/rules/off/chat-response-format":                   "3efcffac2163a63b228b4e17",
	"http/promax/rules/off/responses-plain":                                "1c700289470585fdf5868874",
	"http/promax/rules/off/responses-large-nonstream":                      "008d12798fa9bc8ff75d09b5",
	"http/promax/rules/off/responses-image-tools":                          "d4aa29d8ede4c30bc9713582",
	"http/promax/rules/off/responses-input-image-tools":                    "9d936becd3632bd264e0b6d3",
	"http/promax/rules/off/responses-input-image-tools-only":               "46e3c51cd1aa5210301b61c8",
	"http/promax/rules/off/responses-snake-tier-after-input":               "0ed5bf4af82faafedda8ccf0",
	"http/promax/rules/off/responses-camel-tier-before-input":              "0ed5bf4af82faafedda8ccf0",
	"http/promax/rules/off/responses-both-tiers":                           "aab7e5f1429d9d818d2c026a",
	"http/promax/rules/off/responses-priority-tier":                        "48d7434a11588562c848827b",
	"http/promax/rules/off/responses-metadata":                             "d8ebe7b81cad2654ba3828b6",
	"http/promax/rules/off/responses-metadata-session-b":                   "585aff718b8e320e5579ca6a",
	"http/promax/rules/off/responses-continuation":                         "4e0063b9abb6cc01abbee553",
	"http/promax/rules/off/chat-plain":                                     "0eb360cae45a6463fdf15d7c",
	"http/promax/rules/off/chat-nonstream-tools-tier":                      "584b0d603e1bbad444bf960a",
	"http/promax/rules/off/chat-response-format":                           "26a69853d880614256ae4c3a",
	"http/promax/rules/off/responses-ultrafast-snake":                      "803250cc4cc01a23dbf74b52",
	"http/promax/rules/off/responses-ultrafast-camel":                      "3674a3ee2ee98bf3496823fb",
	"http/promax/rules/off/responses-daybreak-alias":                       "c565427bf7edf5bed7c59fa4",
	"http/promax/rules/off/responses-daybreak-explicit":                    "13a635bcecf7701488570786",
	"ws/single-machine/rules/consistent/responses-plain":                   "8757020e9dcb5e3b1de026a4",
	"ws/single-machine/rules/consistent/responses-large-nonstream":         "0749726b8cc6b8d7352f17d9",
	"ws/single-machine/rules/consistent/responses-image-tools":             "ee07c108e255509e1cb30e35",
	"ws/single-machine/rules/consistent/responses-input-image-tools":       "56af9d8516271f9fd448e2b0",
	"ws/single-machine/rules/consistent/responses-input-image-tools-only":  "dac49c1d805173297b312822",
	"ws/single-machine/rules/consistent/responses-snake-tier-after-input":  "937ef0372a58e431a202fe9e",
	"ws/single-machine/rules/consistent/responses-camel-tier-before-input": "937ef0372a58e431a202fe9e",
	"ws/single-machine/rules/consistent/responses-both-tiers":              "cd43d84e50b966bdee289234",
	"ws/single-machine/rules/consistent/responses-priority-tier":           "844773999b0d12d3d2ca77bc",
	"ws/single-machine/rules/consistent/responses-metadata":                "a04db9282c175d35b033d59d",
	"ws/single-machine/rules/consistent/responses-metadata-session-b":      "e0b9456f3a2113588798ec4a",
	"ws/single-machine/rules/consistent/responses-continuation":            "13e3c8610f97651ff8a6146d",
	"ws/single-machine/rules/consistent/chat-plain":                        "a0f25820c29f9f6a51afe1c3",
	"ws/single-machine/rules/consistent/chat-nonstream-tools-tier":         "6332a050f83211cac6e315f2",
	"ws/single-machine/rules/consistent/chat-response-format":              "b8c71e655ac89bc33914c4b8",
}
