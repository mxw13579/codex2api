package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// ==================== developer_prompt 分组 ====================
//
// 非 Codex 客户端的请求在出站 input 开头插一条 developer 消息放提示词，形态与官方
// Codex 客户端发的提示词消息一致（官方客户端不发 instructions，提示词在 input 里的
// developer 消息中）。
//
//	"developer_prompt": [{
//	  "models": ["gpt-6.2-sol"],                 // 与其它分组相同的全部匹配门
//	  "params": {
//	    "text": "<提示词全文>",                  // 必填、非空、≤256 KiB
//	    "detect_prefixes": ["You are Codex, ..."], // 可选；缺省取 text 第一行非空内容；每项 ≥16 字符
//	    "skip_when_client_instructions": true,   // 可选，缺省 true：客户端自带 instructions 时不加
//	    "codex_user_agent_is_codex": true        // 可选，缺省 true：严格官方 UA/Originator 也算 Codex 请求
//	  }
//	}]
//
// 注入项在保存（解析）规则时一次编码好，请求时直接拼接这段字节，每次逐字节相同。
// 只有 ExecuteRequest 评估这个分组；规则命中（且请求不是 Codex 请求、不是号池内部
// 请求或管理端探测）时，default/default_raw 这一次不写 instructions，按规定不加时也
// 一样；只有判断不了（异常、扫描或定位失败）时按没配这个分组处理。
// 旧版本不认识这个分组（DisallowUnknownFields），回滚前必须先删掉它。

const (
	developerPromptMaxTextBytes       = 256 << 10
	developerPromptMinMarkerRunes     = 16
	developerPromptMaxLeadingMessages = 32
)

// developerPromptParamKeys 是 params 唯一认的四个键（按原样比较，大小写敏感）。
var developerPromptParamKeys = map[string]struct{}{
	"text":                          {},
	"detect_prefixes":               {},
	"skip_when_client_instructions": {},
	"codex_user_agent_is_codex":     {},
}

// developerPromptCodexMetadataKeys 出现在请求体 client_metadata 里任一个即算 Codex 请求。
var developerPromptCodexMetadataKeys = []string{
	"x-codex-installation-id",
	"x-codex-turn-metadata",
	"x-codex-window-id",
}

// developerPromptCodexHeaders 出现任一个请求头即算 Codex 请求。
var developerPromptCodexHeaders = []string{
	"X-Codex-Turn-Metadata",
	"X-Openai-Subagent",
}

// developerPromptRule 是一条 developer_prompt 规则编译后的结果。
type developerPromptRule struct {
	// item 是预先编码好的注入项：
	// {"type":"message","role":"developer","content":[{"type":"input_text","text":…}]}
	// 文本编码关掉 HTML 转义；请求时原样拼接，不再编码。只读。
	item []byte
	// text 是 params.text 原文，解析时用来确认注入项能被标记认出来。
	text string
	// markers 是本条规则的标记（已去掉首尾空白）。
	markers                    []string
	skipWhenClientInstructions bool
	codexUserAgentIsCodex      bool
}

// compileDeveloperPromptRule 校验 developer_prompt 规则的 params 并编译。
func compileDeveloperPromptRule(raw json.RawMessage) (*developerPromptRule, error) {
	var params map[string]json.RawMessage
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, fmt.Errorf("developer_prompt 的 params 须为对象: %w", err)
	}
	if params == nil {
		return nil, fmt.Errorf("developer_prompt 的 params 须为对象")
	}
	for key := range params {
		if _, ok := developerPromptParamKeys[key]; !ok {
			return nil, fmt.Errorf("developer_prompt 的 params 不支持键 %q（只认 text、detect_prefixes、skip_when_client_instructions、codex_user_agent_is_codex）", key)
		}
	}

	rawText, ok := params["text"]
	if !ok || isJSONNullRaw(rawText) {
		return nil, fmt.Errorf("developer_prompt 的 params.text 必填")
	}
	var text string
	if err := json.Unmarshal(rawText, &text); err != nil {
		return nil, fmt.Errorf("developer_prompt 的 params.text 须为字符串: %w", err)
	}
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("developer_prompt 的 params.text 不能为空")
	}
	if len(text) > developerPromptMaxTextBytes {
		return nil, fmt.Errorf("developer_prompt 的 params.text 超过 256 KiB 上限（当前 %d 字节）", len(text))
	}

	var markers []string
	if rawPrefixes, ok := params["detect_prefixes"]; ok && !isJSONNullRaw(rawPrefixes) {
		var prefixes []string
		if err := json.Unmarshal(rawPrefixes, &prefixes); err != nil {
			return nil, fmt.Errorf("developer_prompt 的 params.detect_prefixes 须为字符串数组: %w", err)
		}
		for i, prefix := range prefixes {
			prefix = strings.TrimSpace(prefix)
			if utf8.RuneCountInString(prefix) < developerPromptMinMarkerRunes {
				return nil, fmt.Errorf("developer_prompt 的 params.detect_prefixes[%d] %q 太短：每个标记至少 %d 个字符", i, prefix, developerPromptMinMarkerRunes)
			}
			markers = append(markers, prefix)
		}
	}
	if len(markers) == 0 {
		first := firstNonEmptyLine(text)
		if utf8.RuneCountInString(first) < developerPromptMinMarkerRunes {
			return nil, fmt.Errorf("developer_prompt 没配 detect_prefixes，text 第一行非空内容 %q 不足 %d 个字符，不能自动作为标记；请显式配置 detect_prefixes（每项至少 %d 个字符）", first, developerPromptMinMarkerRunes, developerPromptMinMarkerRunes)
		}
		markers = []string{first}
	}

	skipWhenClientInstructions, err := developerPromptBoolParam(params, "skip_when_client_instructions")
	if err != nil {
		return nil, err
	}
	codexUserAgentIsCodex, err := developerPromptBoolParam(params, "codex_user_agent_is_codex")
	if err != nil {
		return nil, err
	}

	if developerPromptTextRewrittenByTimezone(text) {
		return nil, fmt.Errorf("developer_prompt 的 params.text 含 <environment_context> 里的 <timezone> 标签，出站前会被账号绑定时区改写（每个账号字节不同），不允许保存；请去掉这段标签")
	}

	item, err := encodeDeveloperPromptItem(text)
	if err != nil {
		return nil, fmt.Errorf("developer_prompt 的 params.text 编码失败: %w", err)
	}
	return &developerPromptRule{
		item:                       item,
		text:                       text,
		markers:                    markers,
		skipWhenClientInstructions: skipWhenClientInstructions,
		codexUserAgentIsCodex:      codexUserAgentIsCodex,
	}, nil
}

// finalizeDeveloperPromptRules 汇总分组内全部标记，并确认每条规则自己的注入项都能被
// 标记认出来（否则对已注入的请求体再跑一次会加第二条）。
func finalizeDeveloperPromptRules(rs *PayloadRuleSet) error {
	if rs == nil || len(rs.DeveloperPrompt) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var markers []string
	for i := range rs.DeveloperPrompt {
		compiled := rs.DeveloperPrompt[i].developerPrompt
		if compiled == nil {
			return fmt.Errorf("developer_prompt[%d]: 规则未编译", i)
		}
		for _, marker := range compiled.markers {
			if _, ok := seen[marker]; ok {
				continue
			}
			seen[marker] = struct{}{}
			markers = append(markers, marker)
		}
	}
	for i := range rs.DeveloperPrompt {
		if !developerPromptTextHasMarker(rs.DeveloperPrompt[i].developerPrompt.text, markers) {
			return fmt.Errorf("developer_prompt[%d]: params.text 去掉开头空白后不以任何标记开头，注入后认不出自己，重入时会加第二条；请让 detect_prefixes 包含 text 的开头", i)
		}
	}
	rs.developerPromptMarkers = markers
	return nil
}

func isJSONNullRaw(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// developerPromptBoolParam 读布尔开关：缺失或 null 取缺省 true，其它非布尔值拒绝。
func developerPromptBoolParam(params map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := params[key]
	if !ok || isJSONNullRaw(raw) {
		return true, nil
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, fmt.Errorf("developer_prompt 的 params.%s 须为布尔值: %w", key, err)
	}
	return value, nil
}

// firstNonEmptyLine 返回 text 第一行去掉首尾空白后非空的内容。
func firstNonEmptyLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// developerPromptTextRewrittenByTimezone 报告 text 放进 input 后是否会被
// ApplyCodexTimezoneToBody 改写。它对每条消息文本调 rewriteEnvironmentContextText；
// 用两个不同的时区各跑一遍：文本里任何 <timezone> 标签总和其中至少一个不同，日期
// 平移也只在有可识别的 <timezone> 时才发生，所以两遍都没改动即对任何账号时区都不改。
func developerPromptTextRewrittenByTimezone(text string) bool {
	now := time.Now()
	for _, name := range []string{"UTC", "Asia/Tokyo"} {
		loc := loadLocationCached(name)
		if loc == nil {
			// 时区库不可用时无法确认，按会被改写处理（只有带 environment_context 的文本受影响）。
			if strings.Contains(text, environmentContextOpenTag) {
				return true
			}
			continue
		}
		if _, changed := rewriteEnvironmentContextText(text, name, now.In(loc)); changed {
			return true
		}
	}
	return false
}

// encodeDeveloperPromptItem 生成注入项字节，键顺序固定，不带 id。
func encodeDeveloperPromptItem(text string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`{"type":"message","role":"developer","content":[{"type":"input_text","text":`)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(text); err != nil {
		return nil, err
	}
	// Encoder 在值后面补一个换行。
	buf.Truncate(buf.Len() - 1)
	buf.WriteString(`}]}`)
	return bytes.Clone(buf.Bytes()), nil
}

// ---------- 内部请求跳过标记 ----------

type payloadDeveloperPromptSkipKey struct{}

// withPayloadDeveloperPromptSkipped 标记号池内部请求（溢出摘要、提示词情报等）：
// developer_prompt 不加给它们，default 保持现状。上游 context 由
// newDrainableUpstreamContext 经 context.WithoutCancel 派生，值能传到规则引擎。
func withPayloadDeveloperPromptSkipped(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, payloadDeveloperPromptSkipKey{}, true)
}

func payloadDeveloperPromptSkipped(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	skipped, _ := ctx.Value(payloadDeveloperPromptSkipKey{}).(bool)
	return skipped
}

// ---------- 请求时判定与注入 ----------

// matchDeveloperPromptOwner 返回接管本次请求的规则：请求不是号池内部请求或管理端
// 探测，第一条匹配门全部通过的规则，且按该规则的开关请求不是 Codex 请求。返回 nil
// 时 default 行为与原来一致。任何异常按"判断不了"处理，返回 nil。
func (rs *PayloadRuleSet) matchDeveloperPromptOwner(fields *jsonbody.Fields, body []byte, model string, headers http.Header, identity *PayloadRuleIdentity, opts payloadRuleApplyOptions) (owner *developerPromptRule) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[payload-rules] developer_prompt 判定异常，本次不加: %v", r)
			owner = nil
		}
	}()
	if opts.headersAbsent || payloadDeveloperPromptSkipped(opts.ctx) {
		return nil
	}
	for i := range rs.DeveloperPrompt {
		rule := &rs.DeveloperPrompt[i]
		if rule.developerPrompt == nil || !payloadRuleMatchesWith(fields, rule, body, model, headers, identity) {
			continue
		}
		// Smart uses the ingress recognition result. Client-declared Lite,
		// metadata and tools alone do not establish agent consistency.
		checkUA := rule.developerPrompt.codexUserAgentIsCodex
		if opts.ctx != nil && isCodexDefaultPrompt(rule.developerPrompt.text) {
			if p, ok := RequestAgentProfile(opts.ctx); ok && p.smart {
				if p.clientInstructions != noClientInstructions {
					return rule.developerPrompt
				}
				checkUA = false
			}
		}
		if developerPromptCodexRequest(fields, body, headers, checkUA) {
			return nil
		}
		return rule.developerPrompt
	}
	return nil
}

// developerPromptCodexRequest 出现任一 Codex 信号即返回 true。
func developerPromptCodexRequest(fields *jsonbody.Fields, body []byte, headers http.Header, userAgentIsCodex bool) bool {
	if headers != nil {
		for _, name := range developerPromptCodexHeaders {
			if len(headers.Values(name)) > 0 {
				return true
			}
		}
		if userAgentIsCodex && IsCodexStrictOfficialClientByHeaders(headers.Get("User-Agent"), headers.Get("Originator")) {
			return true
		}
	}
	if metadata := developerPromptGet(fields, body, "client_metadata"); metadata.IsObject() {
		for _, key := range developerPromptCodexMetadataKeys {
			if metadata.Get(key).Exists() {
				return true
			}
		}
	}
	if codexResponsesLiteRequestedWith(fields, body, headers) {
		return true
	}
	if jsonBytesMayContainText(body, codexAdditionalToolsItemType, false) && developerPromptInputHasAdditionalTools(fields, body) {
		return true
	}
	return false
}

// developerPromptInputHasAdditionalTools 报告 input 里是否有 additional_tools 项。
func developerPromptInputHasAdditionalTools(fields *jsonbody.Fields, body []byte) bool {
	input := developerPromptGet(fields, body, "input")
	if !input.IsArray() {
		return false
	}
	found := false
	input.ForEach(func(_, item gjson.Result) bool {
		if item.IsObject() && strings.TrimSpace(item.Get("type").String()) == codexAdditionalToolsItemType {
			found = true
			return false
		}
		return true
	})
	return found
}

// injectDeveloperPrompt 在 out 的 input 开头（跳过开头连续的 additional_tools 项）插入
// 注入项。original 是进入规则引擎时的请求体，用来判断客户端自带的 instructions。
// 插入时新分配缓冲区，不改调用方的字节。
//
// ok 区分两类"没加"：按规定不加（previous_response_id、已有提示词、客户端自带
// instructions、input 不是非空数组）返回 (out, true)，所有权照旧；判断不了（异常、
// 扫描失败、定位失败）返回 (nil, false)，调用方按没配这个分组重跑。
func (rs *PayloadRuleSet) injectDeveloperPrompt(fields *jsonbody.Fields, original, out []byte, rule *developerPromptRule, prefixClient bool) (result []byte, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[payload-rules] developer_prompt 注入异常，本次不加，按没配这个分组处理: %v", r)
			result, ok = nil, false
		}
	}()
	// 带 previous_response_id 是上游连接上的续接轮，上游已有第一轮的提示词。
	if strings.TrimSpace(developerPromptGet(fields, out, "previous_response_id").String()) != "" {
		return out, true
	}
	input := developerPromptGet(fields, out, "input")
	if !input.IsArray() {
		return out, true
	}
	var exact string
	if prefixClient {
		exact = rule.text
		if hasCodexTemplatePrefix(fields.Get(out, "instructions").Str, exact) {
			return out, true
		}
	} else {
		if rule.skipWhenClientInstructions && developerPromptClientHasInstructions(fields, original) {
			return out, true
		}
		if developerPromptInstructionsHaveMarker(fields, out, rs.developerPromptMarkers) {
			return out, true
		}
	}
	scan, scanned := scanDeveloperPromptLeadingItems(input.Raw, rs.developerPromptMarkers, exact)
	if !scanned {
		log.Printf("[payload-rules] developer_prompt 扫描 input 失败，本次不加，按没配这个分组处理")
		return nil, false
	}
	if scan.empty || scan.hasPrompt {
		return out, true
	}
	injected, spliced := developerPromptSplice(out, input, scan, rule.item)
	if !spliced {
		log.Printf("[payload-rules] developer_prompt 定位 input 失败，本次不加，按没配这个分组处理")
		return nil, false
	}
	return injected, true
}

// developerPromptSplice 是拼接这一步的调用点；测试替换它来走"判断不了"的分支。
var developerPromptSplice = spliceDeveloperPromptItem

// developerPromptLeadingScan 是 input 开头几项的扫描结果。偏移相对 input.Raw。
type developerPromptLeadingScan struct {
	empty     bool
	hasPrompt bool
	// leadingTools 是开头连续 additional_tools 项的个数；toolsEnd 是最后一项之后的偏移。
	leadingTools int
	toolsEnd     int
}

// scanDeveloperPromptLeadingItems 跳过开头的 additional_tools 项，在随后连续的
// developer/system 消息里（最多看 32 条）找以标记开头的提示词。
// Smart 前置模式只比较首位的完整模板，不接受跨模型的短标记。
func scanDeveloperPromptLeadingItems(raw string, markers []string, exact string) (developerPromptLeadingScan, bool) {
	scan := developerPromptLeadingScan{empty: true}
	if len(raw) < 2 || raw[0] != '[' {
		return scan, false
	}
	// Index 为 0、不带 Indexes 的结果：ForEach 报告的偏移就是相对 raw 的偏移。
	array := gjson.Result{Type: gjson.JSON, Raw: raw}
	pastTools := false
	checked := 0
	array.ForEach(func(_, item gjson.Result) bool {
		scan.empty = false
		if !pastTools {
			if item.IsObject() && strings.TrimSpace(item.Get("type").String()) == codexAdditionalToolsItemType {
				scan.leadingTools++
				scan.toolsEnd = item.Index + len(item.Raw)
				return true
			}
			pastTools = true
		}
		if checked >= developerPromptMaxLeadingMessages || !developerPromptIsSystemMessage(item) {
			return false
		}
		if exact != "" {
			// Only a complete template in the first instruction position counts.
			content := item.Get("content")
			if content.IsArray() {
				part := content.Get("0")
				if typ := part.Get("type").Str; typ != "input_text" && typ != "text" {
					return false
				}
				content = part.Get("text")
			}
			scan.hasPrompt = hasCodexTemplatePrefix(content.Str, exact)
			return false
		}
		checked++
		if developerPromptMessageHasMarker(item, markers) {
			scan.hasPrompt = true
			return false
		}
		return true
	})
	if scan.leadingTools > 0 && (scan.toolsEnd <= 0 || scan.toolsEnd >= len(raw)) {
		return scan, false
	}
	return scan, true
}

// developerPromptIsSystemMessage 报告 item 是否为 developer/system 角色的消息
// （type 缺省或为 message）。
func developerPromptIsSystemMessage(item gjson.Result) bool {
	if !item.IsObject() {
		return false
	}
	switch item.Get("role").String() {
	case "developer", "system":
	default:
		return false
	}
	typ := item.Get("type")
	return !typ.Exists() || typ.String() == "message"
}

// developerPromptMessageHasMarker 看消息内容字符串，或第一个 input_text 的文本，
// 去掉开头空白后是否以任一标记开头。
func developerPromptMessageHasMarker(item gjson.Result, markers []string) bool {
	content := item.Get("content")
	switch {
	case content.Type == gjson.String:
		return developerPromptTextHasMarker(content.String(), markers)
	case content.IsArray():
		found := false
		content.ForEach(func(_, part gjson.Result) bool {
			if strings.TrimSpace(part.Get("type").String()) != "input_text" {
				return true
			}
			text := part.Get("text")
			found = text.Type == gjson.String && developerPromptTextHasMarker(text.String(), markers)
			return false
		})
		return found
	}
	return false
}

// developerPromptClientHasInstructions：instructions 是字符串，去掉网关的生图桥接
// 文案和首尾空白后非空，才算客户端自带。
func developerPromptClientHasInstructions(fields *jsonbody.Fields, body []byte) bool {
	instructions := developerPromptGet(fields, body, "instructions")
	if instructions.Type != gjson.String {
		return false
	}
	return strings.TrimSpace(removeCodexImageGenerationBridgeText(instructions.String())) != ""
}

// developerPromptInstructionsHaveMarker 报告 instructions（去掉生图桥接文案）是否
// 以任一标记开头。
func developerPromptInstructionsHaveMarker(fields *jsonbody.Fields, body []byte, markers []string) bool {
	instructions := developerPromptGet(fields, body, "instructions")
	if instructions.Type != gjson.String {
		return false
	}
	return developerPromptTextHasMarker(removeCodexImageGenerationBridgeText(instructions.String()), markers)
}

func developerPromptTextHasMarker(text string, markers []string) bool {
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	for _, marker := range markers {
		if strings.HasPrefix(text, marker) {
			return true
		}
	}
	return false
}

// spliceDeveloperPromptItem 把 item 拼进 out 的 input 数组：开头没有 additional_tools
// 时插在 0 号位，否则插在最后一个开头 additional_tools 项之后。只分配一份新缓冲区。
// 拿不到 input 在请求体里的确切位置时返回 false。
func spliceDeveloperPromptItem(out []byte, input gjson.Result, scan developerPromptLeadingScan, item []byte) ([]byte, bool) {
	start := input.Index
	if start <= 0 || start+len(input.Raw) > len(out) || string(out[start:start+len(input.Raw)]) != input.Raw {
		return nil, false
	}
	at := start + 1
	if scan.leadingTools > 0 {
		at = start + scan.toolsEnd
	}
	buf := make([]byte, 0, len(out)+len(item)+1)
	buf = append(buf, out[:at]...)
	if scan.leadingTools > 0 {
		buf = append(buf, ',')
		buf = append(buf, item...)
	} else {
		buf = append(buf, item...)
		buf = append(buf, ',')
	}
	buf = append(buf, out[at:]...)
	return buf, true
}

// developerPromptGet 读请求体字段且不拷贝：有快照时走快照，没有时用不拷贝的视图。
// 结果只在本次调用内使用。
func developerPromptGet(fields *jsonbody.Fields, body []byte, path string) gjson.Result {
	if fields == nil {
		return jsonbody.GetView(body, path)
	}
	return fields.Get(body, path)
}
