package proxy

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

const responseCacheClientKindMaxLen = 64

// responseCacheHTTPWriteScope 返回 HTTP Responses 请求在 on_demand 写入策略下的
// 准入范围。它只决定“要不要写快照”，不参与缓存键：查找与隔离仍按下游 Key。
//
// 网关前面有聚合层（如 newapi）时，全部用户共用少数几个 Key。若按 Key 准入，任何
// 一个客户端续链一次，整个 Key 下所有全量上下文客户端的历史都会被写进 L1 和 Redis。
// 因此按“Key + 客户端种类”区分：会续链的那类客户端才写。
//
// 显式 store:false 的响应按 OpenAI 语义不可再被 previous_response_id 引用，进一步
// 收窄到会话：只有该会话自己续链过才写。没有会话标识时无法区分会话，退回客户端种类。
func responseCacheHTTPWriteScope(owner string, headers http.Header, fields *jsonbody.Fields, body []byte) string {
	scope := owner + "|http|" + responseCacheClientKind(headers)
	if fields.Get(body, "store").Type != gjson.False {
		return scope
	}
	session := resolveDownstreamAffinityID(headers)
	if session == "" {
		session = ResolveExplicitSessionID(headers, nil)
	}
	if session != "" {
		scope += "|session|" + deterministicPromptCacheKey(session, nil)
	}
	// 聚合网关可能共用会话头；显式缓存键仍应独立决定写入资格。
	if key := strings.TrimSpace(fields.Get(body, "prompt_cache_key").Str); key != "" {
		scope += "|prompt|" + deterministicPromptCacheKey(key, nil)
	}
	return scope
}

// responseCacheClientKind 取 User-Agent 的产品名（第一个 "/" 或空白之前），忽略版本。
func responseCacheClientKind(headers http.Header) string {
	kind := strings.ToLower(strings.TrimSpace(headers.Get("User-Agent")))
	if end := strings.IndexAny(kind, "/ \t("); end >= 0 {
		kind = kind[:end]
	}
	if len(kind) > responseCacheClientKindMaxLen {
		kind = kind[:responseCacheClientKindMaxLen]
	}
	if kind == "" {
		return "unknown"
	}
	return strings.Clone(kind)
}

// recordSkippedHTTPResponseCacheWrite 与 skipResponseCacheWrite 同口径计数：只有本来
// 会写入（含可回放工具调用）的响应才算一次跳过。
func recordSkippedHTTPResponseCacheWrite(completed []byte, outputs []json.RawMessage) {
	if len(collectReplayableCachedOutput(completed, outputs)) == 0 {
		return
	}
	respCache.mu.Lock()
	respCache.stats.SkippedWrites++
	respCache.mu.Unlock()
}
