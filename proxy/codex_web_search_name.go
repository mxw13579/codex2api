package proxy

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

// 托管 web_search 换成函数工具后（见 anthropic_codex_websearch.go），上游工具表里
// 这个函数工具的名字。不用 web_search：那是托管工具的类型名。
const (
	codexWebSearchFunctionNameEnv = "CODEX_WEB_SEARCH_FUNCTION_NAME"
	// codexWebSearchFunctionNameDefault 是环境变量未设置时的取值，也是进程未调用
	// ConfigureCodexWebSearchFunctionNameFromEnv 时的取值。
	codexWebSearchFunctionNameDefault = "search_web"
	codexWebSearchFunctionNameMaxLen  = 64
	// codexWebSearchFunctionDescription 不带任何产品名或网关名。
	codexWebSearchFunctionDescription = "Search the web and return relevant sources. Use the returned sources to answer with links."

	codexResponsesWebSearchModeEnv = "CODEX_RESPONSES_WEB_SEARCH_MODE"
	// CodexResponsesWebSearchModeNative（默认）：Codex /responses 路径直接透传官方托管
	// {"type":"web_search"} 给上游，不再改写成函数工具走 /alpha/search 桥接。
	CodexResponsesWebSearchModeNative = "native"
	// CodexResponsesWebSearchModeBridge 退回旧行为：Codex /responses 路径也使用函数桥接。
	CodexResponsesWebSearchModeBridge = "bridge"
)

var codexWebSearchFunctionNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

var (
	codexWebSearchFunctionNameValue  atomic.Value
	codexResponsesWebSearchModeValue atomic.Value
)

// ConfigureCodexResponsesWebSearchModeFromEnv 在启动时读一次 CODEX_RESPONSES_WEB_SEARCH_MODE。
// 未设置 / native = 直接透传托管 web_search（默认）；bridge = 走函数桥接；其余值报错且不改变生效值。
func ConfigureCodexResponsesWebSearchModeFromEnv() error {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(codexResponsesWebSearchModeEnv)))
	switch raw {
	case "":
		codexResponsesWebSearchModeValue.Store(CodexResponsesWebSearchModeNative)
	case CodexResponsesWebSearchModeNative, CodexResponsesWebSearchModeBridge:
		codexResponsesWebSearchModeValue.Store(raw)
	default:
		return fmt.Errorf("%s must be %q or %q (empty = %q)", codexResponsesWebSearchModeEnv,
			CodexResponsesWebSearchModeNative, CodexResponsesWebSearchModeBridge, CodexResponsesWebSearchModeNative)
	}
	return nil
}

// CodexResponsesWebSearchMode 返回 Codex /responses 路径当前生效的搜索模式（native / bridge）。
func CodexResponsesWebSearchMode() string {
	if mode, _ := codexResponsesWebSearchModeValue.Load().(string); mode != "" {
		return mode
	}
	return CodexResponsesWebSearchModeNative
}

// ConfigureCodexWebSearchFunctionNameFromEnv 在启动时读一次 CODEX_WEB_SEARCH_FUNCTION_NAME。
// 未设置 = search_web；设置时必须是合法函数名（字母、数字、下划线、连字符，长度 1–64），
// 否则报错且不改变生效值。设成 codex2api_web_search 即回到旧名字。
func ConfigureCodexWebSearchFunctionNameFromEnv() error {
	raw := strings.TrimSpace(os.Getenv(codexWebSearchFunctionNameEnv))
	if raw == "" {
		codexWebSearchFunctionNameValue.Store(codexWebSearchFunctionNameDefault)
		return nil
	}
	if !codexWebSearchFunctionNamePattern.MatchString(raw) {
		return fmt.Errorf("%s must match [A-Za-z0-9_-]{1,64} (empty = %q)", codexWebSearchFunctionNameEnv, codexWebSearchFunctionNameDefault)
	}
	codexWebSearchFunctionNameValue.Store(raw)
	return nil
}

// CodexWebSearchFunctionName 返回实际生效的搜索函数工具名（未加重名后缀）。
func CodexWebSearchFunctionName() string {
	if name, _ := codexWebSearchFunctionNameValue.Load().(string); name != "" {
		return name
	}
	return codexWebSearchFunctionNameDefault
}

// codexWebSearchFunctionNameAvoiding 返回不与 taken 中任何名字重复的工具名：先用基础名，
// 重名时依次试 <基础名>_2、_3……。结果只取决于基础名和 taken，同一段对话各轮工具表相同
// 时恒得到同一个名字。加后缀后超过 64 个字符时截短基础名。
func codexWebSearchFunctionNameAvoiding(base string, taken map[string]bool) string {
	if !taken[base] {
		return base
	}
	for i := 2; ; i++ {
		suffix := "_" + strconv.Itoa(i)
		stem := base
		if len(stem)+len(suffix) > codexWebSearchFunctionNameMaxLen {
			stem = stem[:codexWebSearchFunctionNameMaxLen-len(suffix)]
		}
		if candidate := stem + suffix; !taken[candidate] {
			return candidate
		}
	}
}
