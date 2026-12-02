package proxy

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

const codexSubscriptionWebSyncEnv = "CODEX_SUBSCRIPTION_WEB_SYNC"

const (
	// CodexSubscriptionWebSyncOff 不自动访问网页端订阅端点（默认）：wham 成功后的
	// MaybeSyncSubscriptionExpiry 与陈旧到期时间清理后的 OnStaleSubscriptionCleared 钩子
	// 都不发请求、不写订阅元数据。管理端显式触发的同步（SyncSubscriptionExpiry /
	// QueryChatGPTSubscription 的直接调用）不受影响。
	CodexSubscriptionWebSyncOff = "off"
	// CodexSubscriptionWebSyncOn 回到旧行为：上述两处自动触发照常发起订阅同步。
	CodexSubscriptionWebSyncOn = "on"

	// codexSubscriptionWebSyncDefault 是 CODEX_SUBSCRIPTION_WEB_SYNC 未设置时的取值，
	// 也是进程未调用 ConfigureCodexSubscriptionWebSyncFromEnv 时的取值。改默认只改这里。
	codexSubscriptionWebSyncDefault = CodexSubscriptionWebSyncOff
)

// codexSubscriptionWebSyncValue 保存实际生效的取值；未设置（nil / 空串）即默认值。
var codexSubscriptionWebSyncValue atomic.Value

// ConfigureCodexSubscriptionWebSyncFromEnv 在启动时读一次 CODEX_SUBSCRIPTION_WEB_SYNC。
// 未设置 = codexSubscriptionWebSyncDefault；off / on 按各自含义；其余值报错且不改变生效值。
func ConfigureCodexSubscriptionWebSyncFromEnv() error {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(codexSubscriptionWebSyncEnv)))
	switch raw {
	case "":
		codexSubscriptionWebSyncValue.Store(codexSubscriptionWebSyncDefault)
	case CodexSubscriptionWebSyncOff, CodexSubscriptionWebSyncOn:
		codexSubscriptionWebSyncValue.Store(raw)
	default:
		return fmt.Errorf("%s must be %q or %q (empty = %q)", codexSubscriptionWebSyncEnv,
			CodexSubscriptionWebSyncOff, CodexSubscriptionWebSyncOn, codexSubscriptionWebSyncDefault)
	}
	return nil
}

// CodexSubscriptionWebSync 返回实际生效的网页端订阅自动同步开关（off / on）。
func CodexSubscriptionWebSync() string {
	if mode, _ := codexSubscriptionWebSyncValue.Load().(string); mode != "" {
		return mode
	}
	return codexSubscriptionWebSyncDefault
}

// codexSubscriptionAutoSyncEnabled 报告是否允许自动触发网页端订阅同步。
func codexSubscriptionAutoSyncEnabled() bool {
	return CodexSubscriptionWebSync() == CodexSubscriptionWebSyncOn
}
