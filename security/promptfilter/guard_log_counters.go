package promptfilter

import "sync/atomic"

// 本文件是 W1（日志减量）计数器接口的最小占位实现，供 W2 的 [PromptGuard-Stats]
// 聚合日志读取"过滤掉的无效日志数"。集成时以 W1 提供的同名文件为准。

var skippedPromptGuardLogs atomic.Uint64

// IncSkippedLog 记录一次因无效（无风险信号的 allow）而跳过的落库。
func IncSkippedLog() { skippedPromptGuardLogs.Add(1) }

// SkippedLogCount 返回进程启动以来累计跳过的无效日志数。
func SkippedLogCount() uint64 { return skippedPromptGuardLogs.Load() }
