package promptfilter

import "sync/atomic"

// skippedGuardLogs counts prompt-guard evaluation logs that the proxy chose not
// to persist: evaluations without any persisted evidence and repeated auxiliary
// shadow hits suppressed by the bounded session deduplicator. It only ever
// grows for the life of the process; the periodic statistics line reports it.
var skippedGuardLogs atomic.Uint64

// IncSkippedLog records one prompt-guard evaluation log that was intentionally
// not enqueued for persistence.
func IncSkippedLog() {
	skippedGuardLogs.Add(1)
}

// SkippedLogCount returns the number of prompt-guard evaluation logs skipped
// since process start.
func SkippedLogCount() uint64 {
	return skippedGuardLogs.Load()
}
