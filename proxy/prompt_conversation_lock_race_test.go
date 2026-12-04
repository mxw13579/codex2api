//go:build race

package proxy

// promptLockRaceEnabled skips wall-clock latency assertions under -race, whose
// instrumentation inflates every memory access.
const promptLockRaceEnabled = true
