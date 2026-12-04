package promptfilter

// guardV2BenchSegmentCacheCounters 读取段级精确缓存的累计命中/未命中次数（不清零）。
func guardV2BenchSegmentCacheCounters() (uint64, uint64) {
	return guardStats.segmentCacheHits.Load(), guardStats.segmentCacheMisses.Load()
}
