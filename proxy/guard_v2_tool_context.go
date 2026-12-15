package proxy

// Only cache metadata on a content block needs to be distinguished from
// additional content. Root tool and generation options are not review inputs.
func guardV2EphemeralCache(v any) bool {
	cache, _ := v.(map[string]any)
	if cache["type"] != "ephemeral" {
		return false
	}
	return len(cache) == 1 || len(cache) == 2 && (cache["ttl"] == "5m" || cache["ttl"] == "1h")
}
