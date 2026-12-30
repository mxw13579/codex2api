package proxy

import (
	"context"
	"strings"
	"testing"
	"time"
)

// 正常请求逐帧即到：上游每发一帧就等客户端收到，再发下一帧。
// 任何一帧被多扣一会儿，这里都会超时。
func TestPreflightPassthroughForwardsEachFrameImmediately(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		received := make(chan string, 32)
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
			step := func(frame, marker string) {
				emit(frame)
				deadline := time.After(3 * time.Second)
				for {
					select {
					case got := <-received:
						if strings.Contains(got, marker) {
							return
						}
					case <-deadline:
						t.Errorf("frame %q was held back", marker)
						return
					}
				}
			}
			step(prRateLimits(account), "codex.rate_limits")
			step(prMetadata(account), "codex.response.metadata")
			emit(prCreated("resp_ok")) // 生命周期帧随首个正文/结构帧写出
			step(prLateMetadata, "late-metadata")
			step(prItemAdded("item_ok"), "item_ok")
			step(prDelta("first"), "first")
			step(prMetadata(account), "codex.response.metadata")
			step(prDelta("second"), "second")
			step(prCompleted("resp_ok"), "response.completed")
		})
		h.request(context.Background(), "", func(frame string) { received <- frame })
		if calls := len(h.snapshot()); calls != 1 {
			t.Fatalf("upstream calls = %d, want 1", calls)
		}
	})
}
