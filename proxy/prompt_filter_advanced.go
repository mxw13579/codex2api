package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/codex2api/cache"
	"github.com/google/uuid"
)

func acquirePromptRuntimeLease(ctx context.Context, runtimeCache cache.TokenCache, namespace, key string) (func(), bool) {
	if runtimeCache == nil {
		return func() {}, false
	}
	owner := uuid.NewString()
	deadline := time.NewTimer(500 * time.Millisecond)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		acquired, err := runtimeCache.AcquireLease(ctx, namespace, key, owner, 5*time.Second)
		if err != nil {
			return func() {}, false
		}
		if acquired {
			return func() {
				releaseCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = runtimeCache.ReleaseLease(releaseCtx, namespace, key, owner)
			}, true
		}
		select {
		case <-ctx.Done():
			return func() {}, false
		case <-deadline.C:
			return func() {}, false
		case <-ticker.C:
		}
	}
}

func hashRiskIdentity(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}

func boundedPromptText(text string, maxRunes int) string {
	text = strings.TrimSpace(text)
	if maxRunes <= 0 || len([]rune(text)) <= maxRunes {
		return text
	}
	runes := []rune(text)
	head := maxRunes / 2
	tail := maxRunes - head
	return string(runes[:head]) + "\n…\n" + string(runes[len(runes)-tail:])
}
