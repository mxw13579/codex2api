package cache

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"sync"
	"time"
)

// EgressBindings is an internal projection. A Live call without a multi-proxy
// lease pins the mode. Session URLs never appear in the admin runtime API.
type EgressBindings struct {
	Sessions map[string]bool
	Live     map[int64]bool
}

type EgressBindingReader interface {
	AccountEgressBindings(ctx context.Context, id int64, fresh bool) (EgressBindings, error)
}

type egressIndex map[int64]EgressBindings

func (index egressIndex) account(id int64) EgressBindings {
	b, ok := index[id]
	if !ok {
		b = EgressBindings{Sessions: make(map[string]bool), Live: make(map[int64]bool)}
		index[id] = b
	}
	return b
}

func (index egressIndex) addLive(raw []byte, now time.Time) error {
	var call struct {
		AccountID  int64     `json:"account_id"`
		Controller string    `json:"controller"`
		ExpiresAt  time.Time `json:"expires_at"`
		MultiProxy bool      `json:"multi_proxy"`
		ProxyID    int64     `json:"upstream_proxy_id"`
	}
	if err := json.Unmarshal(raw, &call); err != nil {
		return err
	}
	if call.Controller != "closed" && now.Before(call.ExpiresAt) {
		if !call.MultiProxy {
			call.ProxyID = 0
		}
		index.account(call.AccountID).Live[call.ProxyID] = true
	}
	return nil
}

func (tc *MemoryTokenCache) AccountEgressBindings(ctx context.Context, id int64, _ bool) (EgressBindings, error) {
	index := make(egressIndex)
	b := index.account(id)
	now := time.Now()
	tc.mu.RLock()
	defer tc.mu.RUnlock()
	for _, item := range tc.sessions {
		if item.binding.AccountID == id && now.Before(item.expiresAt) {
			b.Sessions[strings.TrimSpace(item.binding.ProxyURL)] = true
		}
	}
	for key, item := range tc.runtime {
		if strings.HasPrefix(key, "live_call\x00") && now.Before(item.expiresAt) {
			if err := index.addLive(item.value, now); err != nil {
				return b, err
			}
		}
	}
	return b, ctx.Err()
}

// A burst of detail GETs shares one projection. Guarded writes always re-read
// Redis and use the result only if every batch succeeded.
type redisEgressSnapshot struct {
	mu    sync.Mutex
	index egressIndex
	until time.Time
}

func (tc *redisTokenCache) AccountEgressBindings(ctx context.Context, id int64, fresh bool) (EgressBindings, error) {
	snapshot := &tc.egress
	snapshot.mu.Lock()
	defer snapshot.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return EgressBindings{}, err
	}
	if fresh || !time.Now().Before(snapshot.until) {
		index, err := tc.readEgressIndex(ctx)
		if err != nil {
			snapshot.until = time.Time{}
			return EgressBindings{}, err
		}
		snapshot.index = index
		snapshot.until = time.Now().Add(time.Second)
	}
	b := snapshot.index.account(id)
	return EgressBindings{Sessions: maps.Clone(b.Sessions), Live: maps.Clone(b.Live)}, nil
}

// Both key families predate draining and use opaque hashed keys. Include
// records left by earlier processes without changing the cache wire format.
func (tc *redisTokenCache) readEgressIndex(ctx context.Context) (egressIndex, error) {
	index := make(egressIndex)
	now := time.Now()
	var cursor uint64
	for {
		keys, next, err := tc.client.Scan(ctx, cursor, "codex:*", 512).Result()
		if err != nil {
			return nil, err
		}
		selected := keys[:0]
		for _, key := range keys {
			if strings.HasPrefix(key, "codex:session:") || strings.HasPrefix(key, "codex:runtime:live_call:") {
				selected = append(selected, key)
			}
		}
		if len(selected) > 0 {
			values, err := tc.client.MGet(ctx, selected...).Result()
			if err != nil {
				return nil, err
			}
			for i, value := range values {
				raw, ok := value.(string)
				if !ok {
					continue // expired between SCAN and MGET
				}
				if strings.HasPrefix(selected[i], "codex:session:") {
					var binding SessionAffinityBinding
					if err := json.Unmarshal([]byte(raw), &binding); err != nil {
						return nil, err
					}
					index.account(binding.AccountID).Sessions[strings.TrimSpace(binding.ProxyURL)] = true
				} else if err := index.addLive([]byte(raw), now); err != nil {
					return nil, err
				}
			}
		}
		if next == 0 {
			return index, nil
		}
		cursor = next
	}
}
