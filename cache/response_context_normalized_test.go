package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// responseContextWireItems are raw items as clients and json.Marshal write
// them: HTML escapes, literal and escaped JSONP separators, control-character
// escapes, literal "\u" text, "\/", surrogate pairs and numbers.
var responseContextWireItems = []json.RawMessage{
	json.RawMessage(`{"type":"message","role":"user","content":"\u003cdiv\u003e a \u0026 b \u003c/div\u003e"}`),
	json.RawMessage(`{"type":"message","content":"<>& literal ` + "\u2028\u2029" + ` and escaped \u2028\u2029"}`),
	json.RawMessage(`{"type":"function_call","call_id":"call_1","name":"exec","arguments":"{\"cmd\":\"echo \\u003cx\\u003e \u0026\u0026 ls\"}"}`),
	json.RawMessage(`{"type":"function_call_output","call_id":"call_1","output":"ctrl \u0001 \u001f tab\t nl\n quote \" backslash \\ slash \/"}`),
	json.RawMessage(`{"value":"literal \\u2028 and \\u2029; escaped backslash \\\\; html \u003c; unicode \u00e9; separators \u2028\u2029"}`),
	json.RawMessage(`{"emoji":"\ud83d\ude00 ` + "\U0001f600" + `","lone":"\ud800","cjk":"\u4e2d` + "\u6587" + `"}`),
	json.RawMessage(`{ "spaced" : [ 1 , 2.50 , -0 , 1e+09 , true , null ] , "nested":{"k":"\u0026amp;"} }`),
	json.RawMessage(`"bare string \u003e"`),
	json.RawMessage(`12345678901234567890`),
}

// captureRedisResponseContextSET returns the arguments of the SET command a
// response context write sends: key, payload and the TTL arguments.
func captureRedisResponseContextSET(t *testing.T, write func(*redisTokenCache) error) []string {
	t.Helper()
	tc, commands := newBoundedRedisTestCache(t, nil)
	if err := write(tc); err != nil {
		t.Fatalf("write error = %v", err)
	}
	deadline := time.After(time.Second)
	for {
		select {
		case command := <-commands:
			if len(command) > 0 && strings.EqualFold(command[0], "SET") {
				return command
			}
		case <-deadline:
			t.Fatal("SET command was not observed")
		}
	}
}

func assertNormalizedWriteMatches(t *testing.T, items []json.RawMessage) {
	t.Helper()
	normalized, err := NormalizeResponseContextItems(items)
	if err != nil {
		t.Fatalf("NormalizeResponseContextItems() error = %v", err)
	}
	again, err := NormalizeResponseContextItems(normalized)
	if err != nil || len(again) != len(normalized) {
		t.Fatalf("second normalization: %d items, err=%v", len(again), err)
	}
	for i := range normalized {
		if !bytes.Equal(again[i], normalized[i]) {
			t.Fatalf("normalization is not idempotent for item %d: %q -> %q", i, normalized[i], again[i])
		}
	}
	before := make([][]byte, len(normalized))
	for i, item := range normalized {
		before[i] = append([]byte(nil), item...)
	}

	ctx := context.Background()
	const id = "key:7|resp_normalized"
	// What the proxy sent before: L1-normalized items through the normalizing writer.
	legacy := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
		return tc.SetResponseContextReadOnly(ctx, id, normalized, time.Minute)
	})
	fromRaw := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
		return tc.SetResponseContext(ctx, id, items, time.Minute)
	})
	got := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
		return tc.SetResponseContextNormalized(ctx, id, normalized, time.Minute)
	})
	if strings.Join(got, "\x00") != strings.Join(legacy, "\x00") {
		t.Fatalf("SET differs:\n normalized writer %q\n legacy writer     %q", got, legacy)
	}
	if strings.Join(got, "\x00") != strings.Join(fromRaw, "\x00") {
		t.Fatalf("SET differs from writing the raw items:\n normalized writer %q\n raw writer        %q", got, fromRaw)
	}
	for i := range normalized {
		if !bytes.Equal(normalized[i], before[i]) {
			t.Fatalf("normalized writer modified item %d", i)
		}
	}
}

func TestRedisSetResponseContextNormalizedWritesSameBytes(t *testing.T) {
	assertNormalizedWriteMatches(t, responseContextWireItems)
	for _, item := range responseContextWireItems {
		assertNormalizedWriteMatches(t, []json.RawMessage{item})
	}
}

func TestRedisSetResponseContextNormalizedWritesSameBytesRandomized(t *testing.T) {
	pieces := []string{"a", "\u00e9", "\u4e2d", "\U0001f600", "<", ">", "&", "\u2028", "\u2029", "\x01", "\t", "\n", `"`, `\`, "/",
		`\u003c`, `\u0026`, `\u2028`, `\/`, `\\u2028`, `\ud83d\ude00`, `\ud800`, `\u0001`, `\"`, `\\`}
	rng := rand.New(rand.NewSource(20261205))
	for n := 0; n < 300; n++ {
		var items []json.RawMessage
		for k := 1 + rng.Intn(4); k > 0; k-- {
			var text strings.Builder
			for m := rng.Intn(24); m > 0; m-- {
				text.WriteString(pieces[rng.Intn(len(pieces))])
			}
			// Half the strings are written by json.Marshal, half spliced raw.
			var item json.RawMessage
			if rng.Intn(2) == 0 {
				item, _ = json.Marshal(map[string]string{"type": "message", "content": text.String()})
			} else {
				item = json.RawMessage(fmt.Sprintf(`{"type":"message","content":"%s"}`, text.String()))
			}
			if !json.Valid(item) {
				continue
			}
			items = append(items, item)
		}
		if len(items) == 0 {
			continue
		}
		assertNormalizedWriteMatches(t, items)
	}
}

// A non-positive TTL takes the 10-minute default in both writers.
func TestRedisSetResponseContextNormalizedDefaultTTL(t *testing.T) {
	normalized, err := NormalizeResponseContextItems(responseContextWireItems)
	if err != nil {
		t.Fatalf("NormalizeResponseContextItems() error = %v", err)
	}
	ctx := context.Background()
	const id = "key:7|resp_default_ttl"
	explicit := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
		return tc.SetResponseContextNormalized(ctx, id, normalized, 10*time.Minute)
	})
	for _, ttl := range []time.Duration{0, -time.Second} {
		legacy := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
			return tc.SetResponseContextReadOnly(ctx, id, normalized, ttl)
		})
		fromRaw := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
			return tc.SetResponseContext(ctx, id, responseContextWireItems, ttl)
		})
		got := captureRedisResponseContextSET(t, func(tc *redisTokenCache) error {
			return tc.SetResponseContextNormalized(ctx, id, normalized, ttl)
		})
		for name, want := range map[string][]string{"legacy writer": legacy, "raw writer": fromRaw, "explicit 10m": explicit} {
			if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
				t.Fatalf("ttl=%v: SET differs from %s:\n normalized writer %q\n %s %q", ttl, name, got, name, want)
			}
		}
	}
}

func TestRedisSetResponseContextNormalizedEmptyIDIsNoop(t *testing.T) {
	tc, commands := newBoundedRedisTestCache(t, nil)
	if err := tc.SetResponseContextNormalized(context.Background(), "  ", []json.RawMessage{json.RawMessage(`{}`)}, time.Minute); err != nil {
		t.Fatalf("empty id error = %v", err)
	}
	select {
	case command := <-commands:
		t.Fatalf("empty id sent %q", command)
	case <-time.After(20 * time.Millisecond):
	}
}
