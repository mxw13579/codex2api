package proxy

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tidwall/gjson"
)

func emitAll(emit func(string), frames ...string) {
	for _, frame := range frames {
		emit(frame)
	}
}

func assertRecovered(t *testing.T, h *prHarness, got prResult, wantCalls int) {
	t.Helper()
	if calls := len(h.snapshot()); calls != wantCalls {
		t.Fatalf("upstream calls = %d, want %d; %+v", calls, wantCalls, got)
	}
	for marker, want := range map[string]int{
		"codex.rate_limits": 1, "codex.response.metadata": 1, "response.created": 1, "resp_failed": 0,
		"recovered-ok": 1, "response.completed": 1, "response.failed": 0, "overloaded": 0, `"type":"error"`: 0,
	} {
		if n := got.count(marker); n != want {
			t.Fatalf("%q delivered %d times, want %d:\n%s", marker, n, want, got.text())
		}
	}
	first := h.snapshot()[0].account
	if got.count("limits-"+strconv.FormatInt(first, 10)) != 1 {
		t.Fatalf("metadata is not from the first account:\n%s", got.text())
	}
}

// 元数据必须在正文到来之前就送达客户端；之后的过载/断流重试对客户端不可见。
func TestPreflightRelayDeliversMetadataImmediatelyThenRetries(t *testing.T) {
	failures := map[string]func(emit func(string)){
		"overload":           func(emit func(string)) { emit(prOverload()) },
		"overload-failed":    func(emit func(string)) { emit(prFrame(prOverloadFailed)) },
		"overload-error-eof": func(emit func(string)) { emit(prFrame(prOverloadError)) },
		"created-then-shed":  func(emit func(string)) { emitAll(emit, prCreated("resp_failed"), prOverload()) },
		"stream-break":       func(func(string)) {},
		"created-then-break": func(emit func(string)) { emit(prCreated("resp_failed")) },
		// 线上形态：created 扣住之后又来一帧元数据，不能把 created 一起带出去。
		"metadata-after-created-shed": func(emit func(string)) {
			emitAll(emit, prCreated("resp_failed"), prLateMetadata, prInProgress("resp_failed"), prLateMetadata, prOverload())
		},
		"metadata-after-created-break": func(emit func(string)) { emitAll(emit, prCreated("resp_failed"), prLateMetadata) },
		"server-error-failed": func(emit func(string)) {
			emit(prFrame(`{"type":"response.failed","response":{"id":"resp_failed","status":"failed","error":{"code":"server_error","message":"boom"}}}`))
		},
	}
	forEachPRRoute(t, func(t *testing.T, route string) {
		for name, fail := range failures {
			for _, coalesce := range []bool{false, true} {
				t.Run(name+"/coalesce="+strconv.FormatBool(coalesce), func(t *testing.T) {
					seen := make(chan struct{})
					h := newPRHarness(t, route, prOptions{passthrough: true, coalesce: coalesce, maxRetries: 3}, func(n int, account int64, emit func(string)) {
						if n > 1 {
							emitAll(emit, prRateLimits(account), prMetadata(account), prCreated("resp_ok"), prItemAdded("item_ok"), prDelta("recovered-ok"), prCompleted("resp_ok"))
							return
						}
						emit(prRateLimits(account))
						select {
						case <-seen: // 客户端已拿到元数据，上游此刻还没有任何正文。
						case <-time.After(3 * time.Second):
							t.Error("metadata was held back until content")
						}
						emit(prMetadata(account))
						fail(emit)
					})
					first := true
					got := h.request(context.Background(), "", func(frame string) {
						if first && strings.Contains(frame, "codex.rate_limits") {
							first = false
							close(seen)
						}
					})
					assertRecovered(t, h, got, 2)
				})
			}
		}
	})
}

// 重试尝试里的元数据全部丢弃，正文之后到达的也一样：不能让客户端拿到两个账号的数据。
func TestPreflightRelayDropsMetadataOfLaterAttempts(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 6}, func(n int, account int64, emit func(string)) {
			emitAll(emit, prRateLimits(account), prMetadata(account))
			if n <= 3 {
				emit(prFrame(`{"type":"response.failed","response":{"id":"resp_failed","status":"failed","error":{"code":"server_error","message":"boom"}}}`))
				return
			}
			emitAll(emit, prCreated("resp_ok"), prDelta("recovered-ok"), prMetadata(account), prRateLimits(account), prCompleted("resp_ok"))
		})
		// 四个账号，保证 server_error 可以一路换号。
		for i := int64(3); i <= 4; i++ {
			id := h.baseID + i
			clone := cloneTestAccount(h.byID[h.baseID+1], id)
			h.byID[id] = clone
			h.store.AddAccount(clone)
		}
		assertRecovered(t, h, h.request(context.Background(), "", nil), 4)
	})
}

// 一旦有正文或结构帧写出，绝不重试；失败终态只写一次。
func TestPreflightRelayNeverRetriesAfterOutput(t *testing.T) {
	outputs := map[string][]string{
		"delta":              {prDelta("partial-text")},
		"structure":          {prItemAdded("partial-text")},
		"structure-metadata": {prCreated("resp_first"), prItemAdded("partial-text"), prMetadata(1)},
	}
	failures := map[string]string{"overload": prOverload(), "break": ""}
	forEachPRRoute(t, func(t *testing.T, route string) {
		for outputName, output := range outputs {
			for failureName, failure := range failures {
				for _, coalesce := range []bool{false, true} {
					t.Run(outputName+"/"+failureName+"/coalesce="+strconv.FormatBool(coalesce), func(t *testing.T) {
						h := newPRHarness(t, route, prOptions{passthrough: true, coalesce: coalesce, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
							emit(prRateLimits(account))
							emitAll(emit, output...)
							emit(failure)
						})
						got := h.request(context.Background(), "", nil)
						if calls := len(h.snapshot()); calls != 1 {
							t.Fatalf("upstream calls = %d, want 1:\n%s", calls, got.text())
						}
						terminals := got.count(`"type":"response.failed"`) + got.count(`"type":"error"`)
						if got.count("partial-text") != 1 || terminals != 1 {
							t.Fatalf("output or terminal wrong (terminals=%d):\n%s", terminals, got.text())
						}
					})
				}
			}
		}
	})
}

// created 是第一帧时顺序不变：有的客户端要求首帧就是 response.created，
// 不能为了多一次重试让正常请求先看到元数据。
func TestPreflightRelayKeepsCreatedFirst(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		for _, coalesce := range []bool{false, true} {
			t.Run("coalesce="+strconv.FormatBool(coalesce), func(t *testing.T) {
				h := newPRHarness(t, route, prOptions{passthrough: true, coalesce: coalesce, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
					emitAll(emit, prCreated("resp_ok"), prRateLimits(account), prMetadata(account), prDelta("text-ok"), prCompleted("resp_ok"))
				})
				got := h.request(context.Background(), "", nil)
				assertFrameOrder(t, got, "response.created", "codex.rate_limits", "codex.response.metadata", "text-ok", "response.completed")
			})
		}
	})
}

// 正常请求：晚到的元数据只越过扣住的生命周期帧，每帧恰好一次，正文顺序不变。
func TestPreflightRelayLateMetadataKeepsEveryFrame(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		for _, coalesce := range []bool{false, true} {
			t.Run("coalesce="+strconv.FormatBool(coalesce), func(t *testing.T) {
				h := newPRHarness(t, route, prOptions{passthrough: true, coalesce: coalesce, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
					emitAll(emit, prRateLimits(account), prCreated("resp_ok"), prLateMetadata, prInProgress("resp_ok"),
						prItemAdded("item_ok"), prMetadata(account), prDelta("text-ok"), prCompleted("resp_ok"))
				})
				got := h.request(context.Background(), "", nil)
				if calls := len(h.snapshot()); calls != 1 {
					t.Fatalf("upstream calls = %d, want 1", calls)
				}
				assertFrameOrder(t, got, "codex.rate_limits", "late-metadata", "response.created", "response.in_progress",
					"item_ok", "codex.response.metadata", "text-ok", "response.completed")
			})
		}
	})
}

// 透传关闭：晚到的元数据仍按上游顺序随正文写出。
func TestPreflightRelayDisabledKeepsUpstreamOrder(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		h := newPRHarness(t, route, prOptions{maxRetries: 3}, func(_ int, account int64, emit func(string)) {
			emitAll(emit, prRateLimits(account), prCreated("resp_ok"), prLateMetadata, prInProgress("resp_ok"), prDelta("text-ok"), prCompleted("resp_ok"))
		})
		assertFrameOrder(t, h.request(context.Background(), "", nil),
			"codex.rate_limits", "response.created", "late-metadata", "response.in_progress", "text-ok", "response.completed")
	})
}

// 生命周期帧超过缓冲上限会提前写出：响应 ID 已给出去，不能再换一次尝试。
func TestPreflightRelayOverflowedLifecycleStopsRetry(t *testing.T) {
	big := strings.Repeat("x", 600<<10)
	forEachPRRoute(t, func(t *testing.T, route string) {
		for _, coalesce := range []bool{false, true} {
			t.Run("coalesce="+strconv.FormatBool(coalesce), func(t *testing.T) {
				h := newPRHarness(t, route, prOptions{passthrough: true, coalesce: coalesce, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
					emitAll(emit, prRateLimits(account), prCreated("resp_first"+big), prInProgress("resp_first"+big), prOverload())
				})
				got := h.request(context.Background(), "", nil)
				if calls := len(h.snapshot()); calls != 1 || got.count(`"type":"response.created"`) != 1 {
					t.Fatalf("calls=%d created=%d, want 1 and 1", calls, got.count(`"type":"response.created"`))
				}
			})
		}
	})
}

// assertFrameOrder 要求每个标记恰好出现一次，且按给定顺序到达。
func assertFrameOrder(t *testing.T, got prResult, markers ...string) {
	t.Helper()
	last := -1
	for _, marker := range markers {
		at := strings.Index(got.text(), marker)
		if got.count(marker) != 1 || at <= last {
			t.Fatalf("%q count=%d at=%d after=%d:\n%s", marker, got.count(marker), at, last, got.text())
		}
		last = at
	}
}

// 重试耗尽：客户端只看到一份元数据和一个失败终态，且降载码已改写成可重试码。
func TestPreflightRelayExhaustedRetriesWriteOneTerminal(t *testing.T) {
	cases := map[string]struct{ frames, code string }{
		"overload":           {prOverload(), "server_error"},
		"overload-error-eof": {prFrame(prOverloadError), "server_error"},
		"break":              {"", ErrorCodeUpstreamStreamBreak},
	}
	forEachPRRoute(t, func(t *testing.T, route string) {
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 2, accounts: 8}, func(_ int, account int64, emit func(string)) {
					emitAll(emit, prRateLimits(account), prMetadata(account))
					emit(tc.frames)
				})
				got := h.request(context.Background(), "", nil)
				if calls := len(h.snapshot()); calls < 3 {
					t.Fatalf("upstream calls = %d, want retries before giving up", calls)
				}
				if got.count("codex.rate_limits") != 1 || got.count("codex.response.metadata") != 1 || got.count("server_is_overloaded\"") != 0 {
					t.Fatalf("metadata repeated or raw shed code leaked:\n%s", got.text())
				}
				failed, errorFrames := got.count(`"type":"response.failed"`), got.count(`"type":"error"`)
				if failed+errorFrames != 1 {
					t.Fatalf("terminals = %d failed + %d error, want exactly 1:\n%s", failed, errorFrames, got.text())
				}
				if route == prWSClient {
					// WS 入口沿用透传关闭时的收尾：error 帧 + 非正常关闭。
					if got.CloseError == "" {
						t.Fatalf("connection left open after exhausted retries:\n%s", got.text())
					}
					return
				}
				last := strings.TrimPrefix(got.Frames[len(got.Frames)-1], "data: ")
				if code := gjson.Get(last, "response.error.code").String(); got.Status != http.StatusOK || code != tc.code {
					t.Fatalf("status=%d code=%q, want 200 and %q: %s", got.Status, code, tc.code, last)
				}
			})
		}
	})
}

// 重试时已无号可用：同样必须是流内终态，不能往 SSE 里拼裸 JSON。
func TestPreflightRelayNoAccountLeftWritesStreamTerminal(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 5, accounts: 1}, func(_ int, account int64, emit func(string)) {
			emitAll(emit, prRateLimits(account), prFrame(`{"type":"response.failed","response":{"id":"resp_failed","status":"failed","error":{"type":"usage_limit_reached","code":"usage_limit_reached","message":"limit","resets_in_seconds":3600}}}`))
		})
		got := h.request(context.Background(), "", nil)
		if failed := got.count(`"type":"response.failed"`) + got.count(`"type":"error"`); failed != 1 {
			t.Fatalf("terminals = %d, want 1:\n%s", failed, got.text())
		}
		if route != prWSClient {
			for _, frame := range got.Frames {
				if !strings.HasPrefix(frame, "data: ") && !strings.HasPrefix(frame, ":") {
					t.Fatalf("non-SSE bytes in a committed stream: %q", frame)
				}
			}
		}
	})
}

// 确定性错误不重试，上游的错误码原样保留（客户端靠它触发压缩等处理）。
func TestPreflightRelayKeepsDeterministicErrorCode(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 3}, func(_ int, account int64, emit func(string)) {
			emitAll(emit, prRateLimits(account), prCreated("resp_toolong"), prFrame(prTooLongFailed))
		})
		got := h.request(context.Background(), "", nil)
		if len(h.snapshot()) != 1 || got.count("context_length_exceeded") != 1 || got.count("response.failed") != 1 || got.count("response.created") != 1 {
			t.Fatalf("calls=%d:\n%s", len(h.snapshot()), got.text())
		}
	})
}

// 先过载重试、再遇到确定性错误：仍然只有一个终态，错误码不丢。
func TestPreflightRelayDeterministicErrorAfterRetry(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 3}, func(n int, account int64, emit func(string)) {
			emit(prRateLimits(account))
			if n == 1 {
				emit(prOverload())
				return
			}
			emit(prFrame(prTooLongFailed))
		})
		got := h.request(context.Background(), "", nil)
		if len(h.snapshot()) != 2 || got.count("codex.rate_limits") != 1 || got.count("context_length_exceeded") != 1 || got.count("overloaded") != 0 {
			t.Fatalf("calls=%d:\n%s", len(h.snapshot()), got.text())
		}
	})
}

// 客户端收到元数据后断开：不再向上游发起重试。
func TestPreflightRelayClientDisconnectStopsRetry(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		gone, finished := make(chan struct{}), make(chan struct{})
		h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 5}, func(n int, account int64, emit func(string)) {
			emit(prRateLimits(account))
			if n == 1 {
				<-gone
				time.Sleep(50 * time.Millisecond) // 让服务端感知断开
				emit(prOverload())
				close(finished)
			}
		})
		ctx, cancel := context.WithCancel(context.Background())
		h.request(ctx, "", func(string) { cancel(); close(gone) })
		<-finished
		time.Sleep(150 * time.Millisecond)
		if calls := len(h.snapshot()); calls != 1 {
			t.Fatalf("upstream calls after disconnect = %d, want 1", calls)
		}
	})
}

// 透传关闭时行为不变：元数据等正文一起到，失败用真实状态码返回。
func TestPreflightRelayDisabledKeepsBufferedBehavior(t *testing.T) {
	for _, route := range []string{prHTTPClientWSUpstream, prHTTPClientHTTPUpstream, prHTTPClientRelay} {
		t.Run(route, func(t *testing.T) {
			h := newPRHarness(t, route, prOptions{maxRetries: 3}, func(n int, account int64, emit func(string)) {
				emit(prRateLimits(account))
				if n == 1 {
					emit(prOverload())
					return
				}
				emitAll(emit, prDelta("recovered-ok"), prCompleted("resp_ok"))
			})
			got := h.request(context.Background(), "", nil)
			second := h.snapshot()[1].account
			if got.count("codex.rate_limits") != 1 || got.count("limits-"+strconv.FormatInt(second, 10)) != 1 {
				t.Fatalf("buffered mode must deliver the winning attempt's own metadata:\n%s", got.text())
			}
			h.script = func(_ int, account int64, emit func(string)) {
				emitAll(emit, prRateLimits(account), prFrame(prTooLongFailed))
			}
			if got := h.request(context.Background(), "", nil); got.Status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400:\n%s", got.Status, got.text())
			}
		})
	}
}

// 重试关闭时 WS 客户端必须仍能收到上游的失败，不能被缓冲吞掉。
func TestPreflightRelayWSRetryDisabledStillDeliversFailure(t *testing.T) {
	for name, frames := range map[string]string{"error-eof": prFrame(prOverloadError), "error-failed": prOverload()} {
		t.Run(name, func(t *testing.T) {
			h := newPRHarness(t, prWSClient, prOptions{passthrough: true, noWSRetry: true}, func(_ int, account int64, emit func(string)) {
				emitAll(emit, prRateLimits(account), frames)
			})
			got := h.request(context.Background(), "", nil)
			if len(h.snapshot()) != 1 || got.count(`"type":"error"`)+got.count("response.failed") != 1 {
				t.Fatalf("calls=%d:\n%s", len(h.snapshot()), got.text())
			}
		})
	}
}

func prSuccess(account int64, emit func(string)) {
	emitAll(emit, prRateLimits(account), prMetadata(account), prCreated("resp_ok"), prDelta("recovered-ok"), prCompleted("resp_ok"))
}

func prShed(account int64, emit func(string)) {
	emitAll(emit, prRateLimits(account), prMetadata(account), prOverload())
}

// 粘性：看下一轮请求真正落在哪个号，并确认老号的会话状态不会发给新号。
func TestPreflightRelayAffinityAfterRetry(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		for _, tc := range []struct {
			name  string
			sheds int
		}{{"recovers-on-same-account", 1}, {"moves-to-new-account", 3}} {
			t.Run(tc.name, func(t *testing.T) {
				var home int64
				sheds := 0
				h := newPRHarness(t, route, prOptions{passthrough: true, maxRetries: 6}, func(n int, account int64, emit func(string)) {
					if n > 1 && account == home && sheds < tc.sheds {
						sheds++
						prShed(account, emit)
						return
					}
					prSuccess(account, emit)
				})
				h.request(context.Background(), "", nil) // 第一轮：建立粘性
				home = h.snapshot()[0].account
				oldState := "header-state-" + strconv.FormatInt(home, 10)

				got := h.request(context.Background(), oldState, nil) // 第二轮：老号过载
				if got.count("recovered-ok") != 1 || got.count("codex.rate_limits") != 1 {
					t.Fatalf("turn did not recover:\n%s", got.text())
				}
				calls := h.snapshot()
				winner := calls[len(calls)-1].account
				// WS 客户端入口过载即换号（既有行为）；HTTP 入口先在老号重试两次。
				wantHome := route != prWSClient && tc.sheds <= maxCapacityShedSameAccountRetries
				if (winner == home) != wantHome {
					t.Fatalf("winner=%d home=%d calls=%+v", winner, home, calls)
				}
				if route != prWSClient && got.TurnState != oldState {
					t.Fatalf("response turn-state = %q, want the first attempt's %q", got.TurnState, oldState)
				}

				// 归属记录必须仍指向老号：换到任何别的号都要剥掉这份状态。
				for id := range h.byID {
					headers := http.Header{codexTurnStateHeader: {oldState}}
					GuardCodexTurnStateEcho(sessionAffinityKey(h.session, 0), h.byID[id], headers)
					if kept := headers.Get(codexTurnStateHeader) != ""; kept != (id == home) {
						t.Fatalf("turn-state kept=%v for account %d, home=%d", kept, id, home)
					}
				}

				h.request(context.Background(), oldState, nil) // 第三轮：客户端带着老号状态回来
				for _, call := range h.snapshot()[1:] {
					if call.account != home && call.turnState != "" {
						t.Fatalf("turn-state of account %d was sent to account %d: %+v", home, call.account, h.snapshot())
					}
				}
				if last := h.snapshot()[len(h.snapshot())-1]; last.account != winner {
					t.Fatalf("next turn went to %d, want %d: %+v", last.account, winner, h.snapshot())
				}
			})
		}
	})
}

// 元数据帧里带出的 turn-state 同样归老号，即使响应头没有这个字段。
func TestPreflightRelayTracksTurnStateDeliveredInFrame(t *testing.T) {
	relay := preflightRelay{}
	account := prAccount(916901)
	attempt := relay.newAttempt()
	if attempt.delivered(account, []byte(strings.TrimSuffix(strings.TrimPrefix(prMetadata(916901), "data: "), "\n\n")), true, false, true) {
		t.Fatal("metadata counted as body")
	}
	const key = "pr-frame-state"
	t.Cleanup(func() { ClearCodexTurnStateProvenance(key) })
	relay.beginAttempt(key)
	for id, want := range map[int64]string{916901: "frame-state", 916902: ""} {
		headers := http.Header{codexTurnStateHeader: {"frame-state"}}
		GuardCodexTurnStateEcho(key, prAccount(id), headers)
		if got := headers.Get(codexTurnStateHeader); got != want {
			t.Fatalf("account %d echo = %q, want %q", id, got, want)
		}
	}
}

// 老号并发满时临时借号并经历一次重试，下一轮仍回老号。
func TestPreflightRelayBorrowedAccountKeepsHomeAffinity(t *testing.T) {
	run := func(t *testing.T, passthrough bool) []int64 {
		var home int64
		shed := false
		h := newPRHarness(t, prHTTPClientWSUpstream, prOptions{passthrough: passthrough, maxRetries: 6, concurrency: 1}, func(n int, account int64, emit func(string)) {
			if n > 1 && account != home && !shed {
				shed = true
				prShed(account, emit)
				return
			}
			prSuccess(account, emit)
		})
		h.request(context.Background(), "", nil)
		home = h.snapshot()[0].account
		h.byID[home].ActiveRequests.Add(1)
		if got := h.request(context.Background(), "", nil); got.count("recovered-ok") != 1 {
			t.Fatalf("borrowed turn did not recover:\n%s", got.text())
		}
		h.byID[home].ActiveRequests.Add(-1)
		h.request(context.Background(), "", nil)
		return h.accounts()
	}
	on, off := run(t, true), run(t, false)
	if on[len(on)-1] != on[0] || on[1] == on[0] {
		t.Fatalf("home affinity lost after borrowing: %v", on)
	}
	if off[len(off)-1] != off[0] {
		t.Fatalf("baseline borrowing changed: %v", off)
	}
}

// 全部失败后粘性解除；开着透传和关着透传的选号轨迹一致，续接请求（带 turn-state）也一致。
func TestPreflightRelayAccountTrailMatchesBufferedMode(t *testing.T) {
	forEachPRRoute(t, func(t *testing.T, route string) {
		for _, turnState := range []string{"", "continue"} {
			t.Run("turn-state="+turnState, func(t *testing.T) {
				trail := func(passthrough bool) string {
					failing := false
					h := newPRHarness(t, route, prOptions{passthrough: passthrough, maxRetries: 4, accounts: 3}, func(_ int, account int64, emit func(string)) {
						if failing {
							prShed(account, emit)
							return
						}
						prSuccess(account, emit)
					})
					h.session += turnState
					h.request(context.Background(), "", nil)
					home := h.snapshot()[0].account
					token := ""
					if turnState != "" {
						token = "header-state-" + strconv.FormatInt(home, 10)
					}
					failing = true
					h.request(context.Background(), token, nil)
					failing = false
					h.request(context.Background(), token, nil)
					var out strings.Builder
					for _, call := range h.snapshot() {
						role := "other"
						if call.account == home {
							role = "home"
						}
						_, _ = io.WriteString(&out, role+",")
					}
					return out.String()
				}
				on, off := trail(true), trail(false)
				if on != off {
					t.Fatalf("account trail differs:\n on=%s\noff=%s", on, off)
				}
				t.Log(on)
			})
		}
	})
}
