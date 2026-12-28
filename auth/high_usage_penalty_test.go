package auth

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/database"
)

// 与线上一致：round_robin + strict 粘性 + 首绑散列。
func newHighUsageStore(t *testing.T, engine string, lazy, spread bool, threshold float64, penalty int, accounts ...*Account) *Store {
	t.Helper()
	store := NewStore(nil, nil, &database.SystemSettings{
		MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.4",
		SchedulerMode: "round_robin", SchedulerEngine: engine, LazyMode: lazy,
		AffinityMode: AffinityModeStrict, SessionAffinitySpread: spread,
		HighUsage7dThresholdPercent: threshold, HighUsageScorePenalty: penalty,
	})
	t.Cleanup(store.Stop)
	store.AddAccounts(accounts)
	return store
}

func highUsageAccount(id int64, usage7d float64) *Account {
	return &Account{
		DBID: id, AccessToken: "at-" + strconv.FormatInt(id, 10), PlanType: "prolite",
		UsagePercent7d: usage7d, UsagePercent7dValid: true, Reset7dAt: time.Now().Add(100 * time.Hour),
	}
}

func withCapacity(acc *Account, capacity int64) *Account {
	acc.BaseConcurrencyOverride = &capacity
	return acc
}

func withPriority(acc *Account, priority int64) *Account {
	acc.SchedulerPriority = priority
	return acc
}

func withBias(acc *Account, bias int64) *Account {
	acc.ScoreBiasOverride = &bias
	return acc
}

func highUsageKeyMap(t *testing.T, store *Store, keys int) map[string]int64 {
	t.Helper()
	got := make(map[string]int64, keys)
	for i := range keys {
		key := fmt.Sprintf("session-%d", i)
		acc, _ := store.NextForSession(key, 0, nil)
		if acc == nil {
			t.Fatalf("key %s selected no account", key)
		}
		got[key] = acc.DBID
		store.Release(acc)
	}
	return got
}

func highUsageCounts(mapping map[string]int64) map[int64]int {
	counts := map[int64]int{}
	for _, id := range mapping {
		counts[id]++
	}
	return counts
}

// 份额按「容量 ×（1 - 扣分/100）」分配，且只有原本落在扣分账号上的键会迁走；
// 扣分达到 100 时同层其他账号先分，整层都扣分时恢复按容量分摊。
func TestHighUsagePenaltyShrinksShareWithinPriority(t *testing.T) {
	const keys = 20000
	for _, lazy := range []bool{true, false} {
		for _, tc := range []struct {
			name       string
			penalty    int
			usages     []float64
			capacities []int64
			weights    []float64
		}{
			{"equal capacity", 80, []float64{95, 50, 50, 50}, []int64{4, 4, 4, 4}, []float64{0.8, 4, 4, 4}},
			{"half penalty", 50, []float64{95, 50, 50, 50}, []int64{4, 4, 4, 4}, []float64{2, 4, 4, 4}},
			{"large account", 80, []float64{95, 50, 50, 50}, []int64{16, 4, 4, 4}, []float64{3.2, 4, 4, 4}},
			{"small account", 80, []float64{50, 95, 50, 50}, []int64{16, 4, 4, 4}, []float64{16, 0.8, 4, 4}},
			{"every account", 80, []float64{95, 96, 97, 98}, []int64{16, 4, 4, 4}, []float64{16, 4, 4, 4}},
			{"every account, 500", 500, []float64{95, 96, 97, 98}, []int64{16, 4, 4, 4}, []float64{16, 4, 4, 4}},
			{"ranked last at 100", 100, []float64{95, 50, 50, 50}, []int64{16, 4, 4, 4}, []float64{0, 4, 4, 4}},
			{"ranked last at 500", 500, []float64{95, 50, 50, 50}, []int64{16, 4, 4, 4}, []float64{0, 4, 4, 4}},
		} {
			t.Run(fmt.Sprintf("%s/lazy=%t", tc.name, lazy), func(t *testing.T) {
				var accounts []*Account
				total := 0.0
				for i, usage := range tc.usages {
					accounts = append(accounts, withCapacity(highUsageAccount(int64(i+1), usage), tc.capacities[i]))
					total += tc.weights[i]
				}
				store := newHighUsageStore(t, "legacy", lazy, true, 0, tc.penalty, accounts...)
				before := highUsageKeyMap(t, store, keys)
				store.SetHighUsagePenalty(90, tc.penalty)
				after := highUsageKeyMap(t, store, keys)

				counts := highUsageCounts(after)
				for i, weight := range tc.weights {
					got, want := float64(counts[int64(i+1)])/keys, weight/total
					if math.Abs(got-want) > 0.015 {
						t.Errorf("account %d share = %.3f, want %.3f (counts %v)", i+1, got, want, counts)
					}
				}
				for key, id := range before {
					if after[key] != id && tc.usages[id-1] < 90 {
						t.Fatalf("%s moved from unpenalized account %d to %d", key, id, after[key])
					}
				}
			})
		}
	}
}

func TestHighUsagePenaltyMultiProxyShare(t *testing.T) {
	store, _ := newMultiProxyShareStore(t, "legacy", true)
	multi := store.FindByID(1)
	multi.mu.Lock()
	multi.UsagePercent7d, multi.UsagePercent7dValid, multi.Reset7dAt = 95, true, time.Now().Add(time.Hour)
	multi.mu.Unlock()
	store.SetHighUsagePenalty(90, 80)
	const keys = 20000
	counts := highUsageCounts(highUsageKeyMap(t, store, keys))
	// 容量 168/84/84，多代理账号扣 80 分后按 33.6 计。
	if got, want := float64(counts[1])/keys, 33.6/(33.6+84+84); math.Abs(got-want) > 0.015 {
		t.Fatalf("multi-proxy share = %.3f, want %.3f (%v)", got, want, counts)
	}
}

// 扣分只在同一调度优先级内生效：高优先级层哪怕全部被扣分，也先于低优先级的健康账号。
func TestHighUsagePenaltyNeverCrossesSchedulerPriority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		engine string
		lazy   bool
		spread bool
	}{
		{"spread lazy", "legacy", true, true}, {"spread", "legacy", false, true},
		{"score lazy", "legacy", true, false}, {"score", "legacy", false, false},
		{"indexed spread", "indexed", false, true}, {"indexed", "indexed", false, false},
		{"shadow", "shadow", false, false},
	} {
		for _, penalty := range []int{80, 1000} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, penalty), func(t *testing.T) {
				store := newHighUsageStore(t, tc.engine, tc.lazy, tc.spread, 90, penalty,
					withPriority(withCapacity(highUsageAccount(1, 95), 2), 10),
					withPriority(withCapacity(highUsageAccount(2, 99), 2), 10),
					withBias(withCapacity(highUsageAccount(3, 1), 8), 200),
				)
				for i := range 4 { // 高优先级层共 4 个并发，全部占满前不得下沉
					acc, _ := store.NextForSession(fmt.Sprintf("k-%d", i), 0, nil)
					if acc == nil || acc.DBID == 3 {
						t.Fatalf("selection %d = %v, want a high-priority account", i, acc)
					}
				}
				if acc, _ := store.NextForSession("overflow", 0, nil); acc == nil || acc.DBID != 3 {
					t.Fatalf("overflow selected %v, want 3", acc)
				}
				if got := store.FindByID(1).GetSchedulerPriority(); got != 10 {
					t.Fatalf("scheduler priority changed to %d", got)
				}
			})
		}
	}
}

// 扣 500 分：同层其他账号满了才轮到，但仍先于更低优先级的健康账号。
func TestHighUsageFullPenaltyRanksLastButStaysSelectable(t *testing.T) {
	for _, lazy := range []bool{true, false} {
		for _, spread := range []bool{true, false} {
			store := newHighUsageStore(t, "legacy", lazy, spread, 90, 500,
				withPriority(withCapacity(highUsageAccount(1, 95), 64), 10),
				withPriority(withCapacity(highUsageAccount(2, 50), 2), 10),
				withPriority(withCapacity(highUsageAccount(3, 50), 2), 10),
				withCapacity(highUsageAccount(4, 1), 8),
			)
			for i := range 4 {
				if acc, _ := store.NextForSession(fmt.Sprintf("k-%d", i), 0, nil); acc == nil || acc.DBID == 1 || acc.DBID == 4 {
					t.Fatalf("lazy=%t spread=%t selection %d = %v, want account 2 or 3 first", lazy, spread, i, acc)
				}
			}
			if acc, _ := store.NextForSession("next", 0, nil); acc == nil || acc.DBID != 1 {
				t.Fatalf("lazy=%t spread=%t selected %v, want account 1 before the lower priority layer", lazy, spread, acc)
			}
		}
	}
}

// 扣分是独立分量：+200 的号扣 500 后排在所有未扣分号（含 -200 的）之后，
// 而它自己的分数偏移既不被改写，也不参与合并或截断。
func TestHighUsagePenaltyIsIndependentOfScoreBias(t *testing.T) {
	for _, lazy := range []bool{true, false} {
		for _, spread := range []bool{true, false} {
			t.Run(fmt.Sprintf("lazy=%t/spread=%t", lazy, spread), func(t *testing.T) {
				store := newHighUsageStore(t, "legacy", lazy, spread, 0, 500,
					withBias(withCapacity(highUsageAccount(1, 95), 1), 200),
					withBias(withCapacity(highUsageAccount(2, 50), 1), -200),
					withCapacity(highUsageAccount(3, 50), 1),
				)
				acc := store.FindByID(1)
				off := acc.GetSchedulerDebugSnapshot(4)
				store.SetHighUsagePenalty(90, 500)
				on := acc.GetSchedulerDebugSnapshot(4)
				if !nearlyEqualFloat64(off.DispatchScore-on.DispatchScore, 500) || on.Breakdown.HighUsagePenalty != 500 {
					t.Fatalf("dispatch score %v -> %v (penalty %v), want -500", off.DispatchScore, on.DispatchScore, on.Breakdown.HighUsagePenalty)
				}
				if on.ScoreBiasOverride == nil || *on.ScoreBiasOverride != 200 || on.ScoreBiasEffective != 200 || *acc.ScoreBiasOverride != 200 {
					t.Fatalf("score bias changed: %+v", on)
				}
				for i := range 2 {
					if got, _ := store.NextForSession(fmt.Sprintf("k-%d", i), 0, nil); got == nil || got.DBID == 1 {
						t.Fatalf("selection %d = %v, want an unpenalized account first", i, got)
					}
				}
				if got, _ := store.NextForSession("last", 0, nil); got != acc {
					t.Fatalf("last selection = %v, want account 1", got)
				}
			})
		}
	}
}

func TestHighUsagePenaltyKeepsBoundSessions(t *testing.T) {
	for _, engine := range []string{"legacy", "indexed"} {
		store := newHighUsageStore(t, engine, engine == "legacy", true, 90, 500, highUsageAccount(1, 95), highUsageAccount(2, 10))
		high := store.FindByID(1)
		store.BindSessionAffinity("old", high, "")
		for range 5 {
			acc, _ := store.NextForSession("old", 0, nil)
			store.Release(acc)
			next, _ := store.NextForContinuationWithFilter("old", 0, nil, nil)
			store.Release(next)
			direct := store.TakePreferredAccountWithFilter(1, 0, nil, nil)
			store.Release(direct)
			if acc != high || next != high || direct != high {
				t.Fatalf("%s: bound=%v continuation=%v direct=%v, want account 1", engine, acc, next, direct)
			}
		}
	}
}

// 关闭时（阈值或扣分为 0）逐键与容量加权散列（原有行为）一致，调度分不变。
func TestHighUsagePenaltyDisabledKeepsSelection(t *testing.T) {
	want := func(key string, capacities []float64) int64 {
		best, bestRank := int64(0), math.Inf(-1)
		for i, capacity := range capacities {
			h := fnv.New64a()
			_, _ = h.Write([]byte(key + ":" + strconv.Itoa(i+1)))
			if rank := affinityRank(fmix64(h.Sum64()), capacity); rank > bestRank {
				best, bestRank = int64(i+1), rank
			}
		}
		return best
	}
	for _, setting := range []struct {
		threshold float64
		penalty   int
	}{{0, 500}, {50, 0}, {0, 0}} {
		store := newHighUsageStore(t, "legacy", true, true, setting.threshold, setting.penalty,
			withCapacity(highUsageAccount(1, 95), 8), highUsageAccount(2, 99), highUsageAccount(3, 10))
		for key, id := range highUsageKeyMap(t, store, 3000) {
			if expected := want(key, []float64{8, 4, 4}); id != expected {
				t.Fatalf("setting %+v: %s selected %d, want %d", setting, key, id, expected)
			}
		}
		acc := store.FindByID(1)
		if snapshot := acc.GetSchedulerDebugSnapshot(4); snapshot.Breakdown.HighUsagePenalty != 0 ||
			snapshot.DispatchScore != acc.dispatchScoreBeforeHighUsage {
			t.Fatalf("setting %+v changed the dispatch score: %+v", setting, snapshot)
		}
	}
}

func TestHighUsagePenaltyConditions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		usage  float64
		mutate func(*Account)
		want   float64
	}{
		{name: "just below threshold", usage: 89.9},
		{name: "exactly at threshold", usage: 90, want: 500},
		{name: "above threshold", usage: 95, want: 500},
		{name: "reset time unknown", usage: 95, mutate: func(a *Account) { a.Reset7dAt = time.Time{} }, want: 500},
		{name: "free plan", usage: 95, mutate: func(a *Account) { a.PlanType = "free" }, want: 500},
		{name: "window reset", usage: 95, mutate: func(a *Account) { a.Reset7dAt = time.Now().Add(-time.Minute) }},
		{name: "usage unknown", usage: 95, mutate: func(a *Account) { a.UsagePercent7dValid = false }},
		{name: "credits", usage: 95, mutate: func(a *Account) {
			a.CreditEnabled, a.CreditSkipUsageWindow, a.CreditsValid, a.CreditsUnlimited = true, true, true, true
		}},
		{name: "relay", usage: 95, mutate: func(a *Account) {
			a.UpstreamType, a.BaseURL, a.APIKey = UpstreamOpenAIResponses, "https://relay.test", "k"
		}},
		{name: "claude", usage: 95, mutate: func(a *Account) { a.UpstreamType = UpstreamClaude }},
		{name: "grok", usage: 95, mutate: func(a *Account) { a.UpstreamType = UpstreamGrok }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acc := highUsageAccount(1, tc.usage)
			if tc.mutate != nil {
				tc.mutate(acc)
			}
			store := newHighUsageStore(t, "legacy", true, true, 0, 500, acc)
			off := acc.GetSchedulerDebugSnapshot(4)
			store.SetHighUsagePenalty(90, 500)
			on := acc.GetSchedulerDebugSnapshot(4)
			// 紧迫加分随时间连续变化，两次快照之间允许极小误差。
			if on.Breakdown.HighUsagePenalty != tc.want || math.Abs(off.DispatchScore-on.DispatchScore-tc.want) > 0.01 {
				t.Fatalf("penalty = %v, score %v -> %v, want -%v", on.Breakdown.HighUsagePenalty, off.DispatchScore, on.DispatchScore, tc.want)
			}
			if on.SchedulerScore != off.SchedulerScore || on.HealthTier != off.HealthTier ||
				on.DynamicConcurrencyLimit != off.DynamicConcurrencyLimit || on.ScoreBiasEffective != off.ScoreBiasEffective {
				t.Fatalf("penalty changed health or capacity: %+v -> %+v", off, on)
			}
		})
	}
}

// 分数恰好扣到 0 时，调度快照不能把它当成「尚未计算」而退回扣分前的分数。
func TestHighUsagePenaltyZeroScoreIsNotTreatedAsMissing(t *testing.T) {
	acc := highUsageAccount(1, 95)
	acc.PlanType = "free" // 没有随时间变化的加分，扣分前是整数
	store := newHighUsageStore(t, "indexed", false, false, 0, 500, acc)
	before := acc.GetDispatchScore()
	if before <= 0 || before != math.Trunc(before) {
		t.Fatalf("fixture score = %v, want a positive integer", before)
	}
	store.SetHighUsagePenalty(90, int(before))
	if _, got, _, _, _ := acc.fastSchedulerSnapshot(4, time.Now()); math.Abs(got) > 1e-6 {
		t.Fatalf("score = %v, want about 0", got)
	}
}

func indexedDispatchScore(t *testing.T, scheduler *FastScheduler, id int64) float64 {
	t.Helper()
	scheduler.mu.RLock()
	defer scheduler.mu.RUnlock()
	pos, ok := scheduler.positions[id]
	if !ok {
		t.Fatalf("account %d is not indexed", id)
	}
	return scheduler.buckets[pos.tier][pos.index].dispatchScore
}

func TestHighUsagePenaltyRefreshesIndexedScores(t *testing.T) {
	store := newHighUsageStore(t, "indexed", false, true, 0, 500, highUsageAccount(1, 95), highUsageAccount(2, 50))
	before := indexedDispatchScore(t, store.getFastScheduler(), 1)
	store.SetHighUsagePenalty(90, 500)
	if got := indexedDispatchScore(t, store.getFastScheduler(), 1); math.Abs(before-got-500) > 0.01 {
		t.Fatalf("indexed score %v -> %v, want -500", before, got)
	}
	store.SetHighUsagePenalty(0, 500)
	if got := indexedDispatchScore(t, store.getFastScheduler(), 1); math.Abs(before-got) > 0.01 {
		t.Fatalf("indexed score after disabling = %v, want %v", got, before)
	}
}

// 按 API Key 缓存的子索引也要随设置更新。
func TestHighUsagePenaltyRefreshesRoutingSchedulers(t *testing.T) {
	const apiKeyID int64 = 7
	store := newIndexedRoutingTestStore(sparseRoutingAccounts(16, 9))
	store.SetAPIKeyAllowedGroups(apiKeyID, []int64{9})
	acc := highUsageAccount(100, 95)
	acc.GroupIDs = []int64{9}
	store.AddAccount(acc)
	before := indexedDispatchScore(t, store.routingFastScheduler(apiKeyID), 100)
	store.SetHighUsagePenalty(90, 500)
	routing := store.routingFastScheduler(apiKeyID)
	if routing == store.getFastScheduler() {
		t.Fatal("fixture did not build a per-key scheduler")
	}
	if got := indexedDispatchScore(t, routing, 100); math.Abs(before-got-500) > 0.01 {
		t.Fatalf("routing score %v -> %v, want -500", before, got)
	}
}

// 免费套餐在 indexed 下平时用缓存分数；7 天窗口一重置，扣分必须随之取消。
func TestHighUsagePenaltyClearsAfterWindowReset(t *testing.T) {
	acc := highUsageAccount(1, 95)
	acc.PlanType = "free"
	store := newHighUsageStore(t, "indexed", false, true, 90, 500, acc)
	_, penalized, _, _, _ := acc.fastSchedulerSnapshot(4, time.Now())
	acc.mu.Lock()
	acc.Reset7dAt = time.Now().Add(-time.Second)
	acc.mu.Unlock()
	store.fastSchedulerUpdate(acc)
	if got := indexedDispatchScore(t, store.getFastScheduler(), 1); penalized > 0 || got <= 0 {
		t.Fatalf("score = %v after the window reset (was %v), want the penalty removed", got, penalized)
	}
}

func TestHighUsagePenaltyIgnoresSpark(t *testing.T) {
	sparkAccount := func(id int64) *Account {
		acc := highUsageAccount(id, 95)
		acc.PlanType = "pro"
		acc.TotalRequests.Store(100) // 避免选号过程中跨过 ProvenBonus 门槛
		acc.UsagePercentSpark, acc.UsagePercentSparkValid, acc.ResetSparkAt = 10, true, time.Now().Add(time.Hour)
		return acc
	}
	healthy := sparkAccount(2)
	healthy.UsagePercent7d = 50
	store := newHighUsageStore(t, "legacy", false, true, 0, 500, sparkAccount(1), healthy)
	pick := func() map[string]int64 {
		got := map[string]int64{}
		for i := range 400 {
			key := fmt.Sprintf("spark-%d", i)
			acc, _ := store.NextForSessionWithDispatch(key, 0, nil, nil, DispatchPolicySpark)
			if acc == nil {
				t.Fatal("spark selected no account")
			}
			got[key] = acc.DBID
			store.Release(acc)
		}
		return got
	}
	before := pick()
	_, _, scoreBefore, _ := store.FindByID(1).schedulerSnapshotForPolicy(4, DispatchPolicySpark)
	store.SetHighUsagePenalty(90, 500)
	after := pick()
	if _, _, got, _ := store.FindByID(1).schedulerSnapshotForPolicy(4, DispatchPolicySpark); math.Abs(got-scoreBefore) > 0.01 {
		t.Fatalf("spark score %v -> %v", scoreBefore, got)
	}
	for key, id := range before {
		if after[key] != id {
			t.Fatalf("spark key %s moved from %d to %d", key, id, after[key])
		}
	}
}

func TestHighUsagePolicyNormalizationAndDetachedAccounts(t *testing.T) {
	store := newHighUsageStore(t, "legacy", true, true, 0, 0)
	for _, tc := range []struct {
		threshold, wantThreshold float64
		penalty, wantPenalty     int
	}{{-1, 0, -1, 0}, {101, 100, 1001, 1000}, {math.NaN(), 0, 500, 500}, {0.5, 0.5, 1, 1}} {
		store.SetHighUsagePenalty(tc.threshold, tc.penalty)
		if threshold, penalty := store.GetHighUsagePenalty(); threshold != tc.wantThreshold || penalty != tc.wantPenalty {
			t.Fatalf("Set(%v, %d) = %v, %d", tc.threshold, tc.penalty, threshold, penalty)
		}
	}
	// 没有挂到 Store 上的账号不扣分，也不会崩溃。
	if got := highUsageAccount(1, 99).GetSchedulerDebugSnapshot(4).Breakdown.HighUsagePenalty; got != 0 {
		t.Fatalf("detached account penalty = %v", got)
	}
}

// 其他实例通过设置事件或定期对账读到新设置，已加载账号的分数一并更新。
func TestHighUsagePenaltySyncsAcrossReplicas(t *testing.T) {
	db := newTransient429PolicyTestDB(t)
	replica, _ := newTransient429PolicyTestStore(t, db, nil)
	acc := highUsageAccount(9001, 95)
	replica.AddAccount(acc)
	settings, err := db.GetSystemSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if settings == nil {
		settings = &database.SystemSettings{MaxConcurrency: 1}
	}
	base := acc.GetDispatchScore()
	for _, threshold := range []float64{90, 0} {
		settings.HighUsage7dThresholdPercent, settings.HighUsageScorePenalty = threshold, 700
		if err := db.UpdateSystemSettings(context.Background(), settings); err != nil {
			t.Fatal(err)
		}
		if err := replica.reconcileSchedulerSettings(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got, penalty := replica.GetHighUsagePenalty(); got != threshold || penalty != 700 {
			t.Fatalf("replica setting = %v/%d, want %v/700", got, penalty, threshold)
		}
		want := base
		if threshold > 0 {
			want -= 700
		}
		if got := acc.GetDispatchScore(); math.Abs(got-want) > 0.01 {
			t.Fatalf("cached score = %v, want %v", got, want)
		}
	}
}

func TestHighUsagePenaltyAddsNoAllocations(t *testing.T) {
	store := newHighUsageStore(t, "legacy", true, true, 0, 500, highUsageAccount(1, 95), highUsageAccount(2, 95))
	measure := func() float64 {
		return testing.AllocsPerRun(200, func() {
			acc, _ := store.NextForSession("k", 0, nil)
			store.Release(acc)
		})
	}
	off := measure()
	store.SetHighUsagePenalty(90, 500)
	if on := measure(); on != off {
		t.Fatalf("allocations off=%v on=%v, want equal", off, on)
	}
}

func TestHighUsagePenaltyConcurrentUpdates(t *testing.T) {
	for _, engine := range []string{"legacy", "indexed", "shadow"} {
		t.Run(engine, func(t *testing.T) {
			store := newHighUsageStore(t, engine, false, true, 90, 500,
				withCapacity(highUsageAccount(1, 95), 64), withCapacity(highUsageAccount(2, 50), 64), withCapacity(highUsageAccount(3, 95), 64))
			var wg sync.WaitGroup
			for w := range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range 80 {
						acc, _ := store.NextForSession(fmt.Sprintf("c-%d-%d", w, i), 0, nil)
						if acc == nil {
							t.Error("selected no account")
							return
						}
						if i%8 == 0 {
							acc.SetUsagePercent7d(float64(80 + i%20))
							store.fastSchedulerUpdate(acc)
						}
						store.Release(acc)
					}
				}()
			}
			for i := range 60 {
				store.SetHighUsagePenalty(float64(i%3)*45, 50+i*10)
				if i%20 == 0 {
					store.AddAccount(highUsageAccount(int64(100+i), 95))
				}
			}
			wg.Wait()
		})
	}
}
