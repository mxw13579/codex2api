package auth

import (
	"cmp"
	"math"
	"math/rand"
	"time"
)

// 只有原生 Codex 轮询按可接新请求的基础并发分配份额。动态并发仍由
// 准入检查单独执行，避免用瞬时空闲数改变同一亲和键的首选账号。
func (a *Account) dispatchWeight(baseLimit int64) float64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.isNativeCodexBearerLocked() {
		return float64(max(1, baseLimit))
	}
	if a.BaseConcurrencyEffective == 0 && !a.MultiProxyEnabled() {
		return float64(a.effectiveBaseConcurrencyLocked(baseLimit))
	}
	return float64(a.newRequestCapacityLocked())
}

// 加权 rendezvous：U 为均匀散列值，log(U)/容量 最大者胜出。
// 同容量时顺序与直接比较散列值一致，调整一条线路只影响涉及该账号的键。
func affinityRank(hash uint64, weight float64) float64 {
	u := float64((hash>>11)+1) / (1 << 53)
	return math.Log(u) / weight
}

// 旧版扫描与懒加载共用同一套排序，完全同档时按容量做加权蓄水池抽样。
// 每个候选只检查一次，后加入的账号和先加入的账号有相同的单位容量份额。
type dispatchChoice struct {
	account  *Account
	limit    int64
	priority int64
	tier     int
	reset    time.Time
	score    float64
	load     float64
	weight   float64
}

func (best *dispatchChoice) consider(acc *Account, baseLimit int64, policy DispatchPolicy, mode string) {
	occupied := accountOccupiedRequests(acc)
	tier, _, score, limit := acc.schedulerSnapshotForPolicy(baseLimit, policy)
	if limit <= occupied {
		return
	}
	weight := 1.0
	if mode == schedulerModeRoundRobin {
		weight = acc.dispatchWeight(baseLimit)
		if weight == 0 {
			return
		}
	}
	candidate := dispatchChoice{
		account: acc, limit: limit, priority: acc.schedulerPriority(), tier: tierPriority(tier),
		score: score, load: float64(occupied) / weight, weight: weight,
	}
	if mode == SchedulerModeReset5hFirst && policy != DispatchPolicySpark {
		candidate.reset = acc.reset5hSchedulingDeadline(time.Now())
	}
	if best.account == nil {
		*best = candidate
		return
	}
	order := cmp.Or(
		cmp.Compare(candidate.priority, best.priority),
		cmp.Compare(candidate.tier, best.tier),
		compareReset5hDeadlines(best.reset, candidate.reset),
		cmp.Compare(candidate.score, best.score),
		cmp.Compare(best.load, candidate.load),
	)
	if order < 0 {
		return
	}
	if order == 0 {
		best.weight += weight
		if rand.Float64()*best.weight >= weight {
			return
		}
		candidate.weight = best.weight
	}
	*best = candidate
}
