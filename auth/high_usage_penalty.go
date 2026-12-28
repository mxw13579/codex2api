package auth

import (
	"cmp"
	"math"
	"sync/atomic"
	"time"
)

const maxHighUsageScorePenalty = 1000

// highUsagePolicy 是「7 天用量偏高时额外扣分」的全局设置。它是独立的计算分量：
// 不读写账号的分数偏移（score_bias_override）和调度优先级，也不影响健康档位，
// 只在同一调度优先级、同一健康档位内影响新会话的分配。
type highUsagePolicy struct {
	thresholdPercent float64 // 7 天已用百分比达到该值时扣分，0 = 关闭
	penalty          int     // 额外扣多少分，0 = 关闭
}

func normalizeHighUsagePolicy(thresholdPercent float64, penalty int) highUsagePolicy {
	if math.IsNaN(thresholdPercent) {
		thresholdPercent = 0
	}
	return highUsagePolicy{
		thresholdPercent: min(max(thresholdPercent, 0), 100),
		penalty:          min(max(penalty, 0), maxHighUsageScorePenalty),
	}
}

// SetHighUsagePenalty 更新高用量扣分设置，并立即刷新各账号缓存的调度分。
func (s *Store) SetHighUsagePenalty(thresholdPercent float64, penalty int) {
	if s == nil {
		return
	}
	next := normalizeHighUsagePolicy(thresholdPercent, penalty)
	if previous := s.highUsagePolicy.Swap(&next); previous != nil && *previous == next {
		return
	}
	s.recomputeAllAccountSchedulerState()
	s.invalidateRoutingSchedulers()
	for _, acc := range s.accountSnapshotAccounts() {
		s.fastSchedulerUpdate(acc)
	}
}

func (s *Store) GetHighUsagePenalty() (thresholdPercent float64, penalty int) {
	if s == nil {
		return 0, 0
	}
	if policy := s.highUsagePolicy.Load(); policy != nil {
		return policy.thresholdPercent, policy.penalty
	}
	return 0, 0
}

// highUsageAccountState 是账号上的高用量扣分状态，除 policy 指向的内容外都受 a.mu 保护。
type highUsageAccountState struct {
	highUsagePolicy              *atomic.Pointer[highUsagePolicy]
	highUsagePenalty             float64
	dispatchScoreBeforeHighUsage float64
}

// bindHighUsagePolicyLocked 让账号直接读取 Store 当前的设置，改设置与加载账号并发时
// 也不会留下旧副本。调用方需持有 a.mu。
func (a *Account) bindHighUsagePolicyLocked(s *Store) {
	if s == nil {
		a.highUsagePolicy = nil
		return
	}
	a.highUsagePolicy = &s.highUsagePolicy
}

// computeHighUsagePenaltyLocked 返回账号此刻应额外扣的分数。只看原生 Codex 账号的
// 7 天窗口；用量未知、窗口已重置或正在用积分顶替时不扣。
func (a *Account) computeHighUsagePenaltyLocked(now time.Time) float64 {
	if a.highUsagePolicy == nil {
		return 0
	}
	policy := a.highUsagePolicy.Load()
	if policy == nil || policy.thresholdPercent <= 0 || policy.penalty <= 0 ||
		!a.UsagePercent7dValid || a.UsagePercent7d < policy.thresholdPercent {
		return 0
	}
	if !a.Reset7dAt.IsZero() && !now.Before(a.Reset7dAt) {
		return 0
	}
	if !a.isNativeCodexBearerLocked() || a.creditSkipsUsageWindowLocked() {
		return 0
	}
	return float64(policy.penalty)
}

// applyHighUsagePenaltyLocked 从调度分中减去完整扣分，并保留扣分前的分数供 Spark 使用。
func (a *Account) applyHighUsagePenaltyLocked(dispatchScore float64, now time.Time) float64 {
	a.highUsagePenalty = a.computeHighUsagePenaltyLocked(now)
	a.dispatchScoreBeforeHighUsage = dispatchScore
	if a.highUsagePenalty == 0 {
		return dispatchScore
	}
	dispatchScore -= a.highUsagePenalty
	if dispatchScore == 0 {
		// 调度快照和管理端把 0 当成「尚未计算」并改用扣分前的分数；恰好扣到 0 时
		// 用一个可忽略的非零值避开，否则扣分会失效。
		dispatchScore = -1e-9
	}
	return dispatchScore
}

// highUsagePenaltyApplied 返回最近一次重算时扣掉的分数。
func (a *Account) highUsagePenaltyApplied() float64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.highUsagePenalty
}

// withoutHighUsagePenalty 还原扣分前的调度分。Spark 请求不看 7 天额度，不应受扣分影响。
func (a *Account) withoutHighUsagePenalty(score float64) float64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.highUsagePenalty == 0 {
		return score
	}
	return cmp.Or(a.dispatchScoreBeforeHighUsage, a.SchedulerScore)
}
