package auth

import (
	"fmt"
	"math"
	"math/rand"
	"testing"

	"github.com/codex2api/database"
)

func newSpreadTestStore(t *testing.T, accounts int) *Store {
	t.Helper()
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.4"})
	for i := 1; i <= accounts; i++ {
		store.AddAccount(&Account{DBID: int64(i), AccessToken: fmt.Sprintf("at-%d", i), PlanType: "plus"})
	}
	store.SetSessionAffinitySpread(true)
	return store
}

// 同一亲和键在号池不变时恒命中同一账号(幂等一一绑定,issue #484 诉求)。
func TestFreshAffinitySpreadDeterministic(t *testing.T) {
	store := newSpreadTestStore(t, 3)

	var first int64
	for i := 0; i < 5; i++ {
		acc := store.nextAccountForFreshAffinity("affinity-pro-01", 0, nil, nil)
		if acc == nil {
			t.Fatal("no account selected")
		}
		if first == 0 {
			first = acc.DBID
		} else if acc.DBID != first {
			t.Fatalf("selection drifted: got %d, want stable %d", acc.DBID, first)
		}
		store.Release(acc)
	}
}

// 不同亲和键在候选账号上均匀摊开,不再全部涌向同一账号——这就是 issue #484
// 里 10 个下游键 90% 聚到一个账号的对照场景。
func TestFreshAffinitySpreadDistributes(t *testing.T) {
	store := newSpreadTestStore(t, 3)

	distribution := make(map[int64]int)
	for i := 1; i <= 10; i++ {
		key := fmt.Sprintf("affinity-pro-%02d", i)
		acc := store.nextAccountForFreshAffinity(key, 0, nil, nil)
		if acc == nil {
			t.Fatalf("key %s selected no account", key)
		}
		distribution[acc.DBID]++
		store.Release(acc)
	}
	if len(distribution) < 2 {
		t.Fatalf("10 keys all landed on one account: %v", distribution)
	}
	for id, count := range distribution {
		if count > 7 {
			t.Fatalf("account %d took %d/10 keys, distribution too skewed: %v", id, count, distribution)
		}
	}
}

// 哈希首选被占满时确定性顺延到哈希序下一名;释放后新绑定回到首选。
func TestFreshAffinitySpreadFallsThroughWhenTopBusy(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 1, TestConcurrency: 1, TestModel: "gpt-5.4"})
	for i := 1; i <= 3; i++ {
		store.AddAccount(&Account{DBID: int64(i), AccessToken: fmt.Sprintf("at-%d", i), PlanType: "plus"})
	}
	store.SetSessionAffinitySpread(true)

	const key = "affinity-fallthrough"
	top := store.nextAccountForFreshAffinity(key, 0, nil, nil)
	if top == nil {
		t.Fatal("no account selected")
	}
	// 首选被占满(MaxConcurrency=1),同键再选必须顺延到别的账号而不是失败。
	second := store.nextAccountForFreshAffinity(key, 0, nil, nil)
	if second == nil {
		t.Fatal("expected fall-through account while top is busy")
	}
	if second.DBID == top.DBID {
		t.Fatalf("fall-through returned the busy account %d", top.DBID)
	}
	store.Release(second)
	store.Release(top)

	again := store.nextAccountForFreshAffinity(key, 0, nil, nil)
	if again == nil || again.DBID != top.DBID {
		t.Fatalf("after release selection = %v, want hash-top %d", again, top.DBID)
	}
	store.Release(again)
}

// 调度优先级严格分层:低优先级账号即使哈希更大也不得越过高优先级层。
func TestFreshAffinitySpreadHonorsSchedulerPriority(t *testing.T) {
	store := newSpreadTestStore(t, 3)
	priority := store.FindByID(2)
	if priority == nil {
		t.Fatal("account 2 missing")
	}
	priority.SetSchedulerPriority(10)

	for i := 1; i <= 6; i++ {
		key := fmt.Sprintf("affinity-prio-%d", i)
		acc := store.nextAccountForFreshAffinity(key, 0, nil, nil)
		if acc == nil {
			t.Fatalf("key %s selected no account", key)
		}
		if acc.DBID != 2 {
			t.Fatalf("key %s bypassed high-priority account, got %d", key, acc.DBID)
		}
		store.Release(acc)
	}
}

// 开关关闭时走原有调度路径;默认值为关。
func TestFreshAffinitySpreadDisabledFallsBack(t *testing.T) {
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.4"})
	store.AddAccount(&Account{DBID: 1, AccessToken: "at-1", PlanType: "plus"})
	if store.GetSessionAffinitySpread() {
		t.Fatal("spread should default to disabled")
	}
	acc := store.nextAccountForFreshAffinity("affinity-any", 0, nil, nil)
	if acc == nil {
		t.Fatal("disabled spread should still return an account via the classic scheduler")
	}
	store.Release(acc)
}

// 全链路:经 NextForSessionWithFilter 的新键选号散开,复用路径仍粘住绑定账号。
func TestNextForSessionWithFilterSpreadsFreshKeys(t *testing.T) {
	store := newSpreadTestStore(t, 3)

	bound := make(map[string]int64)
	distribution := make(map[int64]int)
	for i := 1; i <= 9; i++ {
		key := fmt.Sprintf("session-%d", i)
		acc, _ := store.NextForSessionWithFilter(key, 0, nil, nil)
		if acc == nil {
			t.Fatalf("key %s got no account", key)
		}
		store.BindSessionAffinity(key, acc, "")
		bound[key] = acc.DBID
		distribution[acc.DBID]++
		store.Release(acc)
	}
	if len(distribution) < 2 {
		t.Fatalf("fresh keys all clustered: %v", distribution)
	}
	// 复用:已绑定的键仍回到原账号。
	for key, want := range bound {
		acc, _ := store.NextForSessionWithFilter(key, 0, nil, nil)
		if acc == nil || acc.DBID != want {
			t.Fatalf("key %s rebound to %v, want sticky %d", key, acc, want)
		}
		store.Release(acc)
	}
}

// newSpreadTestStoreWithIDs 按给定 DBID 建号池(默认 legacy 引擎)并打开散列开关。
func newSpreadTestStoreWithIDs(t *testing.T, ids []int64) *Store {
	t.Helper()
	store := NewStore(nil, nil, &database.SystemSettings{MaxConcurrency: 4, TestConcurrency: 1, TestModel: "gpt-5.4"})
	t.Cleanup(store.Stop)
	for _, id := range ids {
		store.AddAccount(&Account{DBID: id, AccessToken: fmt.Sprintf("at-%d", id), PlanType: "plus"})
	}
	store.SetSessionAffinitySpread(true)
	return store
}

// spreadTestAccountIDs 返回 [first, first+n) 的连续 DBID。
func spreadTestAccountIDs(first int64, n int) []int64 {
	ids := make([]int64, n)
	for i := range ids {
		ids[i] = first + int64(i)
	}
	return ids
}

// spreadTestSessionKeys 生成 n 个确定性的、形态接近线上的亲和键:
// UUID v4 样式 + "::api-key:1" 后缀。
func spreadTestSessionKeys(n int) []string {
	rng := rand.New(rand.NewSource(20261204))
	keys := make([]string, n)
	for i := range keys {
		hi, lo := rng.Uint64(), rng.Uint64()
		keys[i] = fmt.Sprintf("%08x-%04x-4%03x-%x%03x-%012x::api-key:1",
			hi>>32, (hi>>16)&0xffff, hi&0x0fff, 8|((lo>>62)&0x3), (lo>>48)&0x0fff, lo&0xffffffffffff)
	}
	return keys
}

// freshAffinityAssignments 对每个键做一次新会话选号并立即释放,返回各键选中的 DBID。
func freshAffinityAssignments(t *testing.T, store *Store, keys []string) []int64 {
	t.Helper()
	assigned := make([]int64, len(keys))
	for i, key := range keys {
		acc := store.nextAccountForFreshAffinity(key, 0, nil, nil)
		if acc == nil {
			t.Fatalf("key %s selected no account", key)
		}
		assigned[i] = acc.DBID
		store.Release(acc)
	}
	return assigned
}

// 同层账号的新会话份额必须与账号编号无关:连续编号(线上 2087–2091 曾得到
// 25%/25%/0%/50%/0%)、小编号、分散编号、6 个连续编号都应各自接近 1/N。
func TestFreshAffinitySpreadUniformAcrossAccountIDs(t *testing.T) {
	const tolerance = 0.04
	keys := spreadTestSessionKeys(6000)
	cases := []struct {
		name string
		ids  []int64
	}{
		{name: "contiguous-2087-2091", ids: spreadTestAccountIDs(2087, 5)},
		{name: "small-1-5", ids: spreadTestAccountIDs(1, 5)},
		{name: "scattered", ids: []int64{3, 17, 42, 108, 999}},
		{name: "contiguous-2087-2092", ids: spreadTestAccountIDs(2087, 6)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newSpreadTestStoreWithIDs(t, tc.ids)
			counts := make(map[int64]int, len(tc.ids))
			for _, id := range freshAffinityAssignments(t, store, keys) {
				counts[id]++
			}
			want := 1 / float64(len(tc.ids))
			for _, id := range tc.ids {
				share := float64(counts[id]) / float64(len(keys))
				t.Logf("account %d: %d/%d = %.2f%%", id, counts[id], len(keys), share*100)
				if math.Abs(share-want) > tolerance {
					t.Errorf("account %d share %.2f%%, want %.2f%% ± %.0f%%", id, share*100, want*100, tolerance*100)
				}
			}
		})
	}
}

// 号池加一个号时,只有改选到新号的键发生迁移(HRW 最小迁移),迁移量约 1/6,
// 且从每个老号身上取走的量大致相当,不会只掏空某一个老号。
func TestFreshAffinitySpreadMinimalMigrationOnAccountAdd(t *testing.T) {
	keys := spreadTestSessionKeys(6000)
	oldIDs := spreadTestAccountIDs(2087, 5)
	const newID = int64(2092)

	store := newSpreadTestStoreWithIDs(t, oldIDs)
	before := freshAffinityAssignments(t, store, keys)
	// 迁移对比的前提:号池不变时整批键的选号完全确定。
	for i, id := range freshAffinityAssignments(t, store, keys) {
		if id != before[i] {
			t.Fatalf("key %s drifted from %d to %d with an unchanged pool", keys[i], before[i], id)
		}
	}

	store.AddAccount(&Account{DBID: newID, AccessToken: fmt.Sprintf("at-%d", newID), PlanType: "plus"})
	after := freshAffinityAssignments(t, store, keys)

	moved, crossMoved := 0, 0
	movedFrom := make(map[int64]int, len(oldIDs))
	for i := range keys {
		if after[i] == before[i] {
			continue
		}
		if after[i] != newID {
			if crossMoved == 0 {
				t.Errorf("key %s migrated between old accounts: %d -> %d", keys[i], before[i], after[i])
			}
			crossMoved++
			continue
		}
		moved++
		movedFrom[before[i]]++
	}
	if crossMoved > 0 {
		t.Errorf("%d keys migrated between old accounts, want 0", crossMoved)
	}

	ratio := float64(moved) / float64(len(keys))
	t.Logf("moved to new account: %d/%d = %.2f%%", moved, len(keys), ratio*100)
	if want := 1.0 / 6; math.Abs(ratio-want) > 0.04 {
		t.Errorf("migration ratio %.2f%%, want %.2f%% ± 4%%", ratio*100, want*100)
	}
	for _, id := range oldIDs {
		var part float64
		if moved > 0 {
			part = float64(movedFrom[id]) / float64(moved)
		}
		t.Logf("moved from account %d: %d (%.2f%% of moved)", id, movedFrom[id], part*100)
		if part > 0.35 {
			t.Errorf("account %d gave up %.2f%% of migrated keys, want <= 35%%", id, part*100)
		}
	}
}
