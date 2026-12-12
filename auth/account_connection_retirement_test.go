package auth

import (
	"slices"
	"testing"

	"github.com/codex2api/database"
)

func TestAccountConnectionRetirement(t *testing.T) {
	s := NewStore(nil, nil, nil)
	var retired []int64
	s.SetAccountConnectionRetirer(func(id int64, _ ...string) {
		if acc := s.FindByID(id); acc != nil {
			// 清理可能读账号快照，调用方必须先释放账号锁。
			_ = acc.GetProxyURL()
		}
		retired = append(retired, id)
	})
	a := &Account{DBID: 1, ProxyURL: "http://first.invalid"}
	b := &Account{DBID: 2}
	s.AddAccounts([]*Account{a, b})
	s.ApplyAccountProxyURL(1, " http://first.invalid ")
	s.ApplyAccountEnabled(1, true)
	s.ClearAccountProxyURLIfMatches(1, []string{"http://other.invalid"})
	if len(retired) != 0 {
		t.Fatalf("unchanged account retired: %v", retired)
	}
	s.ApplyAccountProxyURL(1, "http://second.invalid")
	s.ClearAccountProxyURLIfMatches(1, []string{"http://second.invalid"})
	s.ApplyAccountEnabled(2, false)
	s.ApplyAccountEnabled(2, false)
	s.ApplyAccountEnabled(2, true)
	s.RemoveAccount(1)
	s.RemoveAccounts([]int64{1, 2, 2})
	if !slices.Equal(retired, []int64{1, 1, 2, 1, 2}) {
		t.Fatalf("retired accounts = %v", retired)
	}
}

func TestAccountConnectionRetirementConfigUpdates(t *testing.T) {
	s := NewStore(nil, nil, nil)
	var retired []int64
	s.SetAccountConnectionRetirer(func(id int64, _ ...string) { retired = append(retired, id) })
	s.AddAccounts([]*Account{
		{DBID: 1, UpstreamType: UpstreamOpenAIResponses},
		{DBID: 2, UpstreamType: UpstreamGrok},
		{DBID: 3, UpstreamType: UpstreamOpenCode, APIKey: "fixture"},
	})
	const proxyURL = "http://new.invalid"
	for range 2 {
		s.ApplyOpenAIResponsesConfig(1, "", "", nil, "", "", "", proxyURL)
		s.ApplyGrokConfig(2, "", "", nil, "", proxyURL)
		s.ApplyOpenCodeAccountRow(&database.AccountRow{ID: 3, ProxyURL: proxyURL})
	}
	if !slices.Equal(retired, []int64{1, 2, 3}) {
		t.Fatalf("retired accounts = %v", retired)
	}
}

func TestAccountConnectionRetirementOutbox(t *testing.T) {
	s := NewStore(nil, nil, nil)
	var retired []int64
	s.SetAccountConnectionRetirer(func(id int64, _ ...string) { retired = append(retired, id) })
	current := &Account{DBID: 3}
	s.AddAccount(current)
	fresh := &Account{DBID: 3, ProxyURL: "http://new.invalid"}
	s.applyPersistentAccountSnapshot(current, fresh, true)
	s.applyPersistentAccountSnapshot(current, fresh, true)
	s.applyPersistentAccountSnapshot(current, fresh, false)
	s.applyPersistentAccountSnapshot(current, fresh, false)
	s.applyPersistentAccountSnapshot(current, fresh, true)
	if !slices.Equal(retired, []int64{3, 3}) {
		t.Fatalf("retired accounts = %v", retired)
	}
}
