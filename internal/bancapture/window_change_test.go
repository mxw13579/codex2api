package bancapture

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// windowScenario drives one account's conversation minute by minute with the
// worker's prune cadence, changing the rolling window at the given minutes,
// and saves after every prune: every saved record must rebuild completely.
func windowScenario(t *testing.T, startW int, changes map[int]int, minutes int) *Manager {
	t.Helper()
	start := time.Date(2026, 12, 6, 22, 0, 0, 0, time.UTC)
	now := start
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	cfg.RollingWindowMinutes = startW
	m := newStoreTestManager(t, cfg, &now)
	rng := rand.New(rand.NewPCG(uint64(startW), 77))
	s := newTestSession(rng)
	for range 20 {
		s.items = append(s.items, textItem(rng, 1500))
	}
	want := map[string]expectedRecord{}
	for step := 0; step < minutes*2; step++ { // every 30 seconds
		now = start.Add(time.Duration(step) * 30 * time.Second)
		if w, ok := changes[step/2]; ok && step%2 == 0 {
			cfg.RollingWindowMinutes = w
			m.mu.Lock()
			m.settings = NormalizeSettings(cfg)
			m.mu.Unlock()
		}
		m.pruneRolling()
		for _, loc := range m.index {
			if m.segments[int64(loc.minute)] == nil {
				t.Fatalf("step %d: index entry points to a deleted segment", step)
			}
		}
		m.handleBanFreeze(BanEvent{TriggerAccountID: 9, BanCode: "account_deactivated"})
		if archives, _ := m.ListArchives(); len(archives) == 1 {
			for _, rec := range checkArchiveRecords(t, m, archives[0].ID, want, "") {
				if rec.Inbound.Integrity != IntegrityOK || rec.Outbound.Integrity != IntegrityOK {
					t.Fatalf("step %d (window %d): record %s integrity %q/%q", step, cfg.RollingWindowMinutes, rec.ID, rec.Inbound.Integrity, rec.Outbound.Integrity)
				}
			}
			if err := m.DeleteArchive(archives[0].ID); err != nil {
				t.Fatal(err)
			}
		}
		s.items = append(s.items, textItem(rng, 400))
		in, out := s.bodies()
		id := fmt.Sprintf("w-%03d", step)
		want[id] = expectedRecord{in: slimOf(in), out: slimOf(out), inRaw: in, outRaw: out}
		m.handleRecord(storeTestRecord(id, now, 9, in, out))
	}
	return m
}

// F2: lowering the window at runtime keeps the fragments that records still
// in the (new) window reference, and segments go once the hold is over.
func TestLoweringWindowKeepsReferencedFragments(t *testing.T) {
	t.Run("30_to_5", func(t *testing.T) {
		m := windowScenario(t, 30, map[int]int{21: 5}, 21+30+2+8)
		// The hold for the old window has ended: the new window's rule applies.
		if m.holdWindow != 0 {
			t.Fatalf("hold still active: %d", m.holdWindow)
		}
		nowMinute := m.now().Unix() / 60
		for minute := range m.segments {
			if minute < nowMinute-2*5-2 {
				t.Fatalf("segment of minute %d kept after the hold ended (now %d)", minute, nowMinute)
			}
		}
	})
	t.Run("10_to_1", func(t *testing.T) {
		windowScenario(t, 10, map[int]int{15: 1}, 15+10+2+5)
	})
	t.Run("lower_then_raise", func(t *testing.T) {
		windowScenario(t, 10, map[int]int{12: 2, 15: 10, 30: 3}, 45)
	})
	t.Run("two_decreases_keep_the_largest", func(t *testing.T) {
		m := windowScenario(t, 30, map[int]int{20: 10, 22: 2}, 24)
		if m.holdWindow != 30 {
			t.Fatalf("hold window = %d, want 30", m.holdWindow)
		}
	})
}
