package bancapture

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var archiveIDSuffixPattern = regexp.MustCompile(`-[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$`)

func sharedDirTestRecord(at time.Time, accountID int64, source string, seq int) PacketRecord {
	body := fmt.Sprintf(`{"source":%q,"account":%d,"seq":%d}`, source, accountID, seq)
	return PacketRecord{
		CapturedAt: at,
		AccountID:  accountID,
		Endpoint:   "/v1/responses",
		Transport:  "http",
		Inbound:    PacketSide{Body: body, BodyBytes: len(body)},
		Outbound:   PacketSide{Body: body + "-out", BodyBytes: len(body) + 4},
		Response:   PacketResponse{StatusCode: 200},
	}
}

func archiveForAccount(t *testing.T, archives []ArchiveMeta, accountID int64) ArchiveMeta {
	t.Helper()
	var found []ArchiveMeta
	for _, a := range archives {
		if a.Kind == ArchiveKindBanFreeze && a.AccountID == accountID {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected exactly 1 ban archive for account %d, got %d (%+v)", accountID, len(found), archives)
	}
	return found[0]
}

func assertArchiveRecords(t *testing.T, m *Manager, arch ArchiveMeta, accountID int64, source string, seqs []int) {
	t.Helper()
	if arch.RecordCount != len(seqs) {
		t.Fatalf("archive %s record_count = %d, want %d", arch.ID, arch.RecordCount, len(seqs))
	}
	page, err := m.ReadArchiveRecords(arch.ID, 1, 200, 0)
	if err != nil {
		t.Fatalf("ReadArchiveRecords(%s): %v", arch.ID, err)
	}
	if page.Total != len(seqs) || len(page.Records) != len(seqs) {
		t.Fatalf("archive %s total=%d len=%d, want %d", arch.ID, page.Total, len(page.Records), len(seqs))
	}
	for i, rec := range page.Records {
		want := fmt.Sprintf(`{"source":%q,"account":%d,"seq":%d}`, source, accountID, seqs[i])
		if rec.AccountID != accountID || rec.Inbound.Body != want || rec.Outbound.Body != want+"-out" {
			t.Fatalf("archive %s record %d = account %d inbound %q outbound %q, want account %d inbound %q",
				arch.ID, i, rec.AccountID, rec.Inbound.Body, rec.Outbound.Body, accountID, want)
		}
	}
}

// Blue and green slots mount the same /data. Two managers on one baseDir must
// not delete, append into, or mis-index each other's rolling segments, and a
// second manager starting must not break the first one's later freeze.
func TestTwoManagersOnSharedBaseDirKeepRollingDataIntact(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false

	first, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager first: %v", err)
	}
	defer first.Close()

	// Every record lands in the same minute so the legacy single-directory
	// layout would put both processes into one seg-<minute>.seg file.
	at := time.Now().UTC()
	for i := 0; i < 3; i++ {
		first.Record(sharedDirTestRecord(at, 1, "first", i))
	}
	first.Flush()

	second, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager second: %v", err)
	}
	secondClosed := false
	defer func() {
		if !secondClosed {
			second.Close()
		}
	}()
	if first.instanceID == second.instanceID || first.rollingDir == second.rollingDir {
		t.Fatalf("instances share a rolling dir: %q vs %q", first.rollingDir, second.rollingDir)
	}

	for i := 3; i < 6; i++ {
		first.Record(sharedDirTestRecord(at, 1, "first", i))
		second.Record(sharedDirTestRecord(at, 2, "second", i-3))
	}
	first.Flush()
	second.Flush()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		first.TriggerBanFreeze(BanEvent{TriggerAccountID: 1, BanCode: "account_deactivated", OccurredAt: at})
		first.Flush()
	}()
	go func() {
		defer wg.Done()
		second.TriggerBanFreeze(BanEvent{TriggerAccountID: 2, BanCode: "account_deactivated", OccurredAt: at})
		second.Flush()
	}()
	wg.Wait()

	archives, err := first.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	if len(archives) != 2 {
		t.Fatalf("expected 2 archives in the shared archives dir, got %d (%+v)", len(archives), archives)
	}
	assertArchiveRecords(t, first, archiveForAccount(t, archives, 1), 1, "first", []int{0, 1, 2, 3, 4, 5})
	assertArchiveRecords(t, second, archiveForAccount(t, archives, 2), 2, "second", []int{0, 1, 2})
	// Both slots may freeze the same account in the same second; the random
	// suffix (4 bytes) keeps their archive names apart.
	for _, a := range archives {
		if !archiveIDSuffixPattern.MatchString(a.ID) {
			t.Fatalf("archive id %q lacks an 8-hex-digit random suffix", a.ID)
		}
	}

	// Closing the second instance removes only its own rolling directory.
	second.Close()
	secondClosed = true
	if _, err := os.Stat(second.rollingDir); !os.IsNotExist(err) {
		t.Fatalf("second rolling dir should be removed on Close, stat err=%v", err)
	}
	if _, err := os.Stat(first.rollingDir); err != nil {
		t.Fatalf("first rolling dir must survive the second Close: %v", err)
	}

	// The first instance keeps recording and freezing after the second left.
	first.Record(sharedDirTestRecord(at, 3, "first", 0))
	first.TriggerBanFreeze(BanEvent{TriggerAccountID: 3, BanCode: "account_deactivated", OccurredAt: at})
	first.Flush()
	archives, err = first.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives after second close: %v", err)
	}
	assertArchiveRecords(t, first, archiveForAccount(t, archives, 3), 3, "first", []int{0})
}

func makeRollingSibling(t *testing.T, root, name string, lastSeen time.Time, withHeartbeat bool) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "seg-1.seg"), []byte("synthetic"), 0o600); err != nil {
		t.Fatalf("write seg: %v", err)
	}
	if withHeartbeat {
		hb := filepath.Join(dir, rollingHeartbeatFile)
		if err := os.WriteFile(hb, []byte("{}\n"), 0o600); err != nil {
			t.Fatalf("write heartbeat: %v", err)
		}
		if err := os.Chtimes(hb, lastSeen, lastSeen); err != nil {
			t.Fatalf("chtimes heartbeat: %v", err)
		}
	}
	if err := os.Chtimes(dir, lastSeen, lastSeen); err != nil {
		t.Fatalf("chtimes dir: %v", err)
	}
	return dir
}

func writeFileWithMtime(t *testing.T, path string, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

func assertExists(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Stat(path)
	if want && err != nil {
		t.Fatalf("%s should exist: %v", path, err)
	}
	if !want && !os.IsNotExist(err) {
		t.Fatalf("%s should be removed, stat err=%v", path, err)
	}
}

func TestStaleRollingSiblingsAreRemovedLiveOnesKept(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "rolling")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stale := makeRollingSibling(t, root, "inst-stale-p1-a", now.Add(-30*time.Minute), true)
	staleNoHeartbeat := makeRollingSibling(t, root, "inst-crashed-p1-b", now.Add(-30*time.Minute), false)
	alive := makeRollingSibling(t, root, "inst-alive-p1-c", now.Add(-time.Minute), true)
	freshNoHeartbeat := makeRollingSibling(t, root, "inst-starting-p1-d", now, false)
	foreign := makeRollingSibling(t, root, "not-an-instance", now.Add(-48*time.Hour), false)
	legacyOld := filepath.Join(root, "seg-100.seg")
	writeFileWithMtime(t, legacyOld, now.Add(-2*time.Hour))
	legacyRecent := filepath.Join(root, "seg-200.seg")
	writeFileWithMtime(t, legacyRecent, now.Add(-20*time.Minute))

	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			m.Close()
		}
	}()

	// Startup cleanup.
	assertExists(t, stale, false)
	assertExists(t, staleNoHeartbeat, false)
	assertExists(t, legacyOld, false)
	assertExists(t, alive, true)
	assertExists(t, freshNoHeartbeat, true)
	assertExists(t, foreign, true)
	assertExists(t, legacyRecent, true)
	assertExists(t, filepath.Join(m.rollingDir, rollingHeartbeatFile), true)

	// Periodic cleanup: the live sibling stops heart-beating.
	old := now.Add(-30 * time.Minute)
	if err := os.Chtimes(filepath.Join(alive, rollingHeartbeatFile), old, old); err != nil {
		t.Fatal(err)
	}
	// Make our own heartbeat look old too: the periodic pass must refresh it
	// and never remove our own directory.
	if err := os.Chtimes(filepath.Join(m.rollingDir, rollingHeartbeatFile), old, old); err != nil {
		t.Fatal(err)
	}
	m.sendCommand(workerCommand{kind: "prune_rolling"})
	assertExists(t, alive, false)
	assertExists(t, m.rollingDir, true)
	fi, err := os.Stat(filepath.Join(m.rollingDir, rollingHeartbeatFile))
	if err != nil {
		t.Fatalf("own heartbeat: %v", err)
	}
	if time.Since(fi.ModTime()) > time.Minute {
		t.Fatalf("own heartbeat not refreshed: mtime %s", fi.ModTime())
	}
	assertExists(t, foreign, true)

	m.Close()
	closed = true
	assertExists(t, m.rollingDir, false)
	assertExists(t, freshNoHeartbeat, true)
}

// If a sibling wrongly judged this instance stale and removed its directory,
// the next record recreates the directory instead of failing silently.
func TestRollingDirRecreatedAfterExternalRemoval(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close()

	if err := os.RemoveAll(m.rollingDir); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	m.Record(sharedDirTestRecord(at, 7, "solo", 0))
	m.TriggerBanFreeze(BanEvent{TriggerAccountID: 7, BanCode: "account_deactivated", OccurredAt: at})
	m.Flush()

	archives, err := m.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	assertArchiveRecords(t, m, archiveForAccount(t, archives, 7), 7, "solo", []int{0})
	assertExists(t, filepath.Join(m.rollingDir, rollingHeartbeatFile), true)
}

func TestRollingInstanceIDIsUniqueAndFilesystemSafe(t *testing.T) {
	a, b := newRollingInstanceID(), newRollingInstanceID()
	if a == b {
		t.Fatalf("instance ids must differ even within one process: %q", a)
	}
	for _, id := range []string{a, b} {
		if !strings.HasPrefix(id, rollingInstancePrefix) {
			t.Fatalf("instance id %q lacks prefix %q", id, rollingInstancePrefix)
		}
		if strings.ContainsAny(id, `/\ .`) {
			t.Fatalf("instance id %q is not filesystem safe", id)
		}
	}
}

// archives/ stays shared: two instances pruning expired archives at the same
// time as one of them freezes a new archive must not touch in-progress .tmp
// files, must not fail on the race, and must leave the fresh archive intact.
func TestSharedArchivesConcurrentPruneAndFreeze(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	first, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager first: %v", err)
	}
	defer first.Close()
	second, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager second: %v", err)
	}
	defer second.Close()

	archivesDir := filepath.Join(dir, "archives")
	expiredAt := time.Now().UTC().Add(-30 * 24 * time.Hour)
	var expiredIDs []string
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("ban-acct-%d-%s-%08x", 900+i, expiredAt.Format("20060102-150405"), i)
		expiredIDs = append(expiredIDs, id)
		writeFileWithMtime(t, filepath.Join(archivesDir, id+".jsonl.zst"), expiredAt)
		if err := writeMetaAtomic(filepath.Join(archivesDir, id+".meta.json"), ArchiveMeta{
			ID: id, Kind: ArchiveKindBanFreeze, AccountID: int64(900 + i), CreatedAt: expiredAt, UpdatedAt: expiredAt,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Another instance is midway through writing an archive and its meta
	// (temporary files older than an hour are leftovers and get removed).
	writingAt := time.Now().UTC().Add(-5 * time.Minute)
	inProgress := filepath.Join(archivesDir, "ban-acct-42-20261204-000000-0000beef.jsonl.zst.tmp")
	writeFileWithMtime(t, inProgress, writingAt)
	inProgressMeta := filepath.Join(archivesDir, "ban-acct-42-20261204-000000-0000beef.meta.json.tmp")
	writeFileWithMtime(t, inProgressMeta, writingAt)

	at := time.Now().UTC()
	first.Record(sharedDirTestRecord(at, 5, "first", 0))
	first.Flush()

	var wg sync.WaitGroup
	results := make([]int, 2)
	errs := make([]error, 2)
	wg.Add(3)
	go func() {
		defer wg.Done()
		results[0], errs[0] = first.PruneExpiredArchives()
	}()
	go func() {
		defer wg.Done()
		results[1], errs[1] = second.PruneExpiredArchives()
	}()
	go func() {
		defer wg.Done()
		first.TriggerBanFreeze(BanEvent{TriggerAccountID: 5, BanCode: "account_deactivated", OccurredAt: at})
		first.Flush()
	}()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("prune %d: %v", i, err)
		}
	}
	if results[0]+results[1] < len(expiredIDs) {
		t.Fatalf("expired archives pruned = %d+%d, want at least %d", results[0], results[1], len(expiredIDs))
	}
	for _, id := range expiredIDs {
		assertExists(t, filepath.Join(archivesDir, id+".jsonl.zst"), false)
		assertExists(t, filepath.Join(archivesDir, id+".meta.json"), false)
	}
	assertExists(t, inProgress, true)
	assertExists(t, inProgressMeta, true)

	archives, err := second.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	if len(archives) != 1 {
		t.Fatalf("expected only the fresh archive to remain, got %+v", archives)
	}
	assertArchiveRecords(t, second, archiveForAccount(t, archives, 5), 5, "first", []int{0})
}
