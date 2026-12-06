package bancapture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	recordQueueCapacity = 1024
	freezeQueueCapacity = 256
	banFreezeDedupTTL   = 30 * time.Minute

	// BanCodeTokenRevoked is the reason code of an upstream 401 token_revoked
	// ("Encountered invalidated oauth token for user"). It saves the rolling
	// window but never auto-arms a conditional capture.
	BanCodeTokenRevoked = "token_revoked"

	ArchiveKindBanFreeze   = "ban_freeze"
	ArchiveKindConditional = "conditional"

	// 蓝绿两个槽把同一个宿主机目录挂到 /data：每个进程只在 rolling/<实例标识>/
	// 下读写自己的滚动分段，实例目录里的心跳文件由工作协程随 30 秒清理定时器刷新。
	rollingInstancePrefix = "inst-"
	rollingHeartbeatFile  = "heartbeat"
	// 兄弟实例目录的心跳超过该时长未更新才视为已退出并删除。远大于 30 秒的
	// 刷新周期，留出余量覆盖一次耗时较长的封号固化（固化期间工作协程不刷新心跳）。
	rollingInstanceStaleAfter = 10 * time.Minute
	// rolling/ 根目录下旧版本（单目录布局）留下的 .seg 没有心跳可查，只按修改时间
	// 判断：超过最大滚动窗口后对任何进程都已无用，才删除。
	rollingLegacySegmentStaleAfter = time.Duration(MaxRollingWindowMinutes+5) * time.Minute
)

// maxQueuedBodyBytes bounds the request-body bytes referenced by records
// waiting for the worker. Bodies handed over by reference can be up to
// MaxRetainedBodyBytes; when the worker falls behind, new records are dropped
// (dropped_records) instead of pinning more memory. A variable only so tests
// can lower it.
var maxQueuedBodyBytes int64 = 2 << 30

var (
	ErrArchiveNotFound  = errors.New("archive not found")
	ErrInvalidArchiveID = errors.New("invalid archive id")
	validArchiveIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{3,120}$`)
)

// BanEvent describes a confirmed account or workspace ban discovered inline on
// a proxy response or out-of-band during a probe/workspace link.
type BanEvent struct {
	TriggerAccountID int64     `json:"trigger_account_id"`
	AccountEmail     string    `json:"account_email,omitempty"`
	PlanType         string    `json:"plan_type,omitempty"`
	WorkspaceID      string    `json:"workspace_id,omitempty"`
	LinkedAccountIDs []int64   `json:"linked_account_ids,omitempty"`
	BanCode          string    `json:"ban_code"`
	BanMessage       string    `json:"ban_message,omitempty"`
	StatusCode       int       `json:"status_code,omitempty"`
	Endpoint         string    `json:"endpoint,omitempty"`
	OccurredAt       time.Time `json:"occurred_at"`
}

// ArchiveMeta is persisted alongside every archive as <id>.meta.json. Archives
// are <id>.bcap (Format "bcap1", see frame.go) or legacy <id>.jsonl.zst
// (Format "jsonl.zst"). RawBytes is the raw request bytes the records stand
// for; CompressedBytes is the archive file size.
type ArchiveMeta struct {
	ID               string    `json:"id"`
	Kind             string    `json:"kind"` // "ban_freeze" or "conditional"
	Format           string    `json:"format,omitempty"`
	AccountID        int64     `json:"account_id,omitempty"`
	AccountEmail     string    `json:"account_email,omitempty"`
	PlanType         string    `json:"plan_type,omitempty"`
	WorkspaceID      string    `json:"workspace_id,omitempty"`
	LinkedAccountIDs []int64   `json:"linked_account_ids,omitempty"`
	BanCode          string    `json:"ban_code,omitempty"`
	BanMessage       string    `json:"ban_message,omitempty"`
	StatusCode       int       `json:"status_code,omitempty"`
	Endpoint         string    `json:"endpoint,omitempty"`
	RecordCount      int       `json:"record_count"`
	RawBytes         int64     `json:"raw_bytes"`
	CompressedBytes  int64     `json:"compressed_bytes"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	TriggerReason    string    `json:"trigger_reason,omitempty"`
}

type ArmedState struct {
	Active        bool       `json:"active"`
	ArmedAt       *time.Time `json:"armed_at,omitempty"`
	ArmedUntil    *time.Time `json:"armed_until,omitempty"`
	RemainingSec  int64      `json:"remaining_sec"`
	Reason        string     `json:"reason,omitempty"`
	ArchiveID     string     `json:"archive_id,omitempty"`
	CapturedCount int        `json:"captured_count"`
	CapturedRawMB float64    `json:"captured_raw_mb"`
	AutoTriggered bool       `json:"auto_triggered"`
}

type RuntimeStats struct {
	StorageDir              string `json:"storage_dir"`
	TrackedAccounts         int    `json:"tracked_accounts"`
	RollingRecords          int    `json:"rolling_records"`
	RollingRawBytes         int64  `json:"rolling_raw_bytes"`
	RollingDiskBytes        int64  `json:"rolling_disk_bytes"`
	ArchiveCount            int    `json:"archive_count"`
	BanArchiveCount         int    `json:"ban_archive_count"`
	ConditionalArchiveCount int    `json:"conditional_archive_count"`
	ArchiveDiskBytes        int64  `json:"archive_disk_bytes"`
	ArchiveRawBytes         int64  `json:"archive_raw_bytes"`
	DroppedRecords          uint64 `json:"dropped_records"`
	TotalRecorded           uint64 `json:"total_recorded"`
	TotalBanFreezes         uint64 `json:"total_ban_freezes"`
	// Fragment store counters (not shown by the panel).
	IndexEntries      int   `json:"index_entries"`
	OmittedBytesTotal int64 `json:"omitted_bytes_total"`
	ReusedBytesTotal  int64 `json:"reused_bytes_total"`
	QueuedBodyBytes   int64 `json:"queued_body_bytes"`
}

type StatusSnapshot struct {
	Settings Settings     `json:"settings"`
	Armed    ArmedState   `json:"armed"`
	Stats    RuntimeStats `json:"stats"`
}

type RecordsPage struct {
	ArchiveID string         `json:"archive_id"`
	Total     int            `json:"total"`
	Page      int            `json:"page"`
	PageSize  int            `json:"page_size"`
	Records   []PacketRecord `json:"records"`
}

// rollingEntry locates one record frame in this instance's rolling segments.
type rollingEntry struct {
	segMinute  int64
	offset     int64 // record frame start
	frameLen   uint32
	rawBytes   int64
	capturedAt time.Time
	accountID  int64
}

type accountBuffer struct {
	entries  []rollingEntry
	rawBytes int64
}

type segmentFile struct {
	minute int64
	path   string
	file   *os.File
	size   int64
}

type activeArmedArchive struct {
	id            string
	path          string
	metaPath      string
	file          *os.File
	meta          ArchiveMeta
	armedAt       time.Time
	armedUntil    time.Time
	autoTriggered bool
	// size is the archive file length; written maps the fragments already in
	// the archive to their frame offsets; records/frags feed the index
	// written when the capture closes.
	size    int64
	written map[fingerprint]int64
	records []int64
	frags   []fragOffset
}

type queuedRecord struct {
	rec       PacketRecord
	bodyBytes int64
}

type workerCommand struct {
	kind    string // "flush", "arm", "disarm", "prune_rolling", "prune_archives"
	minutes int
	reason  string
	auto    bool
	done    chan int
}

// Manager coordinates the rolling per-account flight recorder, ban-triggered
// archive freezing, conditional armed captures, and archive retention cleanup.
type Manager struct {
	baseDir     string
	rollingRoot string // <baseDir>/rolling，各实例子目录的父目录
	instanceID  string // 本进程的滚动子目录名，启动时生成
	rollingDir  string // <baseDir>/rolling/<instanceID>，本进程只读写、只清理这里
	archivesDir string

	mu       sync.RWMutex
	settings Settings
	banDedup map[string]time.Time

	// Snapshot updated by worker for lock-free/cheap Status() reads.
	statsMu          sync.RWMutex
	trackedAccounts  int
	rollingRecords   int
	rollingRawBytes  int64
	rollingDisk      int64
	armedSnapshot    ArmedState
	indexEntriesSnap int
	omittedSnap      int64
	reusedSnap       int64

	// Worker-owned state.
	accounts map[int64]*accountBuffer
	segments map[int64]*segmentFile
	// index maps a fragment fingerprint to its newest frame in segments.
	// Entries are dropped together with their segment.
	index     map[fingerprint]fragLoc
	indexPeak int
	builder   *recordBuilder
	// lastWindow is the rolling window the worker last pruned with. After the
	// window is lowered, segments are still kept for the larger window
	// (holdWindow) until holdUntil: records written before the change reuse
	// fragments up to the old window back.
	lastWindow   int
	holdWindow   int
	holdUntil    time.Time
	stats        minuteStats
	omittedTotal int64
	reusedTotal  int64
	armed        *activeArmedArchive
	encoder      *zstd.Encoder

	recCh    chan queuedRecord
	freezeCh chan BanEvent
	cmdCh    chan workerCommand
	stopCh   chan struct{}
	doneCh   chan struct{}

	closed           atomic.Bool
	droppedRecords   atomic.Uint64
	totalRecorded    atomic.Uint64
	totalBanFreezes  atomic.Uint64
	pendingBodyBytes atomic.Int64

	nowFunc func() time.Time
	// rollingCapBytes overrides GlobalRollingMaxGB in tests when > 0.
	rollingCapBytes int64
}

func NewManager(baseDir string, settings Settings) (*Manager, error) {
	m, err := newManager(baseDir, settings)
	if err != nil {
		return nil, err
	}
	go m.run()
	return m, nil
}

// newManager prepares directories and state without starting the worker.
func newManager(baseDir string, settings Settings) (*Manager, error) {
	if strings.TrimSpace(baseDir) == "" {
		baseDir = ResolveDefaultDir()
	}
	baseDir = filepath.Clean(baseDir)
	rollingRoot := filepath.Join(baseDir, "rolling")
	instanceID := newRollingInstanceID()
	rollingDir := filepath.Join(rollingRoot, instanceID)
	archivesDir := filepath.Join(baseDir, "archives")
	if err := os.MkdirAll(rollingDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ban capture rolling dir: %w", err)
	}
	if err := os.MkdirAll(archivesDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ban capture archives dir: %w", err)
	}

	// 编码器只在单个写协程 run() 里使用（压记录帧的元数据和骨架，片段用 S2），
	// 并发度设 1 即可。默认等于 GOMAXPROCS，池里每个编码器常驻历史缓冲，
	// 96 核下会涨到 GB 级。
	enc, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, fmt.Errorf("init zstd encoder: %w", err)
	}

	m := &Manager{
		baseDir:     baseDir,
		rollingRoot: rollingRoot,
		instanceID:  instanceID,
		rollingDir:  rollingDir,
		archivesDir: archivesDir,
		settings:    NormalizeSettings(settings),
		banDedup:    make(map[string]time.Time),
		accounts:    make(map[int64]*accountBuffer),
		segments:    make(map[int64]*segmentFile),
		index:       make(map[fingerprint]fragLoc),
		builder:     newRecordBuilder(),
		lastWindow:  NormalizeSettings(settings).RollingWindowMinutes,
		encoder:     enc,
		recCh:       make(chan queuedRecord, recordQueueCapacity),
		freezeCh:    make(chan BanEvent, freezeQueueCapacity),
		cmdCh:       make(chan workerCommand, 32),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		nowFunc:     time.Now,
	}

	// 先写本实例心跳，再清理确认已无人使用的残留目录；另一个槽正在用的目录
	// 心跳是新的，不会被删。
	if err := m.touchRollingHeartbeat(); err != nil {
		log.Printf("[ban-capture] write rolling heartbeat failed: %v", err)
	}
	m.cleanStaleRollingSiblings()
	// Immediately honor retention on startup.
	_, _ = m.PruneExpiredArchives()
	return m, nil
}

func (m *Manager) now() time.Time {
	if m.nowFunc != nil {
		return m.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) Settings() Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

func (m *Manager) Enabled() bool {
	if m == nil || m.closed.Load() {
		return false
	}
	m.mu.RLock()
	enabled := m.settings.Enabled
	m.mu.RUnlock()
	return enabled
}

func (m *Manager) UpdateSettings(next Settings) Settings {
	norm := NormalizeSettings(next)
	m.mu.Lock()
	prevRetention := m.settings.ArchiveRetentionDays
	m.settings = norm
	m.mu.Unlock()

	if !m.closed.Load() {
		m.sendCommand(workerCommand{kind: "prune_rolling"})
		if norm.ArchiveRetentionDays != prevRetention {
			_, _ = m.PruneExpiredArchives()
		}
	}
	return norm
}

// Record enqueues a captured request/response snapshot without ever blocking
// proxy request forwarding.
func (m *Manager) Record(rec PacketRecord) {
	if m == nil || m.closed.Load() {
		return
	}
	if !m.Enabled() {
		return
	}
	if rec.CapturedAt.IsZero() {
		rec.CapturedAt = m.now()
	}
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("pkt-%d-%s", rec.CapturedAt.UnixNano(), randomHex(3))
	}
	n := recordBodyBytes(&rec)
	if m.pendingBodyBytes.Add(n) > maxQueuedBodyBytes {
		m.pendingBodyBytes.Add(-n)
		m.droppedRecords.Add(1)
		return
	}
	select {
	case m.recCh <- queuedRecord{rec: rec, bodyBytes: n}:
	default:
		m.pendingBodyBytes.Add(-n)
		m.droppedRecords.Add(1)
	}
}

// recordBodyBytes is the body memory a queued record keeps alive; a body
// shared by both sides counts once.
func recordBodyBytes(rec *PacketRecord) int64 {
	in, out := rec.Inbound.RawBody, rec.Outbound.RawBody
	n := int64(len(in)) + int64(len(out))
	if len(in) > 0 && len(out) > 0 && &in[0] == &out[0] {
		n = int64(max(len(in), len(out)))
	}
	return n + int64(len(rec.Inbound.Body)) + int64(len(rec.Outbound.Body))
}

// TriggerBanFreeze schedules freezing the last RollingWindowMinutes of rolling
// records for the banned account (and any same-workspace linked siblings).
func (m *Manager) TriggerBanFreeze(ev BanEvent) {
	if m == nil || m.closed.Load() || ev.TriggerAccountID <= 0 {
		return
	}
	if !m.Enabled() {
		return
	}
	ev.BanCode = strings.TrimSpace(ev.BanCode)
	if ev.BanCode == "" {
		return
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = m.now()
	}

	// Dedup concurrent failures on the same banned account.
	dedupKey := fmt.Sprintf("%d:%s", ev.TriggerAccountID, strings.ToLower(ev.BanCode))
	now := m.now()
	m.mu.Lock()
	if until, ok := m.banDedup[dedupKey]; ok && until.After(now) {
		m.mu.Unlock()
		return
	}
	m.banDedup[dedupKey] = now.Add(banFreezeDedupTTL)
	// Periodically trim expired dedup entries.
	if len(m.banDedup) > 512 {
		for k, exp := range m.banDedup {
			if !exp.After(now) {
				delete(m.banDedup, k)
			}
		}
	}
	m.mu.Unlock()

	select {
	case m.freezeCh <- ev:
	default:
		log.Printf("[ban-capture] freeze queue full, dropped ban freeze for account %d (%s)", ev.TriggerAccountID, ev.BanCode)
	}
}

// Arm manually activates the conditional capture window for the specified
// duration (defaults to Settings.ArmedWindowMinutes if minutes <= 0).
func (m *Manager) Arm(minutes int, reason string) ArmedState {
	if m == nil || m.closed.Load() {
		return ArmedState{}
	}
	if minutes <= 0 {
		minutes = m.Settings().ArmedWindowMinutes
	}
	if minutes < MinArmedWindowMinutes {
		minutes = MinArmedWindowMinutes
	}
	if minutes > MaxArmedWindowMinutes {
		minutes = MaxArmedWindowMinutes
	}
	if strings.TrimSpace(reason) == "" {
		reason = "manual"
	}
	m.sendCommand(workerCommand{
		kind:    "arm",
		minutes: minutes,
		reason:  reason,
		auto:    false,
	})
	return m.Status().Armed
}

// Disarm stops any active conditional capture window and finalizes its archive.
func (m *Manager) Disarm() ArmedState {
	if m == nil || m.closed.Load() {
		return ArmedState{}
	}
	m.sendCommand(workerCommand{kind: "disarm"})
	return m.Status().Armed
}

// Flush blocks until all previously queued records and ban freezes have been
// processed by the background worker.
func (m *Manager) Flush() {
	if m == nil || m.closed.Load() {
		return
	}
	m.sendCommand(workerCommand{kind: "flush"})
}

// StartJanitor runs periodic retention cleanup until ctx is canceled.
func (m *Manager) StartJanitor(ctx context.Context) {
	if m == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-ticker.C:
				if pruned, err := m.PruneExpiredArchives(); err == nil && pruned > 0 {
					log.Printf("[ban-capture] pruned %d expired archive(s)", pruned)
				}
			}
		}
	}()
}

// Close flushes pending work and releases file handles cleanly.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	if !m.closed.CompareAndSwap(false, true) {
		return
	}
	close(m.stopCh)
	<-m.doneCh
}

func (m *Manager) sendCommand(cmd workerCommand) int {
	cmd.done = make(chan int, 1)
	select {
	case m.cmdCh <- cmd:
	case <-m.stopCh:
		return 0
	}
	select {
	case res := <-cmd.done:
		return res
	case <-m.doneCh:
		return 0
	}
}

func (m *Manager) run() {
	defer close(m.doneCh)
	defer func() {
		m.closeArmedLocked()
		m.closeAllSegments()
		// 正常退出时删掉本实例的滚动子目录；别的槽的目录不动。
		if err := os.RemoveAll(m.rollingDir); err != nil {
			log.Printf("[ban-capture] remove rolling dir %s failed: %v", m.rollingDir, err)
		}
		if m.encoder != nil {
			m.encoder.Close()
		}
	}()

	pruneTicker := time.NewTicker(30 * time.Second)
	defer pruneTicker.Stop()

	for {
		select {
		case q := <-m.recCh:
			m.handleQueuedRecord(q)
		case ev := <-m.freezeCh:
			// Drain already queued records so the triggering request itself is included.
			m.drainPendingRecords()
			m.handleBanFreeze(ev)
		case cmd := <-m.cmdCh:
			m.drainPendingRecords()
			m.drainPendingFreezes()
			res := m.handleCommand(cmd)
			if cmd.done != nil {
				cmd.done <- res
			}
		case <-pruneTicker.C:
			m.rollStats(m.now().Unix() / 60)
			m.pruneRolling()
			m.checkArmedExpiry()
			m.refreshRuntimeSnapshot()
		case <-m.stopCh:
			m.drainPendingRecords()
			m.drainPendingFreezes()
			return
		}
	}
}

func (m *Manager) drainPendingRecords() {
	for {
		select {
		case q := <-m.recCh:
			m.handleQueuedRecord(q)
		default:
			return
		}
	}
}

func (m *Manager) handleQueuedRecord(q queuedRecord) {
	defer m.pendingBodyBytes.Add(-q.bodyBytes)
	m.handleRecord(q.rec)
}

func (m *Manager) drainPendingFreezes() {
	for {
		select {
		case ev := <-m.freezeCh:
			m.handleBanFreeze(ev)
		default:
			return
		}
	}
}

func (m *Manager) handleCommand(cmd workerCommand) int {
	switch cmd.kind {
	case "flush":
		m.refreshRuntimeSnapshot()
		return 0
	case "arm":
		m.armWindow(cmd.minutes, cmd.reason, cmd.auto)
		m.refreshRuntimeSnapshot()
		return 1
	case "disarm":
		m.closeArmedLocked()
		m.refreshRuntimeSnapshot()
		return 1
	case "prune_rolling":
		m.pruneRolling()
		m.refreshRuntimeSnapshot()
		return 0
	default:
		return 0
	}
}

// handleRecord stores one record: slim both bodies, split them into
// fragments, write the fragments the rolling index cannot serve plus the
// record frame, then feed the conditional capture. A failure only loses this
// record; nothing here may stop the worker.
func (m *Manager) handleRecord(rec PacketRecord) {
	cfg := m.Settings()
	if !cfg.Enabled {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[ban-capture] record dropped after internal error: %v", r)
			m.builder = newRecordBuilder()
		}
	}()
	m.rollStats(m.now().Unix() / 60)
	b := m.builder
	defer b.release()

	var idx map[fingerprint]fragLoc
	if rec.AccountID > 0 {
		idx = m.index
	}
	rawBytes, fallbacks, err := b.build(&rec, m.encoder, idx)
	if err != nil {
		log.Printf("[ban-capture] encode record failed: %v", err)
		return
	}
	st := &m.stats
	st.records++
	st.rawBytes += int64(rec.Inbound.BodyBytes) + int64(rec.Outbound.BodyBytes)
	st.fallbacks += int64(fallbacks)
	st.inlined += int64(b.inlined)
	st.inlinedBytes += b.inlinedBytes
	for k := range b.sides {
		st.omittedImage += b.sides[k].stats.ImageBytes
		st.omittedEnc += b.sides[k].stats.EncryptedBytes
		m.omittedTotal += b.sides[k].stats.omittedBytes()
	}

	if rec.AccountID > 0 {
		res, err := m.appendRecordToRolling(&rec, rawBytes, cfg)
		st.diskBytes += res.diskBytes
		if err == nil {
			st.newFrags += int64(res.newFrags)
			st.reusedFrags += int64(res.reusedFrags)
			m.reusedTotal += res.reusedBytes
			buf := m.accounts[rec.AccountID]
			if buf == nil {
				buf = &accountBuffer{}
				m.accounts[rec.AccountID] = buf
			}
			buf.entries = append(buf.entries, res.entry)
			buf.rawBytes += res.entry.rawBytes
			m.evictAccountBuffer(rec.AccountID, buf, cfg, m.now())
		} else {
			log.Printf("[ban-capture] append rolling segment failed: %v", err)
		}
	}

	m.totalRecorded.Add(1)

	// Conditional armed capture window.
	m.checkArmedExpiry()
	if m.armed != nil && cfg.Filter.matchesBodies(&rec, b.sides[0].slim, b.sides[1].slim) {
		st.diskBytes += m.appendToArmedArchive(&rec, rawBytes, cfg)
	}
	m.refreshRuntimeSnapshot()
}

// evictAccountBuffer drops records older than the rolling window. Only time
// counts: Settings.PerAccountMaxMB is kept for stored settings but no longer
// limits an account (slimmed, deduplicated records are small).
func (m *Manager) evictAccountBuffer(accountID int64, buf *accountBuffer, cfg Settings, now time.Time) {
	cutoff := now.Add(-time.Duration(cfg.RollingWindowMinutes) * time.Minute)

	dropCount := 0
	for dropCount < len(buf.entries) && buf.entries[dropCount].capturedAt.Before(cutoff) {
		buf.rawBytes -= buf.entries[dropCount].rawBytes
		dropCount++
	}
	if dropCount > 0 {
		remaining := append([]rollingEntry(nil), buf.entries[dropCount:]...)
		buf.entries = remaining
	}
	if buf.rawBytes < 0 {
		buf.rawBytes = 0
	}
	if len(buf.entries) == 0 {
		delete(m.accounts, accountID)
	}
}

func (m *Manager) pruneRolling() {
	cfg := m.Settings()
	now := m.now()

	if err := m.touchRollingHeartbeat(); err != nil {
		log.Printf("[ban-capture] refresh rolling heartbeat failed: %v", err)
	}
	m.cleanStaleRollingSiblings()

	for accID, buf := range m.accounts {
		m.evictAccountBuffer(accID, buf, cfg, now)
	}

	// Records stay W (rolling_window_minutes) minutes, but a record may
	// reference fragments stored up to H = W minutes before it, so segment
	// files live W + H + 2 minutes. Index entries go with their segment.
	// When W was lowered, records written before the change used the old H;
	// keep segments for the old W until those records have left the window.
	window := int64(m.keepWindow(cfg.RollingWindowMinutes, now))
	minKeepMinute := (now.Unix() / 60) - 2*window - 2
	expired := make(map[int64]bool)
	for minute, seg := range m.segments {
		if minute < minKeepMinute {
			_ = seg.file.Close()
			_ = os.Remove(seg.path)
			delete(m.segments, minute)
			expired[minute] = true
		}
	}
	m.purgeIndexMinutes(expired)

	// Enforce global rolling disk cap by deleting oldest segments first.
	maxDiskBytes := int64(cfg.GlobalRollingMaxGB) * 1024 * 1024 * 1024
	if m.rollingCapBytes > 0 {
		maxDiskBytes = m.rollingCapBytes
	}
	var minutes []int64
	var totalDisk int64
	for minute, seg := range m.segments {
		minutes = append(minutes, minute)
		totalDisk += seg.size
	}
	if totalDisk > maxDiskBytes && len(minutes) > 1 {
		sort.Slice(minutes, func(i, j int) bool { return minutes[i] < minutes[j] })
		deletedMinutes := make(map[int64]bool)
		for _, minute := range minutes {
			if totalDisk <= maxDiskBytes {
				break
			}
			seg := m.segments[minute]
			if seg == nil {
				continue
			}
			totalDisk -= seg.size
			_ = seg.file.Close()
			_ = os.Remove(seg.path)
			delete(m.segments, minute)
			deletedMinutes[minute] = true
		}
		// Records left in the window may still reference fragments of the
		// deleted segments; reading and saving mark those sides as missing.
		m.purgeIndexMinutes(deletedMinutes)
		if len(deletedMinutes) > 0 {
			for accID, buf := range m.accounts {
				kept := buf.entries[:0]
				var bytesSum int64
				for _, e := range buf.entries {
					if deletedMinutes[e.segMinute] {
						continue
					}
					kept = append(kept, e)
					bytesSum += e.rawBytes
				}
				if len(kept) == 0 {
					delete(m.accounts, accID)
				} else {
					buf.entries = kept
					buf.rawBytes = bytesSum
				}
			}
		}
	}
}

// keepWindow returns the window segment expiry is computed with: the current
// one, or a larger window that was lowered less than that window + 2 minutes
// ago (several decreases keep the largest).
func (m *Manager) keepWindow(current int, now time.Time) int {
	if m.holdWindow > 0 && !now.Before(m.holdUntil) {
		m.holdWindow, m.holdUntil = 0, time.Time{}
	}
	if m.lastWindow > current {
		m.holdWindow = max(m.holdWindow, m.lastWindow)
		if until := now.Add(time.Duration(m.lastWindow+2) * time.Minute); until.After(m.holdUntil) {
			m.holdUntil = until
		}
	}
	m.lastWindow = current
	return max(current, m.holdWindow)
}

func (m *Manager) handleBanFreeze(ev BanEvent) {
	cfg := m.Settings()
	if !cfg.Enabled {
		return
	}
	now := m.now()
	cutoff := now.Add(-time.Duration(cfg.RollingWindowMinutes) * time.Minute)

	// Collect target account + any same-workspace linked sibling accounts.
	targetIDs := []int64{ev.TriggerAccountID}
	seen := map[int64]bool{ev.TriggerAccountID: true}
	var linkedWithData []int64
	for _, id := range ev.LinkedAccountIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		targetIDs = append(targetIDs, id)
	}

	var entries []rollingEntry
	for _, accID := range targetIDs {
		buf := m.accounts[accID]
		if buf == nil {
			continue
		}
		m.evictAccountBuffer(accID, buf, cfg, now)
		matched := 0
		for _, e := range buf.entries {
			if !e.capturedAt.Before(cutoff) {
				entries = append(entries, e)
				matched++
			}
		}
		if accID != ev.TriggerAccountID && matched > 0 {
			linkedWithData = append(linkedWithData, accID)
		}
	}

	if len(entries) == 0 {
		log.Printf("[ban-capture] account %d confirmed ban (%s) had 0 rolling records in last %dm, skipping empty archive",
			ev.TriggerAccountID, ev.BanCode, cfg.RollingWindowMinutes)
	} else {
		sort.SliceStable(entries, func(i, j int) bool {
			return entries[i].capturedAt.Before(entries[j].capturedAt)
		})
		if err := m.writeBanArchive(ev, linkedWithData, entries, cfg, now); err != nil {
			log.Printf("[ban-capture] write ban archive failed for account %d: %v", ev.TriggerAccountID, err)
		} else {
			m.totalBanFreezes.Add(1)
		}
	}

	// Auto-arm conditional capture window when configured. A revoked token
	// (token_revoked) saves the window but does not arm a follow-up capture.
	if cfg.AutoArmOnBan && !strings.EqualFold(ev.BanCode, BanCodeTokenRevoked) {
		m.armWindow(cfg.ArmedWindowMinutes, fmt.Sprintf("ban:%s:account=%d", ev.BanCode, ev.TriggerAccountID), true)
	}
	m.refreshRuntimeSnapshot()
}

func (m *Manager) armWindow(minutes int, reason string, auto bool) {
	now := m.now()
	until := now.Add(time.Duration(minutes) * time.Minute)
	if m.armed != nil {
		// Extend existing armed window without splitting archives.
		if until.After(m.armed.armedUntil) {
			m.armed.armedUntil = until
		}
		return
	}

	cfg := m.Settings()
	id := fmt.Sprintf("triggered-%s-%s", now.Format("20060102-150405"), randomHex(4))
	archivePath := filepath.Join(m.archivesDir, id+archiveExtBcap)
	metaPath := filepath.Join(m.archivesDir, id+".meta.json")

	m.armed = &activeArmedArchive{
		id:            id,
		path:          archivePath,
		metaPath:      metaPath,
		armedAt:       now,
		armedUntil:    until,
		autoTriggered: auto,
		meta: ArchiveMeta{
			ID:            id,
			Kind:          ArchiveKindConditional,
			Format:        archiveFormatBcap,
			CreatedAt:     now,
			UpdatedAt:     now,
			ExpiresAt:     now.Add(time.Duration(cfg.ArchiveRetentionDays) * 24 * time.Hour),
			TriggerReason: reason,
		},
	}
}

func (m *Manager) checkArmedExpiry() {
	if m.armed != nil && !m.now().Before(m.armed.armedUntil) {
		m.closeArmedLocked()
	}
}

func (m *Manager) closeArmedLocked() {
	if m.armed == nil {
		return
	}
	if a := m.armed; a.file != nil {
		// Finish the archive with its index so readers need not scan it.
		tail := appendIndexFrame(nil, a.records, a.frags)
		tail = appendEndFrame(tail, a.size)
		n, err := a.file.Write(tail)
		a.size += int64(n)
		if err != nil {
			log.Printf("[ban-capture] finish armed archive failed: %v", err)
		}
		a.meta.CompressedBytes = a.size
		_ = a.file.Sync()
		_ = a.file.Close()
		a.file = nil
	}
	if m.armed.meta.RecordCount > 0 {
		_ = writeMetaAtomic(m.armed.metaPath, m.armed.meta)
	}
	m.armed = nil
}

func (m *Manager) closeAllSegments() {
	for minute, seg := range m.segments {
		if seg != nil && seg.file != nil {
			_ = seg.file.Close()
		}
		delete(m.segments, minute)
	}
}

// newRollingInstanceID returns this process's rolling sub-directory name. Blue
// and green containers both run as pid 1, so the pid alone is not unique; the
// hostname (container id by default), start time and random bytes are.
func newRollingInstanceID() string {
	host, _ := os.Hostname()
	host = sanitizeInstanceComponent(host, 24)
	if host == "" {
		host = "host"
	}
	return fmt.Sprintf("%s%s-p%d-%s-%s", rollingInstancePrefix, host, os.Getpid(),
		strconv.FormatInt(time.Now().UnixNano(), 36), randomHex(8))
}

func sanitizeInstanceComponent(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// touchRollingHeartbeat refreshes this instance's heartbeat. A missing file or
// directory (first start, or removed by a sibling) is recreated.
func (m *Manager) touchRollingHeartbeat() error {
	path := filepath.Join(m.rollingDir, rollingHeartbeatFile)
	now := m.now()
	err := os.Chtimes(path, now, now)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(m.rollingDir, 0o700); err != nil {
		return err
	}
	info := fmt.Sprintf("{\"instance_id\":%q,\"pid\":%d,\"written_at\":%q}\n",
		m.instanceID, os.Getpid(), now.Format(time.RFC3339Nano))
	if err := os.WriteFile(path, []byte(info), 0o600); err != nil {
		return err
	}
	return os.Chtimes(path, now, now)
}

// cleanStaleRollingSiblings removes rolling data nobody uses any more: sibling
// instance directories whose heartbeat is older than rollingInstanceStaleAfter,
// and legacy root-level .seg files older than any possible rolling window. This
// instance's own directory is never touched here.
func (m *Manager) cleanStaleRollingSiblings() {
	entries, err := os.ReadDir(m.rollingRoot)
	if err != nil {
		return
	}
	now := m.now()
	for _, entry := range entries {
		name := entry.Name()
		full := filepath.Join(m.rollingRoot, name)
		if entry.IsDir() {
			if name == m.instanceID || !strings.HasPrefix(name, rollingInstancePrefix) {
				continue
			}
			lastSeen, ok := rollingInstanceLastSeen(full)
			if !ok || now.Sub(lastSeen) <= rollingInstanceStaleAfter {
				continue
			}
			if err := os.RemoveAll(full); err != nil {
				log.Printf("[ban-capture] remove stale rolling dir %s failed: %v", name, err)
			} else {
				log.Printf("[ban-capture] removed stale rolling dir %s (last heartbeat %s)", name, lastSeen.UTC().Format(time.RFC3339))
			}
			continue
		}
		if !strings.HasSuffix(name, ".seg") {
			continue
		}
		info, err := entry.Info()
		if err != nil || now.Sub(info.ModTime()) <= rollingLegacySegmentStaleAfter {
			continue
		}
		_ = os.Remove(full)
	}
}

// rollingInstanceLastSeen returns the heartbeat mtime, falling back to the
// directory mtime when the heartbeat has not been written yet.
func rollingInstanceLastSeen(dir string) (time.Time, bool) {
	if fi, err := os.Stat(filepath.Join(dir, rollingHeartbeatFile)); err == nil {
		return fi.ModTime(), true
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}

func (m *Manager) refreshRuntimeSnapshot() {
	tracked := len(m.accounts)
	recs := 0
	var rawBytes int64
	for _, buf := range m.accounts {
		recs += len(buf.entries)
		rawBytes += buf.rawBytes
	}
	var diskBytes int64
	for _, seg := range m.segments {
		diskBytes += seg.size
	}
	var armed ArmedState
	if m.armed != nil {
		now := m.now()
		rem := int64(m.armed.armedUntil.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		at := m.armed.armedAt
		until := m.armed.armedUntil
		armed = ArmedState{
			Active:        rem > 0,
			ArmedAt:       &at,
			ArmedUntil:    &until,
			RemainingSec:  rem,
			Reason:        m.armed.meta.TriggerReason,
			ArchiveID:     m.armed.id,
			CapturedCount: m.armed.meta.RecordCount,
			CapturedRawMB: float64(m.armed.meta.RawBytes) / (1024 * 1024),
			AutoTriggered: m.armed.autoTriggered,
		}
	}

	m.statsMu.Lock()
	m.trackedAccounts = tracked
	m.rollingRecords = recs
	m.rollingRawBytes = rawBytes
	m.rollingDisk = diskBytes
	m.armedSnapshot = armed
	m.indexEntriesSnap = len(m.index)
	m.omittedSnap = m.omittedTotal
	m.reusedSnap = m.reusedTotal
	m.statsMu.Unlock()
}

// Status returns current settings, armed conditional capture state, and storage stats.
func (m *Manager) Status() StatusSnapshot {
	cfg := m.Settings()
	archives, _ := m.ListArchives()

	var archiveDisk, archiveRaw int64
	banCount, condCount := 0, 0
	for _, a := range archives {
		archiveDisk += a.CompressedBytes
		archiveRaw += a.RawBytes
		if a.Kind == ArchiveKindBanFreeze {
			banCount++
		} else {
			condCount++
		}
	}

	m.statsMu.RLock()
	tracked := m.trackedAccounts
	rollingRecs := m.rollingRecords
	rollingRaw := m.rollingRawBytes
	rollingDisk := m.rollingDisk
	armed := m.armedSnapshot
	indexEntries := m.indexEntriesSnap
	omitted := m.omittedSnap
	reused := m.reusedSnap
	m.statsMu.RUnlock()

	if armed.Active && armed.ArmedUntil != nil {
		rem := int64(armed.ArmedUntil.Sub(m.now()).Seconds())
		if rem <= 0 {
			armed.Active = false
			armed.RemainingSec = 0
		} else {
			armed.RemainingSec = rem
		}
	}

	return StatusSnapshot{
		Settings: cfg,
		Armed:    armed,
		Stats: RuntimeStats{
			StorageDir:              m.baseDir,
			TrackedAccounts:         tracked,
			RollingRecords:          rollingRecs,
			RollingRawBytes:         rollingRaw,
			RollingDiskBytes:        rollingDisk,
			ArchiveCount:            len(archives),
			BanArchiveCount:         banCount,
			ConditionalArchiveCount: condCount,
			ArchiveDiskBytes:        archiveDisk,
			ArchiveRawBytes:         archiveRaw,
			DroppedRecords:          m.droppedRecords.Load(),
			TotalRecorded:           m.totalRecorded.Load(),
			TotalBanFreezes:         m.totalBanFreezes.Load(),
			IndexEntries:            indexEntries,
			OmittedBytesTotal:       omitted,
			ReusedBytesTotal:        reused,
			QueuedBodyBytes:         m.pendingBodyBytes.Load(),
		},
	}
}

// ListArchives returns all persisted archive summaries sorted newest-first,
// dynamically reflecting the current ArchiveRetentionDays expiry calculation.
// Both .bcap and legacy .jsonl.zst archives are listed.
func (m *Manager) ListArchives() ([]ArchiveMeta, error) {
	entries, err := os.ReadDir(m.archivesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	retention := time.Duration(m.Settings().ArchiveRetentionDays) * 24 * time.Hour

	formats := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		var id, format string
		switch {
		case strings.HasSuffix(name, archiveExtBcap):
			id, format = strings.TrimSuffix(name, archiveExtBcap), archiveFormatBcap
		case strings.HasSuffix(name, archiveExtJSONLZst):
			id, format = strings.TrimSuffix(name, archiveExtJSONLZst), archiveFormatJSONLZst
		default:
			continue
		}
		if !isValidArchiveID(id) {
			continue
		}
		if prev, ok := formats[id]; ok && prev == archiveFormatBcap {
			continue
		}
		formats[id] = format
	}
	out := make([]ArchiveMeta, 0, len(formats))
	for id, format := range formats {
		if meta, ok := m.safeLoadArchiveMeta(id, format, retention); ok {
			out = append(out, meta)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// safeLoadArchiveMeta is loadArchiveMeta for listings: a damaged archive is
// skipped with one log line instead of failing the listing.
func (m *Manager) safeLoadArchiveMeta(id, format string, retention time.Duration) (meta ArchiveMeta, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			logRecovered("list archives", id, p)
			ok = false
		}
	}()
	return m.loadArchiveMeta(id, format, retention), true
}

// recoverStackLogged holds the recover sites that already logged a stack.
var recoverStackLogged sync.Map

// maxPanicValueLog bounds the panic value in the log line.
const maxPanicValueLog = 200

// logRecovered logs a panic recovered at site while handling archive (an
// archive ID or file name): the panic value and, the first time per site, the
// stack. The read paths only panic on file structure (runtime errors such as
// an index out of range), so the value carries no request content; it is
// still cut to one short line.
func logRecovered(site, archive string, p any) {
	v := strings.Join(strings.Fields(fmt.Sprint(p)), " ")
	if len(v) > maxPanicValueLog {
		v = v[:maxPanicValueLog] + "..."
	}
	if archive == "" {
		archive = "-"
	}
	if _, logged := recoverStackLogged.LoadOrStore(site, true); !logged {
		log.Printf("[ban-capture] %s: recovered from internal error on archive %s: %s\n%s", site, archive, v, debug.Stack())
		return
	}
	log.Printf("[ban-capture] %s: recovered from internal error on archive %s: %s", site, archive, v)
}

func archiveExt(format string) string {
	if format == archiveFormatBcap {
		return archiveExtBcap
	}
	return archiveExtJSONLZst
}

func (m *Manager) loadArchiveMeta(id, format string, retention time.Duration) ArchiveMeta {
	archivePath := filepath.Join(m.archivesDir, id+archiveExt(format))
	metaPath := filepath.Join(m.archivesDir, id+".meta.json")

	var meta ArchiveMeta
	metaFound := false
	if raw, err := os.ReadFile(metaPath); err == nil {
		metaFound = json.Unmarshal(raw, &meta) == nil
	}
	meta.ID = id
	meta.Format = format
	if meta.Kind == "" {
		if strings.HasPrefix(id, "ban-") {
			meta.Kind = ArchiveKindBanFreeze
		} else {
			meta.Kind = ArchiveKindConditional
		}
	}
	if fi, err := os.Stat(archivePath); err == nil {
		meta.CompressedBytes = fi.Size()
		if meta.CreatedAt.IsZero() {
			meta.CreatedAt = fi.ModTime().UTC()
		}
		if meta.UpdatedAt.IsZero() {
			meta.UpdatedAt = fi.ModTime().UTC()
		}
	}
	if !metaFound && format == archiveFormatBcap {
		meta.RecordCount = countBcapRecords(archivePath)
	}
	meta.ExpiresAt = meta.CreatedAt.Add(retention)
	return meta
}

// archiveFile resolves an archive id to its file, preferring .bcap.
func (m *Manager) archiveFile(id string) (path, format string, err error) {
	if !isValidArchiveID(id) {
		return "", "", ErrInvalidArchiveID
	}
	for _, format := range []string{archiveFormatBcap, archiveFormatJSONLZst} {
		p := filepath.Join(m.archivesDir, id+archiveExt(format))
		if _, err := os.Stat(p); err == nil {
			return p, format, nil
		} else if !os.IsNotExist(err) {
			return "", "", err
		}
	}
	return "", "", ErrArchiveNotFound
}

// PruneExpiredArchives deletes any archive older than Settings.ArchiveRetentionDays
// and the leftovers of interrupted saves (see cleanArchiveLeftovers). It runs
// at startup and from the janitor, so a damaged file must never stop it.
func (m *Manager) PruneExpiredArchives() (pruned int, err error) {
	var current string // the file or archive being handled, for the log
	defer func() {
		if p := recover(); p != nil {
			logRecovered("archive cleanup", current, p)
			err = errors.New("archive cleanup failed")
		}
	}()
	m.cleanArchiveLeftovers(&current)
	retentionDays := m.Settings().ArchiveRetentionDays
	cutoff := m.now().Add(-time.Duration(retentionDays) * 24 * time.Hour)

	current = ""
	archives, err := m.ListArchives()
	if err != nil {
		return 0, err
	}
	for _, a := range archives {
		current = a.ID
		if !a.CreatedAt.IsZero() && a.CreatedAt.Before(cutoff) {
			if delErr := m.DeleteArchive(a.ID); delErr == nil {
				pruned++
			}
		}
	}
	return pruned, nil
}

// archiveLeftoverAge is how old an unfinished save's file must be before it
// is removed: two instances share the archive directory during blue/green
// deploys and the other one may be writing it right now.
const archiveLeftoverAge = time.Hour

// cleanArchiveLeftovers removes the temporary files of interrupted saves
// (*.bcap.tmp, *.meta.json.tmp, and *.jsonl.zst.tmp of older versions) and
// .meta.json files whose archive does not exist, once they are older than
// archiveLeftoverAge. current is set to the file being looked at.
func (m *Manager) cleanArchiveLeftovers(current *string) int {
	entries, err := os.ReadDir(m.archivesDir)
	if err != nil {
		return 0
	}
	names := make(map[string]bool, len(entries))
	for _, e := range entries {
		names[e.Name()] = true
	}
	cutoff := m.now().Add(-archiveLeftoverAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		*current = name
		switch {
		case strings.HasSuffix(name, archiveExtBcap+".tmp"),
			strings.HasSuffix(name, ".meta.json.tmp"),
			strings.HasSuffix(name, archiveExtJSONLZst+".tmp"):
		case strings.HasSuffix(name, ".meta.json"):
			id := strings.TrimSuffix(name, ".meta.json")
			if !isValidArchiveID(id) || names[id+archiveExtBcap] || names[id+archiveExtJSONLZst] {
				continue
			}
		default:
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if os.Remove(filepath.Join(m.archivesDir, name)) == nil {
			removed++
		}
	}
	if removed > 0 {
		log.Printf("[ban-capture] removed %d leftover file(s) of interrupted archive saves", removed)
	}
	return removed
}

// DeleteArchive removes an archive (.bcap or .jsonl.zst, and .meta.json) by
// validated ID.
func (m *Manager) DeleteArchive(id string) error {
	if !isValidArchiveID(id) {
		return ErrInvalidArchiveID
	}
	metaPath := filepath.Join(m.archivesDir, id+".meta.json")
	found := false
	for _, format := range []string{archiveFormatBcap, archiveFormatJSONLZst} {
		p := filepath.Join(m.archivesDir, id+archiveExt(format))
		if err := os.Remove(p); err == nil {
			found = true
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if !found {
		return ErrArchiveNotFound
	}
	_ = os.Remove(metaPath)
	return nil
}

func normalizePage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	return page, pageSize
}

// ReadArchiveRecords returns a paginated slice of PacketRecords from the
// specified archive. If bodyPreviewLimit > 0, inbound/outbound bodies are
// truncated to keep preview responses fast.
func (m *Manager) ReadArchiveRecords(id string, page, pageSize, bodyPreviewLimit int) (RecordsPage, error) {
	path, format, err := m.archiveFile(id)
	if err != nil {
		return RecordsPage{}, err
	}
	page, pageSize = normalizePage(page, pageSize)
	if format == archiveFormatBcap {
		r, err := openBcapReader(path)
		if err != nil {
			return RecordsPage{}, err
		}
		defer r.Close()
		startIdx := (page - 1) * pageSize
		out := make([]PacketRecord, 0, pageSize)
		for i := startIdx; i < startIdx+pageSize && i < len(r.records); i++ {
			if rec, err := r.readRecord(i, bodyPreviewLimit); err == nil {
				out = append(out, rec)
			}
		}
		return RecordsPage{ArchiveID: id, Total: len(r.records), Page: page, PageSize: pageSize, Records: out}, nil
	}
	return readLegacyArchiveRecords(path, id, page, pageSize, bodyPreviewLimit)
}

func readLegacyArchiveRecords(archivePath, id string, page, pageSize, bodyPreviewLimit int) (RecordsPage, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		if os.IsNotExist(err) {
			return RecordsPage{}, ErrArchiveNotFound
		}
		return RecordsPage{}, err
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return RecordsPage{}, err
	}
	defer zr.Close()

	startIdx := (page - 1) * pageSize
	endIdx := startIdx + pageSize
	total := 0
	out := make([]PacketRecord, 0, pageSize)

	reader := bufio.NewReaderSize(zr, 256*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if total >= startIdx && total < endIdx {
				var rec PacketRecord
				if jsonErr := json.Unmarshal(line, &rec); jsonErr == nil {
					if bodyPreviewLimit > 0 {
						rec.Inbound.Body = truncatePreview(rec.Inbound.Body, bodyPreviewLimit)
						rec.Outbound.Body = truncatePreview(rec.Outbound.Body, bodyPreviewLimit)
					}
					out = append(out, rec)
				}
			}
			total++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return RecordsPage{}, readErr
		}
	}

	return RecordsPage{
		ArchiveID: id,
		Total:     total,
		Page:      page,
		PageSize:  pageSize,
		Records:   out,
	}, nil
}

// ReadArchiveRecord returns one complete, untruncated PacketRecord by 0-based index.
func (m *Manager) ReadArchiveRecord(id string, index int) (PacketRecord, error) {
	path, format, err := m.archiveFile(id)
	if err != nil {
		return PacketRecord{}, err
	}
	if index < 0 {
		return PacketRecord{}, ErrArchiveNotFound
	}
	if format == archiveFormatBcap {
		r, err := openBcapReader(path)
		if err != nil {
			return PacketRecord{}, err
		}
		defer r.Close()
		return r.readRecord(index, 0)
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return PacketRecord{}, ErrArchiveNotFound
		}
		return PacketRecord{}, err
	}
	defer f.Close()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return PacketRecord{}, err
	}
	defer zr.Close()

	idx := 0
	reader := bufio.NewReaderSize(zr, 256*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if idx == index {
				var rec PacketRecord
				if err := json.Unmarshal(line, &rec); err != nil {
					return PacketRecord{}, err
				}
				return rec, nil
			}
			idx++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return PacketRecord{}, readErr
		}
	}
	return PacketRecord{}, ErrArchiveNotFound
}

// OpenArchiveDownload streams an archive for HTTP download as NDJSON
// (decompress=true, <id>.jsonl) or zstd-compressed NDJSON (<id>.jsonl.zst).
// Legacy archives are served from their file; .bcap archives are rebuilt
// record by record while streaming.
func (m *Manager) OpenArchiveDownload(id string, decompress bool) (rc io.ReadCloser, filename string, contentType string, err error) {
	path, format, err := m.archiveFile(id)
	if err != nil {
		return nil, "", "", err
	}
	if format == archiveFormatBcap {
		rc, err := openBcapDownload(path, !decompress)
		if err != nil {
			return nil, "", "", err
		}
		if decompress {
			return rc, id + ".jsonl", "application/x-ndjson; charset=utf-8", nil
		}
		return rc, id + ".jsonl.zst", "application/zstd", nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", "", ErrArchiveNotFound
		}
		return nil, "", "", err
	}
	if !decompress {
		return f, id + ".jsonl.zst", "application/zstd", nil
	}
	zr, err := zstd.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, "", "", err
	}
	return &zstdReadCloser{dec: zr, file: f}, id + ".jsonl", "application/x-ndjson; charset=utf-8", nil
}

type zstdReadCloser struct {
	dec  *zstd.Decoder
	file *os.File
}

func (z *zstdReadCloser) Read(p []byte) (int, error) {
	return z.dec.Read(p)
}

func (z *zstdReadCloser) Close() error {
	z.dec.Close()
	return z.file.Close()
}

func isValidArchiveID(id string) bool {
	return validArchiveIDRegex.MatchString(id)
}

func writeMetaAtomic(path string, meta ArchiveMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func truncatePreview(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "\n...[PREVIEW TRUNCATED]"
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%04x", time.Now().UnixNano()&0xffff)
	}
	return hex.EncodeToString(buf)
}
