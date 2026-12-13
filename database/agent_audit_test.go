package database

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const syntheticAgentAudit = `{"agent":"fixture-admin-only","label":"合成's"}`

func TestAgentAuditAdminReadsAndSelfReport(t *testing.T) {
	db := newManualFlushTestDB(t, "sqlite")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	input := &UsageLogInput{
		APIKeyID: 42, RequestID: "fixture-request", Model: "fixture-model", StatusCode: 200,
		AgentAudit: syntheticAgentAudit, CreatedAt: now,
	}
	if err := db.InsertUsageLog(ctx, input); err != nil {
		t.Fatal(err)
	}
	db.FlushUsageLogs()

	check := func(name string, logs []*UsageLog, err error) {
		t.Helper()
		if err != nil || len(logs) != 1 {
			t.Fatalf("%s: rows=%d err=%v", name, len(logs), err)
		}
		if logs[0].AgentAudit != syntheticAgentAudit || logs[0].RequestID != input.RequestID || !logs[0].CreatedAt.Equal(now) {
			t.Fatalf("%s: usage fields did not round trip", name)
		}
	}
	filter := UsageLogFilter{Start: now.Add(-time.Minute), End: now.Add(time.Minute), RequestID: input.RequestID}
	recent, err := db.ListRecentUsageLogs(ctx, 10)
	check("recent", recent, err)
	ranged, err := db.ListUsageLogsByTimeRange(ctx, filter.Start, filter.End)
	check("range", ranged, err)
	filtered, err := db.ListUsageLogsByFilter(ctx, filter)
	check("filter", filtered, err)
	page, err := db.ListUsageLogsByTimeRangePaged(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	check("paged", page.Logs, nil)
	admin, err := json.Marshal(page)
	if err != nil || !strings.Contains(string(admin), `"agent_audit":"`) {
		t.Fatal("admin JSON missing the audit string")
	}

	report, err := db.GetAPIKeySelfUsageReport(ctx, input.APIKeyID, filter.Start, filter.End, 1, 10)
	if err != nil || len(report.RecentLogs) != 1 || report.Summary.Requests != 1 {
		t.Fatalf("expected the same request in the self report: %v", err)
	}
	public, err := json.Marshal(report)
	if err != nil || strings.Contains(string(public), "agent_audit") || strings.Contains(string(public), "fixture-admin-only") {
		t.Fatal("self report exposed agent audit data")
	}
}

func TestAgentAuditSQLiteMigration(t *testing.T) {
	db := newManualFlushTestDB(t, "sqlite")
	ctx := context.Background()
	mustExec(t, db, `ALTER TABLE usage_logs DROP COLUMN agent_audit`)
	mustExec(t, db, `INSERT INTO usage_logs (status_code) VALUES (200)`)
	if err := db.migrateSQLite(ctx); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := db.conn.QueryRow(`SELECT agent_audit FROM usage_logs`).Scan(&value); err != nil || value != "" {
		t.Fatalf("legacy row did not receive the empty default: %v", err)
	}
	mustExec(t, db, `INSERT INTO usage_logs (status_code, agent_audit) VALUES (200, NULL)`)
	logs, err := db.ListRecentUsageLogs(ctx, 10)
	if err != nil || len(logs) != 2 || logs[0].AgentAudit != "" || logs[1].AgentAudit != "" {
		t.Fatalf("legacy row or NULL audit failed to read: %v", err)
	}
	data, err := json.Marshal(logs)
	if err != nil || strings.Contains(string(data), "agent_audit") {
		t.Fatal("empty audit must be omitted")
	}
}

func TestAgentAuditPostgresBatchSQLOnSQLite(t *testing.T) {
	db := newManualFlushTestDB(t, "sqlite")
	ctx := context.Background()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// SQLite 也支持编号占位符和 RETURNING，直接执行 PostgreSQL 多行 SQL。
	batch := []usageLogEntry{
		{RequestID: "one", AgentAudit: syntheticAgentAudit, StatusCode: 200},
		{RequestID: "two", AgentAudit: `{"agent":"fixture-two"}`, StatusCode: 502},
	}
	ids, err := db.batchInsertLogsChunk(ctx, tx, batch)
	if err != nil || len(ids) != len(batch) {
		t.Fatalf("batch insert: ids=%d err=%v", len(ids), err)
	}
	for i, id := range ids {
		var requestID, audit string
		if err := tx.QueryRowContext(ctx, `SELECT request_id, agent_audit FROM usage_logs WHERE id = $1`, id).Scan(&requestID, &audit); err != nil {
			t.Fatal(err)
		}
		if requestID != batch[i].RequestID || audit != batch[i].AgentAudit {
			t.Fatalf("misaligned batch row %d", i)
		}
	}
}

func TestAgentAuditRestrictedModes(t *testing.T) {
	db := newManualFlushTestDB(t, "sqlite")
	ctx := context.Background()
	for _, mode := range []string{UsageLogModeErrors, UsageLogModeOff} {
		db.SetUsageLogConfig(mode, 200, 5)
		for _, status := range []int{200, 502} {
			input := &UsageLogInput{APIKeyID: 42, AccountID: 1, StatusCode: status, AgentAudit: syntheticAgentAudit}
			if err := db.InsertUsageLog(ctx, input); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(db.logBuf) != 4 {
		t.Fatal("expected all four accounting events")
	}
	for _, entry := range db.logBuf {
		if !entry.StoreUsageLog && entry.AgentAudit != "" {
			t.Fatal("accounting-only event retained agent audit data")
		}
	}
	db.FlushUsageLogs()
	logs, err := db.ListRecentUsageLogs(ctx, 10)
	if err != nil || len(logs) != 1 || logs[0].StatusCode != 502 || logs[0].AgentAudit != syntheticAgentAudit {
		t.Fatalf("expected only the error from errors mode: %v", err)
	}
}

func TestAgentAuditWriteErrorRedaction(t *testing.T) {
	batch := []usageLogEntry{{AgentAudit: syntheticAgentAudit}}
	err := upstreamCookieLogWriteError(batch, errors.New(syntheticAgentAudit))
	if err == nil || strings.Contains(err.Error(), "fixture-admin-only") {
		t.Fatal("usage write error did not protect audit data")
	}
}
