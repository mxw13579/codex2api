package database

import (
	"context"
	"strconv"
	"testing"
	"time"
)

type promptRiskBackfillLogRow struct {
	createdAt      time.Time
	source         string
	action         string
	reasonCode     string
	primaryOrigin  string
	matched        string
	strikeEligible bool
	apiKeyID       int64
}

func insertPromptRiskBackfillLogs(t *testing.T, db *DB, rows []promptRiskBackfillLogRow) []int64 {
	t.Helper()
	ctx := context.Background()
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO prompt_filter_logs (
			created_at, source, endpoint, model, action, mode, score, audit_score, threshold_value, reason_code, primary_origin,
			strike_eligible, matched_patterns, text_preview, api_key_id, client_ip, session_hash
		) VALUES ($1,$2,'/v1/responses','gpt-5.5',$3,'monitor',0,0,50,$4,$5,$6,$7,'synthetic backfill preview',$8,'198.51.100.9','w1-backfill-session')
		RETURNING id`, row.createdAt, row.source, row.action, row.reasonCode, row.primaryOrigin, row.strikeEligible, row.matched, row.apiKeyID).Scan(&id); err != nil {
			t.Fatalf("insert log: %v", err)
		}
		ids = append(ids, id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return ids
}

func promptRiskBackfillNoSignalRows(count int, createdAt time.Time) []promptRiskBackfillLogRow {
	rows := make([]promptRiskBackfillLogRow, 0, count)
	for index := range count {
		switch index % 4 {
		case 0: // passes the SQL pre-filter, rejected by promptRiskSignalForLog
			rows = append(rows, promptRiskBackfillLogRow{createdAt: createdAt, source: "local_filter", action: "allow", reasonCode: "adapter_unclassified", matched: "[]", apiKeyID: 7})
		case 1: // allowed current-user match without security context
			rows = append(rows, promptRiskBackfillLogRow{createdAt: createdAt, source: "local_filter", action: "allow", reasonCode: "prompt_policy_shadow", primaryOrigin: "current_user", matched: `[{"name":"w1_word","category":"sensitive_word","weight":25}]`, apiKeyID: 7})
		case 2: // auxiliary shadow hit
			rows = append(rows, promptRiskBackfillLogRow{createdAt: createdAt, source: "local_filter", action: "allow", reasonCode: "prompt_policy_shadow", primaryOrigin: "tool_output", matched: `[{"name":"w1_rule","category":"malware","weight":80}]`, apiKeyID: 7})
		default: // non-local source
			rows = append(rows, promptRiskBackfillLogRow{createdAt: createdAt, source: "upstream_cyber_policy", action: "block", matched: "[]", apiKeyID: 7})
		}
	}
	return rows
}

func TestPromptRiskBackfillFinishesWhenNoLogHasASignal(t *testing.T) {
	db := newPromptRetentionTestDB(t)
	now := time.Now().UTC()
	// More than two full batches of rows that pass the SQL pre-filter but carry
	// no risk signal: an offset-free re-query would return them forever.
	insertPromptRiskBackfillLogs(t, db, promptRiskBackfillNoSignalRows(4*promptRiskBackfillBatchSize+37, now.Add(-time.Hour)))

	for run := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := db.backfillPromptRiskLogs(ctx, now.Add(-30*24*time.Hour))
		cancel()
		if err != nil {
			t.Fatalf("backfill run %d: %v", run, err)
		}
		if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLog); got != 0 {
			t.Fatalf("run %d wrote %d empty risk source rows, want 0", run, got)
		}
		if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_events WHERE source_type=$1`, promptRiskSourceLog); got != 0 {
			t.Fatalf("run %d wrote %d risk events for signal-less logs", run, got)
		}
	}
}

func TestPromptRiskBackfillStillRecordsSignalLogs(t *testing.T) {
	db := newPromptRetentionTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	recent := now.Add(-time.Hour)
	strike := promptRiskBackfillLogRow{
		createdAt: recent, source: "local_filter", action: "block", reasonCode: "terminal_policy_match", primaryOrigin: "current_user",
		matched: `[{"name":"w1_rule","category":"malware","weight":100}]`, strikeEligible: true, apiKeyID: 7,
	}
	securityContext := promptRiskBackfillLogRow{
		createdAt: recent, source: "local_filter", action: "allow", reasonCode: "prompt_policy_shadow", primaryOrigin: "current_user",
		matched: `[{"name":"w1_rule","category":"malware","weight":20}]`, apiKeyID: 7,
	}
	auxiliarySecurityContext := securityContext
	auxiliarySecurityContext.primaryOrigin = "tool_output"
	expired := strike
	expired.createdAt = now.Add(-40 * 24 * time.Hour)

	expiredIDs := insertPromptRiskBackfillLogs(t, db, []promptRiskBackfillLogRow{expired})
	insertPromptRiskBackfillLogs(t, db, promptRiskBackfillNoSignalRows(promptRiskBackfillBatchSize+10, recent))
	firstSignal := insertPromptRiskBackfillLogs(t, db, []promptRiskBackfillLogRow{strike, auxiliarySecurityContext})
	insertPromptRiskBackfillLogs(t, db, promptRiskBackfillNoSignalRows(promptRiskBackfillBatchSize+10, recent))
	secondSignal := insertPromptRiskBackfillLogs(t, db, []promptRiskBackfillLogRow{securityContext})
	// A log whose source row already exists must not be processed twice.
	if err := db.InsertPromptFilterLog(ctx, &PromptFilterLogInput{
		Source: "local_filter", Endpoint: "/v1/responses", Model: "gpt-5.5", Action: "block", Mode: "block", Score: 100, Threshold: 50,
		ReasonCode: "terminal_policy_match", PrimaryOrigin: "current_user", StrikeEligible: true,
		MatchedPatterns: `[{"name":"w1_rule","category":"malware","weight":100}]`, APIKeyID: 7, ClientIP: "198.51.100.9",
		ClientIPHash: promptRiskHash("client-ip", "198.51.100.9"), SessionHash: "w1-backfill-session",
	}); err != nil {
		t.Fatalf("InsertPromptFilterLog: %v", err)
	}
	eventsBefore := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_events WHERE source_type=$1`, promptRiskSourceLog)

	sourceRows := func(id int64) int {
		return db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1 AND source_id=$2`, promptRiskSourceLog, strconv.FormatInt(id, 10))
	}
	eventKinds := func(id int64) map[string]int {
		rows, err := db.conn.QueryContext(ctx, `SELECT event_kind FROM prompt_risk_events WHERE source_type=$1 AND source_id=$2`, promptRiskSourceLog, strconv.FormatInt(id, 10))
		if err != nil {
			t.Fatalf("query events: %v", err)
		}
		defer rows.Close()
		kinds := map[string]int{}
		for rows.Next() {
			var kind string
			if err := rows.Scan(&kind); err != nil {
				t.Fatalf("scan event: %v", err)
			}
			kinds[kind]++
		}
		return kinds
	}

	var totalAfterFirst int
	for run := range 2 {
		runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := db.backfillPromptRiskLogs(runCtx, now.Add(-30*24*time.Hour))
		cancel()
		if err != nil {
			t.Fatalf("backfill run %d: %v", run, err)
		}
		if sourceRows(firstSignal[0]) != 1 || eventKinds(firstSignal[0])["local_block_strike"] == 0 {
			t.Fatalf("run %d: strike log was not backfilled: sources=%d events=%v", run, sourceRows(firstSignal[0]), eventKinds(firstSignal[0]))
		}
		if sourceRows(secondSignal[0]) != 1 || eventKinds(secondSignal[0])["local_security_context_observed"] == 0 {
			t.Fatalf("run %d: security-context log was not backfilled: sources=%d events=%v", run, sourceRows(secondSignal[0]), eventKinds(secondSignal[0]))
		}
		// Auxiliary provenance never produces a signal on insert; backfill
		// must reach the same decision now that it reads primary_origin.
		if sourceRows(firstSignal[1]) != 0 || len(eventKinds(firstSignal[1])) != 0 {
			t.Fatalf("run %d: auxiliary log gained a risk signal: sources=%d events=%v", run, sourceRows(firstSignal[1]), eventKinds(firstSignal[1]))
		}
		if sourceRows(expiredIDs[0]) != 0 {
			t.Fatalf("run %d: log outside the backfill window was processed", run)
		}
		total := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLog)
		if total != 3 {
			t.Fatalf("run %d: risk source rows = %d, want 3 (two backfilled signals + one inserted)", run, total)
		}
		events := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_events WHERE source_type=$1`, promptRiskSourceLog)
		if run == 0 {
			if events <= eventsBefore {
				t.Fatalf("backfill added no events: before=%d after=%d", eventsBefore, events)
			}
			totalAfterFirst = events
		} else if events != totalAfterFirst {
			t.Fatalf("second backfill changed events: %d -> %d", totalAfterFirst, events)
		}
	}
}

func TestPromptRiskBackfillWithoutRecentLogs(t *testing.T) {
	db := newPromptRetentionTestDB(t)
	now := time.Now().UTC()
	if err := db.backfillPromptRiskLogs(context.Background(), now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("backfill on empty table: %v", err)
	}
	insertPromptRiskBackfillLogs(t, db, promptRiskBackfillNoSignalRows(3, now.Add(-40*24*time.Hour)))
	if err := db.backfillPromptRiskLogs(context.Background(), now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("backfill with only expired logs: %v", err)
	}
	if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources`); got != 0 {
		t.Fatalf("risk source rows = %d, want 0", got)
	}
}

func TestPromptRiskBackfillPersistsCursorAcrossRuns(t *testing.T) {
	db := newPromptRetentionTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	oldEnough := now.Add(-10 * time.Minute)
	ids := insertPromptRiskBackfillLogs(t, db, promptRiskBackfillNoSignalRows(2*promptRiskBackfillBatchSize+50, oldEnough))
	maxInitialID := ids[len(ids)-1]

	if err := db.backfillPromptRiskLogs(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("first backfill: %v", err)
	}
	if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLog); got != 0 {
		t.Fatalf("signal-less log source rows = %d, want 0", got)
	}
	if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLogBackfillCursor); got != 1 {
		t.Fatalf("backfill cursor row count = %d, want 1", got)
	}
	cursor, err := db.readPromptRiskLogBackfillCursor(ctx)
	if err != nil {
		t.Fatalf("readPromptRiskLogBackfillCursor: %v", err)
	}
	if cursor != maxInitialID {
		t.Fatalf("persisted cursor = %d, want %d", cursor, maxInitialID)
	}

	// Insert a later signal log and verify the second run advances the cursor
	// without duplicating the cursor row or missing the new signal.
	laterSignal := insertPromptRiskBackfillLogs(t, db, []promptRiskBackfillLogRow{{
		createdAt: now.Add(-5 * time.Minute), source: "local_filter", action: "block", reasonCode: "terminal_policy_match",
		primaryOrigin: "current_user", matched: `[{"name":"w1_rule","category":"malware","weight":100}]`, strikeEligible: true, apiKeyID: 7,
	}})
	if err := db.backfillPromptRiskLogs(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("second backfill: %v", err)
	}
	if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLog); got != 1 {
		t.Fatalf("log source rows after second run = %d, want 1", got)
	}
	if got := db.mustCount(t, `SELECT COUNT(*) FROM prompt_risk_event_sources WHERE source_type=$1`, promptRiskSourceLogBackfillCursor); got != 1 {
		t.Fatalf("cursor row count after second run = %d, want 1", got)
	}
	cursorAfter, err := db.readPromptRiskLogBackfillCursor(ctx)
	if err != nil {
		t.Fatalf("readPromptRiskLogBackfillCursor after second run: %v", err)
	}
	if cursorAfter != laterSignal[0] {
		t.Fatalf("persisted cursor after second run = %d, want %d", cursorAfter, laterSignal[0])
	}
}
