package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestSQLiteCodexTurnRateLimitRerollSettingRoundtrip(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "turn-rate-limit-reroll.db"))
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1)`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	settings, err := db.GetSystemSettings(ctx)
	if err != nil || settings == nil || settings.CodexTurnRateLimitRerollEnabled {
		t.Fatalf("default reroll setting must be off: %#v, err = %v", settings, err)
	}
	for _, want := range []bool{true, false} {
		settings.CodexTurnRateLimitRerollEnabled = want
		if err := db.UpdateSystemSettings(ctx, settings); err != nil {
			t.Fatalf("UpdateSystemSettings(%v): %v", want, err)
		}
		settings, err = db.GetSystemSettings(ctx)
		if err != nil || settings == nil || settings.CodexTurnRateLimitRerollEnabled != want {
			t.Fatalf("persisted reroll setting = %#v, want %v, err = %v", settings, want, err)
		}
	}
}

// A database created before this column existed must gain it with the
// default-off value through the ordinary migration path.
func TestSQLiteCodexTurnRateLimitRerollColumnMigratesOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turn-rate-limit-reroll-migrate.db")
	db, err := New("sqlite", path)
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1)`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	if _, err := db.conn.ExecContext(ctx, `ALTER TABLE system_settings DROP COLUMN codex_turn_rate_limit_reroll_enabled`); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	_ = db.Close()
	db, err = New("sqlite", path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db.Close()
	settings, err := db.GetSystemSettings(ctx)
	if err != nil || settings == nil || settings.CodexTurnRateLimitRerollEnabled {
		t.Fatalf("migrated reroll setting must be off: %#v, err = %v", settings, err)
	}
}
