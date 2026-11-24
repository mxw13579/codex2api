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

func TestSQLiteCodexTurnRateLimitRerollTargetRoundtrip(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "turn-rate-limit-reroll-target.db"))
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1)`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	settings, err := db.GetSystemSettings(ctx)
	if err != nil || settings == nil || settings.CodexTurnRateLimitRerollTarget != CodexTurnRateLimitRerollTargetRootTurnID {
		t.Fatalf("default target must be root_turn_id: %#v, err = %v", settings, err)
	}
	for _, tc := range []struct{ input, want string }{
		{CodexTurnRateLimitRerollTargetTurnID, CodexTurnRateLimitRerollTargetTurnID},
		{CodexTurnRateLimitRerollTargetRootTurnID, CodexTurnRateLimitRerollTargetRootTurnID},
		{"garbage", CodexTurnRateLimitRerollTargetRootTurnID},
		{"", CodexTurnRateLimitRerollTargetRootTurnID},
	} {
		settings.CodexTurnRateLimitRerollTarget = tc.input
		if err := db.UpdateSystemSettings(ctx, settings); err != nil {
			t.Fatalf("UpdateSystemSettings(%q): %v", tc.input, err)
		}
		settings, err = db.GetSystemSettings(ctx)
		if err != nil || settings == nil || settings.CodexTurnRateLimitRerollTarget != tc.want {
			t.Fatalf("persisted target for %q = %#v, want %q, err = %v", tc.input, settings, tc.want, err)
		}
	}
	// A value written outside the normal path is normalized on read.
	for _, raw := range []string{"unknown", "  ", " TURN_ID "} {
		if _, err := db.conn.ExecContext(ctx, `UPDATE system_settings SET codex_turn_rate_limit_reroll_target = ? WHERE id = 1`, raw); err != nil {
			t.Fatal(err)
		}
		settings, err = db.GetSystemSettings(ctx)
		want := CodexTurnRateLimitRerollTargetRootTurnID
		if raw == " TURN_ID " {
			want = CodexTurnRateLimitRerollTargetTurnID
		}
		if err != nil || settings.CodexTurnRateLimitRerollTarget != want {
			t.Fatalf("raw %q read back as %q, want %q (err %v)", raw, settings.CodexTurnRateLimitRerollTarget, want, err)
		}
	}
}

// A 1.0.24 database already has the boolean column but not the target column.
// Reopening must add it with the default, keep the boolean value, and stay
// idempotent across repeated migrations.
func TestSQLiteCodexTurnRateLimitRerollTargetMigratesFrom1024(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turn-rate-limit-reroll-target-migrate.db")
	db, err := New("sqlite", path)
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id, codex_turn_rate_limit_reroll_enabled) VALUES (1, 1)`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	if _, err := db.conn.ExecContext(ctx, `ALTER TABLE system_settings DROP COLUMN codex_turn_rate_limit_reroll_target`); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	_ = db.Close()
	for i := 0; i < 2; i++ {
		db, err = New("sqlite", path)
		if err != nil {
			t.Fatalf("reopen %d: %v", i, err)
		}
		settings, err := db.GetSystemSettings(ctx)
		if err != nil || settings == nil || !settings.CodexTurnRateLimitRerollEnabled || settings.CodexTurnRateLimitRerollTarget != CodexTurnRateLimitRerollTargetRootTurnID {
			_ = db.Close()
			t.Fatalf("reopen %d: migrated settings = %#v, err = %v", i, settings, err)
		}
		_ = db.Close()
	}
}

func TestCodexTurnRateLimitRerollTargetValidation(t *testing.T) {
	for _, value := range []string{"", " ", "root_turn_id", "turn_id", " TURN_ID "} {
		if !IsValidCodexTurnRateLimitRerollTarget(value) {
			t.Fatalf("%q should be valid", value)
		}
	}
	for _, value := range []string{"both", "root", "turnid", "off"} {
		if IsValidCodexTurnRateLimitRerollTarget(value) {
			t.Fatalf("%q should be invalid", value)
		}
		if NormalizeCodexTurnRateLimitRerollTarget(value) != CodexTurnRateLimitRerollTargetRootTurnID {
			t.Fatalf("%q should normalize to root_turn_id", value)
		}
	}
}
