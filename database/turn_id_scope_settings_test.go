package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestSQLiteCodexTurnIDScopeModeRoundtrip(t *testing.T) {
	db, err := New("sqlite", filepath.Join(t.TempDir(), "turn-id-scope.db"))
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id) VALUES (1)`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	settings, err := db.GetSystemSettings(ctx)
	if err != nil || settings == nil || settings.CodexTurnIDScopeMode != CodexTurnIDScopeModeOff {
		t.Fatalf("default mode must be off: %#v, err = %v", settings, err)
	}
	for _, tc := range []struct{ input, want string }{
		{CodexTurnIDScopeModeTurnOnly, CodexTurnIDScopeModeTurnOnly},
		{CodexTurnIDScopeModeConsistent, CodexTurnIDScopeModeConsistent},
		{" Turn_Only ", CodexTurnIDScopeModeTurnOnly},
		{"garbage", CodexTurnIDScopeModeOff},
		{"", CodexTurnIDScopeModeOff},
		{CodexTurnIDScopeModeOff, CodexTurnIDScopeModeOff},
	} {
		settings.CodexTurnIDScopeMode = tc.input
		if err := db.UpdateSystemSettings(ctx, settings); err != nil {
			t.Fatalf("UpdateSystemSettings(%q): %v", tc.input, err)
		}
		settings, err = db.GetSystemSettings(ctx)
		if err != nil || settings == nil || settings.CodexTurnIDScopeMode != tc.want {
			t.Fatalf("persisted mode for %q = %#v, want %q, err = %v", tc.input, settings, tc.want, err)
		}
	}
	// Values written outside the normal path are normalized on read.
	for raw, want := range map[string]string{"unknown": CodexTurnIDScopeModeOff, "  ": CodexTurnIDScopeModeOff, " CONSISTENT ": CodexTurnIDScopeModeConsistent} {
		if _, err := db.conn.ExecContext(ctx, `UPDATE system_settings SET codex_turn_id_scope_mode = ? WHERE id = 1`, raw); err != nil {
			t.Fatal(err)
		}
		settings, err = db.GetSystemSettings(ctx)
		if err != nil || settings.CodexTurnIDScopeMode != want {
			t.Fatalf("raw %q read back as %q, want %q (err %v)", raw, settings.CodexTurnIDScopeMode, want, err)
		}
	}
	// Other settings writes keep the mode.
	settings.CodexTurnIDScopeMode = CodexTurnIDScopeModeTurnOnly
	if err := db.UpdateSystemSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	settings.SiteName = "fixture"
	if err := db.UpdateSystemSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	if settings, err = db.GetSystemSettings(ctx); err != nil || settings.CodexTurnIDScopeMode != CodexTurnIDScopeModeTurnOnly {
		t.Fatalf("mode lost on unrelated update: %#v, err = %v", settings, err)
	}
}

// A database created before this column existed gains it with the default
// through the ordinary migration path, and repeated migrations stay idempotent.
func TestSQLiteCodexTurnIDScopeModeColumnMigrates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turn-id-scope-migrate.db")
	db, err := New("sqlite", path)
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	ctx := context.Background()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO system_settings (id, codex_turn_rate_limit_reroll_target) VALUES (1, 'turn_id')`); err != nil {
		t.Fatalf("insert defaults: %v", err)
	}
	if _, err := db.conn.ExecContext(ctx, `ALTER TABLE system_settings DROP COLUMN codex_turn_id_scope_mode`); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	_ = db.Close()
	for i := 0; i < 2; i++ {
		db, err = New("sqlite", path)
		if err != nil {
			t.Fatalf("reopen %d: %v", i, err)
		}
		settings, err := db.GetSystemSettings(ctx)
		if err != nil || settings == nil || settings.CodexTurnIDScopeMode != CodexTurnIDScopeModeOff || settings.CodexTurnRateLimitRerollTarget != CodexTurnRateLimitRerollTargetTurnID {
			_ = db.Close()
			t.Fatalf("reopen %d: migrated settings = %#v, err = %v", i, settings, err)
		}
		_ = db.Close()
	}
}

func TestCodexTurnIDScopeModeValidation(t *testing.T) {
	for _, value := range []string{"", " ", "off", "consistent", "turn_only", " TURN_ONLY "} {
		if !IsValidCodexTurnIDScopeMode(value) {
			t.Fatalf("%q should be valid", value)
		}
	}
	for _, value := range []string{"on", "turn_id", "root_turn_id", "turn-only", "both"} {
		if IsValidCodexTurnIDScopeMode(value) {
			t.Fatalf("%q should be invalid", value)
		}
		if NormalizeCodexTurnIDScopeMode(value) != CodexTurnIDScopeModeOff {
			t.Fatalf("%q should normalize to off", value)
		}
	}
}

type capturingSettingsExecer struct {
	query string
	args  []any
}

func (c *capturingSettingsExecer) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	c.query, c.args = query, args
	return nil, nil
}

// PostgreSQL 没法在本机跑，静态核对 upsert：列在建表、迁移、读取与 upsert 列表/UPDATE
// 子句里都出现；upsert 的列数与占位符数一致，且新列对应的占位符取到的是归一化后的值。
func TestPostgresCodexTurnIDScopeModeStatic(t *testing.T) {
	source, err := os.ReadFile("postgres.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, want := range []string{
		"codex_turn_id_scope_mode TEXT NOT NULL DEFAULT 'off'\n\t\t);",
		"ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS codex_turn_id_scope_mode TEXT NOT NULL DEFAULT 'off';",
		"COALESCE(NULLIF(TRIM(codex_turn_id_scope_mode), ''), 'off'),",
		"codex_turn_id_scope_mode = EXCLUDED.codex_turn_id_scope_mode",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("postgres.go missing %q", want)
		}
	}

	capture := &capturingSettingsExecer{}
	if err := updateSystemSettingsWithExecer(context.Background(), capture, &SystemSettings{CodexTurnIDScopeMode: " Turn_Only "}); err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?s)INSERT INTO system_settings \(\s*id,(.*?)\)\s*VALUES \(1,(.*?)\)\s*ON CONFLICT`).FindStringSubmatch(capture.query)
	if match == nil {
		t.Fatal("upsert statement not found")
	}
	var columns []string
	for _, column := range strings.Split(match[1], ",") {
		columns = append(columns, strings.TrimSpace(column))
	}
	placeholders := regexp.MustCompile(`\$(\d+)`).FindAllStringSubmatch(match[2], -1)
	if len(columns) != len(placeholders) {
		t.Fatalf("columns = %d, placeholders = %d", len(columns), len(placeholders))
	}
	maxIndex := 0
	for _, p := range placeholders {
		n, _ := strconv.Atoi(p[1])
		if n > maxIndex {
			maxIndex = n
		}
	}
	if maxIndex != len(capture.args) {
		t.Fatalf("highest placeholder $%d but %d args", maxIndex, len(capture.args))
	}
	position := -1
	for i, column := range columns {
		if column == "codex_turn_id_scope_mode" {
			position = i
		}
	}
	if position < 0 {
		t.Fatal("codex_turn_id_scope_mode missing from upsert column list")
	}
	n, _ := strconv.Atoi(placeholders[position][1])
	if got := capture.args[n-1]; got != CodexTurnIDScopeModeTurnOnly {
		t.Fatalf("codex_turn_id_scope_mode bound to $%d = %#v, want normalized turn_only", n, got)
	}
	// 相邻的既有列没有错位。
	for i, column := range columns {
		if column == "codex_turn_rate_limit_reroll_target" {
			k, _ := strconv.Atoi(placeholders[i][1])
			if capture.args[k-1] != CodexTurnRateLimitRerollTargetRootTurnID {
				t.Fatalf("reroll target bound to $%d = %#v", k, capture.args[k-1])
			}
		}
	}
}
