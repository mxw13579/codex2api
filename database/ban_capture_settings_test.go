package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestBanCaptureSettingsRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ban_capture_settings.sqlite")
	db, err := New("sqlite", dbPath, "")
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	raw, err := db.GetBanCaptureSettingsJSON(ctx)
	if err != nil {
		t.Fatalf("initial get failed: %v", err)
	}
	if raw != "" {
		t.Fatalf("expected empty initial config, got %q", raw)
	}

	want := `{"enabled":true,"rolling_window_minutes":10,"per_account_max_mb":512,"archive_retention_days":7}`
	if err := db.SaveBanCaptureSettingsJSON(ctx, want); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	got, err := db.GetBanCaptureSettingsJSON(ctx)
	if err != nil {
		t.Fatalf("get after save failed: %v", err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	updated := `{"enabled":true,"rolling_window_minutes":10,"per_account_max_mb":512,"archive_retention_days":14}`
	if err := db.SaveBanCaptureSettingsJSON(ctx, updated); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	got, err = db.GetBanCaptureSettingsJSON(ctx)
	if err != nil {
		t.Fatalf("get after update failed: %v", err)
	}
	if got != updated {
		t.Fatalf("got %q, want %q", got, updated)
	}
}
