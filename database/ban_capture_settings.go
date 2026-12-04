package database

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"
)

var banCaptureSchemaInitMap sync.Map // map[*DB]*sync.Once

func (db *DB) ensureBanCaptureSettingsTable(ctx context.Context) error {
	if db == nil || db.conn == nil {
		return nil
	}
	actual, _ := banCaptureSchemaInitMap.LoadOrStore(db, &sync.Once{})
	once := actual.(*sync.Once)
	var initErr error
	once.Do(func() {
		initErr = db.withSQLiteWriteLock(ctx, func() error {
			_, err := db.conn.ExecContext(ctx, `
				CREATE TABLE IF NOT EXISTS ban_capture_settings (
					id INTEGER PRIMARY KEY,
					config_json TEXT NOT NULL,
					updated_at TIMESTAMP NOT NULL
				)
			`)
			return err
		})
	})
	if initErr != nil {
		// Allow retry if initial table creation failed transiently.
		banCaptureSchemaInitMap.Delete(db)
	}
	return initErr
}

// GetBanCaptureSettingsJSON loads the persisted JSON configuration for the ban
// flight recorder / packet capture panel. Returns "" when no record exists yet.
func (db *DB) GetBanCaptureSettingsJSON(ctx context.Context) (string, error) {
	if db == nil || db.conn == nil {
		return "", nil
	}
	if err := db.ensureBanCaptureSettingsTable(ctx); err != nil {
		return "", err
	}
	var raw string
	err := db.conn.QueryRowContext(ctx, `
		SELECT COALESCE(config_json, '')
		FROM ban_capture_settings
		WHERE id = 1
	`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(raw), nil
}

// SaveBanCaptureSettingsJSON upserts the JSON configuration for the ban capture panel.
func (db *DB) SaveBanCaptureSettingsJSON(ctx context.Context, rawJSON string) error {
	if db == nil || db.conn == nil {
		return nil
	}
	if err := db.ensureBanCaptureSettingsTable(ctx); err != nil {
		return err
	}
	now := time.Now().UTC()
	return db.withSQLiteWriteLock(ctx, func() error {
		_, err := db.conn.ExecContext(ctx, `
			INSERT INTO ban_capture_settings (id, config_json, updated_at)
			VALUES (1, $1, $2)
			ON CONFLICT (id) DO UPDATE SET
				config_json = EXCLUDED.config_json,
				updated_at = EXCLUDED.updated_at
		`, strings.TrimSpace(rawJSON), now)
		return err
	})
}
