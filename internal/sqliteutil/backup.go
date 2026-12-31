package sqliteutil

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// BackupDB writes a consistent online SQLite snapshot of writerDB to destPath via VACUUM INTO
// inside a 0700 staging directory, verifies PRAGMA integrity_check == "ok", sets mode 0600,
// and atomically renames into place.
func BackupDB(ctx context.Context, writerDB *sql.DB, destPath string) error {
	if writerDB == nil {
		return fmt.Errorf("sqlite writer handle is required")
	}
	if strings.TrimSpace(destPath) == "" {
		return fmt.Errorf("backup destination path is required")
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return fmt.Errorf("abs backup destination: %w", err)
	}
	destDir := filepath.Dir(absDest)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}

	stageDir, err := os.MkdirTemp(destDir, ".lectern-backup-*")
	if err != nil {
		return fmt.Errorf("create backup staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return fmt.Errorf("chmod backup staging directory: %w", err)
	}
	tmpPath := filepath.Join(stageDir, "snapshot.db")

	// VACUUM INTO requires a non-existent destination file and accepts a bound parameter.
	if _, err := writerDB.ExecContext(ctx, `VACUUM INTO ?`, filepath.ToSlash(tmpPath)); err != nil {
		return fmt.Errorf("sqlite vacuum into snapshot: %w", err)
	}

	if err := verifyIntegrity(ctx, tmpPath); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("chmod backup snapshot: %w", err)
	}
	if err := os.Rename(tmpPath, absDest); err != nil {
		return fmt.Errorf("rename backup snapshot: %w", err)
	}
	return nil
}

// BackupFile opens an existing SQLite database file safely alongside live WAL writers
// and writes a verified, standalone 0600 snapshot to destPath.
func BackupFile(ctx context.Context, srcPath, destPath string) error {
	if strings.TrimSpace(srcPath) == "" {
		return fmt.Errorf("source sqlite path is required")
	}
	fi, err := os.Lstat(srcPath)
	if err != nil {
		return fmt.Errorf("stat source sqlite db %s: %w", srcPath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("source sqlite db %s must be a regular non-symlink file", srcPath)
	}
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return fmt.Errorf("abs source sqlite path: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(15000)", filepath.ToSlash(absSrc))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open source sqlite db: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping source sqlite db: %w", err)
	}
	return BackupDB(ctx, db, destPath)
}

func verifyIntegrity(ctx context.Context, dbPath string) error {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)", filepath.ToSlash(dbPath))
	checkDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open snapshot for integrity check: %w", err)
	}
	defer func() { _ = checkDB.Close() }()
	var result string
	if err := checkDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return fmt.Errorf("snapshot integrity check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(result), "ok") {
		return fmt.Errorf("snapshot integrity check returned %q", result)
	}
	return nil
}
