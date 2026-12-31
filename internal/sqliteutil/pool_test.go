package sqliteutil

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAndClosePools(t *testing.T) {
	ctx := context.Background()

	if _, _, _, err := OpenPools(ctx, PoolOpts{}); err == nil {
		t.Fatal("expected error on empty path")
	}

	dbPath := filepath.Join(t.TempDir(), "nested", "test.db")
	migrated := false
	absPath, writer, reader, err := OpenPools(ctx, PoolOpts{
		Path:        dbPath,
		SchemaDDL:   `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT);`,
		PostMigrate: func(_ context.Context, _ *sql.DB) error { migrated = true; return nil },
	})
	if err != nil {
		t.Fatalf("OpenPools failed: %v", err)
	}
	if absPath == "" || !migrated {
		t.Fatalf("expected absPath and PostMigrate execution, got abs=%q migrated=%v", absPath, migrated)
	}

	if _, err := writer.ExecContext(ctx, `INSERT INTO items(name) VALUES('alpha')`); err != nil {
		t.Fatalf("writer insert failed: %v", err)
	}
	if _, err := reader.ExecContext(ctx, `INSERT INTO items(name) VALUES('beta')`); err == nil {
		t.Fatal("expected read-only reader pool to reject writes")
	}
	var count int
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("reader query = %d, %v", count, err)
	}
	if err := ClosePools(reader, writer); err != nil {
		t.Fatalf("ClosePools failed: %v", err)
	}
	if err := ClosePools(nil, nil); err != nil {
		t.Fatalf("ClosePools(nil, nil) failed: %v", err)
	}

	// Explicit FULL synchronous & custom reader pool sizing.
	_, w2, r2, err := OpenPools(ctx, PoolOpts{
		Path:          filepath.Join(t.TempDir(), "full.db"),
		Synchronous:   "FULL",
		ReaderMaxOpen: 2,
		ReaderMaxIdle: 1,
		SchemaVersion: "2",
	})
	if err != nil {
		t.Fatalf("OpenPools FULL failed: %v", err)
	}
	_ = ClosePools(r2, w2)

	// Error paths: invalid DDL, failing PostMigrate, directory as DB path.
	if _, _, _, err := OpenPools(ctx, PoolOpts{
		Path:      filepath.Join(t.TempDir(), "bad-ddl.db"),
		SchemaDDL: `NOT VALID SQL;`,
	}); err == nil {
		t.Fatal("expected DDL syntax error")
	}
	if _, _, _, err := OpenPools(ctx, PoolOpts{
		Path:        filepath.Join(t.TempDir(), "bad-mig.db"),
		SchemaDDL:   `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		PostMigrate: func(_ context.Context, _ *sql.DB) error { return errors.New("migration boom") },
	}); err == nil {
		t.Fatal("expected PostMigrate error")
	}
	if _, _, _, err := OpenPools(ctx, PoolOpts{Path: t.TempDir()}); err == nil {
		t.Fatal("expected error opening directory as SQLite DB")
	}

	// Parent path blocked by regular file -> MkdirAll failure; DDL missing meta table -> seed schema_version failure.
	blockerFile := filepath.Join(t.TempDir(), "blocker")
	_ = os.WriteFile(blockerFile, []byte("x"), 0o600)
	if _, _, _, err := OpenPools(ctx, PoolOpts{Path: filepath.Join(blockerFile, "sub", "x.db")}); err == nil {
		t.Fatal("expected MkdirAll error when parent is a regular file")
	}
	if _, _, _, err := OpenPools(ctx, PoolOpts{
		Path:      filepath.Join(t.TempDir(), "no-meta.db"),
		SchemaDDL: `CREATE TABLE items (id INTEGER PRIMARY KEY);`,
	}); err == nil {
		t.Fatal("expected seed schema_version error when meta table is absent")
	}
}

func TestBackupDBAndBackupFile(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "state.db")

	_, writer, reader, err := OpenPools(ctx, PoolOpts{
		Path:        srcPath,
		Synchronous: "FULL",
		SchemaDDL:   `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY, val TEXT NOT NULL);`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ClosePools(reader, writer) }()

	if _, err := writer.ExecContext(ctx, `INSERT INTO records(val) VALUES('row-1'), ('row-2')`); err != nil {
		t.Fatal(err)
	}

	// Validation error paths.
	if err := BackupDB(ctx, nil, filepath.Join(t.TempDir(), "x.db")); err == nil {
		t.Fatal("expected error for nil writerDB")
	}
	if err := BackupDB(ctx, writer, ""); err == nil {
		t.Fatal("expected error for empty destPath")
	}
	if err := BackupFile(ctx, "", filepath.Join(t.TempDir(), "x.db")); err == nil {
		t.Fatal("expected error for empty srcPath")
	}
	if err := BackupFile(ctx, filepath.Join(t.TempDir(), "missing.db"), filepath.Join(t.TempDir(), "x.db")); err == nil {
		t.Fatal("expected error for missing srcPath")
	}
	blocker := filepath.Join(t.TempDir(), "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if err := BackupDB(ctx, writer, filepath.Join(blocker, "sub", "snap.db")); err == nil {
		t.Fatal("expected error when backup parent is a regular file")
	}
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	_ = os.WriteFile(corruptPath, []byte("not a sqlite database file"), 0o600)
	if err := BackupFile(ctx, corruptPath, filepath.Join(t.TempDir(), "out.db")); err == nil {
		t.Fatal("expected error backing up corrupt file")
	}
	if err := verifyIntegrity(ctx, corruptPath); err == nil {
		t.Fatal("expected verifyIntegrity error on corrupt file")
	}
	destDir := filepath.Join(t.TempDir(), "existing-dir")
	_ = os.MkdirAll(destDir, 0o755)
	if err := BackupDB(ctx, writer, destDir); err == nil {
		t.Fatal("expected rename error when destination is an existing directory")
	}
	symPath := filepath.Join(t.TempDir(), "link.db")
	if serr := os.Symlink(srcPath, symPath); serr == nil {
		if err := BackupFile(ctx, symPath, filepath.Join(t.TempDir(), "x.db")); err == nil {
			t.Fatal("expected symlink source rejected")
		}
	}

	// Live snapshot via BackupDB and BackupFile while writer/reader WAL pools remain open.
	backupsDir := filepath.Join(t.TempDir(), "backups")
	snap1 := filepath.Join(backupsDir, "snap1.db")
	if err := BackupDB(ctx, writer, snap1); err != nil {
		t.Fatalf("BackupDB failed: %v", err)
	}
	dirFI, err := os.Stat(backupsDir)
	if err != nil || dirFI.Mode().Perm() != 0o700 {
		t.Fatalf("M5-P1-4: expected 0700 backup directory permissions, got %v (%v)", dirFI, err)
	}
	fi, err := os.Stat(snap1)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 snapshot permissions, got %v (%v)", fi, err)
	}

	snap2 := filepath.Join(backupsDir, "snap2.db")
	if err := BackupFile(ctx, srcPath, snap2); err != nil {
		t.Fatalf("BackupFile failed: %v", err)
	}
	// Restore snap2 into an isolated directory with no WAL/SHM sidecars and verify rows survive.
	restoredPath := filepath.Join(t.TempDir(), "restored.db")
	data, err := os.ReadFile(snap2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restoredPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rw, rr, err := OpenPools(ctx, PoolOpts{Path: restoredPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ClosePools(rr, rw) }()
	var cnt int
	if err := rr.QueryRowContext(ctx, `SELECT COUNT(*) FROM records`).Scan(&cnt); err != nil || cnt != 2 {
		t.Fatalf("expected 2 restored rows, got %d (%v)", cnt, err)
	}
}
