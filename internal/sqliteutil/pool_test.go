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
