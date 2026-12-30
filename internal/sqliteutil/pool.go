package sqliteutil

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// PoolOpts configures writer-first WAL SQLite pool initialization and its companion read-only pool.
type PoolOpts struct {
	Path          string
	Synchronous   string // "NORMAL" or "FULL"
	ReaderMaxOpen int
	ReaderMaxIdle int
	SchemaDDL     string
	SchemaVersion string
	PostMigrate   func(ctx context.Context, writer *sql.DB) error
}

// OpenPools performs writer-first SQLite bootstrap (creating parent directories, enabling WAL,
// applying SchemaDDL and optional migrations) before opening the mode=ro query_only(1) reader pool.
func OpenPools(ctx context.Context, opts PoolOpts) (absPath string, writer *sql.DB, reader *sql.DB, err error) {
	if strings.TrimSpace(opts.Path) == "" {
		return "", nil, nil, fmt.Errorf("sqlite db path is required")
	}
	if err := os.MkdirAll(filepath.Dir(opts.Path), 0o755); err != nil {
		return "", nil, nil, fmt.Errorf("create sqlite dir: %w", err)
	}
	absPath, err = filepath.Abs(opts.Path)
	if err != nil {
		return "", nil, nil, fmt.Errorf("abs sqlite path: %w", err)
	}
	slashPath := filepath.ToSlash(absPath)

	syncMode := strings.ToUpper(strings.TrimSpace(opts.Synchronous))
	if syncMode == "" {
		syncMode = "NORMAL"
	}
	schemaVer := strings.TrimSpace(opts.SchemaVersion)
	if schemaVer == "" {
		schemaVer = "1"
	}
	maxOpen := opts.ReaderMaxOpen
	if maxOpen <= 0 {
		maxOpen = 4
	}
	maxIdle := opts.ReaderMaxIdle
	if maxIdle <= 0 {
		maxIdle = max(1, maxOpen/2)
	}

	writerDSN := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(%s)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate", slashPath, syncMode)
	writer, err = sql.Open("sqlite", writerDSN)
	if err != nil {
		return "", nil, nil, fmt.Errorf("open writer pool: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return "", nil, nil, fmt.Errorf("ping writer pool: %w", err)
	}
	if opts.SchemaDDL != "" {
		if _, err := writer.ExecContext(ctx, opts.SchemaDDL); err != nil {
			_ = writer.Close()
			return "", nil, nil, fmt.Errorf("apply sqlite schema: %w", err)
		}
		if _, err := writer.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('schema_version', ?) ON CONFLICT(key) DO NOTHING`, schemaVer); err != nil {
			_ = writer.Close()
			return "", nil, nil, fmt.Errorf("seed schema_version: %w", err)
		}
	}
	if opts.PostMigrate != nil {
		if err := opts.PostMigrate(ctx, writer); err != nil {
			_ = writer.Close()
			return "", nil, nil, fmt.Errorf("migrate sqlite schema: %w", err)
		}
	}

	readerDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)", slashPath)
	reader, err = sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return "", nil, nil, fmt.Errorf("open reader pool: %w", err)
	}
	reader.SetMaxOpenConns(maxOpen)
	reader.SetMaxIdleConns(maxIdle)

	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return "", nil, nil, fmt.Errorf("ping reader pool: %w", err)
	}

	return absPath, writer, reader, nil
}

// ClosePools closes both reader and writer SQLite connection pools, returning the first error encountered.
func ClosePools(reader, writer *sql.DB) error {
	var firstErr error
	if reader != nil {
		if err := reader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if writer != nil {
		if err := writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
