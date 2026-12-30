package index

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const schemaDDL = `
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pages (
    id           INTEGER PRIMARY KEY,
    path         TEXT NOT NULL UNIQUE,
    page_type    TEXT NOT NULL,
    status       TEXT NOT NULL,
    title        TEXT NOT NULL,
    summary      TEXT NOT NULL DEFAULT '',
    created      TEXT,
    updated      TEXT,
    file_sha256  TEXT NOT NULL,
    line_count   INTEGER NOT NULL,
    word_count   INTEGER NOT NULL,
    aliases_text TEXT NOT NULL DEFAULT '',
    tags_text    TEXT NOT NULL DEFAULT '',
    body_text    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aliases (
    alias_norm TEXT PRIMARY KEY,
    page_path  TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_aliases_page ON aliases(page_path);

CREATE TABLE IF NOT EXISTS tags (
    tag       TEXT NOT NULL,
    page_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    PRIMARY KEY (tag, page_path)
);
CREATE INDEX IF NOT EXISTS idx_tags_page ON tags(page_path);

CREATE TABLE IF NOT EXISTS links (
    source_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    ordinal     INTEGER NOT NULL,
    target_path TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    fragment    TEXT NOT NULL DEFAULT '',
    link_text   TEXT NOT NULL DEFAULT '',
    resolved    INTEGER NOT NULL,
    PRIMARY KEY (source_path, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_links_target ON links(target_path, resolved);
CREATE INDEX IF NOT EXISTS idx_links_pair ON links(source_path, target_path);

CREATE TABLE IF NOT EXISTS headings (
    page_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    ordinal   INTEGER NOT NULL,
    level     INTEGER NOT NULL,
    slug      TEXT NOT NULL,
    text      TEXT NOT NULL,
    PRIMARY KEY (page_path, ordinal)
);

CREATE VIRTUAL TABLE IF NOT EXISTS pages_fts USING fts5(
    title,
    aliases_text,
    tags_text,
    summary,
    body_text,
    content='pages',
    content_rowid='id',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS pages_ai AFTER INSERT ON pages BEGIN
    INSERT INTO pages_fts(rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;

CREATE TRIGGER IF NOT EXISTS pages_ad AFTER DELETE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
END;

CREATE TRIGGER IF NOT EXISTS pages_au AFTER UPDATE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
    INSERT INTO pages_fts(rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;
`

// DB wraps a single-connection WAL writer pool and a separate mode=ro reader pool.
type DB struct {
	Path   string
	Writer *sql.DB
	Reader *sql.DB
}

// Open performs writer-first bootstrap (creating the DB, enabling WAL, applying schema DDL)
// before opening the read-only reader pool (avoiding SQLITE_CANTOPEN on first boot).
func Open(ctx context.Context, dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("abs db path: %w", err)
	}
	slashPath := filepath.ToSlash(absPath)

	writerDSN := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate", slashPath)
	writer, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open writer pool: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("ping writer pool: %w", err)
	}
	if _, err := writer.ExecContext(ctx, schemaDDL); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("apply index schema: %w", err)
	}
	if _, err := writer.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('schema_version', '1') ON CONFLICT(key) DO NOTHING`); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("seed schema_version: %w", err)
	}

	readerDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)", slashPath)
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open reader pool: %w", err)
	}
	reader.SetMaxOpenConns(8)
	reader.SetMaxIdleConns(4)

	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("ping reader pool: %w", err)
	}

	return &DB{
		Path:   absPath,
		Writer: writer,
		Reader: reader,
	}, nil
}

// Close closes both reader and writer SQLite pools.
func (db *DB) Close() error {
	var firstErr error
	if db.Reader != nil {
		if err := db.Reader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if db.Writer != nil {
		if err := db.Writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
