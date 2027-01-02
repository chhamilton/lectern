package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/chhamilton/lectern/internal/sqliteutil"
)

const indexSchemaVersion = "3"

const ftsSchemaDDL = `
CREATE VIRTUAL TABLE IF NOT EXISTS pages_fts USING fts5(
    path,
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
    INSERT INTO pages_fts(rowid, path, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.path, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;

CREATE TRIGGER IF NOT EXISTS pages_ad AFTER DELETE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, path, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.path, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
END;

CREATE TRIGGER IF NOT EXISTS pages_au AFTER UPDATE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, path, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.path, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
    INSERT INTO pages_fts(rowid, path, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.path, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS raw_fts USING fts5(
    path,
    title,
    source_uri,
    submitted_by,
    body_text,
    content='raw_sources',
    content_rowid='id',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS raw_sources_ai AFTER INSERT ON raw_sources BEGIN
    INSERT INTO raw_fts(rowid, path, title, source_uri, submitted_by, body_text)
    VALUES (new.id, new.path, new.title, new.source_uri, new.submitted_by, new.body_text);
END;

CREATE TRIGGER IF NOT EXISTS raw_sources_ad AFTER DELETE ON raw_sources BEGIN
    INSERT INTO raw_fts(raw_fts, rowid, path, title, source_uri, submitted_by, body_text)
    VALUES ('delete', old.id, old.path, old.title, old.source_uri, old.submitted_by, old.body_text);
END;

CREATE TRIGGER IF NOT EXISTS raw_sources_au AFTER UPDATE ON raw_sources BEGIN
    INSERT INTO raw_fts(raw_fts, rowid, path, title, source_uri, submitted_by, body_text)
    VALUES ('delete', old.id, old.path, old.title, old.source_uri, old.submitted_by, old.body_text);
    INSERT INTO raw_fts(rowid, path, title, source_uri, submitted_by, body_text)
    VALUES (new.id, new.path, new.title, new.source_uri, new.submitted_by, new.body_text);
END;
`

const schemaDDL = `
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pages (
    id           INTEGER PRIMARY KEY,
    path         TEXT NOT NULL UNIQUE,
    dir          TEXT NOT NULL DEFAULT '',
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
CREATE INDEX IF NOT EXISTS idx_pages_type_status ON pages(page_type, status);
CREATE INDEX IF NOT EXISTS idx_pages_updated ON pages(updated DESC, path ASC);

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

CREATE TABLE IF NOT EXISTS raw_sources (
    id           INTEGER PRIMARY KEY,
    path         TEXT NOT NULL UNIQUE,
    title        TEXT NOT NULL,
    submitted_by TEXT NOT NULL DEFAULT '',
    trust_level  TEXT NOT NULL DEFAULT '',
    source_uri   TEXT NOT NULL DEFAULT '',
    ingested_at  TEXT NOT NULL DEFAULT '',
    month_bucket TEXT NOT NULL DEFAULT '',
    blob_sha256  TEXT NOT NULL DEFAULT '',
    blob_mime    TEXT NOT NULL DEFAULT '',
    file_sha256  TEXT NOT NULL,
    line_count   INTEGER NOT NULL,
    word_count   INTEGER NOT NULL,
    body_text    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_ingested ON raw_sources(ingested_at DESC, path ASC);
CREATE INDEX IF NOT EXISTS idx_raw_month_trust ON raw_sources(month_bucket, trust_level);
` + ftsSchemaDDL

// DB wraps a single-connection WAL writer pool and a separate mode=ro reader pool.
type DB struct {
	Path   string
	Writer *sql.DB
	Reader *sql.DB
}

// Open performs writer-first bootstrap (creating the DB, enabling WAL, applying schema DDL)
// before opening the read-only reader pool (avoiding SQLITE_CANTOPEN on first boot).
func Open(ctx context.Context, dbPath string) (*DB, error) {
	absPath, writer, reader, err := sqliteutil.OpenPools(ctx, sqliteutil.PoolOpts{
		Path:          dbPath,
		Synchronous:   "NORMAL",
		ReaderMaxOpen: 8,
		ReaderMaxIdle: 4,
		SchemaDDL:     schemaDDL,
		SchemaVersion: indexSchemaVersion,
		PostMigrate:   migrateIndexSchema,
	})
	if err != nil {
		return nil, err
	}
	return &DB{
		Path:   absPath,
		Writer: writer,
		Reader: reader,
	}, nil
}

func migrateIndexSchema(ctx context.Context, writer *sql.DB) error {
	var cur string
	err := writer.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	targetInt, _ := strconv.Atoi(indexSchemaVersion)
	curInt := 0
	if cur != "" {
		parsed, perr := strconv.Atoi(cur)
		if perr != nil || parsed > targetInt {
			return fmt.Errorf("index.db schema_version %q is newer than or incompatible with supported version %s", cur, indexSchemaVersion)
		}
		curInt = parsed
	}

	hasDir, err := tableHasColumn(ctx, writer, "pages", "dir")
	if err != nil {
		return err
	}
	if !hasDir {
		if _, err := writer.ExecContext(ctx, `ALTER TABLE pages ADD COLUMN dir TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add pages.dir column: %w", err)
		}
	}
	if _, err := writer.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_pages_dir ON pages(dir)`); err != nil {
		return fmt.Errorf("create idx_pages_dir: %w", err)
	}

	if cur != "" && curInt < targetInt {
		// Drop legacy FTS5 triggers & tables BEFORE updating pages.dir so legacy UPDATE triggers never fail,
		// backfill pages.dir, recreate v3 FTS5 tables/triggers with `path`, rebuild indexes immediately,
		// and invalidate indexed_commit_sha so the next Reconcile or ApplyIncremental executes a full rebuild.
		dropDDL := `
DROP TRIGGER IF EXISTS pages_ai;
DROP TRIGGER IF EXISTS pages_ad;
DROP TRIGGER IF EXISTS pages_au;
DROP TRIGGER IF EXISTS raw_sources_ai;
DROP TRIGGER IF EXISTS raw_sources_ad;
DROP TRIGGER IF EXISTS raw_sources_au;
DROP TABLE IF EXISTS pages_fts;
DROP TABLE IF EXISTS raw_fts;
`
		if _, err := writer.ExecContext(ctx, dropDDL); err != nil {
			return fmt.Errorf("drop legacy FTS tables: %w", err)
		}
		if _, err := writer.ExecContext(ctx, `
			UPDATE pages
			SET dir = substr(substr(path, 6), 1, instr(substr(path, 6), '/') - 1)
			WHERE dir = '' AND path LIKE 'wiki/%/%'
		`); err != nil {
			return fmt.Errorf("backfill pages.dir: %w", err)
		}
		if _, err := writer.ExecContext(ctx, ftsSchemaDDL); err != nil {
			return fmt.Errorf("recreate FTS v%s tables: %w", indexSchemaVersion, err)
		}
		if _, err := writer.ExecContext(ctx, `INSERT INTO pages_fts(pages_fts) VALUES('rebuild'); INSERT INTO raw_fts(raw_fts) VALUES('rebuild');`); err != nil {
			return fmt.Errorf("rebuild FTS v%s indexes: %w", indexSchemaVersion, err)
		}
		if _, err := writer.ExecContext(ctx, `DELETE FROM meta WHERE key = 'indexed_commit_sha'`); err != nil {
			return err
		}
		if _, err := writer.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, indexSchemaVersion); err != nil {
			return err
		}
	} else {
		if _, err := writer.ExecContext(ctx, `
			UPDATE pages
			SET dir = substr(substr(path, 6), 1, instr(substr(path, 6), '/') - 1)
			WHERE dir = '' AND path LIKE 'wiki/%/%'
		`); err != nil {
			return fmt.Errorf("backfill pages.dir: %w", err)
		}
	}
	return nil
}

func tableHasColumn(ctx context.Context, db *sql.DB, table, col string) (bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name, ctyp string
			notnull    int
			dflt       sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &ctyp, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Close closes both reader and writer SQLite connection pools.
func (db *DB) Close() error {
	return sqliteutil.ClosePools(db.Reader, db.Writer)
}
