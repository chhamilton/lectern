package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const stateSchemaDDL = `
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pat_tokens (
    id           TEXT PRIMARY KEY,
    label        TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scopes_json  TEXT NOT NULL,
    trust_level  TEXT NOT NULL DEFAULT 'external_untrusted',
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    last_used_at TEXT,
    revoked_at   TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id_hash      TEXT PRIMARY KEY,
    subject      TEXT NOT NULL,
    email        TEXT NOT NULL,
    csrf_token   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_transactions (
    state_hash       TEXT PRIMARY KEY,
    nonce            TEXT NOT NULL,
    code_verifier    TEXT NOT NULL,
    auth_req_json    TEXT NOT NULL,
    cookie_bind_hash TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id      TEXT PRIMARY KEY,
    client_name    TEXT NOT NULL,
    client_kind    TEXT NOT NULL,
    secret_hash    TEXT,
    redirect_uris  TEXT NOT NULL,
    allowed_scopes TEXT NOT NULL,
    trust_level    TEXT NOT NULL DEFAULT 'external_untrusted',
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    fetched_at     TEXT,
    created_at     TEXT NOT NULL,
    revoked_at     TEXT
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash      TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scopes_json    TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    subject        TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    consumed_at    TEXT
);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash     TEXT PRIMARY KEY,
    family_id      TEXT NOT NULL,
    client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    resource       TEXT NOT NULL,
    scopes_json    TEXT NOT NULL,
    subject        TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    revoked_at     TEXT,
    replaced_by    TEXT
);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON oauth_refresh_tokens(family_id);

CREATE TABLE IF NOT EXISTS oauth_revoked_jti (
    jti        TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consolidation_batches (
    id           TEXT PRIMARY KEY,
    base_sha     TEXT NOT NULL,
    target_sha   TEXT NOT NULL,
    status       TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS jobs (
    id                 TEXT PRIMARY KEY,
    idempotency_key    TEXT,
    batch_id           TEXT REFERENCES consolidation_batches(id),
    job_type           TEXT NOT NULL,
    phase              TEXT NOT NULL DEFAULT 'compile',
    status             TEXT NOT NULL,
    submitted_by       TEXT NOT NULL,
    provider           TEXT NOT NULL,
    auth_method        TEXT NOT NULL,
    trust_level        TEXT NOT NULL,
    payload_json       TEXT NOT NULL,
    target_paths       TEXT NOT NULL DEFAULT '[]',
    base_commit        TEXT,
    result_commit      TEXT,
    review_tier        TEXT,
    escalate_tier_b    INTEGER NOT NULL DEFAULT 0,
    review_notes       TEXT,
    pr_number          INTEGER,
    pr_branch          TEXT,
    pr_url             TEXT,
    pr_revision_count  INTEGER NOT NULL DEFAULT 0,
    last_pr_review_id  INTEGER NOT NULL DEFAULT 0,
    last_pr_comment_id INTEGER NOT NULL DEFAULT 0,
    t1_retries         INTEGER NOT NULL DEFAULT 0,
    review_attempts    INTEGER NOT NULL DEFAULT 0,
    attempts           INTEGER NOT NULL DEFAULT 0,
    max_attempts       INTEGER NOT NULL DEFAULT 3,
    lease_owner        TEXT,
    lease_expires      TEXT,
    last_error         TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_idempotency
    ON jobs(submitted_by, provider, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_jobs_pr ON jobs(pr_number) WHERE pr_number IS NOT NULL;

CREATE TABLE IF NOT EXISTS job_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id     TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_job_events_job ON job_events(job_id, created_at);

CREATE TABLE IF NOT EXISTS sync_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
`

// DB wraps the durable state.db writer pool (synchronous=FULL, MaxOpenConns=1)
// and separate read-only reader pool (mode=ro, query_only=1, MaxOpenConns=4).
type DB struct {
	Path   string
	Writer *sql.DB
	Reader *sql.DB
}

// Open performs writer-first bootstrap on state.db before opening the mode=ro reader pool.
func Open(ctx context.Context, dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create state db dir: %w", err)
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("abs state db path: %w", err)
	}
	slashPath := filepath.ToSlash(absPath)

	writerDSN := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate", slashPath)
	writer, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open state writer pool: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("ping state writer pool: %w", err)
	}
	if _, err := writer.ExecContext(ctx, stateSchemaDDL); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("apply state schema: %w", err)
	}
	if _, err := writer.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('schema_version', '1') ON CONFLICT(key) DO NOTHING`); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("seed state schema_version: %w", err)
	}

	readerDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)", slashPath)
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open state reader pool: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(2)

	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("ping state reader pool: %w", err)
	}

	return &DB{
		Path:   absPath,
		Writer: writer,
		Reader: reader,
	}, nil
}

// Close closes both reader and writer SQLite connection pools.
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

// NewUUIDv7 generates an RFC 9562 time-ordered UUIDv7 string (xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx).
func NewUUIDv7() string {
	var b [16]byte
	ms := uint64(time.Now().UTC().UnixMilli())
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])
	_, _ = rand.Read(b[6:16])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122/9562 variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
