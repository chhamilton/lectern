package state

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/sqliteutil"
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
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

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
CREATE INDEX IF NOT EXISTS idx_refresh_expires ON oauth_refresh_tokens(expires_at);

CREATE TABLE IF NOT EXISTS oauth_revoked_jti (
    jti        TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consolidation_batches (
    id             TEXT PRIMARY KEY,
    base_sha       TEXT NOT NULL,
    target_sha     TEXT NOT NULL,
    status         TEXT NOT NULL,
    advance_cursor INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT NOT NULL,
    completed_at   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_consolidation_running
    ON consolidation_batches(status)
    WHERE status = 'running';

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
    summary            TEXT NOT NULL DEFAULT '',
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
    last_pr_review_comment_id INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_pr ON jobs(pr_number) WHERE pr_number IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_jobs_batch ON jobs(batch_id) WHERE batch_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS consolidation_target_failures (
    target_key     TEXT PRIMARY KEY,
    failure_count  INTEGER NOT NULL DEFAULT 0,
    quarantined_at TEXT,
    last_error     TEXT,
    updated_at     TEXT NOT NULL
);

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
	Now    func() time.Time
}

// Open performs writer-first bootstrap on state.db before opening the mode=ro reader pool.
func Open(ctx context.Context, dbPath string) (*DB, error) {
	absPath, writer, reader, err := sqliteutil.OpenPools(ctx, sqliteutil.PoolOpts{
		Path:          dbPath,
		Synchronous:   "FULL",
		ReaderMaxOpen: 4,
		ReaderMaxIdle: 2,
		SchemaDDL:     stateSchemaDDL,
		SchemaVersion: "1",
		PostMigrate:   ensureJobsColumns,
	})
	if err != nil {
		return nil, err
	}
	return &DB{
		Path:   absPath,
		Writer: writer,
		Reader: reader,
		Now:    time.Now,
	}, nil
}

func ensureJobsColumns(ctx context.Context, writer *sql.DB) error {
	rows, err := writer.QueryContext(ctx, `PRAGMA table_info('jobs')`)
	if err != nil {
		return err
	}
	have := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name, ctyp string
			notNull    int
			dflt       sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &ctyp, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		have[strings.ToLower(name)] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"summary", `ALTER TABLE jobs ADD COLUMN summary TEXT NOT NULL DEFAULT ''`},
		{"last_pr_review_comment_id", `ALTER TABLE jobs ADD COLUMN last_pr_review_comment_id INTEGER NOT NULL DEFAULT 0`},
	} {
		if !have[col.name] {
			if _, err := writer.ExecContext(ctx, col.ddl); err != nil {
				return err
			}
		}
	}
	bRows, err := writer.QueryContext(ctx, `PRAGMA table_info('consolidation_batches')`)
	if err != nil {
		return err
	}
	haveBatch := make(map[string]bool)
	for bRows.Next() {
		var (
			cid        int
			name, ctyp string
			notNull    int
			dflt       sql.NullString
			pk         int
		)
		if err := bRows.Scan(&cid, &name, &ctyp, &notNull, &dflt, &pk); err != nil {
			_ = bRows.Close()
			return err
		}
		haveBatch[strings.ToLower(name)] = true
	}
	if err := bRows.Close(); err != nil {
		return err
	}
	if !haveBatch["advance_cursor"] {
		if _, err := writer.ExecContext(ctx, `ALTER TABLE consolidation_batches ADD COLUMN advance_cursor INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	if _, err := writer.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_consolidation_running ON consolidation_batches(status) WHERE status = 'running'`); err != nil {
		return err
	}
	if _, err := writer.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC)`); err != nil {
		return err
	}
	return nil
}

// TimestampLayout is a fixed-width 9-digit nanosecond UTC timestamp format so SQLite TEXT
// lexicographical comparisons (`ORDER BY created_at`, `WHERE expires_at <= ?`) never invert
// `.000000000Z` vs `.000000100Z` timestamps within the same second.
const TimestampLayout = "2006-01-02T15:04:05.000000000Z"

// FormatTimestamp formats t in UTC with fixed-width 9-digit nanoseconds.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampLayout)
}

func (db *DB) nowUTC() time.Time {
	if db != nil && db.Now != nil {
		return db.Now().UTC()
	}
	return time.Now().UTC()
}

// Close closes both reader and writer SQLite connection pools.
func (db *DB) Close() error {
	return sqliteutil.ClosePools(db.Reader, db.Writer)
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

func marshalDetail(kv map[string]any) string {
	if len(kv) == 0 {
		return "{}"
	}
	b, err := json.Marshal(kv)
	if err != nil {
		return "{}"
	}
	return string(b)
}
