package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Job types.
const (
	JobTypeIngestSource     = "ingest_source"
	JobTypeProposeKnowledge = "propose_knowledge"
	JobTypePatchPage        = "patch_page"
	JobTypePRRevision       = "pr_revision"
)

// Job execution phases.
const (
	PhaseCompile     = "compile"
	PhaseReview      = "review"
	PhaseCommitReady = "commit_ready"
)

// Job lifecycle statuses.
const (
	StatusReserving      = "reserving"
	StatusQueued         = "queued"
	StatusLeased         = "leased"
	StatusReviewQueued   = "review_queued"
	StatusReviewLeased   = "review_leased"
	StatusCommitReady    = "commit_ready"
	StatusCommitted      = "committed"
	StatusAwaitingHuman  = "awaiting_human"
	StatusRevisionNeeded = "revision_needed"
	StatusMerged         = "merged"
	StatusRejected       = "rejected"
	StatusFailed         = "failed"
)

// JobRecord represents one row in state.db's jobs table.
type JobRecord struct {
	ID              string   `json:"id"`
	IdempotencyKey  string   `json:"idempotency_key,omitempty"`
	BatchID         string   `json:"batch_id,omitempty"`
	JobType         string   `json:"job_type"`
	Phase           string   `json:"phase"`
	Status          string   `json:"status"`
	SubmittedBy     string   `json:"submitted_by"`
	Provider        string   `json:"provider"`
	AuthMethod      string   `json:"auth_method"`
	TrustLevel      string   `json:"trust_level"`
	Summary         string   `json:"summary,omitempty"`
	PayloadJSON     string   `json:"payload_json"`
	TargetPaths     []string `json:"target_paths"`
	BaseCommit      string   `json:"base_commit,omitempty"`
	ResultCommit    string   `json:"result_commit,omitempty"`
	ReviewTier      string   `json:"review_tier,omitempty"`
	EscalateTierB   bool     `json:"escalate_tier_b"`
	ReviewNotes     string   `json:"review_notes,omitempty"`
	PRNumber        int      `json:"pr_number,omitempty"`
	PRBranch        string   `json:"pr_branch,omitempty"`
	PRURL           string   `json:"pr_url,omitempty"`
	PRRevisionCount int      `json:"pr_revision_count"`
	T1Retries       int      `json:"t1_retries"`
	ReviewAttempts  int      `json:"review_attempts"`
	Attempts        int      `json:"attempts"`
	MaxAttempts     int      `json:"max_attempts"`
	LeaseOwner      string   `json:"lease_owner,omitempty"`
	LeaseExpires    string   `json:"lease_expires,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// PendingJobSummary holds lightweight non-payload metadata for active pending jobs
// surfaced in wiki_search and wiki_get_page without reading multi-megabyte payload_json blobs.
type PendingJobSummary struct {
	ID          string   `json:"id"`
	JobType     string   `json:"job_type"`
	Phase       string   `json:"phase"`
	Status      string   `json:"status"`
	Summary     string   `json:"summary"`
	TargetPaths []string `json:"target_paths"`
	CreatedAt   string   `json:"created_at"`
}

// JobEvent represents one audit row in job_events.
type JobEvent struct {
	ID        int64  `json:"id"`
	JobID     string `json:"job_id"`
	EventType string `json:"event_type"`
	Actor     string `json:"actor"`
	Detail    string `json:"detail"`
	CreatedAt string `json:"created_at"`
}

// EnqueueJobOpts configures job creation in state.db.
type EnqueueJobOpts struct {
	ID             string // optional pre-generated UUIDv7
	IdempotencyKey string
	JobType        string
	SubmittedBy    string
	Provider       string
	AuthMethod     string
	TrustLevel     string
	Summary        string
	PayloadJSON    string
	TargetPaths    []string
	BaseCommit     string
	EscalateTierB  bool
	MaxAttempts    int
}

// FastPathCommitOpts records or reserves an in-process owner_trusted fast-path commit in state.db.
type FastPathCommitOpts struct {
	ID             string
	IdempotencyKey string
	SubmittedBy    string
	Provider       string
	AuthMethod     string
	TrustLevel     string
	Summary        string
	PayloadJSON    string
	TargetPaths    []string
	BaseCommit     string
	ResultCommit   string
}

const jobSelectCols = `
	id, idempotency_key, batch_id, job_type, phase, status,
	submitted_by, provider, auth_method, trust_level, summary, payload_json, target_paths,
	base_commit, result_commit, review_tier, escalate_tier_b, review_notes,
	pr_number, pr_branch, pr_url, pr_revision_count,
	t1_retries, review_attempts, attempts, max_attempts,
	lease_owner, lease_expires, last_error, created_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanJobRow(s rowScanner) (*JobRecord, error) {
	var (
		j                                                              JobRecord
		idemKey, batchID, baseCommit, resultCommit, reviewTier         sql.NullString
		reviewNotes, prBranch, prURL, leaseOwner, leaseExpires, lastEr sql.NullString
		prNumber                                                       sql.NullInt64
		targetPathsJSON                                                string
		escTierB                                                       int
	)
	err := s.Scan(
		&j.ID, &idemKey, &batchID, &j.JobType, &j.Phase, &j.Status,
		&j.SubmittedBy, &j.Provider, &j.AuthMethod, &j.TrustLevel, &j.Summary, &j.PayloadJSON, &targetPathsJSON,
		&baseCommit, &resultCommit, &reviewTier, &escTierB, &reviewNotes,
		&prNumber, &prBranch, &prURL, &j.PRRevisionCount,
		&j.T1Retries, &j.ReviewAttempts, &j.Attempts, &j.MaxAttempts,
		&leaseOwner, &leaseExpires, &lastEr, &j.CreatedAt, &j.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	j.IdempotencyKey = idemKey.String
	j.BatchID = batchID.String
	j.BaseCommit = baseCommit.String
	j.ResultCommit = resultCommit.String
	j.ReviewTier = reviewTier.String
	j.EscalateTierB = escTierB != 0
	j.ReviewNotes = reviewNotes.String
	if prNumber.Valid {
		j.PRNumber = int(prNumber.Int64)
	}
	j.PRBranch = prBranch.String
	j.PRURL = prURL.String
	j.LeaseOwner = leaseOwner.String
	j.LeaseExpires = leaseExpires.String
	j.LastError = lastEr.String
	_ = json.Unmarshal([]byte(targetPathsJSON), &j.TargetPaths)
	return &j, nil
}

func scanJobRows(rows *sql.Rows) ([]JobRecord, error) {
	var out []JobRecord
	for rows.Next() {
		j, err := scanJobRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

func resolveSummary(explicit, payloadJSON string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	var m struct {
		Title   string `json:"title"`
		Summary string `json:"summary"`
		Reason  string `json:"reason"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal([]byte(payloadJSON), &m); err != nil {
		return ""
	}
	for _, s := range []string{m.Title, m.Summary, m.Reason, m.Path} {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

// LookupIdempotentJob returns an existing job matching (submittedBy, provider, idempotencyKey),
// or nil, nil if none exists.
func (db *DB) LookupIdempotentJob(ctx context.Context, submittedBy, provider, idempotencyKey string) (*JobRecord, error) {
	idem := strings.TrimSpace(idempotencyKey)
	if idem == "" {
		return nil, nil
	}
	rec, err := scanJobRow(db.Reader.QueryRowContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE submitted_by = ? AND provider = ? AND idempotency_key = ?
	`, submittedBy, provider, idem))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rec, err
}

// EnqueueJob inserts a queued job atomically, deduplicating by (submitted_by, provider, idempotency_key).
func (db *DB) EnqueueJob(ctx context.Context, opts EnqueueJobOpts) (*JobRecord, bool, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	idem := strings.TrimSpace(opts.IdempotencyKey)
	if idem != "" {
		existing, qerr := scanJobRow(tx.QueryRowContext(ctx, `
			SELECT `+jobSelectCols+`
			FROM jobs
			WHERE submitted_by = ? AND provider = ? AND idempotency_key = ?
		`, opts.SubmittedBy, opts.Provider, idem))
		if qerr == nil {
			return existing, true, nil
		}
		if !errors.Is(qerr, sql.ErrNoRows) {
			return nil, false, qerr
		}
	}

	id := opts.ID
	if id == "" {
		id = NewUUIDv7()
	}
	maxAtt := opts.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = 3
	}
	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return nil, false, err
	}
	var idemNull sql.NullString
	if idem != "" {
		idemNull = sql.NullString{String: idem, Valid: true}
	}
	var baseNull sql.NullString
	if opts.BaseCommit != "" {
		baseNull = sql.NullString{String: opts.BaseCommit, Valid: true}
	}
	escInt := 0
	if opts.EscalateTierB {
		escInt = 1
	}
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	now := db.nowUTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			summary, payload_json, target_paths, base_commit, escalate_tier_b,
			max_attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, idemNull, opts.JobType, PhaseCompile, StatusQueued,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		summary, opts.PayloadJSON, string(targetsJSON), baseNull, escInt,
		maxAtt, now, now)
	if err != nil {
		return nil, false, fmt.Errorf("enqueue job: %w", err)
	}

	if err := insertEventTx(ctx, tx, id, "enqueued", opts.SubmittedBy, marshalDetail(map[string]any{"job_type": opts.JobType}), now); err != nil {
		return nil, false, err
	}

	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, id))
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return rec, false, nil
}

// ReserveFastPathJob atomically checks or claims (submitted_by, provider, idempotency_key) in state.db
// BEFORE executing a fast-path Git commit so concurrent duplicate requests never double-commit to Git.
// When IdempotencyKey is empty, it returns nil, false, nil without writing a reservation row.
func (db *DB) ReserveFastPathJob(ctx context.Context, opts FastPathCommitOpts) (*JobRecord, bool, error) {
	idem := strings.TrimSpace(opts.IdempotencyKey)
	if idem == "" {
		return nil, false, nil
	}
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	existing, qerr := scanJobRow(tx.QueryRowContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE submitted_by = ? AND provider = ? AND idempotency_key = ?
	`, opts.SubmittedBy, opts.Provider, idem))
	if qerr == nil {
		return existing, true, nil
	}
	if !errors.Is(qerr, sql.ErrNoRows) {
		return nil, false, qerr
	}

	id := opts.ID
	if id == "" {
		id = NewUUIDv7()
	}
	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, _ := json.Marshal(targets)
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	now := db.nowUTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			summary, payload_json, target_paths, base_commit,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, idem, JobTypePatchPage, PhaseCommitReady, StatusReserving,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		summary, opts.PayloadJSON, string(targetsJSON), opts.BaseCommit,
		now, now)
	if err != nil {
		return nil, false, fmt.Errorf("reserve fast-path job: %w", err)
	}
	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, id))
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return rec, false, nil
}

// DeleteReservedJob removes an uncommitted 'reserving' placeholder row (e.g. on synchronous Tier 1 failure).
func (db *DB) DeleteReservedJob(ctx context.Context, jobID string) error {
	if strings.TrimSpace(jobID) == "" {
		return nil
	}
	_, err := db.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE id = ? AND status = 'reserving'`, jobID)
	return err
}

// DeleteStaleReservations removes any 'reserving' rows left behind by an abrupt server crash prior to commit.
func (db *DB) DeleteStaleReservations(ctx context.Context) error {
	_, err := db.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE status = 'reserving'`)
	return err
}

// PromoteReservedJobToQueued transitions a reserved fast-path row into an async queued job (with escalate_tier_b).
func (db *DB) PromoteReservedJobToQueued(ctx context.Context, jobID string, opts EnqueueJobOpts) (*JobRecord, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, _ := json.Marshal(targets)
	escInt := 0
	if opts.EscalateTierB {
		escInt = 1
	}
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	now := db.nowUTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET job_type = ?, phase = ?, status = ?, summary = ?, payload_json = ?,
		    target_paths = ?, base_commit = ?, escalate_tier_b = ?, updated_at = ?
		WHERE id = ? AND status = 'reserving'
	`, opts.JobType, PhaseCompile, StatusQueued, summary, opts.PayloadJSON,
		string(targetsJSON), opts.BaseCommit, escInt, now, jobID)
	if err != nil {
		return nil, err
	}
	if err := insertEventTx(ctx, tx, jobID, "enqueued", opts.SubmittedBy, marshalDetail(map[string]any{"job_type": opts.JobType}), now); err != nil {
		return nil, err
	}
	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rec, nil
}

// RecordFastPathCommittedJob records (or finalizes a reserved) synchronous owner_trusted Tier A fast-path patch commit.
func (db *DB) RecordFastPathCommittedJob(ctx context.Context, opts FastPathCommitOpts) (*JobRecord, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	id := opts.ID
	if id == "" {
		id = NewUUIDv7()
	}
	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, _ := json.Marshal(targets)
	var idemNull sql.NullString
	if strings.TrimSpace(opts.IdempotencyKey) != "" {
		idemNull = sql.NullString{String: strings.TrimSpace(opts.IdempotencyKey), Valid: true}
	}
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	now := db.nowUTC().Format(time.RFC3339Nano)

	res, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET phase = ?, status = ?, summary = ?, payload_json = ?, target_paths = ?,
		    base_commit = ?, result_commit = ?, review_tier = 'A', updated_at = ?
		WHERE id = ? AND status = 'reserving'
	`, PhaseCommitReady, StatusCommitted, summary, opts.PayloadJSON, string(targetsJSON),
		opts.BaseCommit, opts.ResultCommit, now, id)
	if err != nil {
		return nil, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO jobs (
				id, idempotency_key, job_type, phase, status,
				submitted_by, provider, auth_method, trust_level,
				summary, payload_json, target_paths, base_commit, result_commit, review_tier,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'A', ?, ?)
		`, id, idemNull, JobTypePatchPage, PhaseCommitReady, StatusCommitted,
			opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
			summary, opts.PayloadJSON, string(targetsJSON), opts.BaseCommit, opts.ResultCommit,
			now, now)
		if err != nil {
			return nil, fmt.Errorf("record fast-path job: %w", err)
		}
	}
	if err := insertEventTx(ctx, tx, id, "committed_fast_path", opts.SubmittedBy, marshalDetail(map[string]any{"result_commit": opts.ResultCommit}), now); err != nil {
		return nil, err
	}
	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rec, nil
}

// RecordCommitReadyFastPathJob records (or finalizes a reserved) owner_trusted fast-path patch whose verified worktree
// hit a TransientPushError and is preserved in commit_ready state for retry without an LLM.
func (db *DB) RecordCommitReadyFastPathJob(ctx context.Context, opts FastPathCommitOpts, pushErr string) (*JobRecord, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	id := opts.ID
	if id == "" {
		id = NewUUIDv7()
	}
	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, _ := json.Marshal(targets)
	var idemNull sql.NullString
	if strings.TrimSpace(opts.IdempotencyKey) != "" {
		idemNull = sql.NullString{String: strings.TrimSpace(opts.IdempotencyKey), Valid: true}
	}
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	now := db.nowUTC().Format(time.RFC3339Nano)

	res, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET phase = ?, status = ?, summary = ?, payload_json = ?, target_paths = ?,
		    base_commit = ?, review_tier = 'A', last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'reserving'
	`, PhaseCommitReady, StatusCommitReady, summary, opts.PayloadJSON, string(targetsJSON),
		opts.BaseCommit, pushErr, now, id)
	if err != nil {
		return nil, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO jobs (
				id, idempotency_key, job_type, phase, status,
				submitted_by, provider, auth_method, trust_level,
				summary, payload_json, target_paths, base_commit, review_tier, last_error,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'A', ?, ?, ?)
		`, id, idemNull, JobTypePatchPage, PhaseCommitReady, StatusCommitReady,
			opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
			summary, opts.PayloadJSON, string(targetsJSON), opts.BaseCommit, pushErr,
			now, now)
		if err != nil {
			return nil, err
		}
	}
	if err := insertEventTx(ctx, tx, id, "commit_ready_push_deferred", opts.SubmittedBy, marshalDetail(map[string]any{"error": pushErr}), now); err != nil {
		return nil, err
	}
	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rec, nil
}

// GetJob returns a job and its ordered audit events by ID.
func (db *DB) GetJob(ctx context.Context, jobID string) (*JobRecord, []JobEvent, error) {
	rec, err := scanJobRow(db.Reader.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, job_id, event_type, actor, detail, created_at
		FROM job_events WHERE job_id = ? ORDER BY id ASC
	`, jobID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var events []JobEvent
	for rows.Next() {
		var ev JobEvent
		if err := rows.Scan(&ev.ID, &ev.JobID, &ev.EventType, &ev.Actor, &ev.Detail, &ev.CreatedAt); err != nil {
			return nil, nil, err
		}
		events = append(events, ev)
	}
	return rec, events, rows.Err()
}

// ListActivePendingSummaries queries exclusively via idx_jobs_status and selects ONLY lightweight
// metadata columns (omitting payload_json) for wiki_search(include_pending=true) and wiki_get_page.
func (db *DB) ListActivePendingSummaries(ctx context.Context) ([]PendingJobSummary, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, job_type, phase, status, summary, target_paths, created_at
		FROM jobs
		WHERE status IN ('queued','leased','review_queued','review_leased','commit_ready','awaiting_human','revision_needed')
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PendingJobSummary
	for rows.Next() {
		var (
			p               PendingJobSummary
			targetPathsJSON string
		)
		if err := rows.Scan(&p.ID, &p.JobType, &p.Phase, &p.Status, &p.Summary, &targetPathsJSON, &p.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(targetPathsJSON), &p.TargetPaths)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListActivePendingJobs queries full JobRecords for active non-terminal jobs via idx_jobs_status.
func (db *DB) ListActivePendingJobs(ctx context.Context) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE status IN ('queued','leased','review_queued','review_leased','commit_ready','awaiting_human','revision_needed')
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanJobRows(rows)
}

// ListCommitReadyJobs returns jobs waiting in commit_ready state for remote push retry.
func (db *DB) ListCommitReadyJobs(ctx context.Context) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE status = 'commit_ready'
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanJobRows(rows)
}

// ListWorktreeHoldingJobIDs returns the set of job IDs whose active status legitimately retains a directory under worktrees/.
func (db *DB) ListWorktreeHoldingJobIDs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id
		FROM jobs
		WHERE status IN ('leased','review_queued','review_leased','commit_ready','awaiting_human','revision_needed')
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]struct{})
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = struct{}{}
	}
	return out, rows.Err()
}

func insertEventTx(ctx context.Context, tx *sql.Tx, jobID, eventType, actor, detail, now string) error {
	if detail == "" {
		detail = "{}"
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO job_events (job_id, event_type, actor, detail, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, jobID, eventType, actor, detail, now)
	return err
}
