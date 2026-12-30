package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	PayloadJSON    string
	TargetPaths    []string
	BaseCommit     string
	EscalateTierB  bool
	MaxAttempts    int
}

// FastPathCommitOpts records an in-process owner_trusted fast-path commit in state.db.
type FastPathCommitOpts struct {
	ID             string
	IdempotencyKey string
	SubmittedBy    string
	Provider       string
	AuthMethod     string
	TrustLevel     string
	PayloadJSON    string
	TargetPaths    []string
	BaseCommit     string
	ResultCommit   string
}

// ClaimOpts configures work-conserving phase-aware job leasing.
type ClaimOpts struct {
	WorkerID               string
	Roles                  []string // e.g. ["compile", "review"] or ["compiler", "reviewer"]
	LeaseDuration          time.Duration
	MaxConcurrentMutators  int // defaults to 1
	MaxConcurrentReviewers int // defaults to 2
}

const jobSelectCols = `
	id, idempotency_key, batch_id, job_type, phase, status,
	submitted_by, provider, auth_method, trust_level, payload_json, target_paths,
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
		&j.SubmittedBy, &j.Provider, &j.AuthMethod, &j.TrustLevel, &j.PayloadJSON, &targetPathsJSON,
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
	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			payload_json, target_paths, base_commit, escalate_tier_b,
			max_attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, idemNull, opts.JobType, PhaseCompile, StatusQueued,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		opts.PayloadJSON, string(targetsJSON), baseNull, escInt,
		maxAtt, now, now)
	if err != nil {
		return nil, false, fmt.Errorf("enqueue job: %w", err)
	}

	if err := insertEventTx(ctx, tx, id, "enqueued", opts.SubmittedBy, fmt.Sprintf(`{"job_type":%q}`, opts.JobType), now); err != nil {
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

// RecordFastPathCommittedJob records a synchronous owner_trusted Tier A fast-path patch commit.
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
	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			payload_json, target_paths, base_commit, result_commit, review_tier,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'A', ?, ?)
	`, id, idemNull, JobTypePatchPage, PhaseCommitReady, StatusCommitted,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		opts.PayloadJSON, string(targetsJSON), opts.BaseCommit, opts.ResultCommit,
		now, now)
	if err != nil {
		return nil, fmt.Errorf("record fast-path job: %w", err)
	}
	if err := insertEventTx(ctx, tx, id, "committed_fast_path", opts.SubmittedBy, fmt.Sprintf(`{"result_commit":%q}`, opts.ResultCommit), now); err != nil {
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

// RecordCommitReadyFastPathJob records an owner_trusted fast-path patch whose verified worktree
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
	targetsJSON, _ := json.Marshal(opts.TargetPaths)
	var idemNull sql.NullString
	if strings.TrimSpace(opts.IdempotencyKey) != "" {
		idemNull = sql.NullString{String: strings.TrimSpace(opts.IdempotencyKey), Valid: true}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			payload_json, target_paths, base_commit, review_tier, last_error,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'A', ?, ?, ?)
	`, id, idemNull, JobTypePatchPage, PhaseCommitReady, StatusCommitReady,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		opts.PayloadJSON, string(targetsJSON), opts.BaseCommit, pushErr,
		now, now)
	if err != nil {
		return nil, err
	}
	if err := insertEventTx(ctx, tx, id, "commit_ready_push_deferred", opts.SubmittedBy, fmt.Sprintf(`{"error":%q}`, pushErr), now); err != nil {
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

// ListActivePendingJobs queries exclusively via idx_jobs_status (never scanning terminal rows)
// for wiki_search(include_pending=true) and wiki_get_page queue awareness.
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

// ClaimNextJob atomically leases the next eligible job while enforcing max_concurrent_mutators (default 1)
// and max_concurrent_reviewers (default 2). Returns nil, nil when no eligible job can be leased.
func (db *DB) ClaimNextJob(ctx context.Context, opts ClaimOpts) (*JobRecord, error) {
	maxMut := opts.MaxConcurrentMutators
	if maxMut <= 0 {
		maxMut = 1
	}
	maxRev := opts.MaxConcurrentReviewers
	if maxRev <= 0 {
		maxRev = 2
	}
	leaseDur := opts.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = 90 * time.Second
	}
	wantCompile := len(opts.Roles) == 0 || slices.Contains(opts.Roles, "compile") || slices.Contains(opts.Roles, "compiler")
	wantReview := slices.Contains(opts.Roles, "review") || slices.Contains(opts.Roles, "reviewer")

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	expStr := now.Add(leaseDur).Format(time.RFC3339Nano)

	// Prefer draining review_queued first (work-conserving; finishes already-compiled jobs).
	if wantReview {
		var activeReviewers int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status = 'review_leased'`).Scan(&activeReviewers); err != nil {
			return nil, err
		}
		if activeReviewers < maxRev {
			var revID string
			qerr := tx.QueryRowContext(ctx, `
				SELECT id FROM jobs WHERE status = 'review_queued' ORDER BY created_at ASC LIMIT 1
			`).Scan(&revID)
			if qerr == nil {
				_, err = tx.ExecContext(ctx, `
					UPDATE jobs
					SET status = 'review_leased', phase = 'review',
					    review_attempts = review_attempts + 1,
					    lease_owner = ?, lease_expires = ?, updated_at = ?
					WHERE id = ?
				`, opts.WorkerID, expStr, nowStr, revID)
				if err != nil {
					return nil, err
				}
				if err := insertEventTx(ctx, tx, revID, "review_leased", opts.WorkerID, "{}", nowStr); err != nil {
					return nil, err
				}
				rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, revID))
				if err != nil {
					return nil, err
				}
				if err := tx.Commit(); err != nil {
					return nil, err
				}
				return rec, nil
			}
			if !errors.Is(qerr, sql.ErrNoRows) {
				return nil, qerr
			}
		}
	}

	if wantCompile {
		var activeMutators int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status = 'leased'`).Scan(&activeMutators); err != nil {
			return nil, err
		}
		if activeMutators < maxMut {
			var compID string
			qerr := tx.QueryRowContext(ctx, `
				SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1
			`).Scan(&compID)
			if qerr == nil {
				_, err = tx.ExecContext(ctx, `
					UPDATE jobs
					SET status = 'leased', phase = 'compile',
					    attempts = attempts + 1,
					    lease_owner = ?, lease_expires = ?, updated_at = ?
					WHERE id = ?
				`, opts.WorkerID, expStr, nowStr, compID)
				if err != nil {
					return nil, err
				}
				if err := insertEventTx(ctx, tx, compID, "leased", opts.WorkerID, "{}", nowStr); err != nil {
					return nil, err
				}
				rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, compID))
				if err != nil {
					return nil, err
				}
				if err := tx.Commit(); err != nil {
					return nil, err
				}
				return rec, nil
			}
			if !errors.Is(qerr, sql.ErrNoRows) {
				return nil, qerr
			}
		}
	}

	return nil, nil
}

// UpdateJobBaseAndPayload updates base_commit, payload_json, and target_paths on an active job.
func (db *DB) UpdateJobBaseAndPayload(ctx context.Context, jobID, baseCommit, payloadJSON string, targetPaths []string) error {
	if targetPaths == nil {
		targetPaths = []string{}
	}
	targetsJSON, _ := json.Marshal(targetPaths)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := db.Writer.ExecContext(ctx, `
		UPDATE jobs SET base_commit = ?, payload_json = ?, target_paths = ?, updated_at = ? WHERE id = ?
	`, baseCommit, payloadJSON, string(targetsJSON), now, jobID)
	return err
}

// HeartbeatJob extends lease_expires on an actively leased job owned by workerID.
func (db *DB) HeartbeatJob(ctx context.Context, jobID, workerID string, extend time.Duration, capDeadline time.Time) (time.Time, bool, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, true, ErrNotFound
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if (rec.Status != StatusLeased && rec.Status != StatusReviewLeased) || rec.LeaseOwner != workerID {
		return time.Time{}, true, nil
	}

	now := time.Now().UTC()
	next := now.Add(extend)
	if !capDeadline.IsZero() && next.After(capDeadline) {
		next = capDeadline
	}
	if !now.Before(next) {
		return next, true, nil
	}
	nextStr := next.Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET lease_expires = ?, updated_at = ? WHERE id = ?`, nextStr, now.Format(time.RFC3339Nano), jobID)
	if err != nil {
		return time.Time{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, false, err
	}
	return next, false, nil
}

// RecordT1Retry increments t1_retries on an active compile lease, preserving status='leased'.
func (db *DB) RecordT1Retry(ctx context.Context, jobID, workerID, detailJSON string, nextExpires time.Time) (int, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	expStr := nextExpires.UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET t1_retries = t1_retries + 1, lease_expires = ?, last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'leased' AND lease_owner = ?
	`, expStr, "tier 1 validation diagnostics pending repair", now, jobID, workerID)
	if err != nil {
		return 0, err
	}
	var retries int
	if err := tx.QueryRowContext(ctx, `SELECT t1_retries FROM jobs WHERE id = ?`, jobID).Scan(&retries); err != nil {
		return 0, err
	}
	if err := insertEventTx(ctx, tx, jobID, "retry_t1", workerID, detailJSON, now); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return retries, nil
}

// MarkJobCommitReady transitions a validated job to phase='commit_ready', status='commit_ready'.
func (db *DB) MarkJobCommitReady(ctx context.Context, jobID, actor, reviewTier, reviewNotes, lastErr string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var notesNull, errNull sql.NullString
	if reviewNotes != "" {
		notesNull = sql.NullString{String: reviewNotes, Valid: true}
	}
	if lastErr != "" {
		errNull = sql.NullString{String: lastErr, Valid: true}
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET phase = 'commit_ready', status = 'commit_ready', review_tier = ?,
		    review_notes = COALESCE(?, review_notes),
		    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
		WHERE id = ?
	`, reviewTier, notesNull, errNull, now, jobID)
	if err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, "commit_ready", actor, fmt.Sprintf(`{"review_tier":%q}`, reviewTier), now); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkJobCommitted records final commit completion on main.
func (db *DB) MarkJobCommitted(ctx context.Context, jobID, actor, reviewTier, resultCommit string, targetPaths []string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if len(targetPaths) > 0 {
		tJSON, _ := json.Marshal(targetPaths)
		_, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'commit_ready', status = 'committed', review_tier = ?, result_commit = ?,
			    target_paths = ?, lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ?
		`, reviewTier, resultCommit, string(tJSON), now, jobID)
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'commit_ready', status = 'committed', review_tier = ?, result_commit = ?,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ?
		`, reviewTier, resultCommit, now, jobID)
	}
	if err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, "committed", actor, fmt.Sprintf(`{"result_commit":%q,"review_tier":%q}`, resultCommit, reviewTier), now); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkJobReviewQueued transitions a compiled worktree to Tier B review_queued without touching the worktree.
func (db *DB) MarkJobReviewQueued(ctx context.Context, jobID, actor, reason string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET phase = 'review', status = 'review_queued', review_tier = 'B',
		    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
		WHERE id = ?
	`, now, jobID)
	if err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, "review_queued", actor, fmt.Sprintf(`{"reason":%q}`, reason), now); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkJobAwaitingHuman transitions a job to Tier C awaiting_human.
func (db *DB) MarkJobAwaitingHuman(ctx context.Context, jobID, actor, prBranch, prURL string, prNumber int, reason string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	var prNumNull sql.NullInt64
	if prNumber > 0 {
		prNumNull = sql.NullInt64{Int64: int64(prNumber), Valid: true}
	}
	var branchNull, urlNull sql.NullString
	if prBranch != "" {
		branchNull = sql.NullString{String: prBranch, Valid: true}
	}
	if prURL != "" {
		urlNull = sql.NullString{String: prURL, Valid: true}
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = 'awaiting_human', review_tier = 'C',
		    pr_number = COALESCE(?, pr_number),
		    pr_branch = COALESCE(?, pr_branch),
		    pr_url = COALESCE(?, pr_url),
		    review_notes = ?, lease_owner = NULL, lease_expires = NULL, updated_at = ?
		WHERE id = ?
	`, prNumNull, branchNull, urlNull, reason, now, jobID)
	if err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, "awaiting_human", actor, fmt.Sprintf(`{"reason":%q}`, reason), now); err != nil {
		return err
	}
	return tx.Commit()
}

// RequeueJobAfterRebaseConflict advances jobs.base_commit to newBaseCommit and resets the job
// to phase='compile', status='queued', escalate_tier_b=1 to avoid stale-ancestor loops.
func (db *DB) RequeueJobAfterRebaseConflict(ctx context.Context, jobID, newBaseCommit, reason string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET phase = 'compile', status = 'queued', base_commit = ?,
		    escalate_tier_b = 1, t1_retries = 0,
		    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
		WHERE id = ?
	`, newBaseCommit, reason, now, jobID)
	if err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, "rebase_conflict_requeued", "server", fmt.Sprintf(`{"new_base_commit":%q}`, newBaseCommit), now); err != nil {
		return err
	}
	return tx.Commit()
}

// FailOrRequeueLease performs phase-aware failure/lease-expiry transitions:
//   - compile ('leased'): requeues to 'queued' while attempts < max_attempts (else 'failed')
//   - review ('review_leased'): requeues to 'review_queued' preserving worktree while review_attempts < max_attempts (else 'awaiting_human' Tier C)
func (db *DB) FailOrRequeueLease(ctx context.Context, jobID, actor, errMsg string, retryable bool) (newStatus, phase string, err error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = tx.Rollback() }()

	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	phase = rec.Phase

	if rec.Phase == PhaseReview || rec.Status == StatusReviewLeased {
		if retryable && rec.ReviewAttempts < rec.MaxAttempts {
			newStatus = StatusReviewQueued
		} else {
			newStatus = StatusAwaitingHuman
		}
		tier := rec.ReviewTier
		if newStatus == StatusAwaitingHuman {
			tier = "C"
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, review_tier = ?, lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ?
		`, newStatus, tier, errMsg, now, jobID)
	} else {
		if retryable && rec.Attempts < rec.MaxAttempts {
			newStatus = StatusQueued
		} else {
			newStatus = StatusFailed
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, t1_retries = 0, lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ?
		`, newStatus, errMsg, now, jobID)
	}
	if err != nil {
		return "", "", err
	}
	if err := insertEventTx(ctx, tx, jobID, "lease_"+newStatus, actor, fmt.Sprintf(`{"error":%q}`, errMsg), now); err != nil {
		return "", "", err
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return newStatus, phase, nil
}

// ListExpiredLeases finds active 'leased' and 'review_leased' jobs whose lease_expires <= now.
func (db *DB) ListExpiredLeases(ctx context.Context, now time.Time) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE status IN ('leased', 'review_leased') AND lease_expires IS NOT NULL
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all, err := scanJobRows(rows)
	if err != nil {
		return nil, err
	}
	var expired []JobRecord
	for _, j := range all {
		if exp, perr := parseTimestamp(j.LeaseExpires); perr == nil && !now.Before(exp) {
			expired = append(expired, j)
		}
	}
	return expired, nil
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
