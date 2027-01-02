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

// ClaimOpts configures work-conserving phase-aware job leasing.
type ClaimOpts struct {
	WorkerID               string
	Roles                  []string // e.g. ["compile", "review"] or ["compiler", "reviewer"]
	LeaseDuration          time.Duration
	MaxConcurrentMutators  int // defaults to 1
	MaxConcurrentReviewers int // defaults to 2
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
	wantConsolidate := slices.Contains(opts.Roles, "consolidate") || slices.Contains(opts.Roles, "consolidator")
	wantReview := slices.Contains(opts.Roles, "review") || slices.Contains(opts.Roles, "reviewer")

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := db.nowUTC()
	nowStr := FormatTimestamp(now)
	expStr := FormatTimestamp(now.Add(leaseDur))

	// Prefer draining review_queued first (work-conserving; finishes already-compiled jobs).
	if wantReview {
		rec, err := tryClaimPhaseTx(ctx, tx, StatusReviewQueued, StatusReviewLeased, PhaseReview, "review_attempts", "review_leased", maxRev, opts.WorkerID, expStr, nowStr, "")
		if err != nil || rec != nil {
			return rec, err
		}
	}
	if wantCompile {
		rec, err := tryClaimPhaseTx(ctx, tx, StatusQueued, StatusLeased, PhaseCompile, "attempts", "leased", maxMut, opts.WorkerID, expStr, nowStr, "")
		if err != nil || rec != nil {
			return rec, err
		}
	} else if wantConsolidate {
		rec, err := tryClaimPhaseTx(ctx, tx, StatusQueued, StatusLeased, PhaseCompile, "attempts", "leased", maxMut, opts.WorkerID, expStr, nowStr, "consolidate_%")
		if err != nil || rec != nil {
			return rec, err
		}
	}
	return nil, nil
}

func tryClaimPhaseTx(ctx context.Context, tx *sql.Tx, queuedStatus, leasedStatus, phase, attemptCol, eventType string, maxActive int, workerID, expStr, nowStr, jobTypeLike string) (*JobRecord, error) {
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status = ?`, leasedStatus).Scan(&active); err != nil {
		return nil, err
	}
	if active >= maxActive {
		return nil, nil
	}
	var id string
	var qerr error
	if jobTypeLike != "" {
		qerr = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE status = ? AND job_type LIKE ? ORDER BY created_at ASC LIMIT 1`, queuedStatus, jobTypeLike).Scan(&id)
	} else {
		qerr = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE status = ? ORDER BY created_at ASC LIMIT 1`, queuedStatus).Scan(&id)
	}
	if errors.Is(qerr, sql.ErrNoRows) {
		return nil, nil
	}
	if qerr != nil {
		return nil, qerr
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = ?, phase = ?,
		    `+attemptCol+` = `+attemptCol+` + 1,
		    lease_owner = ?, lease_expires = ?, updated_at = ?
		WHERE id = ?
	`, leasedStatus, phase, workerID, expStr, nowStr, id)
	if err != nil {
		return nil, err
	}
	if err := insertEventTx(ctx, tx, id, eventType, workerID, "{}", nowStr); err != nil {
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

// UpdateJobBaseAndPayload updates base_commit, payload_json, and target_paths on an active job.
func (db *DB) UpdateJobBaseAndPayload(ctx context.Context, jobID, baseCommit, payloadJSON string, targetPaths []string) error {
	if targetPaths == nil {
		targetPaths = []string{}
	}
	targetsJSON, _ := json.Marshal(targetPaths)
	summary := resolveSummary("", payloadJSON)
	var baseNull sql.NullString
	if baseCommit != "" {
		baseNull = sql.NullString{String: baseCommit, Valid: true}
	}
	now := FormatTimestamp(db.nowUTC())
	_, err := db.Writer.ExecContext(ctx, `
		UPDATE jobs
		SET base_commit = COALESCE(?, base_commit), payload_json = ?, target_paths = ?,
		    summary = CASE WHEN ? != '' THEN ? ELSE summary END,
		    updated_at = ?
		WHERE id = ?
	`, baseNull, payloadJSON, string(targetsJSON), summary, summary, now, jobID)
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

	now := db.nowUTC()
	next := now.Add(extend)
	if !capDeadline.IsZero() && next.After(capDeadline) {
		next = capDeadline
	}
	if !now.Before(next) {
		return next, true, nil
	}
	nextStr := FormatTimestamp(next)
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET lease_expires = ?, updated_at = ? WHERE id = ?`, nextStr, FormatTimestamp(now), jobID)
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

	now := FormatTimestamp(db.nowUTC())
	expStr := FormatTimestamp(nextExpires)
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
	if !json.Valid([]byte(detailJSON)) {
		detailJSON = marshalDetail(map[string]any{"raw": detailJSON})
	}
	if err := insertEventTx(ctx, tx, jobID, "retry_t1", workerID, detailJSON, now); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return retries, nil
}

// MarkJobSecretQuarantined transitions a leased compile job flagged by Gate 4 T1-SECRET
// scanning to targetStatus (StatusFailed or StatusRevisionNeeded) without committing any
// tainted worktree changes to Git.
func (db *DB) MarkJobSecretQuarantined(ctx context.Context, jobID, actor, targetStatus, lastErr string, detail map[string]any) error {
	if targetStatus != StatusFailed && targetStatus != StatusRevisionNeeded {
		return fmt.Errorf("invalid quarantine target status %q", targetStatus)
	}
	return db.execJobTransition(ctx, jobID, actor, "t1_secret_quarantined", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, t1_retries = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'leased'
		`, targetStatus, lastErr, now, jobID)
		if err != nil {
			return err
		}
		return requireSingleRowTx(ctx, tx, res, jobID)
	})
}

// MarkJobCommitReady transitions a validated job to phase='commit_ready', status='commit_ready'.
func (db *DB) MarkJobCommitReady(ctx context.Context, jobID, actor, reviewTier, reviewNotes, lastErr string) error {
	var notesNull, errNull sql.NullString
	if reviewNotes != "" {
		notesNull = sql.NullString{String: reviewNotes, Valid: true}
	}
	if lastErr != "" {
		errNull = sql.NullString{String: lastErr, Valid: true}
	}
	detail := map[string]any{"review_tier": reviewTier}
	if lastErr != "" {
		detail["error"] = lastErr
	}
	return db.execJobTransition(ctx, jobID, actor, "commit_ready", detail, func(tx *sql.Tx, now string) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'commit_ready', status = 'commit_ready', review_tier = ?,
			    review_notes = COALESCE(?, review_notes),
			    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ?
		`, reviewTier, notesNull, errNull, now, jobID)
		return err
	})
}

// RecordJobEvent appends an audit event row for jobID without changing job status.
func (db *DB) RecordJobEvent(ctx context.Context, jobID, eventType, actor string, detail map[string]any) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := FormatTimestamp(db.nowUTC())
	if err := insertEventTx(ctx, tx, jobID, eventType, actor, marshalDetail(detail), now); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkJobCommitted records final commit completion on main and clears any matching consolidation_target_failures entry.
func (db *DB) MarkJobCommitted(ctx context.Context, jobID, actor, reviewTier, resultCommit string, targetPaths []string) error {
	detail := map[string]any{"result_commit": resultCommit, "review_tier": reviewTier}
	return db.execJobTransition(ctx, jobID, actor, "committed", detail, func(tx *sql.Tx, now string) error {
		var err error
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
		_, err = tx.ExecContext(ctx, `
			DELETE FROM consolidation_target_failures
			WHERE target_key = (SELECT idempotency_key FROM jobs WHERE id = ? AND COALESCE(idempotency_key, '') != '')
		`, jobID)
		return err
	})
}

// MarkJobReviewQueued transitions a compiled worktree to Tier B review_queued without touching the worktree.
func (db *DB) MarkJobReviewQueued(ctx context.Context, jobID, actor, reason string) error {
	return db.execJobTransition(ctx, jobID, actor, "review_queued", map[string]any{"reason": reason}, func(tx *sql.Tx, now string) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'review', status = 'review_queued', review_tier = 'B',
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ?
		`, now, jobID)
		return err
	})
}

// MarkJobAwaitingHuman transitions a job to Tier C awaiting_human.
// When reason is empty (e.g. after a pr_revision turn), any existing review_notes escalation reason is preserved.
func (db *DB) MarkJobAwaitingHuman(ctx context.Context, jobID, actor, prBranch, prURL string, prNumber int, reason string) error {
	var prNumNull sql.NullInt64
	if prNumber > 0 {
		prNumNull = sql.NullInt64{Int64: int64(prNumber), Valid: true}
	}
	var branchNull, urlNull, reasonNull sql.NullString
	if prBranch != "" {
		branchNull = sql.NullString{String: prBranch, Valid: true}
	}
	if prURL != "" {
		urlNull = sql.NullString{String: prURL, Valid: true}
	}
	if reason != "" {
		reasonNull = sql.NullString{String: reason, Valid: true}
	}
	return db.execJobTransition(ctx, jobID, actor, "awaiting_human", map[string]any{"reason": reason}, func(tx *sql.Tx, now string) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = 'awaiting_human', review_tier = 'C',
			    pr_number = COALESCE(?, pr_number),
			    pr_branch = COALESCE(?, pr_branch),
			    pr_url = COALESCE(?, pr_url),
			    review_notes = COALESCE(?, review_notes),
			    lease_owner = NULL, lease_expires = NULL, updated_at = ?
			WHERE id = ?
		`, prNumNull, branchNull, urlNull, reasonNull, now, jobID)
		return err
	})
}

// RequeueJobAfterRebaseConflict advances jobs.base_commit to newBaseCommit and resets the job
// to phase='compile', status='queued', escalate_tier_b=1 to avoid stale-ancestor loops.
func (db *DB) RequeueJobAfterRebaseConflict(ctx context.Context, jobID, newBaseCommit, reason string) error {
	return db.execJobTransition(ctx, jobID, "server", "rebase_conflict_requeued", map[string]any{"new_base_commit": newBaseCommit}, func(tx *sql.Tx, now string) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'compile', status = 'queued', base_commit = ?,
			    escalate_tier_b = 1, t1_retries = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ?
		`, newBaseCommit, reason, now, jobID)
		return err
	})
}

func (db *DB) execJobTransition(ctx context.Context, jobID, actor, eventType string, detail map[string]any, updateFn func(tx *sql.Tx, now string) error) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := FormatTimestamp(db.nowUTC())
	if err := updateFn(tx, now); err != nil {
		return err
	}
	if err := insertEventTx(ctx, tx, jobID, eventType, actor, marshalDetail(detail), now); err != nil {
		return err
	}
	return tx.Commit()
}

// FailOrRequeueWorkerLease handles a worker-initiated `/fail` report, enforcing that the job is currently
// in an active leased status (`leased` or `review_leased`) AND `lease_owner` strictly matches `workerID`.
func (db *DB) FailOrRequeueWorkerLease(ctx context.Context, jobID, workerID, errMsg string, retryable bool) (newStatus, phase string, err error) {
	if strings.TrimSpace(workerID) == "" {
		return "", "", ErrLeaseConflict
	}
	return db.failOrRequeueLease(ctx, jobID, workerID, workerID, errMsg, retryable)
}

// FailOrRequeueLease performs phase-aware failure/lease-expiry transitions:
//   - compile ('leased'): requeues to 'queued' while attempts < max_attempts (else 'failed')
//   - review ('review_leased'): requeues to 'review_queued' preserving worktree while review_attempts < max_attempts (else 'awaiting_human' Tier C)
//
// Requires status IN ('leased', 'review_leased'), and enforces lease_owner == actor unless actor is an internal server recovery role.
func (db *DB) FailOrRequeueLease(ctx context.Context, jobID, actor, errMsg string, retryable bool) (newStatus, phase string, err error) {
	expectedOwner := actor
	switch actor {
	case "reaper", "lease-reaper", "startup-recovery", "server":
		expectedOwner = ""
	}
	return db.failOrRequeueLease(ctx, jobID, actor, expectedOwner, errMsg, retryable)
}

func (db *DB) failOrRequeueLease(ctx context.Context, jobID, actor, expectedOwner, errMsg string, retryable bool) (newStatus, phase string, err error) {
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
	if rec.Status != StatusLeased && rec.Status != StatusReviewLeased {
		return "", "", ErrLeaseConflict
	}
	if expectedOwner != "" && rec.LeaseOwner != expectedOwner {
		return "", "", ErrLeaseConflict
	}

	now := FormatTimestamp(db.nowUTC())
	phase = rec.Phase

	var res sql.Result
	if rec.Status == StatusReviewLeased {
		if retryable && rec.ReviewAttempts < rec.MaxAttempts {
			newStatus = StatusReviewQueued
		} else {
			newStatus = StatusAwaitingHuman
		}
		tier := rec.ReviewTier
		var prBranch sql.NullString
		if newStatus == StatusAwaitingHuman {
			tier = "C"
			prBranch = sql.NullString{String: "review/" + jobID, Valid: true}
		}
		res, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, review_tier = ?, pr_branch = COALESCE(?, pr_branch),
			    lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ? AND status = ? AND COALESCE(lease_owner, '') = ?
		`, newStatus, tier, prBranch, errMsg, now, jobID, rec.Status, rec.LeaseOwner)
	} else {
		if retryable && rec.Attempts < rec.MaxAttempts {
			newStatus = StatusQueued
		} else if rec.JobType == JobTypePRRevision || rec.PRNumber > 0 {
			newStatus = StatusRevisionNeeded
		} else {
			newStatus = StatusFailed
		}
		res, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, t1_retries = 0, lease_owner = NULL, lease_expires = NULL, last_error = ?, updated_at = ?
			WHERE id = ? AND status = ? AND COALESCE(lease_owner, '') = ?
		`, newStatus, errMsg, now, jobID, rec.Status, rec.LeaseOwner)
	}
	if err != nil {
		return "", "", err
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		if rerr != nil {
			return "", "", rerr
		}
		return "", "", ErrLeaseConflict
	}
	if err := insertEventTx(ctx, tx, jobID, "lease_"+newStatus, actor, marshalDetail(map[string]any{"error": errMsg}), now); err != nil {
		return "", "", err
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return newStatus, phase, nil
}

// RequeueFailedJob resets a terminal 'failed' job back to 'queued'/'compile', clearing prior
// review/PR/error/attempt metadata and recording a 'requeued' audit event.
// Returns ErrNotFound if missing or ErrLeaseConflict if the job is not currently 'failed'.
func (db *DB) RequeueFailedJob(ctx context.Context, jobID, actor string) (*JobRecord, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rec, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if rec.Status != StatusFailed {
		return nil, ErrLeaseConflict
	}

	now := FormatTimestamp(db.nowUTC())
	var res sql.Result
	if rec.JobType == JobTypePRRevision {
		res, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, phase = ?, review_tier = 'C',
			    pr_branch = COALESCE(NULLIF(pr_branch, ''), ?),
			    result_commit = NULL,
			    attempts = 0, t1_retries = 0, review_attempts = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ? AND status = ?
		`, StatusQueued, PhaseCompile, "review/"+jobID, now, jobID, StatusFailed)
	} else if strings.HasPrefix(rec.JobType, "consolidate_") {
		res, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, phase = ?, batch_id = NULL, review_tier = NULL, review_notes = NULL,
			    pr_branch = NULL, pr_number = NULL, pr_url = NULL, result_commit = NULL,
			    attempts = 0, t1_retries = 0, review_attempts = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ? AND status = ?
		`, StatusQueued, PhaseCompile, now, jobID, StatusFailed)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, phase = ?, review_tier = NULL, review_notes = NULL,
			    pr_branch = NULL, pr_number = NULL, pr_url = NULL, result_commit = NULL,
			    attempts = 0, t1_retries = 0, review_attempts = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ? AND status = ?
		`, StatusQueued, PhaseCompile, now, jobID, StatusFailed)
	}
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrLeaseConflict
	}
	detail := map[string]any{
		"previous_status": StatusFailed,
		"previous_error":  rec.LastError,
	}
	if rec.BatchID != "" {
		detail["previous_batch_id"] = rec.BatchID
	}
	if err := insertEventTx(ctx, tx, jobID, "requeued", actor, marshalDetail(detail), now); err != nil {
		return nil, err
	}
	updated, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, jobID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// ListInFlightLeases returns all currently active 'leased' and 'review_leased' jobs regardless of lease_expires
// (used during server startup recovery when in-memory ephemeral tokens have been wiped).
func (db *DB) ListInFlightLeases(ctx context.Context) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE status IN ('leased', 'review_leased')
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanJobRows(rows)
}

// ListExpiredLeases finds active 'leased' and 'review_leased' jobs whose lease_expires <= now.
func (db *DB) ListExpiredLeases(ctx context.Context, now time.Time) ([]JobRecord, error) {
	all, err := db.ListInFlightLeases(ctx)
	if err != nil {
		return nil, err
	}
	var expired []JobRecord
	for _, j := range all {
		if j.LeaseExpires == "" {
			continue
		}
		if exp, perr := parseTimestamp(j.LeaseExpires); perr == nil && !now.Before(exp) {
			expired = append(expired, j)
		}
	}
	return expired, nil
}
