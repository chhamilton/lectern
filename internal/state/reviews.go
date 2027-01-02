package state

import (
	"context"
	"database/sql"
	"errors"
)

// CountHumanReviewJobs returns the number of jobs waiting for human Tier C action.
func (db *DB) CountHumanReviewJobs(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE status IN ('awaiting_human', 'revision_needed')`).Scan(&n)
	return n, err
}

// ListHumanReviewJobs returns all Tier C jobs waiting for human approval or manual revision
// (`status IN ('awaiting_human', 'revision_needed')`) ordered oldest-first via idx_jobs_status.
func (db *DB) ListHumanReviewJobs(ctx context.Context) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE status IN ('awaiting_human', 'revision_needed')
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanJobRows(rows)
}

// UpdateJobPRMetadata updates pr_branch, pr_url, pr_number, and optional sync error on an awaiting_human job.
func (db *DB) UpdateJobPRMetadata(ctx context.Context, jobID, prBranch, prURL string, prNumber int, syncErr string) error {
	var prNumNull sql.NullInt64
	if prNumber > 0 {
		prNumNull = sql.NullInt64{Int64: int64(prNumber), Valid: true}
	}
	var branchNull, urlNull, errNull sql.NullString
	if prBranch != "" {
		branchNull = sql.NullString{String: prBranch, Valid: true}
	}
	if prURL != "" {
		urlNull = sql.NullString{String: prURL, Valid: true}
	}
	if syncErr != "" {
		errNull = sql.NullString{String: syncErr, Valid: true}
	}
	now := FormatTimestamp(db.nowUTC())
	_, err := db.Writer.ExecContext(ctx, `
		UPDATE jobs
		SET pr_number = COALESCE(?, pr_number),
		    pr_branch = COALESCE(?, pr_branch),
		    pr_url = COALESCE(?, pr_url),
		    last_error = ?,
		    updated_at = ?
		WHERE id = ?
	`, prNumNull, branchNull, urlNull, errNull, now, jobID)
	return err
}

// AdvanceJobPRCursors advances monotonic GitHub review/comment integer cursors without enqueueing a revision.
func (db *DB) AdvanceJobPRCursors(ctx context.Context, jobID string, lastReviewID, lastCommentID, lastReviewCommentID int64) error {
	now := FormatTimestamp(db.nowUTC())
	_, err := db.Writer.ExecContext(ctx, `
		UPDATE jobs
		SET last_pr_review_id = MAX(last_pr_review_id, ?),
		    last_pr_comment_id = MAX(last_pr_comment_id, ?),
		    last_pr_review_comment_id = MAX(last_pr_review_comment_id, ?),
		    updated_at = ?
		WHERE id = ?
	`, lastReviewID, lastCommentID, lastReviewCommentID, now, jobID)
	return err
}

func requireSingleRowTx(ctx context.Context, tx *sql.Tx, res sql.Result, jobID string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	var exists int
	if qerr := tx.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id = ?`, jobID).Scan(&exists); errors.Is(qerr, sql.ErrNoRows) {
		return ErrNotFound
	} else if qerr != nil {
		return qerr
	}
	return ErrInvalidTransition
}

// SchedulePRRevision transitions an awaiting_human Tier C job into a queued pr_revision compile turn,
// incrementing pr_revision_count, resetting per-turn retry counters, and advancing monotonic PR cursors.
func (db *DB) SchedulePRRevision(ctx context.Context, jobID, payloadJSON string, lastReviewID, lastCommentID, lastReviewCommentID int64) error {
	detail := map[string]any{
		"last_pr_review_id":         lastReviewID,
		"last_pr_comment_id":        lastCommentID,
		"last_pr_review_comment_id": lastReviewCommentID,
	}
	return db.execJobTransition(ctx, jobID, "github-poller", "pr_revision_queued", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET job_type = ?, phase = 'compile', status = 'queued', review_tier = 'C',
			    payload_json = ?,
			    pr_revision_count = pr_revision_count + 1,
			    last_pr_review_id = MAX(last_pr_review_id, ?),
			    last_pr_comment_id = MAX(last_pr_comment_id, ?),
			    last_pr_review_comment_id = MAX(last_pr_review_comment_id, ?),
			    attempts = 0, t1_retries = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL,
			    updated_at = ?
			WHERE id = ? AND status = 'awaiting_human'
		`, JobTypePRRevision, payloadJSON, lastReviewID, lastCommentID, lastReviewCommentID, now, jobID)
		if err != nil {
			return err
		}
		return requireSingleRowTx(ctx, tx, res, jobID)
	})
}

// ScheduleOwnerReviewRevision queues a local owner-requested pr_revision compile turn for a Tier C
// job in either awaiting_human or revision_needed, recording the verified actor without raw comment text.
func (db *DB) ScheduleOwnerReviewRevision(ctx context.Context, jobID, actor, payloadJSON string, hasTargetPath bool) error {
	if actor == "" {
		actor = "cli:owner"
	}
	detail := map[string]any{
		"source":   "local_review",
		"has_path": hasTargetPath,
	}
	return db.execJobTransition(ctx, jobID, actor, "pr_revision_queued", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET job_type = ?, phase = 'compile', status = 'queued', review_tier = 'C',
			    payload_json = ?,
			    pr_revision_count = pr_revision_count + 1,
			    attempts = 0, t1_retries = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL,
			    updated_at = ?
			WHERE id = ? AND status IN ('awaiting_human', 'revision_needed')
		`, JobTypePRRevision, payloadJSON, now, jobID)
		if err != nil {
			return err
		}
		return requireSingleRowTx(ctx, tx, res, jobID)
	})
}

// MarkJobRevisionCapReached transitions an open Tier C PR job to status='revision_needed'
// once pr_revision_count >= maxRevisions, advancing PR cursors so subsequent polls do not re-fire.
func (db *DB) MarkJobRevisionCapReached(ctx context.Context, jobID string, lastReviewID, lastCommentID, lastReviewCommentID int64, maxRevisions int) error {
	detail := map[string]any{"max_pr_revisions": maxRevisions}
	return db.execJobTransition(ctx, jobID, "github-poller", "pr_revision_cap_reached", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?,
			    last_pr_review_id = MAX(last_pr_review_id, ?),
			    last_pr_comment_id = MAX(last_pr_comment_id, ?),
			    last_pr_review_comment_id = MAX(last_pr_review_comment_id, ?),
			    updated_at = ?
			WHERE id = ? AND status = 'awaiting_human'
		`, StatusRevisionNeeded, lastReviewID, lastCommentID, lastReviewCommentID, now, jobID)
		if err != nil {
			return err
		}
		return requireSingleRowTx(ctx, tx, res, jobID)
	})
}

// MarkJobMerged transitions a Tier C job to terminal status='merged' after GitHub PR merge or local `lectern review approve`.
func (db *DB) MarkJobMerged(ctx context.Context, jobID, actor, resultCommit string) error {
	detail := map[string]any{"result_commit": resultCommit}
	return db.execJobTransition(ctx, jobID, actor, "merged", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET phase = 'commit_ready', status = ?, review_tier = 'C', result_commit = ?,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ? AND status IN ('awaiting_human', 'revision_needed')
		`, StatusMerged, resultCommit, now, jobID)
		if err != nil {
			return err
		}
		if err := requireSingleRowTx(ctx, tx, res, jobID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			DELETE FROM consolidation_target_failures
			WHERE target_key = (SELECT idempotency_key FROM jobs WHERE id = ? AND COALESCE(idempotency_key, '') != '')
		`, jobID)
		return err
	})
}

// MarkJobRejected transitions a Tier C job to terminal status='rejected' after unmerged PR close or `lectern review reject`.
func (db *DB) MarkJobRejected(ctx context.Context, jobID, actor, reason string) error {
	detail := map[string]any{"reason": reason}
	var notesNull sql.NullString
	if reason != "" {
		notesNull = sql.NullString{String: reason, Valid: true}
	}
	return db.execJobTransition(ctx, jobID, actor, "rejected", detail, func(tx *sql.Tx, now string) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, review_notes = COALESCE(?, review_notes),
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL, updated_at = ?
			WHERE id = ? AND status IN ('awaiting_human', 'revision_needed')
		`, StatusRejected, notesNull, now, jobID)
		if err != nil {
			return err
		}
		return requireSingleRowTx(ctx, tx, res, jobID)
	})
}

// GetSyncState reads a cursor value from sync_state (returning "", nil when unset).
func (db *DB) GetSyncState(ctx context.Context, key string) (string, error) {
	var val string
	err := db.Reader.QueryRowContext(ctx, `SELECT value FROM sync_state WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

// SetSyncState upserts a cursor value in sync_state.
func (db *DB) SetSyncState(ctx context.Context, key, value string) error {
	_, err := db.Writer.ExecContext(ctx, `
		INSERT INTO sync_state (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, value)
	return err
}
