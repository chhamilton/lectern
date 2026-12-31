package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Consolidation batch lifecycle statuses.
const (
	ConsolidationBatchRunning                 = "running"
	ConsolidationBatchCompleted               = "completed"
	ConsolidationBatchCompletedWithQuarantine = "completed_with_quarantine"
	ConsolidationBatchPartialFailed           = "partial_failed"

	defaultMaxBatchRetries = 3

	SyncKeyLastConsolidationRunAt = "last_consolidation_run_at"
	SyncKeyLastBlobGCAt           = "last_blob_gc_at"
)

var validBlobSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ConsolidationBatch tracks one incremental consolidation planning pass over base_sha..target_sha.
type ConsolidationBatch struct {
	ID            string `json:"id"`
	BaseSHA       string `json:"base_sha"`
	TargetSHA     string `json:"target_sha"`
	Status        string `json:"status"`
	AdvanceCursor bool   `json:"advance_cursor"`
	CreatedAt     string `json:"created_at"`
	CompletedAt   string `json:"completed_at,omitempty"`
}

// ConsolidationTargetFailure tracks repeated consolidation failures for a content-addressed target_key.
type ConsolidationTargetFailure struct {
	TargetKey     string `json:"target_key"`
	FailureCount  int    `json:"failure_count"`
	QuarantinedAt string `json:"quarantined_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

// ListActiveJobBlobHashes returns the set of lowercase 64-char SHA-256 blob hashes referenced
// by any non-terminal job in state.db so blob GC never deletes attachments for in-flight jobs.
func (db *DB) ListActiveJobBlobHashes(ctx context.Context) (map[string]struct{}, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT payload_json
		FROM jobs
		WHERE status IN ('reserving','queued','leased','review_queued','review_leased','commit_ready','awaiting_human','revision_needed')
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]struct{})
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var payload struct {
			BlobSHA256 string `json:"blob_sha256"`
		}
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(payload.BlobSHA256))
		if validBlobSHA256Re.MatchString(h) {
			out[h] = struct{}{}
		}
	}
	return out, rows.Err()
}

func scanConsolidationBatch(s rowScanner) (*ConsolidationBatch, error) {
	var (
		b         ConsolidationBatch
		adv       int
		completed sql.NullString
	)
	if err := s.Scan(&b.ID, &b.BaseSHA, &b.TargetSHA, &b.Status, &adv, &b.CreatedAt, &completed); err != nil {
		return nil, err
	}
	b.AdvanceCursor = adv != 0
	b.CompletedAt = completed.String
	return &b, nil
}

// CreateConsolidationBatch inserts a new 'running' consolidation batch spanning baseSHA..targetSHA
// that advances last_consolidation_sha upon completion.
func (db *DB) CreateConsolidationBatch(ctx context.Context, baseSHA, targetSHA string) (*ConsolidationBatch, error) {
	return db.CreateConsolidationBatchWithCursor(ctx, baseSHA, targetSHA, true)
}

// CreateConsolidationBatchWithCursor inserts a new 'running' consolidation batch with explicit
// cursor-advancement control (false when the batch was truncated by MaxJobsPerBatch).
func (db *DB) CreateConsolidationBatchWithCursor(ctx context.Context, baseSHA, targetSHA string, advanceCursor bool) (*ConsolidationBatch, error) {
	id := NewUUIDv7()
	now := FormatTimestamp(db.nowUTC())
	adv := 0
	if advanceCursor {
		adv = 1
	}
	_, err := db.Writer.ExecContext(ctx, `
		INSERT INTO consolidation_batches (id, base_sha, target_sha, status, advance_cursor, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, id, strings.TrimSpace(baseSHA), strings.TrimSpace(targetSHA), ConsolidationBatchRunning, adv, now)
	if err != nil {
		return nil, fmt.Errorf("create consolidation batch: %w", err)
	}
	return db.GetConsolidationBatch(ctx, id)
}

// GetConsolidationBatch loads a consolidation batch by ID.
func (db *DB) GetConsolidationBatch(ctx context.Context, batchID string) (*ConsolidationBatch, error) {
	b, err := scanConsolidationBatch(db.Reader.QueryRowContext(ctx, `
		SELECT id, base_sha, target_sha, status, advance_cursor, created_at, completed_at
		FROM consolidation_batches WHERE id = ?
	`, batchID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// ListConsolidationBatches returns the most recent limit consolidation batches.
func (db *DB) ListConsolidationBatches(ctx context.Context, limit int) ([]ConsolidationBatch, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, base_sha, target_sha, status, advance_cursor, created_at, completed_at
		FROM consolidation_batches
		ORDER BY created_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ConsolidationBatch
	for rows.Next() {
		b, err := scanConsolidationBatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

// GetRunningConsolidationBatch returns the oldest currently 'running' batch, or nil, nil if none is active.
func (db *DB) GetRunningConsolidationBatch(ctx context.Context) (*ConsolidationBatch, error) {
	b, err := scanConsolidationBatch(db.Reader.QueryRowContext(ctx, `
		SELECT id, base_sha, target_sha, status, advance_cursor, created_at, completed_at
		FROM consolidation_batches
		WHERE status = ?
		ORDER BY created_at ASC
		LIMIT 1
	`, ConsolidationBatchRunning))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// ListJobsByBatch returns all jobs linked to batchID ordered by creation timestamp.
func (db *DB) ListJobsByBatch(ctx context.Context, batchID string) ([]JobRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE batch_id = ?
		ORDER BY created_at ASC
	`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanJobRows(rows)
}

// IsConsolidationTargetQuarantined reports whether targetKey has exceeded max_batch_retries and been quarantined.
func (db *DB) IsConsolidationTargetQuarantined(ctx context.Context, targetKey string) (bool, error) {
	key := strings.TrimSpace(targetKey)
	if key == "" {
		return false, nil
	}
	var q sql.NullString
	err := db.Reader.QueryRowContext(ctx, `
		SELECT quarantined_at FROM consolidation_target_failures WHERE target_key = ?
	`, key).Scan(&q)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return q.Valid && q.String != "", nil
}

// UpsertConsolidationJob atomically deduplicates or retries a content-addressed consolidation micro-job:
//   - If targetKey (opts.IdempotencyKey) is quarantined, returns (nil, true, true, nil).
//   - If an existing job shares (submitted_by, provider, idempotency_key) and is NOT 'failed',
//     returns (existing, true, false, nil) so succeeded or open-PR micro-jobs are never duplicated.
//   - If the existing job is 'failed', resets it in-place into opts.BatchID and returns (updated, false, false, nil).
//   - Otherwise inserts a fresh queued job linked to opts.BatchID.
func (db *DB) UpsertConsolidationJob(ctx context.Context, opts EnqueueJobOpts) (rec *JobRecord, deduplicated bool, quarantined bool, err error) {
	idem := strings.TrimSpace(opts.IdempotencyKey)
	if idem == "" {
		return nil, false, false, errors.New("consolidation job requires non-empty idempotency_key")
	}

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var qAt sql.NullString
	qerr := tx.QueryRowContext(ctx, `
		SELECT quarantined_at FROM consolidation_target_failures WHERE target_key = ?
	`, idem).Scan(&qAt)
	if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return nil, false, false, qerr
	}
	if qAt.Valid && qAt.String != "" {
		return nil, true, true, nil
	}

	existing, jerr := scanJobRow(tx.QueryRowContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs
		WHERE submitted_by = ? AND provider = ? AND idempotency_key = ?
	`, opts.SubmittedBy, opts.Provider, idem))
	if jerr != nil && !errors.Is(jerr, sql.ErrNoRows) {
		return nil, false, false, jerr
	}

	now := FormatTimestamp(db.nowUTC())
	targets := opts.TargetPaths
	if targets == nil {
		targets = []string{}
	}
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return nil, false, false, err
	}
	var batchNull sql.NullString
	if b := strings.TrimSpace(opts.BatchID); b != "" {
		batchNull = sql.NullString{String: b, Valid: true}
	}
	var baseNull sql.NullString
	if opts.BaseCommit != "" {
		baseNull = sql.NullString{String: opts.BaseCommit, Valid: true}
	}
	summary := resolveSummary(opts.Summary, opts.PayloadJSON)
	escTierB := 0
	if opts.EscalateTierB {
		escTierB = 1
	}

	if existing != nil {
		if existing.Status != StatusFailed {
			return existing, true, false, nil
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE jobs
			SET batch_id = ?, job_type = ?, phase = ?, status = ?, trust_level = ?,
			    summary = ?, payload_json = ?, target_paths = ?, base_commit = ?,
			    review_tier = NULL, escalate_tier_b = ?, review_notes = NULL,
			    t1_retries = 0, review_attempts = 0, attempts = 0,
			    lease_owner = NULL, lease_expires = NULL, last_error = NULL,
			    updated_at = ?
			WHERE id = ? AND status = ?
		`, batchNull, opts.JobType, PhaseCompile, StatusQueued, opts.TrustLevel,
			summary, opts.PayloadJSON, string(targetsJSON), baseNull, escTierB,
			now, existing.ID, StatusFailed); err != nil {
			return nil, false, false, err
		}
		if err := insertEventTx(ctx, tx, existing.ID, "consolidation_retry", opts.SubmittedBy, marshalDetail(map[string]any{"batch_id": opts.BatchID}), now); err != nil {
			return nil, false, false, err
		}
		updated, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, existing.ID))
		if err != nil {
			return nil, false, false, err
		}
		if err := tx.Commit(); err != nil {
			return nil, false, false, err
		}
		return updated, false, false, nil
	}

	id := opts.ID
	if id == "" {
		id = NewUUIDv7()
	}
	maxAtt := opts.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = 3
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO jobs (
			id, idempotency_key, batch_id, job_type, phase, status,
			submitted_by, provider, auth_method, trust_level,
			summary, payload_json, target_paths, base_commit, escalate_tier_b,
			max_attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, idem, batchNull, opts.JobType, PhaseCompile, StatusQueued,
		opts.SubmittedBy, opts.Provider, opts.AuthMethod, opts.TrustLevel,
		summary, opts.PayloadJSON, string(targetsJSON), baseNull, escTierB,
		maxAtt, now, now); err != nil {
		return nil, false, false, fmt.Errorf("insert consolidation job: %w", err)
	}
	if err := insertEventTx(ctx, tx, id, "enqueued", opts.SubmittedBy, marshalDetail(map[string]any{"job_type": opts.JobType, "batch_id": opts.BatchID}), now); err != nil {
		return nil, false, false, err
	}
	created, err := scanJobRow(tx.QueryRowContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE id = ?`, id))
	if err != nil {
		return nil, false, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, false, err
	}
	return created, false, false, nil
}

// FinalizeConsolidationBatch evaluates all jobs linked to batchID once none remain in-flight.
// Statuses 'committed', 'merged', 'rejected', and 'awaiting_human' count as batch-complete so open
// Tier C PRs never stall last_consolidation_sha. Repeatedly failing targets reaching maxBatchRetries
// are quarantined, allowing the batch to finish as 'completed_with_quarantine' and advance the cursor.
func (db *DB) FinalizeConsolidationBatch(ctx context.Context, batchID string, maxBatchRetries int) (*ConsolidationBatch, []string, bool, error) {
	if maxBatchRetries <= 0 {
		maxBatchRetries = defaultMaxBatchRetries
	}

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	batch, err := scanConsolidationBatch(tx.QueryRowContext(ctx, `
		SELECT id, base_sha, target_sha, status, advance_cursor, created_at, completed_at
		FROM consolidation_batches WHERE id = ?
	`, batchID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, ErrNotFound
	}
	if err != nil {
		return nil, nil, false, err
	}
	if batch.Status != ConsolidationBatchRunning {
		return batch, nil, false, nil
	}

	rows, err := tx.QueryContext(ctx, `SELECT `+jobSelectCols+` FROM jobs WHERE batch_id = ? ORDER BY created_at ASC`, batchID)
	if err != nil {
		return nil, nil, false, err
	}
	jobs, err := scanJobRows(rows)
	_ = rows.Close()
	if err != nil {
		return nil, nil, false, err
	}

	var (
		failedJobs    []JobRecord
		succeededKeys []string
	)
	for _, j := range jobs {
		switch j.Status {
		case StatusCommitted, StatusMerged, StatusRejected, StatusAwaitingHuman, StatusRevisionNeeded:
			// Complete or handed off to a tracked / human-owned Tier C PR.
			if k := strings.TrimSpace(j.IdempotencyKey); k != "" {
				succeededKeys = append(succeededKeys, k)
			}
		case StatusFailed:
			failedJobs = append(failedJobs, j)
		default:
			// Still in-flight (reserving/queued/leased/review_queued/review_leased/commit_ready).
			return batch, nil, false, nil
		}
	}

	now := FormatTimestamp(db.nowUTC())
	for _, sk := range succeededKeys {
		if _, err := tx.ExecContext(ctx, `DELETE FROM consolidation_target_failures WHERE target_key = ?`, sk); err != nil {
			return nil, nil, false, err
		}
	}
	if len(failedJobs) == 0 {
		res, err := tx.ExecContext(ctx, `
			UPDATE consolidation_batches SET status = ?, completed_at = ?
			WHERE id = ? AND status = ?
		`, ConsolidationBatchCompleted, now, batchID, ConsolidationBatchRunning)
		if err != nil {
			return nil, nil, false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return batch, nil, false, nil
		}
		advanced := false
		if batch.AdvanceCursor && batch.TargetSHA != "" {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO sync_state (key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value
			`, SyncKeyLastConsolidationSHA, batch.TargetSHA); err != nil {
				return nil, nil, false, err
			}
			advanced = true
		}
		if err := tx.Commit(); err != nil {
			return nil, nil, false, err
		}
		batch.Status = ConsolidationBatchCompleted
		batch.CompletedAt = now
		return batch, nil, advanced, nil
	}

	var newlyQuarantined []string
	allQuarantined := true
	for _, fj := range failedJobs {
		targetKey := strings.TrimSpace(fj.IdempotencyKey)
		if targetKey == "" {
			targetKey = fj.ID
		}
		var failCount int
		err := tx.QueryRowContext(ctx, `
			INSERT INTO consolidation_target_failures (target_key, failure_count, last_error, updated_at)
			VALUES (?, 1, ?, ?)
			ON CONFLICT(target_key) DO UPDATE SET
				failure_count = consolidation_target_failures.failure_count + 1,
				last_error = excluded.last_error,
				updated_at = excluded.updated_at
			RETURNING failure_count
		`, targetKey, fj.LastError, now).Scan(&failCount)
		if err != nil {
			return nil, nil, false, err
		}
		if failCount >= maxBatchRetries {
			if _, err := tx.ExecContext(ctx, `
				UPDATE consolidation_target_failures
				SET quarantined_at = COALESCE(quarantined_at, ?), updated_at = ?
				WHERE target_key = ?
			`, now, now, targetKey); err != nil {
				return nil, nil, false, err
			}
			newlyQuarantined = append(newlyQuarantined, targetKey)
			if err := insertEventTx(ctx, tx, fj.ID, "consolidation_quarantined", "consolidation-planner", marshalDetail(map[string]any{
				"target_key":        targetKey,
				"failure_count":     failCount,
				"max_batch_retries": maxBatchRetries,
				"warning":           "target quarantined after repeated consolidation failures",
			}), now); err != nil {
				return nil, nil, false, err
			}
		} else {
			allQuarantined = false
		}
	}

	nextStatus := ConsolidationBatchPartialFailed
	advanceCursor := false
	if allQuarantined {
		nextStatus = ConsolidationBatchCompletedWithQuarantine
		advanceCursor = batch.AdvanceCursor && batch.TargetSHA != ""
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE consolidation_batches SET status = ?, completed_at = ?
		WHERE id = ? AND status = ?
	`, nextStatus, now, batchID, ConsolidationBatchRunning)
	if err != nil {
		return nil, nil, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return batch, nil, false, nil
	}
	if advanceCursor {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sync_state (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value
		`, SyncKeyLastConsolidationSHA, batch.TargetSHA); err != nil {
			return nil, nil, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	batch.Status = nextStatus
	batch.CompletedAt = now
	return batch, newlyQuarantined, advanceCursor, nil
}

// ListQuarantinedTargets returns all currently quarantined consolidation targets sorted by updated_at desc.
func (db *DB) ListQuarantinedTargets(ctx context.Context) ([]ConsolidationTargetFailure, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT target_key, failure_count, COALESCE(quarantined_at, ''), COALESCE(last_error, ''), updated_at
		FROM consolidation_target_failures
		WHERE quarantined_at IS NOT NULL AND quarantined_at != ''
		ORDER BY updated_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsolidationTargetFailure
	for rows.Next() {
		var r ConsolidationTargetFailure
		if err := rows.Scan(&r.TargetKey, &r.FailureCount, &r.QuarantinedAt, &r.LastError, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClearConsolidationQuarantine removes failure/quarantine records for targetKey, or all targets when targetKey is empty.
func (db *DB) ClearConsolidationQuarantine(ctx context.Context, targetKey string) (int64, error) {
	key := strings.TrimSpace(targetKey)
	var (
		res sql.Result
		err error
	)
	if key == "" {
		res, err = db.Writer.ExecContext(ctx, `DELETE FROM consolidation_target_failures`)
	} else {
		res, err = db.Writer.ExecContext(ctx, `DELETE FROM consolidation_target_failures WHERE target_key = ?`, key)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
