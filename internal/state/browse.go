package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/chhamilton/lectern/internal/sqliteutil"
)

// JobListFilter configures paginated, filtered listing across jobs.
type JobListFilter struct {
	Status  string
	JobType string
	Phase   string
	Query   string
	Page    int
	PerPage int
}

// JobListResult holds paginated job summaries and global status counts.
type JobListResult struct {
	Items        []PendingJobSummary `json:"items"`
	Total        int                 `json:"total"`
	Page         int                 `json:"page"`
	PerPage      int                 `json:"per_page"`
	TotalPages   int                 `json:"total_pages"`
	StatusCounts map[string]int      `json:"status_counts"`
}

// ReviewListFilter configures paginated, filtered listing of awaiting_human/revision_needed Tier C jobs.
type ReviewListFilter struct {
	Status     string
	TrustLevel string
	JobType    string
	Query      string
	Page       int
	PerPage    int
}

// ReviewListResult holds paginated Tier C human-review jobs.
type ReviewListResult struct {
	Items      []JobRecord `json:"items"`
	Total      int         `json:"total"`
	Page       int         `json:"page"`
	PerPage    int         `json:"per_page"`
	TotalPages int         `json:"total_pages"`
}

// BatchListResult holds paginated consolidation batches.
type BatchListResult struct {
	Items      []ConsolidationBatch `json:"items"`
	Total      int                  `json:"total"`
	Page       int                  `json:"page"`
	PerPage    int                  `json:"per_page"`
	TotalPages int                  `json:"total_pages"`
}

// QuarantineListResult holds paginated quarantined consolidation targets.
type QuarantineListResult struct {
	Items      []ConsolidationTargetFailure `json:"items"`
	Total      int                          `json:"total"`
	Page       int                          `json:"page"`
	PerPage    int                          `json:"per_page"`
	TotalPages int                          `json:"total_pages"`
}

// PATListFilter configures paginated, filtered listing of Personal Access Tokens.
type PATListFilter struct {
	Status     string // "active" (default) | "revoked" | "all"
	TrustLevel string
	Query      string
	Page       int
	PerPage    int
}

// PATListResult holds paginated PAT metadata rows.
type PATListResult struct {
	Items      []PATRecord `json:"items"`
	Total      int         `json:"total"`
	Page       int         `json:"page"`
	PerPage    int         `json:"per_page"`
	TotalPages int         `json:"total_pages"`
}

// OAuthClientListFilter configures paginated, filtered listing of OAuth 2.1 clients.
type OAuthClientListFilter struct {
	Status     string // "active" (default) | "revoked" | "all"
	TrustLevel string
	Kind       string
	Query      string
	Page       int
	PerPage    int
}

// OAuthClientListResult holds paginated OAuth 2.1 client metadata rows.
type OAuthClientListResult struct {
	Items      []OAuthClient `json:"items"`
	Total      int           `json:"total"`
	Page       int           `json:"page"`
	PerPage    int           `json:"per_page"`
	TotalPages int           `json:"total_pages"`
}

func normPage(page, perPage int) (int, int) {
	p, pp := sqliteutil.NormalizePage(page, perPage)
	if pp < 10 {
		pp = 10
	}
	return p, pp
}

// CountJobs returns the total number of rows in jobs.
func (db *DB) CountJobs(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs`).Scan(&n)
	return n, err
}

// CountConsolidationBatches returns the total number of rows in consolidation_batches.
func (db *DB) CountConsolidationBatches(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_batches`).Scan(&n)
	return n, err
}

// CountQuarantinedTargets returns the number of currently quarantined consolidation targets.
func (db *DB) CountQuarantinedTargets(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_target_failures WHERE quarantined_at IS NOT NULL AND quarantined_at != ''`).Scan(&n)
	return n, err
}

func whereClause(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(parts, " AND ")
}

// ListJobsPage returns paginated job summaries matching filter plus global status counts.
func (db *DB) ListJobsPage(ctx context.Context, filter JobListFilter) (*JobListResult, error) {
	page, perPage := normPage(filter.Page, filter.PerPage)
	res := &JobListResult{
		Page:         page,
		PerPage:      perPage,
		StatusCounts: make(map[string]int),
	}

	cRows, err := db.Reader.QueryContext(ctx, `SELECT status, COUNT(*) FROM jobs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var st string
		var cnt int
		if err := cRows.Scan(&st, &cnt); err != nil {
			_ = cRows.Close()
			return nil, err
		}
		res.StatusCounts[st] = cnt
	}
	if err := cRows.Close(); err != nil {
		return nil, err
	}

	var parts []string
	var args []any
	if st := strings.TrimSpace(filter.Status); st != "" && st != "all" {
		parts = append(parts, `status = ?`)
		args = append(args, st)
	}
	if jt := strings.TrimSpace(filter.JobType); jt != "" {
		parts = append(parts, `job_type = ?`)
		args = append(args, jt)
	}
	if ph := strings.TrimSpace(filter.Phase); ph != "" {
		parts = append(parts, `phase = ?`)
		args = append(args, ph)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		pat := "%" + sqliteutil.EscapeLike(q) + "%"
		parts = append(parts, `(LOWER(id) LIKE ? ESCAPE '\' OR LOWER(summary) LIKE ? ESCAPE '\' OR LOWER(target_paths) LIKE ? ESCAPE '\' OR LOWER(submitted_by) LIKE ? ESCAPE '\' OR LOWER(COALESCE(last_error,'')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat, pat)
	}

	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(page, perPage, res.Total)
	qArgs := append(append([]any(nil), args...), perPage, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, job_type, phase, status, summary, target_paths, created_at
		FROM jobs`+ws+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res.Items, err = scanPendingJobSummaries(rows)
	return res, err
}

// ListHumanReviewJobsPage returns paginated Tier C human-review jobs matching filter.
func (db *DB) ListHumanReviewJobsPage(ctx context.Context, filter ReviewListFilter) (*ReviewListResult, error) {
	page, perPage := normPage(filter.Page, filter.PerPage)
	res := &ReviewListResult{
		Page:    page,
		PerPage: perPage,
	}

	parts := []string{`status IN ('awaiting_human', 'revision_needed')`}
	var args []any
	if st := strings.TrimSpace(filter.Status); st == StatusAwaitingHuman || st == StatusRevisionNeeded {
		parts = append(parts, `status = ?`)
		args = append(args, st)
	}
	if tr := strings.TrimSpace(filter.TrustLevel); tr != "" {
		parts = append(parts, `trust_level = ?`)
		args = append(args, tr)
	}
	if jt := strings.TrimSpace(filter.JobType); jt != "" {
		parts = append(parts, `job_type = ?`)
		args = append(args, jt)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		pat := "%" + sqliteutil.EscapeLike(q) + "%"
		parts = append(parts, `(LOWER(id) LIKE ? ESCAPE '\' OR LOWER(summary) LIKE ? ESCAPE '\' OR LOWER(target_paths) LIKE ? ESCAPE '\' OR LOWER(submitted_by) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat)
	}

	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(page, perPage, res.Total)
	qArgs := append(append([]any(nil), args...), perPage, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+jobSelectCols+`
		FROM jobs`+ws+` ORDER BY created_at ASC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res.Items, err = scanJobRows(rows)
	return res, err
}

// ListConsolidationBatchesPage returns paginated consolidation batches optionally filtered by status.
func (db *DB) ListConsolidationBatchesPage(ctx context.Context, status string, page, perPage int) (*BatchListResult, error) {
	p, pp := normPage(page, perPage)
	res := &BatchListResult{Page: p, PerPage: pp}

	var parts []string
	var args []any
	if st := strings.TrimSpace(status); st != "" && st != "all" {
		parts = append(parts, `status = ?`)
		args = append(args, st)
	}
	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_batches`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(p, pp, res.Total)
	qArgs := append(append([]any(nil), args...), pp, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, base_sha, target_sha, status, advance_cursor, created_at, completed_at
		FROM consolidation_batches`+ws+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		b, err := scanConsolidationBatch(rows)
		if err != nil {
			return nil, err
		}
		res.Items = append(res.Items, *b)
	}
	return res, rows.Err()
}

// ListQuarantinedTargetsPage returns paginated quarantined consolidation targets optionally filtered by substring query.
func (db *DB) ListQuarantinedTargetsPage(ctx context.Context, query string, page, perPage int) (*QuarantineListResult, error) {
	p, pp := normPage(page, perPage)
	res := &QuarantineListResult{Page: p, PerPage: pp}

	parts := []string{`quarantined_at IS NOT NULL AND quarantined_at != ''`}
	var args []any
	if q := strings.ToLower(strings.TrimSpace(query)); q != "" {
		pat := "%" + sqliteutil.EscapeLike(q) + "%"
		parts = append(parts, `(LOWER(target_key) LIKE ? ESCAPE '\' OR LOWER(COALESCE(last_error,'')) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat)
	}
	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_target_failures`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(p, pp, res.Total)
	qArgs := append(append([]any(nil), args...), pp, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT target_key, failure_count, COALESCE(quarantined_at, ''), COALESCE(last_error, ''), updated_at
		FROM consolidation_target_failures`+ws+` ORDER BY updated_at DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ConsolidationTargetFailure
		if err := rows.Scan(&r.TargetKey, &r.FailureCount, &r.QuarantinedAt, &r.LastError, &r.UpdatedAt); err != nil {
			return nil, err
		}
		res.Items = append(res.Items, r)
	}
	return res, rows.Err()
}

// ListPATsPage returns paginated PAT metadata filtered by status ("active" default | "revoked" | "all"), trust_level, and query.
func (db *DB) ListPATsPage(ctx context.Context, filter PATListFilter) (*PATListResult, error) {
	p, pp := normPage(filter.Page, filter.PerPage)
	res := &PATListResult{Page: p, PerPage: pp}

	var parts []string
	var args []any
	switch strings.ToLower(strings.TrimSpace(filter.Status)) {
	case "", "active":
		parts = append(parts, `(revoked_at IS NULL OR revoked_at = '')`)
	case "revoked":
		parts = append(parts, `(revoked_at IS NOT NULL AND revoked_at != '')`)
	case "all":
	}
	if tr := strings.TrimSpace(filter.TrustLevel); tr != "" {
		parts = append(parts, `trust_level = ?`)
		args = append(args, tr)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		pat := "%" + sqliteutil.EscapeLike(q) + "%"
		parts = append(parts, `(LOWER(label) LIKE ? ESCAPE '\' OR LOWER(token_prefix) LIKE ? ESCAPE '\' OR LOWER(scopes_json) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM pat_tokens`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(p, pp, res.Total)
	qArgs := append(append([]any(nil), args...), pp, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, label, token_prefix, scopes_json, trust_level, created_at, expires_at, last_used_at, revoked_at
		FROM pat_tokens`+ws+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			r                                PATRecord
			scopesJSON                       string
			expiresAt, lastUsedAt, revokedAt sql.NullString
		)
		if err := rows.Scan(&r.ID, &r.Label, &r.TokenPrefix, &scopesJSON, &r.TrustLevel, &r.CreatedAt, &expiresAt, &lastUsedAt, &revokedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesJSON), &r.Scopes)
		r.ExpiresAt = expiresAt.String
		r.LastUsedAt = lastUsedAt.String
		r.RevokedAt = revokedAt.String
		res.Items = append(res.Items, r)
	}
	return res, rows.Err()
}

// ListOAuthClientsPage returns paginated OAuth 2.1 client records filtered by status ("active" default | "revoked" | "all"), trust_level, kind, and query.
func (db *DB) ListOAuthClientsPage(ctx context.Context, filter OAuthClientListFilter) (*OAuthClientListResult, error) {
	p, pp := normPage(filter.Page, filter.PerPage)
	res := &OAuthClientListResult{Page: p, PerPage: pp}

	var parts []string
	var args []any
	switch strings.ToLower(strings.TrimSpace(filter.Status)) {
	case "", "active":
		parts = append(parts, `(revoked_at IS NULL OR revoked_at = '')`)
	case "revoked":
		parts = append(parts, `(revoked_at IS NOT NULL AND revoked_at != '')`)
	case "all":
	}
	if tr := strings.TrimSpace(filter.TrustLevel); tr != "" {
		parts = append(parts, `trust_level = ?`)
		args = append(args, tr)
	}
	if k := strings.TrimSpace(filter.Kind); k != "" {
		parts = append(parts, `client_kind = ?`)
		args = append(args, k)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		pat := "%" + sqliteutil.EscapeLike(q) + "%"
		parts = append(parts, `(LOWER(client_id) LIKE ? ESCAPE '\' OR LOWER(client_name) LIKE ? ESCAPE '\' OR LOWER(redirect_uris) LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	ws := whereClause(parts)
	if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients`+ws, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	var offset int
	res.Page, res.TotalPages, offset = sqliteutil.ClampPageOffset(p, pp, res.Total)
	qArgs := append(append([]any(nil), args...), pp, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT client_id, client_name, client_kind, secret_hash, redirect_uris, allowed_scopes,
		       trust_level, metadata_json, fetched_at, created_at, revoked_at
		FROM oauth_clients`+ws+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                                OAuthClient
			secretHash, fetchedAt, revokedAt sql.NullString
			redirectsJSON, scopesJSON        string
		)
		if err := rows.Scan(&c.ClientID, &c.ClientName, &c.ClientKind, &secretHash, &redirectsJSON, &scopesJSON,
			&c.TrustLevel, &c.MetadataJSON, &fetchedAt, &c.CreatedAt, &revokedAt); err != nil {
			return nil, err
		}
		c.HasSecret = secretHash.Valid && secretHash.String != ""
		_ = json.Unmarshal([]byte(redirectsJSON), &c.RedirectURIs)
		_ = json.Unmarshal([]byte(scopesJSON), &c.AllowedScopes)
		c.FetchedAt = fetchedAt.String
		c.RevokedAt = revokedAt.String
		res.Items = append(res.Items, c)
	}
	return res, rows.Err()
}
