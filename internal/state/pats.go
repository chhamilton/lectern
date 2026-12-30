package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
)

// PATPrefix identifies Lectern personal access tokens.
const PATPrefix = "lectern_pat_"

// ErrNotFound is returned when a requested PAT or job record does not exist.
var ErrNotFound = errors.New("record not found")

// CreatePATOpts configures PAT generation.
type CreatePATOpts struct {
	Label      string
	Scopes     []string
	TrustLevel string
	TTL        time.Duration // 0 = non-expiring
}

// PATRecord represents stored metadata for a personal access token (never includes raw secret or hash).
type PATRecord struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	TokenPrefix string   `json:"token_prefix"`
	Scopes      []string `json:"scopes"`
	TrustLevel  string   `json:"trust_level"`
	CreatedAt   string   `json:"created_at"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	LastUsedAt  string   `json:"last_used_at,omitempty"`
	RevokedAt   string   `json:"revoked_at,omitempty"`
}

// CreatePAT mints a new lectern_pat_<32-byte-base64url> token and stores its SHA-256 hash in state.db.
func (db *DB) CreatePAT(ctx context.Context, opts CreatePATOpts) (string, *PATRecord, error) {
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		return "", nil, errors.New("PAT label must not be empty")
	}
	if !auth.IsValidTrustLevel(opts.TrustLevel) {
		return "", nil, fmt.Errorf("invalid trust_level %q (want %q or %q)", opts.TrustLevel, auth.TrustOwnerTrusted, auth.TrustExternalUntrusted)
	}
	if len(opts.Scopes) == 0 {
		return "", nil, errors.New("PAT requires at least one scope")
	}
	cleanScopes := make([]string, 0, len(opts.Scopes))
	seen := make(map[string]struct{}, len(opts.Scopes))
	for _, sc := range opts.Scopes {
		s := strings.TrimSpace(sc)
		if s == "" {
			continue
		}
		if !auth.IsValidScope(s) {
			return "", nil, fmt.Errorf("invalid scope %q", s)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			cleanScopes = append(cleanScopes, s)
		}
	}
	if len(cleanScopes) == 0 {
		return "", nil, errors.New("PAT requires at least one valid scope")
	}
	slices.Sort(cleanScopes)
	scopesJSON, err := json.Marshal(cleanScopes)
	if err != nil {
		return "", nil, err
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, fmt.Errorf("generate PAT secret: %w", err)
	}
	rawToken := PATPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	tokenPrefix := rawToken[:20]
	tokenHash := sha256Hex(rawToken)

	now := time.Now().UTC()
	createdAt := now.Format(time.RFC3339Nano)
	var expiresAt sql.NullString
	var expiresOut string
	if opts.TTL > 0 {
		expiresOut = now.Add(opts.TTL).Format(time.RFC3339Nano)
		expiresAt = sql.NullString{String: expiresOut, Valid: true}
	}

	id := NewUUIDv7()
	_, err = db.Writer.ExecContext(ctx, `
		INSERT INTO pat_tokens (id, label, token_prefix, token_hash, scopes_json, trust_level, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, label, tokenPrefix, tokenHash, string(scopesJSON), opts.TrustLevel, createdAt, expiresAt)
	if err != nil {
		return "", nil, fmt.Errorf("insert PAT %q: %w", label, err)
	}

	return rawToken, &PATRecord{
		ID:          id,
		Label:       label,
		TokenPrefix: tokenPrefix,
		Scopes:      cleanScopes,
		TrustLevel:  opts.TrustLevel,
		CreatedAt:   createdAt,
		ExpiresAt:   expiresOut,
	}, nil
}

// VerifyBearer validates a lectern_pat_* token against state.db and implements auth.Verifier.
func (db *DB) VerifyBearer(ctx context.Context, rawToken string) (*auth.Principal, time.Time, error) {
	if !strings.HasPrefix(rawToken, PATPrefix) {
		return nil, time.Time{}, auth.ErrUnauthorized
	}
	tokenHash := sha256Hex(rawToken)

	var (
		id, label, scopesJSON, trustLevel string
		expiresAt, revokedAt              sql.NullString
	)
	err := db.Reader.QueryRowContext(ctx, `
		SELECT id, label, scopes_json, trust_level, expires_at, revoked_at
		FROM pat_tokens WHERE token_hash = ?
	`, tokenHash).Scan(&id, &label, &scopesJSON, &trustLevel, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	if revokedAt.Valid && revokedAt.String != "" {
		return nil, time.Time{}, auth.ErrUnauthorized
	}

	var expTime time.Time
	now := time.Now().UTC()
	if expiresAt.Valid && expiresAt.String != "" {
		parsed, perr := parseTimestamp(expiresAt.String)
		if perr != nil || !now.Before(parsed) {
			return nil, time.Time{}, auth.ErrUnauthorized
		}
		expTime = parsed
	}

	var scopes []string
	if err := json.Unmarshal([]byte(scopesJSON), &scopes); err != nil {
		return nil, time.Time{}, auth.ErrUnauthorized
	}

	// Record last_used_at best-effort on writer pool.
	_, _ = db.Writer.ExecContext(ctx, `UPDATE pat_tokens SET last_used_at = ? WHERE id = ?`, now.Format(time.RFC3339Nano), id)

	return &auth.Principal{
		ActorID:    "pat:" + label,
		Provider:   "pat:" + label,
		AuthMethod: "pat",
		TrustLevel: trustLevel,
		Scopes:     scopes,
		GrantID:    "pat:" + id,
	}, expTime, nil
}

// ListPATs returns all PAT metadata ordered by creation time.
func (db *DB) ListPATs(ctx context.Context) ([]PATRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT id, label, token_prefix, scopes_json, trust_level, created_at, expires_at, last_used_at, revoked_at
		FROM pat_tokens ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PATRecord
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
		out = append(out, r)
	}
	return out, rows.Err()
}

// RevokePAT marks a PAT revoked by ID or label.
func (db *DB) RevokePAT(ctx context.Context, idOrLabel string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := db.Writer.ExecContext(ctx, `
		UPDATE pat_tokens SET revoked_at = COALESCE(revoked_at, ?)
		WHERE id = ? OR label = ?
	`, now, idOrLabel, idOrLabel)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func parseTimestamp(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}
