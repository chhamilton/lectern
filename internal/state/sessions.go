package state

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
)

// SessionPrefix identifies raw browser session cookie tokens before SHA-256 hashing.
const SessionPrefix = "lectern_sess_"

// DefaultSessionTTL is the lifetime of an authenticated owner Web UI session.
const DefaultSessionTTL = 12 * time.Hour

// DefaultOIDCTransactionTTL is the maximum lifetime of an in-flight OIDC login/bridge transaction.
const DefaultOIDCTransactionTTL = 10 * time.Minute

// SessionRecord represents an authenticated owner browser session in state.db.
type SessionRecord struct {
	IDHash    string `json:"id_hash"`
	Subject   string `json:"subject"`
	Email     string `json:"email"`
	CSRFToken string `json:"csrf_token"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// OIDCTransaction stores server-side state, nonce, PKCE verifier, original /oauth/authorize query,
// and AEAD cookie binding hash across an upstream OIDC redirect.
type OIDCTransaction struct {
	StateHash      string `json:"state_hash"`
	Nonce          string `json:"nonce"`
	CodeVerifier   string `json:"code_verifier"`
	AuthReqJSON    string `json:"auth_req_json"`
	CookieBindHash string `json:"cookie_bind_hash"`
	CreatedAt      string `json:"created_at"`
	ExpiresAt      string `json:"expires_at"`
}

func randomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// CreateSession mints a 256-bit random browser session token and CSRF token in state.db.
func (db *DB) CreateSession(ctx context.Context, subject, email string, ttl time.Duration) (string, *SessionRecord, error) {
	sub := strings.TrimSpace(subject)
	if sub == "" {
		return "", nil, errors.New("session subject is required")
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	secret, err := randomBase64URL(32)
	if err != nil {
		return "", nil, fmt.Errorf("generate session token: %w", err)
	}
	csrf, err := randomBase64URL(32)
	if err != nil {
		return "", nil, fmt.Errorf("generate csrf token: %w", err)
	}
	rawToken := SessionPrefix + secret
	idHash := markdown.SHA256Hex([]byte(rawToken))

	now := db.nowUTC()
	createdAt := FormatTimestamp(now)
	expiresAt := FormatTimestamp(now.Add(ttl))

	_, err = db.Writer.ExecContext(ctx, `
		INSERT INTO sessions (id_hash, subject, email, csrf_token, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, idHash, sub, strings.TrimSpace(email), csrf, createdAt, expiresAt)
	if err != nil {
		return "", nil, fmt.Errorf("insert session: %w", err)
	}
	return rawToken, &SessionRecord{
		IDHash:    idHash,
		Subject:   sub,
		Email:     strings.TrimSpace(email),
		CSRFToken: csrf,
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
	}, nil
}

// VerifySession validates a raw __Host-lectern_session cookie value against state.db.
func (db *DB) VerifySession(ctx context.Context, rawToken string) (*SessionRecord, error) {
	if !strings.HasPrefix(rawToken, SessionPrefix) {
		return nil, auth.ErrUnauthorized
	}
	idHash := markdown.SHA256Hex([]byte(rawToken))

	var rec SessionRecord
	err := db.Reader.QueryRowContext(ctx, `
		SELECT id_hash, subject, email, csrf_token, created_at, expires_at
		FROM sessions WHERE id_hash = ?
	`, idHash).Scan(&rec.IDHash, &rec.Subject, &rec.Email, &rec.CSRFToken, &rec.CreatedAt, &rec.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	exp, perr := parseTimestamp(rec.ExpiresAt)
	if perr != nil || !db.nowUTC().Before(exp) {
		return nil, auth.ErrUnauthorized
	}
	return &rec, nil
}

// DeleteSession deletes an active session by its raw cookie token.
func (db *DB) DeleteSession(ctx context.Context, rawToken string) error {
	if !strings.HasPrefix(rawToken, SessionPrefix) {
		return nil
	}
	idHash := markdown.SHA256Hex([]byte(rawToken))
	_, err := db.Writer.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// CreateOIDCTransaction persists an in-flight OIDC login/bridge transaction bound to rawState and rawCookieBindToken.
func (db *DB) CreateOIDCTransaction(ctx context.Context, rawState, nonce, codeVerifier, authReqJSON, rawCookieBindToken string, ttl time.Duration) error {
	if strings.TrimSpace(rawState) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(codeVerifier) == "" || strings.TrimSpace(rawCookieBindToken) == "" {
		return errors.New("oidc transaction requires non-empty state, nonce, code_verifier, and cookie_bind_token")
	}
	if ttl <= 0 {
		ttl = DefaultOIDCTransactionTTL
	}
	stateHash := markdown.SHA256Hex([]byte(rawState))
	bindHash := markdown.SHA256Hex([]byte(rawCookieBindToken))
	now := db.nowUTC()
	createdAt := FormatTimestamp(now)
	expiresAt := FormatTimestamp(now.Add(ttl))

	_, err := db.Writer.ExecContext(ctx, `
		INSERT INTO oidc_transactions (state_hash, nonce, code_verifier, auth_req_json, cookie_bind_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, stateHash, nonce, codeVerifier, authReqJSON, bindHash, createdAt, expiresAt)
	return err
}

// ConsumeOIDCTransaction verifies cookie binding and expiry before atomically deleting the single-use OIDC transaction.
// Checking cookie_bind_hash prior to DELETE prevents an unauthenticated caller without the AEAD cookie from burning a pending login.
func (db *DB) ConsumeOIDCTransaction(ctx context.Context, rawState, rawCookieBindToken string) (*OIDCTransaction, error) {
	if strings.TrimSpace(rawState) == "" || strings.TrimSpace(rawCookieBindToken) == "" {
		return nil, auth.ErrUnauthorized
	}
	stateHash := markdown.SHA256Hex([]byte(rawState))
	wantBindHash := markdown.SHA256Hex([]byte(rawCookieBindToken))

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var rec OIDCTransaction
	err = tx.QueryRowContext(ctx, `
		SELECT state_hash, nonce, code_verifier, auth_req_json, cookie_bind_hash, created_at, expires_at
		FROM oidc_transactions WHERE state_hash = ?
	`, stateHash).Scan(&rec.StateHash, &rec.Nonce, &rec.CodeVerifier, &rec.AuthReqJSON, &rec.CookieBindHash, &rec.CreatedAt, &rec.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(rec.CookieBindHash), []byte(wantBindHash)) != 1 {
		return nil, auth.ErrUnauthorized
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM oidc_transactions WHERE state_hash = ?`, stateHash)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, auth.ErrUnauthorized
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	exp, perr := parseTimestamp(rec.ExpiresAt)
	if perr != nil || !db.nowUTC().Before(exp) {
		return nil, auth.ErrUnauthorized
	}
	return &rec, nil
}
