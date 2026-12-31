package state

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
)

// OAuth 2.1 token prefixes and client kinds.
const (
	RefreshTokenPrefix = "lectern_rt_"
	AuthCodePrefix     = "lectern_ac_"

	ClientKindStatic = "static"
	ClientKindCIMD   = "cimd"
	ClientKindDCR    = "dcr"

	ScopeOfflineAccess = "offline_access"

	oauthRevocationSeqMetaKey  = "oauth_revocation_seq"
	rotatedRefreshRetainWindow = 7 * 24 * time.Hour
	revokedRefreshRetainWindow = 20 * time.Minute
)

// OAuth 2.1 validation sentinels returned without consuming tokens.
var (
	ErrInvalidScope  = errors.New("invalid_scope")
	ErrInvalidTarget = errors.New("invalid_target")
)

// AllowedOAuthScopes lists scopes permitted on OAuth 2.1 clients (wiki:admin is strictly prohibited).
var AllowedOAuthScopes = []string{
	auth.ScopeRead,
	auth.ScopePropose,
	auth.ScopeIngest,
	ScopeOfflineAccess,
}

// OAuthClient represents a row in state.db's oauth_clients table.
type OAuthClient struct {
	ClientID      string   `json:"client_id"`
	ClientName    string   `json:"client_name"`
	ClientKind    string   `json:"client_kind"` // "static" | "cimd" | "dcr"
	HasSecret     bool     `json:"has_secret"`
	secretHash    string   // never serialized
	RedirectURIs  []string `json:"redirect_uris"`
	AllowedScopes []string `json:"allowed_scopes"`
	TrustLevel    string   `json:"trust_level"`
	MetadataJSON  string   `json:"metadata_json,omitempty"`
	FetchedAt     string   `json:"fetched_at,omitempty"`
	CreatedAt     string   `json:"created_at"`
	RevokedAt     string   `json:"revoked_at,omitempty"`
}

// UpsertOAuthClientOpts configures creation or refresh of an OAuth 2.1 client.
type UpsertOAuthClientOpts struct {
	ClientID       string
	ClientName     string
	ClientKind     string
	RawSecret      string // optional; stored SHA-256 hashed when non-empty
	GenerateSecret bool   // mints a random 32-byte base64url client secret
	RedirectURIs   []string
	AllowedScopes  []string
	TrustLevel     string
	MetadataJSON   string
	FetchedAt      time.Time
}

// OAuthAuthCode represents a single-use authorization code row in oauth_auth_codes.
type OAuthAuthCode struct {
	CodeHash      string
	ClientID      string
	RedirectURI   string
	Resource      string
	Scopes        []string
	CodeChallenge string
	Subject       string
	ExpiresAt     string
	ConsumedAt    string
}

// OAuthRefreshToken represents a hashed rotating refresh token row in oauth_refresh_tokens.
type OAuthRefreshToken struct {
	TokenHash  string
	FamilyID   string
	ClientID   string
	Resource   string
	Scopes     []string
	Subject    string
	CreatedAt  string
	ExpiresAt  string
	RevokedAt  string
	ReplacedBy string
}

// ValidateOAuthRedirectURI enforces OAuth 2.1 redirect URI rules:
// exact absolute URI, no fragment, no wildcard, and strictly https:// (or RFC 8252 loopback http://).
func ValidateOAuthRedirectURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return errors.New("redirect_uri must not be empty or contain surrounding whitespace")
	}
	if strings.Contains(trimmed, "*") {
		return errors.New("redirect_uri must not contain wildcards")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("invalid absolute redirect_uri %q", raw)
	}
	if u.Fragment != "" {
		return errors.New("redirect_uri must not contain a URL fragment")
	}
	if u.User != nil {
		return errors.New("redirect_uri must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return nil
		}
	}
	return fmt.Errorf("redirect_uri %q must use https (or loopback http)", raw)
}

// NormalizeOAuthScopes validates and deduplicates OAuth 2.1 scopes, rejecting wiki:admin or unknown scopes.
func NormalizeOAuthScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, ScopeOfflineAccess}, nil
	}
	seen := make(map[string]struct{}, len(scopes))
	var out []string
	for _, raw := range scopes {
		for _, tok := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
			if tok == "" {
				continue
			}
			if !slices.Contains(AllowedOAuthScopes, tok) {
				return nil, fmt.Errorf("disallowed or unknown OAuth scope %q", tok)
			}
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid OAuth scope is required")
	}
	slices.Sort(out)
	return out, nil
}

// VerifySecret checks rawSecret in constant time against the client's stored secret hash.
func (c *OAuthClient) VerifySecret(rawSecret string) bool {
	if c == nil || !c.HasSecret || c.secretHash == "" {
		return false
	}
	gotHash := markdown.SHA256Hex([]byte(rawSecret))
	return subtle.ConstantTimeCompare([]byte(c.secretHash), []byte(gotHash)) == 1
}

// UpsertOAuthClient creates or updates an OAuth 2.1 client in state.db.
// If GenerateSecret is true, the newly generated plaintext secret is returned as generatedSecret.
func (db *DB) UpsertOAuthClient(ctx context.Context, opts UpsertOAuthClientOpts) (client *OAuthClient, generatedSecret string, err error) {
	id := strings.TrimSpace(opts.ClientID)
	if id == "" {
		return nil, "", errors.New("client_id is required")
	}
	kind := strings.TrimSpace(opts.ClientKind)
	if kind != ClientKindStatic && kind != ClientKindCIMD && kind != ClientKindDCR {
		return nil, "", fmt.Errorf("invalid client_kind %q", opts.ClientKind)
	}
	name := strings.TrimSpace(opts.ClientName)
	if name == "" {
		name = id
	}
	trust := strings.TrimSpace(opts.TrustLevel)
	if trust == "" {
		trust = auth.TrustExternalUntrusted
	}
	if !auth.IsValidTrustLevel(trust) {
		return nil, "", fmt.Errorf("invalid trust_level %q", opts.TrustLevel)
	}
	if kind != ClientKindStatic && trust != auth.TrustExternalUntrusted {
		// CIMD and DCR clients always start as external_untrusted unless explicitly elevated afterward.
		trust = auth.TrustExternalUntrusted
	}
	if len(opts.RedirectURIs) == 0 {
		return nil, "", errors.New("at least one redirect_uri is required")
	}
	cleanURIs := make([]string, 0, len(opts.RedirectURIs))
	seenURI := make(map[string]struct{}, len(opts.RedirectURIs))
	for _, u := range opts.RedirectURIs {
		if err := ValidateOAuthRedirectURI(u); err != nil {
			return nil, "", err
		}
		if _, dup := seenURI[u]; !dup {
			seenURI[u] = struct{}{}
			cleanURIs = append(cleanURIs, u)
		}
	}
	cleanScopes, err := NormalizeOAuthScopes(opts.AllowedScopes)
	if err != nil {
		return nil, "", err
	}

	rawSecret := opts.RawSecret
	if opts.GenerateSecret && rawSecret == "" {
		sec, serr := randomBase64URL(32)
		if serr != nil {
			return nil, "", serr
		}
		rawSecret = "lectern_cs_" + sec
		generatedSecret = rawSecret
	}
	var secretHashNull sql.NullString
	if rawSecret != "" {
		if kind == ClientKindCIMD {
			return nil, "", errors.New("CIMD clients cannot register a shared client_secret")
		}
		secretHashNull = sql.NullString{String: markdown.SHA256Hex([]byte(rawSecret)), Valid: true}
	}

	urisJSON, _ := json.Marshal(cleanURIs)
	scopesJSON, _ := json.Marshal(cleanScopes)
	metaJSON := strings.TrimSpace(opts.MetadataJSON)
	if metaJSON == "" || !json.Valid([]byte(metaJSON)) {
		metaJSON = "{}"
	}

	now := db.nowUTC()
	createdAt := FormatTimestamp(now)
	var fetchedNull sql.NullString
	if !opts.FetchedAt.IsZero() {
		fetchedNull = sql.NullString{String: FormatTimestamp(opts.FetchedAt), Valid: true}
	}

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()

	// Preserve existing trust_level and revoked_at when refreshing CIMD metadata,
	// while clearing revoked_at when an owner explicitly re-registers a static client!
	_, err = tx.ExecContext(ctx, `
		INSERT INTO oauth_clients (
			client_id, client_name, client_kind, secret_hash, redirect_uris,
			allowed_scopes, trust_level, metadata_json, fetched_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_id) DO UPDATE SET
			client_name    = excluded.client_name,
			client_kind    = CASE WHEN excluded.client_kind = 'static' THEN 'static' ELSE oauth_clients.client_kind END,
			secret_hash    = CASE WHEN excluded.client_kind = 'cimd' THEN NULL ELSE COALESCE(excluded.secret_hash, oauth_clients.secret_hash) END,
			redirect_uris  = excluded.redirect_uris,
			allowed_scopes = excluded.allowed_scopes,
			trust_level    = CASE WHEN excluded.client_kind = 'cimd' THEN oauth_clients.trust_level ELSE excluded.trust_level END,
			metadata_json  = excluded.metadata_json,
			fetched_at     = COALESCE(excluded.fetched_at, oauth_clients.fetched_at),
			revoked_at     = CASE WHEN excluded.client_kind = 'static' THEN NULL ELSE oauth_clients.revoked_at END
	`, id, name, kind, secretHashNull, string(urisJSON), string(scopesJSON), trust, metaJSON, fetchedNull, createdAt)
	if err != nil {
		return nil, "", fmt.Errorf("upsert oauth client %q: %w", id, err)
	}
	if kind == ClientKindStatic {
		if err := bumpOAuthRevocationSeqTx(ctx, tx); err != nil {
			return nil, "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	got, err := db.GetOAuthClient(ctx, id)
	return got, generatedSecret, err
}

// UpdateOAuthClientTrust updates the actor trust_level of an existing OAuth client.
func (db *DB) UpdateOAuthClientTrust(ctx context.Context, clientID, trustLevel string) error {
	trust := strings.TrimSpace(trustLevel)
	if trust != auth.TrustExternalUntrusted && trust != auth.TrustOwnerTrusted {
		return fmt.Errorf("invalid oauth client trust_level %q", trustLevel)
	}
	res, err := db.Writer.ExecContext(ctx, `
		UPDATE oauth_clients SET trust_level = ? WHERE client_id = ?
	`, trust, strings.TrimSpace(clientID))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func bumpOAuthRevocationSeqTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO meta (key, value) VALUES (?, '1')
		ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(meta.value AS INTEGER) + 1 AS TEXT)
	`, oauthRevocationSeqMetaKey)
	return err
}

// GetOAuthRevocationSeq returns the monotonic OAuth revocation sequence counter stored in meta.
func (db *DB) GetOAuthRevocationSeq(ctx context.Context) (int64, error) {
	var raw string
	err := db.Reader.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, oauthRevocationSeqMetaKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
}

func scanOAuthClientRow(s rowScanner) (*OAuthClient, error) {
	var (
		c                            OAuthClient
		secretHash, fetched, revoked sql.NullString
		urisJSON, scopesJSON         string
	)
	err := s.Scan(
		&c.ClientID, &c.ClientName, &c.ClientKind, &secretHash,
		&urisJSON, &scopesJSON, &c.TrustLevel, &c.MetadataJSON,
		&fetched, &c.CreatedAt, &revoked,
	)
	if err != nil {
		return nil, err
	}
	c.HasSecret = secretHash.Valid && secretHash.String != ""
	c.secretHash = secretHash.String
	c.FetchedAt = fetched.String
	c.RevokedAt = revoked.String
	_ = json.Unmarshal([]byte(urisJSON), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(scopesJSON), &c.AllowedScopes)
	return &c, nil
}

// GetOAuthClient fetches a client by exact client_id.
func (db *DB) GetOAuthClient(ctx context.Context, clientID string) (*OAuthClient, error) {
	c, err := scanOAuthClientRow(db.Reader.QueryRowContext(ctx, `
		SELECT client_id, client_name, client_kind, secret_hash, redirect_uris,
		       allowed_scopes, trust_level, metadata_json, fetched_at, created_at, revoked_at
		FROM oauth_clients WHERE client_id = ?
	`, clientID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

// ListOAuthClients returns all registered OAuth clients ordered by creation timestamp.
func (db *DB) ListOAuthClients(ctx context.Context) ([]OAuthClient, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT client_id, client_name, client_kind, secret_hash, redirect_uris,
		       allowed_scopes, trust_level, metadata_json, fetched_at, created_at, revoked_at
		FROM oauth_clients ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OAuthClient
	for rows.Next() {
		c, err := scanOAuthClientRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// RevokeOAuthClient marks clientID revoked and revokes all refresh token families belonging to it.
func (db *DB) RevokeOAuthClient(ctx context.Context, clientID string) ([]string, error) {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := FormatTimestamp(db.nowUTC())
	res, err := tx.ExecContext(ctx, `
		UPDATE oauth_clients SET revoked_at = COALESCE(revoked_at, ?)
		WHERE client_id = ?
	`, now, clientID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}

	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT family_id FROM oauth_refresh_tokens WHERE client_id = ?`, clientID)
	if err != nil {
		return nil, err
	}
	var families []string
	for rows.Next() {
		var fid string
		if err := rows.Scan(&fid); err != nil {
			_ = rows.Close()
			return nil, err
		}
		families = append(families, fid)
	}
	_ = rows.Close()

	if _, err := tx.ExecContext(ctx, `
		UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
		WHERE client_id = ?
	`, now, clientID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_auth_codes WHERE client_id = ?`, clientID); err != nil {
		return nil, err
	}
	if err := bumpOAuthRevocationSeqTx(ctx, tx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return families, nil
}

// CreateOAuthAuthCode mints a single-use S256 PKCE authorization code in state.db.
func (db *DB) CreateOAuthAuthCode(ctx context.Context, clientID, redirectURI, resource string, scopes []string, codeChallenge, subject string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	secret, err := randomBase64URL(32)
	if err != nil {
		return "", err
	}
	rawCode := AuthCodePrefix + secret
	codeHash := markdown.SHA256Hex([]byte(rawCode))
	scopesJSON, _ := json.Marshal(scopes)
	expiresAt := FormatTimestamp(db.nowUTC().Add(ttl))

	_, err = db.Writer.ExecContext(ctx, `
		INSERT INTO oauth_auth_codes (code_hash, client_id, redirect_uri, resource, scopes_json, code_challenge, subject, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, codeHash, clientID, redirectURI, resource, string(scopesJSON), codeChallenge, subject, expiresAt)
	if err != nil {
		return "", err
	}
	return rawCode, nil
}

// ConsumeOAuthAuthCode atomically marks an authorization code consumed and returns it.
// If the code was already consumed, replayed=true is returned so the caller can reject replay attempts.
func (db *DB) ConsumeOAuthAuthCode(ctx context.Context, rawCode string) (*OAuthAuthCode, bool, error) {
	if !strings.HasPrefix(rawCode, AuthCodePrefix) {
		return nil, false, ErrNotFound
	}
	codeHash := markdown.SHA256Hex([]byte(rawCode))

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		rec        OAuthAuthCode
		scopesJSON string
		consumed   sql.NullString
	)
	err = tx.QueryRowContext(ctx, `
		SELECT code_hash, client_id, redirect_uri, resource, scopes_json, code_challenge, subject, expires_at, consumed_at
		FROM oauth_auth_codes WHERE code_hash = ?
	`, codeHash).Scan(&rec.CodeHash, &rec.ClientID, &rec.RedirectURI, &rec.Resource, &scopesJSON, &rec.CodeChallenge, &rec.Subject, &rec.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	_ = json.Unmarshal([]byte(scopesJSON), &rec.Scopes)
	rec.ConsumedAt = consumed.String
	if consumed.Valid && consumed.String != "" {
		return &rec, true, nil
	}

	now := db.nowUTC()
	nowStr := FormatTimestamp(now)
	res, err := tx.ExecContext(ctx, `
		UPDATE oauth_auth_codes SET consumed_at = ?
		WHERE code_hash = ? AND consumed_at IS NULL
	`, nowStr, codeHash)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return &rec, true, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}

	exp, perr := parseTimestamp(rec.ExpiresAt)
	if perr != nil || !now.Before(exp) {
		return nil, false, auth.ErrUnauthorized
	}
	return &rec, false, nil
}

// CreateOAuthRefreshToken inserts a new hashed refresh token belonging to familyID.
func (db *DB) CreateOAuthRefreshToken(ctx context.Context, familyID, clientID, resource string, scopes []string, subject string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	if strings.TrimSpace(familyID) == "" {
		familyID = NewUUIDv7()
	}
	secret, err := randomBase64URL(32)
	if err != nil {
		return "", err
	}
	rawToken := RefreshTokenPrefix + secret
	tokenHash := markdown.SHA256Hex([]byte(rawToken))
	scopesJSON, _ := json.Marshal(scopes)
	now := db.nowUTC()

	_, err = db.Writer.ExecContext(ctx, `
		INSERT INTO oauth_refresh_tokens (
			token_hash, family_id, client_id, resource, scopes_json, subject, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, tokenHash, familyID, clientID, resource, string(scopesJSON), subject, FormatTimestamp(now), FormatTimestamp(now.Add(ttl)))
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

// RotateOAuthRefreshToken atomically validates requestedScopes (and optional checkFn) BEFORE rotating
// rawOldToken into a fresh refresh token in the same family, so invalid_scope / invalid_target errors
// roll back without burning rawOldToken. If rawOldToken was already rotated (`replaced_by IS NOT NULL`)
// or revoked, it durably revokes the entire refresh family in state.db BEFORE returning familyRevoked=true.
func (db *DB) RotateOAuthRefreshToken(
	ctx context.Context,
	rawOldToken, expectedClientID string,
	requestedScopes []string,
	ttl time.Duration,
	checkFn ...func(*OAuthRefreshToken) error,
) (newRawToken string, record *OAuthRefreshToken, familyRevoked bool, err error) {
	if !strings.HasPrefix(rawOldToken, RefreshTokenPrefix) {
		return "", nil, false, ErrNotFound
	}
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	oldHash := markdown.SHA256Hex([]byte(rawOldToken))

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		rec               OAuthRefreshToken
		scopesJSON        string
		revoked, replaced sql.NullString
	)
	err = tx.QueryRowContext(ctx, `
		SELECT token_hash, family_id, client_id, resource, scopes_json, subject, created_at, expires_at, revoked_at, replaced_by
		FROM oauth_refresh_tokens WHERE token_hash = ?
	`, oldHash).Scan(&rec.TokenHash, &rec.FamilyID, &rec.ClientID, &rec.Resource, &scopesJSON, &rec.Subject, &rec.CreatedAt, &rec.ExpiresAt, &revoked, &replaced)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, ErrNotFound
	}
	if err != nil {
		return "", nil, false, err
	}
	_ = json.Unmarshal([]byte(scopesJSON), &rec.Scopes)
	rec.RevokedAt = revoked.String
	rec.ReplacedBy = replaced.String

	if rec.ClientID != expectedClientID {
		return "", nil, false, auth.ErrUnauthorized
	}

	now := db.nowUTC()
	nowStr := FormatTimestamp(now)

	// Replay or already-revoked token -> durably revoke the entire family and COMMIT!
	if (replaced.Valid && replaced.String != "") || (revoked.Valid && revoked.String != "") {
		_, _ = tx.ExecContext(ctx, `
			UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
			WHERE family_id = ?
		`, nowStr, rec.FamilyID)
		_ = bumpOAuthRevocationSeqTx(ctx, tx)
		_ = tx.Commit()
		return "", &rec, true, auth.ErrUnauthorized
	}

	exp, perr := parseTimestamp(rec.ExpiresAt)
	if perr != nil || !now.Before(exp) {
		return "", &rec, false, auth.ErrUnauthorized
	}

	// Validate optional scope narrowing and resource checks BEFORE mutating replaced_by!
	activeScopes := rec.Scopes
	if len(requestedScopes) > 0 {
		normReq, nerr := NormalizeOAuthScopes(requestedScopes)
		if nerr != nil {
			return "", &rec, false, ErrInvalidScope
		}
		for _, sc := range normReq {
			if !slices.Contains(rec.Scopes, sc) {
				return "", &rec, false, ErrInvalidScope
			}
		}
		activeScopes = normReq
	}
	for _, fn := range checkFn {
		if fn != nil {
			if cerr := fn(&rec); cerr != nil {
				return "", &rec, false, cerr
			}
		}
	}

	secret, serr := randomBase64URL(32)
	if serr != nil {
		return "", nil, false, serr
	}
	newRawToken = RefreshTokenPrefix + secret
	newHash := markdown.SHA256Hex([]byte(newRawToken))

	// Keep the grant's full authorized scopes on the rotated refresh token while returning
	// activeScopes for the newly minted access token; extend the rotated ancestor's retention
	// window by at least rotatedRefreshRetainWindow (7d) so post-GC replays always revoke the family!
	grantScopesJSON, _ := json.Marshal(rec.Scopes)
	newExpStr := FormatTimestamp(now.Add(ttl))
	ancestorRetainExp := exp
	if minRetain := now.Add(rotatedRefreshRetainWindow); minRetain.After(ancestorRetainExp) {
		ancestorRetainExp = minRetain
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE oauth_refresh_tokens SET replaced_by = ?, expires_at = ?
		WHERE token_hash = ? AND replaced_by IS NULL AND revoked_at IS NULL
	`, newHash, FormatTimestamp(ancestorRetainExp), oldHash)
	if err != nil {
		return "", nil, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		_, _ = tx.ExecContext(ctx, `
			UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
			WHERE family_id = ?
		`, nowStr, rec.FamilyID)
		_ = bumpOAuthRevocationSeqTx(ctx, tx)
		_ = tx.Commit()
		return "", &rec, true, auth.ErrUnauthorized
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO oauth_refresh_tokens (
			token_hash, family_id, client_id, resource, scopes_json, subject, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, newHash, rec.FamilyID, rec.ClientID, rec.Resource, string(grantScopesJSON), rec.Subject, nowStr, newExpStr)
	if err != nil {
		return "", nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, false, err
	}
	rec.Scopes = activeScopes
	return newRawToken, &rec, false, nil
}

// RevokeRefreshFamily revokes all refresh tokens sharing familyID.
func (db *DB) RevokeRefreshFamily(ctx context.Context, familyID string) error {
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := FormatTimestamp(db.nowUTC())
	if _, err := tx.ExecContext(ctx, `
		UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
		WHERE family_id = ?
	`, now, familyID); err != nil {
		return err
	}
	if err := bumpOAuthRevocationSeqTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeJTI records an explicitly revoked access token JTI until expiresAt.
func (db *DB) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	if strings.TrimSpace(jti) == "" {
		return nil
	}
	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oauth_revoked_jti (jti, expires_at) VALUES (?, ?)
		ON CONFLICT(jti) DO UPDATE SET expires_at = excluded.expires_at
	`, jti, FormatTimestamp(expiresAt)); err != nil {
		return err
	}
	if err := bumpOAuthRevocationSeqTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RevocationSnapshot captures durable revocation state loaded to hydrate or synchronize in-memory JWT revocation checks.
type RevocationSnapshot struct {
	Seq             int64
	RevokedClients  []string
	RevokedFamilies []string
	RevokedJTIs     map[string]time.Time
}

// LoadRevocationSnapshot queries the current revocation sequence, revoked clients, revoked refresh families, and unexpired revoked JTIs.
func (db *DB) LoadRevocationSnapshot(ctx context.Context) (*RevocationSnapshot, error) {
	seq, err := db.GetOAuthRevocationSeq(ctx)
	if err != nil {
		return nil, err
	}
	snap := &RevocationSnapshot{
		Seq:         seq,
		RevokedJTIs: make(map[string]time.Time),
	}
	nowStr := FormatTimestamp(db.nowUTC())

	cRows, err := db.Reader.QueryContext(ctx, `SELECT client_id FROM oauth_clients WHERE revoked_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var cid string
		if err := cRows.Scan(&cid); err == nil {
			snap.RevokedClients = append(snap.RevokedClients, cid)
		}
	}
	_ = cRows.Close()

	fRows, err := db.Reader.QueryContext(ctx, `SELECT DISTINCT family_id FROM oauth_refresh_tokens WHERE revoked_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for fRows.Next() {
		var fid string
		if err := fRows.Scan(&fid); err == nil {
			snap.RevokedFamilies = append(snap.RevokedFamilies, fid)
		}
	}
	_ = fRows.Close()

	jRows, err := db.Reader.QueryContext(ctx, `SELECT jti, expires_at FROM oauth_revoked_jti WHERE expires_at > ?`, nowStr)
	if err != nil {
		return nil, err
	}
	for jRows.Next() {
		var jti, expStr string
		if err := jRows.Scan(&jti, &expStr); err == nil {
			if exp, perr := parseTimestamp(expStr); perr == nil {
				snap.RevokedJTIs[jti] = exp
			}
		}
	}
	_ = jRows.Close()
	return snap, nil
}

// PurgeExpiredAuthState executes the hourly state.db TTL garbage-collection sweep across sessions,
// oidc_transactions, oauth_auth_codes, oauth_revoked_jti, oauth_refresh_tokens (preserving revoked
// families for >=20m across JWT lifetimes), unconsented >1h DCR clients, and unconsented >24h CIMD clients.
func (db *DB) PurgeExpiredAuthState(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = db.nowUTC()
	} else {
		now = now.UTC()
	}
	nowStr := FormatTimestamp(now)
	consumedCutoff := FormatTimestamp(now.Add(-5 * time.Minute))
	revokedCutoff := FormatTimestamp(now.Add(-revokedRefreshRetainWindow))
	dcrCutoff := FormatTimestamp(now.Add(-1 * time.Hour))
	cimdCutoff := FormatTimestamp(now.Add(-24 * time.Hour))

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var total int64
	execCount := func(query string, args ...any) error {
		res, e := tx.ExecContext(ctx, query, args...)
		if e != nil {
			return e
		}
		n, _ := res.RowsAffected()
		total += n
		return nil
	}

	if err := execCount(`DELETE FROM sessions WHERE expires_at <= ?`, nowStr); err != nil {
		return 0, err
	}
	if err := execCount(`DELETE FROM oidc_transactions WHERE expires_at <= ?`, nowStr); err != nil {
		return 0, err
	}
	if err := execCount(`DELETE FROM oauth_auth_codes WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)`, nowStr, consumedCutoff); err != nil {
		return 0, err
	}
	if err := execCount(`DELETE FROM oauth_revoked_jti WHERE expires_at <= ?`, nowStr); err != nil {
		return 0, err
	}
	if err := execCount(`DELETE FROM oauth_refresh_tokens WHERE expires_at <= ? AND (revoked_at IS NULL OR revoked_at <= ?)`, nowStr, revokedCutoff); err != nil {
		return 0, err
	}
	if err := execCount(`
		DELETE FROM oauth_clients
		WHERE client_kind = 'dcr'
		  AND created_at <= ?
		  AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens rt WHERE rt.client_id = oauth_clients.client_id)
		  AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes ac WHERE ac.client_id = oauth_clients.client_id)
	`, dcrCutoff); err != nil {
		return 0, err
	}
	if err := execCount(`
		DELETE FROM oauth_clients
		WHERE client_kind = 'cimd'
		  AND trust_level = 'external_untrusted'
		  AND revoked_at IS NULL
		  AND COALESCE(fetched_at, created_at) <= ?
		  AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens rt WHERE rt.client_id = oauth_clients.client_id)
		  AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes ac WHERE ac.client_id = oauth_clients.client_id)
	`, cimdCutoff); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}
