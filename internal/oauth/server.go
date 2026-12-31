package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/state"
)

// Dynamic Client Registration modes.
const (
	DCRDisabled           = "disabled"
	DCRAllowlistRedirects = "allowlist_redirects"
	DCREnabled            = "enabled"

	defaultCIMDCacheTTL    = 15 * time.Minute
	defaultAuthCodeTTL     = 2 * time.Minute
	defaultConsentTokenTTL = 10 * time.Minute
	defaultRefreshTokenTTL = 30 * 24 * time.Hour
	maxOAuthBodyBytes      = 64 << 10
	consentTokenAAD        = "lectern_oauth_consent_v1"
)

var (
	pkceVerifierRe  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)
)

// SessionAuth abstracts owner browser session authentication and OIDC login-bridge initiation.
type SessionAuth interface {
	AuthenticateRequest(r *http.Request) (*auth.SessionView, *auth.Principal)
	StartLogin(w http.ResponseWriter, r *http.Request, pendingOAuthRawQuery string)
}

// ConsentData holds verified OAuth 2.1 authorization request parameters presented on the consent screen.
type ConsentData struct {
	ClientID      string
	ClientName    string
	ClientKind    string
	ClientDomain  string
	TrustLevel    string
	RedirectURI   string
	Resource      string
	Scopes        []string
	ScopeString   string
	State         string
	CodeChallenge string
	OwnerEmail    string
	CSRFToken     string
	ConsentToken  string
}

type sealedConsentPayload struct {
	Subject       string   `json:"sub"`
	CSRFHash      string   `json:"csrf"`
	ClientID      string   `json:"cid"`
	RedirectURI   string   `json:"redir"`
	Resource      string   `json:"res"`
	Scopes        []string `json:"scopes"`
	State         string   `json:"st"`
	CodeChallenge string   `json:"cc"`
	ExpiresAt     int64    `json:"exp"`
}

// Config configures the embedded single-owner OAuth 2.1 Authorization Server.
type Config struct {
	PublicBaseURL          string
	AllowedOrigins         []string
	SigningKeyPath         string
	Signer                 *Signer          // optional pre-loaded signer
	Sealer                 *auth.AEADSealer // optional AEAD sealer for consent tokens; auto-generated if nil
	StateDB                *state.DB
	SessionAuth            SessionAuth
	CIMDAllowPatterns      []string
	CIMDHTTPClient         *http.Client // optional override for unit tests; defaults to NewSSRFSafeCIMDClient
	CIMDCacheTTL           time.Duration
	DCRMode                string   // "disabled" (default) | "allowlist_redirects" | "enabled"
	DCRAllowRedirectHosts  []string // allowed redirect URI hostnames when DCRMode == "allowlist_redirects"
	AccessTokenTTL         time.Duration
	RefreshTokenTTL        time.Duration
	RevocationSyncInterval time.Duration
	RenderConsent          func(w http.ResponseWriter, r *http.Request, data ConsentData)
	Now                    func() time.Time
}

// Server implements Lectern's embedded single-owner OAuth 2.1 Authorization Server and auth.Verifier.
type Server struct {
	cfg               Config
	issuer            string
	mcpResourceURL    string
	signer            *Signer
	sealer            *auth.AEADSealer
	cimdClient        *http.Client
	Revocations       *RevocationCache
	lastRevocationSeq atomic.Int64
	lastRevSyncNano   atomic.Int64
	revSyncInterval   time.Duration
	nowFn             func() time.Time
}

// NewServer initializes the embedded OAuth 2.1 AS, loading/generating the 0600 signing key
// and hydrating the in-memory JWT revocation cache from state.db.
func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.StateDB == nil {
		return nil, errors.New("oauth server requires StateDB")
	}
	issuer := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if issuer == "" {
		issuer = "http://localhost:8080"
	}
	switch strings.TrimSpace(cfg.DCRMode) {
	case "", DCRDisabled:
		cfg.DCRMode = DCRDisabled
	case DCRAllowlistRedirects, DCREnabled:
	default:
		return nil, fmt.Errorf("invalid OAuth DCR mode %q (expected disabled, allowlist_redirects, or enabled)", cfg.DCRMode)
	}
	if cfg.CIMDCacheTTL <= 0 {
		cfg.CIMDCacheTTL = defaultCIMDCacheTTL
	}
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = DefaultAccessTokenTTL
	}
	if cfg.RefreshTokenTTL <= 0 {
		cfg.RefreshTokenTTL = defaultRefreshTokenTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	signer := cfg.Signer
	if signer == nil {
		var err error
		signer, err = LoadOrGenerateSigner(cfg.SigningKeyPath)
		if err != nil {
			return nil, err
		}
	}

	sealer := cfg.Sealer
	if sealer == nil {
		key, err := auth.LoadOrGenerateCookieKey("")
		if err != nil {
			return nil, err
		}
		sealer, err = auth.NewAEADSealer(key)
		if err != nil {
			return nil, err
		}
	}

	cimdClient := cfg.CIMDHTTPClient
	if cimdClient == nil {
		cimdClient = NewSSRFSafeCIMDClient(5 * time.Second)
	}

	revCache := NewRevocationCache()
	snap, err := cfg.StateDB.LoadRevocationSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("hydrate oauth revocation cache: %w", err)
	}
	revCache.Replace(snap.RevokedClients, snap.RevokedFamilies, snap.RevokedJTIs)

	revSyncInterval := cfg.RevocationSyncInterval
	if revSyncInterval <= 0 {
		revSyncInterval = 1 * time.Second
	}
	srv := &Server{
		cfg:             cfg,
		issuer:          issuer,
		mcpResourceURL:  issuer + "/mcp",
		signer:          signer,
		sealer:          sealer,
		cimdClient:      cimdClient,
		Revocations:     revCache,
		revSyncInterval: revSyncInterval,
		nowFn:           nowFn,
	}
	srv.lastRevocationSeq.Store(snap.Seq)
	srv.lastRevSyncNano.Store(nowFn().UTC().UnixNano())
	return srv, nil
}

// SetRenderConsent configures a custom HTML consent renderer after server initialization.
func (s *Server) SetRenderConsent(fn func(w http.ResponseWriter, r *http.Request, data ConsentData)) {
	s.cfg.RenderConsent = fn
}

// SyncRevocations checks whether state.db's monotonic oauth_revocation_seq changed (e.g., via an
// out-of-process CLI `lectern oauth-client remove|add`) and atomically refreshes RevocationCache.
func (s *Server) SyncRevocations(ctx context.Context) error {
	if s == nil || s.cfg.StateDB == nil {
		return nil
	}
	seq, err := s.cfg.StateDB.GetOAuthRevocationSeq(ctx)
	if err != nil || seq == s.lastRevocationSeq.Load() {
		return err
	}
	snap, err := s.cfg.StateDB.LoadRevocationSnapshot(ctx)
	if err != nil {
		return err
	}
	s.Revocations.Replace(snap.RevokedClients, snap.RevokedFamilies, snap.RevokedJTIs)
	s.lastRevocationSeq.Store(snap.Seq)
	s.lastRevSyncNano.Store(s.nowFn().UTC().UnixNano())
	return nil
}

func (s *Server) syncRevocationsThrottled(ctx context.Context, now time.Time) {
	nowNano := now.UnixNano()
	last := s.lastRevSyncNano.Load()
	if last != 0 && nowNano-last < int64(s.revSyncInterval) {
		return
	}
	if !s.lastRevSyncNano.CompareAndSwap(last, nowNano) {
		return
	}
	_ = s.SyncRevocations(ctx)
}

// VerifyBearer validates an asymmetric 15m OAuth 2.1 JWT access token against signature,
// audience (`<issuer>/mcp`), expiration, and the synchronized jti/gid/cid RevocationCache.
func (s *Server) VerifyBearer(ctx context.Context, rawToken string) (*auth.Principal, time.Time, error) {
	now := s.nowFn().UTC()
	claims, err := s.signer.VerifyAccessToken(now, rawToken, s.issuer, s.mcpResourceURL)
	if err != nil {
		return nil, time.Time{}, auth.ErrUnauthorized
	}
	s.syncRevocationsThrottled(ctx, now)
	if s.Revocations.IsRevoked(now, claims.JTI, claims.GrantID, claims.ClientID) {
		return nil, time.Time{}, auth.ErrUnauthorized
	}
	trust := auth.TrustExternalUntrusted
	if claims.TrustLevel == auth.TrustOwnerTrusted {
		trust = auth.TrustOwnerTrusted
	}
	// Never permit wiki:admin via OAuth 2.1 access tokens.
	scopes := make([]string, 0, len(claims.ScopesList))
	for _, sc := range claims.ScopesList {
		if sc != auth.ScopeAdmin && auth.IsValidScope(sc) {
			scopes = append(scopes, sc)
		}
	}
	return &auth.Principal{
		ActorID:    "oauth:" + claims.ClientID,
		Provider:   "oauth:" + claims.ClientID,
		AuthMethod: "oauth2",
		TrustLevel: trust,
		Scopes:     scopes,
		GrantID:    "oauth:" + claims.GrantID,
	}, time.Unix(claims.ExpiresAt, 0).UTC(), nil
}

// UpsertStaticClient creates or updates a pre-registered static OAuth 2.1 client and clears any prior revocation in memory.
func (s *Server) UpsertStaticClient(ctx context.Context, opts state.UpsertOAuthClientOpts) (*state.OAuthClient, string, error) {
	opts.ClientKind = state.ClientKindStatic
	cl, rawSecret, err := s.cfg.StateDB.UpsertOAuthClient(ctx, opts)
	if err != nil {
		return nil, "", err
	}
	s.Revocations.UnrevokeClient(cl.ClientID)
	if seq, serr := s.cfg.StateDB.GetOAuthRevocationSeq(ctx); serr == nil {
		s.lastRevocationSeq.Store(seq)
	}
	return cl, rawSecret, nil
}

// RevokeClient revokes clientID in state.db and immediately invalidates all live 15m JWTs for cid/gid in memory.
func (s *Server) RevokeClient(ctx context.Context, clientID string) error {
	families, err := s.cfg.StateDB.RevokeOAuthClient(ctx, clientID)
	if err != nil {
		return err
	}
	s.Revocations.RevokeClient(clientID)
	for _, fid := range families {
		s.Revocations.RevokeFamily(fid)
	}
	if seq, serr := s.cfg.StateDB.GetOAuthRevocationSeq(ctx); serr == nil {
		s.lastRevocationSeq.Store(seq)
	}
	return nil
}

// NewAdminClientsHandler serves wiki:admin-authenticated REST endpoints on /api/v1/oauth/clients
// so remote/local `lectern oauth-client <add|list|remove>` updates both state.db and in-memory RevocationCache.
func (s *Server) NewAdminClientsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/oauth/clients")
		path = strings.TrimPrefix(path, "/")

		if path == "" {
			switch r.Method {
			case http.MethodGet:
				clients, err := s.cfg.StateDB.ListOAuthClients(r.Context())
				if err != nil {
					writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
					return
				}
				if clients == nil {
					clients = []state.OAuthClient{}
				}
				writeOAuthJSON(w, http.StatusOK, clients)
			case http.MethodPost:
				body, err := io.ReadAll(io.LimitReader(r.Body, maxOAuthBodyBytes))
				if err != nil {
					writeOAuthError(w, http.StatusBadRequest, "invalid_request", "failed to read body")
					return
				}
				var req struct {
					ClientID       string   `json:"client_id"`
					ClientName     string   `json:"client_name"`
					RedirectURIs   []string `json:"redirect_uris"`
					AllowedScopes  []string `json:"allowed_scopes"`
					TrustLevel     string   `json:"trust_level"`
					GenerateSecret bool     `json:"generate_secret"`
				}
				if err := json.Unmarshal(body, &req); err != nil {
					writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed JSON")
					return
				}
				cl, sec, err := s.UpsertStaticClient(r.Context(), state.UpsertOAuthClientOpts{
					ClientID:       req.ClientID,
					ClientName:     req.ClientName,
					GenerateSecret: req.GenerateSecret,
					RedirectURIs:   req.RedirectURIs,
					AllowedScopes:  req.AllowedScopes,
					TrustLevel:     req.TrustLevel,
				})
				if err != nil {
					writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
					return
				}
				out := map[string]any{"client": cl}
				if sec != "" {
					out["client_secret"] = sec
				}
				writeOAuthJSON(w, http.StatusOK, out)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}

		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		clientID, err := url.PathUnescape(path)
		if err != nil || strings.TrimSpace(clientID) == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid client_id")
			return
		}
		if err := s.RevokeClient(r.Context(), clientID); err != nil {
			if errors.Is(err, state.ErrNotFound) {
				writeOAuthError(w, http.StatusNotFound, "not_found", "oauth client not found")
				return
			}
			writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		writeOAuthJSON(w, http.StatusOK, map[string]string{"revoked": clientID})
	})
}

// HandleMetadata serves RFC 8414 /.well-known/oauth-authorization-server JSON metadata,
// explicitly advertising `"client_id_metadata_document_supported": true`.
func (s *Server) HandleMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	doc := map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + "/oauth/authorize",
		"token_endpoint":                                 s.issuer + "/oauth/token",
		"jwks_uri":                                       s.issuer + "/.well-known/jwks.json",
		"client_id_metadata_document_supported":          true,
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, state.ScopeOfflineAccess},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"authorization_response_iss_parameter_supported": true,
	}
	if s.cfg.DCRMode != DCRDisabled {
		doc["registration_endpoint"] = s.issuer + "/oauth/register"
	}
	writeOAuthJSON(w, http.StatusOK, doc)
}

// HandleJWKS serves GET /.well-known/jwks.json containing the public verification key.
func (s *Server) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.signer.JWKSJSON())
}

// HandleRegister serves RFC 7591 POST /oauth/register (default disabled; always external_untrusted).
func (s *Server) HandleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.DCRMode == DCRDisabled {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "dynamic client registration is disabled; use Client ID Metadata Documents or pre-registered clients")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxOAuthBodyBytes+1))
	if err != nil || len(body) > maxOAuthBodyBytes {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "request body unreadable or exceeds 64 KiB")
		return
	}
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		Scope                   string   `json:"scope"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed JSON")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, ru := range req.RedirectURIs {
		if err := state.ValidateOAuthRedirectURI(ru); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
		if s.cfg.DCRMode == DCRAllowlistRedirects {
			u, _ := url.Parse(ru)
			host := strings.ToLower(u.Hostname())
			allowed := false
			for _, ah := range s.cfg.DCRAllowRedirectHosts {
				if strings.EqualFold(strings.TrimSpace(ah), host) {
					allowed = true
					break
				}
			}
			if !allowed {
				writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri host is not in DCR allowlist")
				return
			}
		}
	}

	var scopes []string
	if strings.TrimSpace(req.Scope) != "" {
		scopes = strings.Fields(req.Scope)
	}
	normScopes, serr := state.NormalizeOAuthScopes(scopes)
	if serr != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", serr.Error())
		return
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	genSecret := authMethod == "client_secret_basic" || authMethod == "client_secret_post"
	if !genSecret && authMethod != "none" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	clientID := "lectern_dcr_" + state.NewUUIDv7()
	cl, rawSecret, err := s.cfg.StateDB.UpsertOAuthClient(r.Context(), state.UpsertOAuthClientOpts{
		ClientID:       clientID,
		ClientName:     strings.TrimSpace(req.ClientName),
		ClientKind:     state.ClientKindDCR,
		GenerateSecret: genSecret,
		RedirectURIs:   req.RedirectURIs,
		AllowedScopes:  normScopes,
		TrustLevel:     auth.TrustExternalUntrusted,
		MetadataJSON:   string(body),
	})
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	resp := map[string]any{
		"client_id":                  cl.ClientID,
		"client_name":                cl.ClientName,
		"redirect_uris":              cl.RedirectURIs,
		"scope":                      strings.Join(cl.AllowedScopes, " "),
		"token_endpoint_auth_method": authMethod,
		"client_id_issued_at":        s.nowFn().UTC().Unix(),
	}
	if rawSecret != "" {
		resp["client_secret"] = rawSecret
		resp["client_secret_expires_at"] = 0
	}
	w.Header().Set("Cache-Control", "no-store")
	writeOAuthJSON(w, http.StatusCreated, resp)
}

func (s *Server) resolveActiveClient(ctx context.Context, clientID string) (*state.OAuthClient, error) {
	id := strings.TrimSpace(clientID)
	if id == "" {
		return nil, errors.New("client_id is required")
	}
	_ = s.SyncRevocations(ctx)
	now := s.nowFn().UTC()
	existing, err := s.cfg.StateDB.GetOAuthClient(ctx, id)
	if err == nil && existing != nil {
		if existing.RevokedAt != "" || s.Revocations.IsRevoked(now, "", "", existing.ClientID) {
			return nil, errors.New("client has been revoked")
		}
		if existing.ClientKind != state.ClientKindCIMD {
			return existing, nil
		}
		// Refresh cached CIMD document once older than CIMDCacheTTL.
		if existing.FetchedAt != "" {
			if fetched, perr := time.Parse(time.RFC3339Nano, existing.FetchedAt); perr == nil && now.Sub(fetched) < s.cfg.CIMDCacheTTL {
				return existing, nil
			}
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}

	if !IsCIMDClientID(id) {
		return nil, errors.New("unknown client_id")
	}
	doc, rawBody, ferr := FetchCIMDDocument(ctx, s.cimdClient, id, s.cfg.CIMDAllowPatterns)
	if ferr != nil {
		return nil, ferr
	}
	var allowedScopes []string
	if strings.TrimSpace(doc.Scope) != "" {
		for _, sc := range strings.Fields(doc.Scope) {
			if slices.Contains(state.AllowedOAuthScopes, sc) {
				allowedScopes = append(allowedScopes, sc)
			}
		}
	}
	cl, _, uerr := s.cfg.StateDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID:      doc.ClientID,
		ClientName:    doc.ClientName,
		ClientKind:    state.ClientKindCIMD,
		RedirectURIs:  doc.RedirectURIs,
		AllowedScopes: allowedScopes,
		TrustLevel:    auth.TrustExternalUntrusted,
		MetadataJSON:  rawBody,
		FetchedAt:     now,
	})
	if uerr != nil {
		return nil, uerr
	}
	if cl.RevokedAt != "" {
		return nil, errors.New("client has been revoked")
	}
	return cl, nil
}

// precheckUnauthenticatedAuthorize validates an unauthenticated /oauth/authorize request with ZERO
// outbound network fetches and ZERO SQLite writes before bridging to /auth/oidc/login.
// It NEVER returns canRedirect=true for unverified CIMD redirect_uris.
func (s *Server) precheckUnauthenticatedAuthorize(ctx context.Context, vals url.Values) (*validatedAuthRequest, string, string, bool) {
	clientID := strings.TrimSpace(vals.Get("client_id"))
	redirectURI := vals.Get("redirect_uri")
	if clientID == "" {
		return nil, "invalid_client", "client_id is required", false
	}

	var verifiedClient *state.OAuthClient
	if IsCIMDClientID(clientID) {
		if _, err := ValidateCIMDURL(clientID, s.cfg.CIMDAllowPatterns); err != nil {
			return nil, "invalid_client", err.Error(), false
		}
		if err := state.ValidateOAuthRedirectURI(redirectURI); err != nil {
			return nil, "invalid_redirect_uri", err.Error(), false
		}
		_ = s.SyncRevocations(ctx)
		if existing, err := s.cfg.StateDB.GetOAuthClient(ctx, clientID); err == nil && existing != nil {
			if existing.RevokedAt != "" || s.Revocations.IsRevoked(s.nowFn().UTC(), "", "", clientID) {
				return nil, "invalid_client", "client has been revoked", false
			}
			if !slices.Contains(existing.RedirectURIs, redirectURI) {
				return nil, "invalid_redirect_uri", "redirect_uri does not match registered client redirect URIs", false
			}
			verifiedClient = existing
		}
	} else {
		_ = s.SyncRevocations(ctx)
		existing, err := s.cfg.StateDB.GetOAuthClient(ctx, clientID)
		if err != nil || existing == nil {
			return nil, "invalid_client", "unknown client_id", false
		}
		if existing.RevokedAt != "" || s.Revocations.IsRevoked(s.nowFn().UTC(), "", "", clientID) {
			return nil, "invalid_client", "client has been revoked", false
		}
		if !slices.Contains(existing.RedirectURIs, redirectURI) {
			return nil, "invalid_redirect_uri", "redirect_uri does not match registered client redirect URIs", false
		}
		verifiedClient = existing
	}

	canRedir := verifiedClient != nil
	errAR := &validatedAuthRequest{Client: verifiedClient, RedirectURI: redirectURI, State: vals.Get("state")}

	if vals.Get("response_type") != "code" {
		return errAR, "unsupported_response_type", "response_type must be code", canRedir
	}
	challenge := strings.TrimSpace(vals.Get("code_challenge"))
	method := strings.TrimSpace(vals.Get("code_challenge_method"))
	if method != "S256" || !pkceChallengeRe.MatchString(challenge) {
		return errAR, "invalid_request", "PKCE with code_challenge_method=S256 is required", canRedir
	}
	resource := strings.TrimRight(strings.TrimSpace(vals.Get("resource")), "/")
	if resource != "" && resource != s.mcpResourceURL {
		return errAR, "invalid_target", "requested resource does not match MCP resource endpoint", canRedir
	}
	if rawScope := strings.TrimSpace(vals.Get("scope")); rawScope != "" {
		fields := strings.Fields(rawScope)
		if _, err := state.NormalizeOAuthScopes(fields); err != nil {
			return errAR, "invalid_scope", err.Error(), canRedir
		}
		if verifiedClient != nil {
			for _, sc := range fields {
				if !slices.Contains(verifiedClient.AllowedScopes, sc) {
					return errAR, "invalid_scope", fmt.Sprintf("scope %q is not permitted for this client", sc), true
				}
			}
		}
	}
	return nil, "", "", false
}

type validatedAuthRequest struct {
	Client        *state.OAuthClient
	RedirectURI   string
	Resource      string
	Scopes        []string
	State         string
	CodeChallenge string
}

func (s *Server) validateAuthorizeParams(ctx context.Context, vals url.Values) (*validatedAuthRequest, string, string, bool) {
	// Step 1: Validate client_id and exact redirect_uri FIRST.
	// Per OAuth 2.1, NEVER redirect to an unverified redirect_uri!
	clientID := strings.TrimSpace(vals.Get("client_id"))
	redirectURI := vals.Get("redirect_uri")
	cl, err := s.resolveActiveClient(ctx, clientID)
	if err != nil {
		return nil, "invalid_client", err.Error(), false
	}
	if !slices.Contains(cl.RedirectURIs, redirectURI) {
		return nil, "invalid_redirect_uri", "redirect_uri does not match registered client redirect URIs", false
	}

	// Step 2: Redirectable OAuth 2.1 parameter checks (always carrying RFC 9207 iss).
	if vals.Get("response_type") != "code" {
		return &validatedAuthRequest{Client: cl, RedirectURI: redirectURI, State: vals.Get("state")},
			"unsupported_response_type", "response_type must be code", true
	}
	challenge := strings.TrimSpace(vals.Get("code_challenge"))
	method := strings.TrimSpace(vals.Get("code_challenge_method"))
	if method != "S256" || !pkceChallengeRe.MatchString(challenge) {
		return &validatedAuthRequest{Client: cl, RedirectURI: redirectURI, State: vals.Get("state")},
			"invalid_request", "PKCE with code_challenge_method=S256 is required", true
	}

	resource := strings.TrimRight(strings.TrimSpace(vals.Get("resource")), "/")
	if resource == "" {
		resource = s.mcpResourceURL
	} else if resource != s.mcpResourceURL {
		return &validatedAuthRequest{Client: cl, RedirectURI: redirectURI, State: vals.Get("state")},
			"invalid_target", "requested resource does not match MCP resource endpoint", true
	}

	var reqScopes []string
	if rawScope := strings.TrimSpace(vals.Get("scope")); rawScope != "" {
		for _, sc := range strings.Fields(rawScope) {
			if !slices.Contains(cl.AllowedScopes, sc) {
				return &validatedAuthRequest{Client: cl, RedirectURI: redirectURI, State: vals.Get("state")},
					"invalid_scope", fmt.Sprintf("scope %q is not permitted for this client", sc), true
			}
			if !slices.Contains(reqScopes, sc) {
				reqScopes = append(reqScopes, sc)
			}
		}
	} else {
		reqScopes = slices.Clone(cl.AllowedScopes)
	}
	if len(reqScopes) == 0 {
		reqScopes = []string{auth.ScopeRead}
	}

	return &validatedAuthRequest{
		Client:        cl,
		RedirectURI:   redirectURI,
		Resource:      resource,
		Scopes:        reqScopes,
		State:         vals.Get("state"),
		CodeChallenge: challenge,
	}, "", "", false
}

// HandleAuthorize handles GET /oauth/authorize (bridging unauthenticated users through OIDC before
// performing any outbound CIMD fetches or state.db writes, then rendering an AEAD-sealed consent screen).
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.SessionAuth == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "owner browser session authentication is not configured")
		return
	}

	sv, _ := s.cfg.SessionAuth.AuthenticateRequest(r)
	if sv == nil {
		ar, errCode, errDesc, canRedirect := s.precheckUnauthenticatedAuthorize(r.Context(), r.URL.Query())
		if errCode != "" {
			if canRedirect && ar != nil {
				s.redirectAuthError(w, r, ar.RedirectURI, ar.State, errCode, errDesc)
				return
			}
			writeOAuthError(w, http.StatusBadRequest, errCode, errDesc)
			return
		}
		s.cfg.SessionAuth.StartLogin(w, r, r.URL.RawQuery)
		return
	}

	ar, errCode, errDesc, canRedirect := s.validateAuthorizeParams(r.Context(), r.URL.Query())
	if errCode != "" {
		if canRedirect && ar != nil {
			s.redirectAuthError(w, r, ar.RedirectURI, ar.State, errCode, errDesc)
			return
		}
		writeOAuthError(w, http.StatusBadRequest, errCode, errDesc)
		return
	}

	consentTok, err := s.sealConsentToken(sv, ar)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to seal consent token")
		return
	}

	domain := ""
	if IsCIMDClientID(ar.Client.ClientID) {
		if u, err := url.Parse(ar.Client.ClientID); err == nil {
			domain = u.Hostname()
		}
	}
	data := ConsentData{
		ClientID:      ar.Client.ClientID,
		ClientName:    ar.Client.ClientName,
		ClientKind:    ar.Client.ClientKind,
		ClientDomain:  domain,
		TrustLevel:    ar.Client.TrustLevel,
		RedirectURI:   ar.RedirectURI,
		Resource:      ar.Resource,
		Scopes:        ar.Scopes,
		ScopeString:   strings.Join(ar.Scopes, " "),
		State:         ar.State,
		CodeChallenge: ar.CodeChallenge,
		OwnerEmail:    sv.Email,
		CSRFToken:     sv.CSRFToken,
		ConsentToken:  consentTok,
	}
	if s.cfg.RenderConsent != nil {
		s.cfg.RenderConsent(w, r, data)
		return
	}
	renderDefaultConsentHTML(w, data)
}

func csrfTokenHashHex(csrf string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(csrf)))
	return hex.EncodeToString(sum[:])
}

func (s *Server) sealConsentToken(sv *auth.SessionView, ar *validatedAuthRequest) (string, error) {
	payloadBytes, err := json.Marshal(sealedConsentPayload{
		Subject:       sv.Subject,
		CSRFHash:      csrfTokenHashHex(sv.CSRFToken),
		ClientID:      ar.Client.ClientID,
		RedirectURI:   ar.RedirectURI,
		Resource:      ar.Resource,
		Scopes:        ar.Scopes,
		State:         ar.State,
		CodeChallenge: ar.CodeChallenge,
		ExpiresAt:     s.nowFn().UTC().Add(defaultConsentTokenTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	return s.sealer.Seal(consentTokenAAD, payloadBytes)
}

func (s *Server) openConsentToken(sv *auth.SessionView, rawToken string) (*sealedConsentPayload, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, errors.New("missing consent_token")
	}
	pt, err := s.sealer.Open(consentTokenAAD, rawToken)
	if err != nil {
		return nil, errors.New("invalid consent_token")
	}
	var payload sealedConsentPayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		return nil, errors.New("malformed consent_token")
	}
	if s.nowFn().UTC().Unix() >= payload.ExpiresAt {
		return nil, errors.New("expired consent_token")
	}
	if subtle.ConstantTimeCompare([]byte(payload.Subject), []byte(sv.Subject)) != 1 {
		return nil, errors.New("consent_token subject mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(payload.CSRFHash), []byte(csrfTokenHashHex(sv.CSRFToken))) != 1 {
		return nil, errors.New("consent_token session mismatch")
	}
	return &payload, nil
}

// HandleConsent handles POST /oauth/consent (CSRF, same-origin, and AEAD-sealed consent_token verified).
func (s *Server) HandleConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := auth.ValidateBrowserMutationOrigin(r, s.issuer, s.cfg.AllowedOrigins); err != nil {
		writeOAuthError(w, http.StatusForbidden, "access_denied", err.Error())
		return
	}
	if s.cfg.SessionAuth == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "session authentication is not configured")
		return
	}
	sv, _ := s.cfg.SessionAuth.AuthenticateRequest(r)
	if sv == nil {
		writeOAuthError(w, http.StatusUnauthorized, "access_denied", "owner session required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed consent form")
		return
	}
	if !auth.VerifyCSRF(sv.CSRFToken, r.PostFormValue("csrf_token")) {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "invalid CSRF token")
		return
	}

	sealed, err := s.openConsentToken(sv, r.PostFormValue("consent_token"))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	_ = s.SyncRevocations(r.Context())
	cl, err := s.cfg.StateDB.GetOAuthClient(r.Context(), sealed.ClientID)
	if err != nil || cl == nil || cl.RevokedAt != "" || s.Revocations.IsRevoked(s.nowFn().UTC(), "", "", sealed.ClientID) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "unknown or revoked client")
		return
	}
	if !slices.Contains(cl.RedirectURIs, sealed.RedirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri is no longer registered")
		return
	}

	if r.PostFormValue("decision") != "approve" {
		s.redirectAuthError(w, r, sealed.RedirectURI, sealed.State, "access_denied", "owner denied authorization request")
		return
	}

	rawCode, err := s.cfg.StateDB.CreateOAuthAuthCode(
		r.Context(),
		cl.ClientID,
		sealed.RedirectURI,
		sealed.Resource,
		sealed.Scopes,
		sealed.CodeChallenge,
		sv.Subject,
		defaultAuthCodeTTL,
	)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue authorization code")
		return
	}

	u, _ := url.Parse(sealed.RedirectURI)
	q := u.Query()
	q.Set("code", rawCode)
	q.Set("iss", s.issuer) // RFC 9207 Authorization Server Issuer Identification
	if sealed.State != "" {
		q.Set("state", sealed.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func (s *Server) redirectAuthError(w http.ResponseWriter, r *http.Request, redirectURI, stateParam, errCode, errDesc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, errCode, errDesc)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	q.Set("iss", s.issuer) // RFC 9207
	if stateParam != "" {
		q.Set("state", stateParam)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// HandleToken handles POST /oauth/token for authorization_code (PKCE S256) and refresh_token (rotating + family replay revocation).
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}

	client, ok := s.authenticateTokenClient(w, r)
	if !ok {
		return
	}

	grantType := strings.TrimSpace(r.PostFormValue("grant_type"))
	switch grantType {
	case "authorization_code":
		s.handleAuthCodeGrant(w, r, client)
	case "refresh_token":
		s.handleRefreshTokenGrant(w, r, client)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant_types: authorization_code, refresh_token")
	}
}

func (s *Server) authenticateTokenClient(w http.ResponseWriter, r *http.Request) (*state.OAuthClient, bool) {
	var clientID, clientSecret string
	hasBasic := false

	if basicUser, basicPass, ok := r.BasicAuth(); ok {
		hasBasic = true
		decID, err1 := url.QueryUnescape(basicUser)
		decSec, err2 := url.QueryUnescape(basicPass)
		if err1 != nil || err2 != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "malformed HTTP Basic credentials")
			return nil, false
		}
		clientID = decID
		clientSecret = decSec
		if postID := strings.TrimSpace(r.PostFormValue("client_id")); postID != "" && postID != clientID {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "conflicting client_id in Basic auth and form body")
			return nil, false
		}
	} else {
		clientID = strings.TrimSpace(r.PostFormValue("client_id"))
		clientSecret = r.PostFormValue("client_secret")
	}

	if clientID == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client_id is required")
		return nil, false
	}
	_ = s.SyncRevocations(r.Context())
	cl, err := s.cfg.StateDB.GetOAuthClient(r.Context(), clientID)
	if err != nil || cl == nil || cl.RevokedAt != "" || s.Revocations.IsRevoked(s.nowFn().UTC(), "", "", clientID) {
		if hasBasic {
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		}
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown or revoked client")
		return nil, false
	}
	if cl.HasSecret {
		if clientSecret == "" || !cl.VerifySecret(clientSecret) {
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
			return nil, false
		}
	} else if clientSecret != "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "public client must not send client_secret")
		return nil, false
	}
	return cl, true
}

func (s *Server) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, client *state.OAuthClient) {
	rawCode := strings.TrimSpace(r.PostFormValue("code"))
	redirectURI := r.PostFormValue("redirect_uri")
	codeVerifier := strings.TrimSpace(r.PostFormValue("code_verifier"))
	if rawCode == "" || redirectURI == "" || !pkceVerifierRe.MatchString(codeVerifier) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and valid PKCE code_verifier are required")
		return
	}

	codeRec, replayed, err := s.cfg.StateDB.ConsumeOAuthAuthCode(r.Context(), rawCode)
	if err != nil || replayed || codeRec == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or already-used authorization code")
		return
	}
	if codeRec.ClientID != client.ClientID || codeRec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code client_id or redirect_uri mismatch")
		return
	}

	// Mandatory PKCE S256 verification: BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) == code_challenge.
	vSum := sha256.Sum256([]byte(codeVerifier))
	computedChallenge := base64.RawURLEncoding.EncodeToString(vSum[:])
	if subtle.ConstantTimeCompare([]byte(computedChallenge), []byte(codeRec.CodeChallenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE S256 verification failed")
		return
	}

	reqResource := strings.TrimRight(strings.TrimSpace(r.PostFormValue("resource")), "/")
	targetResource := codeRec.Resource
	if targetResource == "" {
		targetResource = s.mcpResourceURL
	}
	if reqResource != "" && reqResource != targetResource {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match authorized target")
		return
	}
	if targetResource != s.mcpResourceURL {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "unsupported resource audience")
		return
	}

	familyID := state.NewUUIDv7()
	jti := state.NewUUIDv7()
	now := s.nowFn().UTC()

	accessToken, _, err := s.signer.MintAccessToken(
		now,
		s.cfg.AccessTokenTTL,
		s.issuer,
		codeRec.Subject,
		targetResource,
		jti,
		familyID,
		client.ClientID,
		client.TrustLevel,
		codeRec.Scopes,
	)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	var refreshToken string
	if slices.Contains(codeRec.Scopes, state.ScopeOfflineAccess) {
		rt, rerr := s.cfg.StateDB.CreateOAuthRefreshToken(
			r.Context(),
			familyID,
			client.ClientID,
			targetResource,
			codeRec.Scopes,
			codeRec.Subject,
			s.cfg.RefreshTokenTTL,
		)
		if rerr != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist refresh token")
			return
		}
		refreshToken = rt
	}

	resp := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(s.cfg.AccessTokenTTL.Seconds()),
		"scope":        strings.Join(codeRec.Scopes, " "),
	}
	if refreshToken != "" {
		resp["refresh_token"] = refreshToken
	}
	writeOAuthJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, client *state.OAuthClient) {
	rawRT := strings.TrimSpace(r.PostFormValue("refresh_token"))
	if rawRT == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	// RFC 8707 single-resource refresh fallback: when real-world clients omit `resource` on refresh,
	// automatically bind aud to the sole configured MCP resource URI rather than failing refresh.
	reqResource := strings.TrimRight(strings.TrimSpace(r.PostFormValue("resource")), "/")
	if reqResource != "" && reqResource != s.mcpResourceURL {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "requested resource does not match MCP resource endpoint")
		return
	}

	var requestedScopes []string
	if rawScope := strings.TrimSpace(r.PostFormValue("scope")); rawScope != "" {
		requestedScopes = strings.Fields(rawScope)
	}

	newRT, rtRec, familyRevoked, err := s.cfg.StateDB.RotateOAuthRefreshToken(
		r.Context(),
		rawRT,
		client.ClientID,
		requestedScopes,
		s.cfg.RefreshTokenTTL,
		func(rec *state.OAuthRefreshToken) error {
			recRes := strings.TrimRight(strings.TrimSpace(rec.Resource), "/")
			if recRes != "" && recRes != s.mcpResourceURL {
				return state.ErrInvalidTarget
			}
			if reqResource != "" && recRes != "" && reqResource != recRes {
				return state.ErrInvalidTarget
			}
			return nil
		},
	)
	if familyRevoked && rtRec != nil {
		// Immediately invalidate all live 15m JWTs carrying gid == rtRec.FamilyID!
		s.Revocations.RevokeFamily(rtRec.FamilyID)
	}
	if errors.Is(err, state.ErrInvalidScope) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "cannot expand scopes during refresh_token grant")
		return
	}
	if errors.Is(err, state.ErrInvalidTarget) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "requested resource does not match refresh grant resource")
		return
	}
	if err != nil || rtRec == nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or replayed refresh token")
		return
	}

	activeScopes := rtRec.Scopes
	jti := state.NewUUIDv7()
	now := s.nowFn().UTC()
	accessToken, _, err := s.signer.MintAccessToken(
		now,
		s.cfg.AccessTokenTTL,
		s.issuer,
		rtRec.Subject,
		s.mcpResourceURL,
		jti,
		rtRec.FamilyID,
		client.ClientID,
		client.TrustLevel,
		activeScopes,
	)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	writeOAuthJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(s.cfg.AccessTokenTTL.Seconds()),
		"refresh_token": newRT,
		"scope":         strings.Join(activeScopes, " "),
	})
}

var defaultConsentTmpl = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize Access — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
</head>
<body>
<main class="container narrow">
  <section class="card">
    <h1>Authorize MCP Connector</h1>
    <p>Signed in as <strong>{{if .OwnerEmail}}{{.OwnerEmail}}{{else}}owner{{end}}</strong></p>
    <dl class="meta-grid">
      <dt>Application</dt><dd>{{.ClientName}}</dd>
      <dt>Client ID</dt><dd><code>{{.ClientID}}</code>{{if .ClientDomain}} (domain: <strong>{{.ClientDomain}}</strong>){{end}}</dd>
      <dt>Effective Trust</dt><dd><code>{{.TrustLevel}}</code></dd>
      <dt>Target Resource</dt><dd><code>{{.Resource}}</code></dd>
      <dt>Redirect URI</dt><dd><code>{{.RedirectURI}}</code></dd>
      <dt>Requested Scopes</dt><dd><code>{{.ScopeString}}</code></dd>
    </dl>
    <form method="post" action="/oauth/consent" class="actions-row">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="consent_token" value="{{.ConsentToken}}">
      <button type="submit" name="decision" value="approve" class="btn primary">Approve</button>
      <button type="submit" name="decision" value="deny" class="btn danger">Deny</button>
    </form>
  </section>
</main>
</body>
</html>`))

func renderDefaultConsentHTML(w http.ResponseWriter, data ConsentData) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = defaultConsentTmpl.Execute(w, data)
}

func writeOAuthJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, errCode, desc string) {
	body := map[string]string{"error": errCode}
	if desc != "" {
		body["error_description"] = desc
	}
	writeOAuthJSON(w, status, body)
}
