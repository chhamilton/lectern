package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// SessionView carries verified browser session metadata without coupling internal/auth to internal/state.
type SessionView struct {
	Subject   string
	Email     string
	CSRFToken string
	ExpiresAt time.Time
}

// OIDCTxView carries a consumed single-use OIDC login/bridge transaction.
type OIDCTxView struct {
	Nonce        string
	CodeVerifier string
	AuthReqQuery string
}

// OIDCStore abstracts durable session and OIDC transaction storage in state.db.
type OIDCStore interface {
	CreateSession(ctx context.Context, subject, email string, ttl time.Duration) (rawToken string, csrfToken string, err error)
	VerifySession(ctx context.Context, rawToken string) (*SessionView, error)
	DeleteSession(ctx context.Context, rawToken string) error
	CreateOIDCTransaction(ctx context.Context, rawState, nonce, codeVerifier, authReqQuery, rawCookieBindToken string, ttl time.Duration) error
	ConsumeOIDCTransaction(ctx context.Context, rawState, rawCookieBindToken string) (*OIDCTxView, error)
}

// OIDCConfig configures upstream OpenID Connect Authorization Code + PKCE login for the single wiki owner.
type OIDCConfig struct {
	PublicBaseURL  string
	AllowedOrigins []string
	IssuerURL      string
	ClientID       string
	ClientSecret   string
	AllowedSub     string
	AllowedEmail   string
	SessionTTL     time.Duration
	TxTTL          time.Duration
	Store          OIDCStore
	Sealer         *AEADSealer
	HTTPClient     *http.Client
	Now            func() time.Time
}

type sealedOIDCCookie struct {
	StateHash string `json:"sh"`
	BindToken string `json:"bt"`
	ExpUnix   int64  `json:"exp"`
}

// OIDCHandler manages /auth/oidc/login, /auth/oidc/callback, /auth/logout, and browser session verification.
type OIDCHandler struct {
	cfg               OIDCConfig
	publicBaseURL     string
	sessionCookieName string
	oidcTxCookieName  string
	secureCookies     bool
	nowFn             func() time.Time

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
}

// NewOIDCHandler validates configuration and constructs an OIDCHandler.
func NewOIDCHandler(cfg OIDCConfig) (*OIDCHandler, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if base == "" {
		base = "http://localhost:8080"
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.TxTTL <= 0 {
		cfg.TxTTL = 10 * time.Minute
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	// Fail-closed at startup if OIDC issuer/client is configured without an explicit owner identity constraint!
	if strings.TrimSpace(cfg.IssuerURL) != "" || strings.TrimSpace(cfg.ClientID) != "" {
		if strings.TrimSpace(cfg.IssuerURL) == "" || strings.TrimSpace(cfg.ClientID) == "" {
			return nil, errors.New("OIDC requires both issuer URL and client ID")
		}
		if strings.TrimSpace(cfg.AllowedSub) == "" && strings.TrimSpace(cfg.AllowedEmail) == "" {
			return nil, errors.New("OIDC requires at least one owner allowlist constraint (LECTERN_OIDC_ALLOWED_SUB or LECTERN_OIDC_ALLOWED_EMAIL)")
		}
		if cfg.Sealer == nil || cfg.Store == nil {
			return nil, errors.New("OIDC requires AEAD cookie sealer and durable store")
		}
	}
	sessName, txName, secure := CookieNames(base)
	return &OIDCHandler{
		cfg:               cfg,
		publicBaseURL:     base,
		sessionCookieName: sessName,
		oidcTxCookieName:  txName,
		secureCookies:     secure,
		nowFn:             nowFn,
	}, nil
}

// Configured reports whether upstream OIDC login is enabled.
func (h *OIDCHandler) Configured() bool {
	return h != nil && strings.TrimSpace(h.cfg.IssuerURL) != "" && strings.TrimSpace(h.cfg.ClientID) != ""
}

// SessionCookieName returns the active session cookie name (__Host-lectern_session on HTTPS).
func (h *OIDCHandler) SessionCookieName() string {
	return h.sessionCookieName
}

// AuthenticateRequest inspects r's session cookie and returns the verified owner SessionView and Principal, or nil if unauthenticated.
func (h *OIDCHandler) AuthenticateRequest(r *http.Request) (*SessionView, *Principal) {
	if h == nil || h.cfg.Store == nil {
		return nil, nil
	}
	c, err := r.Cookie(h.sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, nil
	}
	sv, err := h.cfg.Store.VerifySession(r.Context(), c.Value)
	if err != nil || sv == nil {
		return nil, nil
	}
	actor := "owner"
	if sv.Email != "" {
		actor = "oidc:" + sv.Email
	}
	return sv, &Principal{
		ActorID:    actor,
		Provider:   "oidc-owner",
		AuthMethod: "session",
		TrustLevel: TrustOwnerTrusted,
		Scopes:     []string{ScopeRead, ScopePropose, ScopeIngest, ScopeAdmin},
		GrantID:    "session:" + sv.Subject,
	}
}

func (h *OIDCHandler) oidcContext(ctx context.Context) context.Context {
	if h.cfg.HTTPClient != nil {
		return oidc.ClientContext(ctx, h.cfg.HTTPClient)
	}
	return ctx
}

func (h *OIDCHandler) oidcTimeoutContext(ctx context.Context) (context.Context, context.CancelFunc) {
	c := h.oidcContext(ctx)
	return context.WithTimeout(c, 10*time.Second)
}

func (h *OIDCHandler) ensureProvider(ctx context.Context) (*oidc.Provider, *oidc.IDTokenVerifier, oauth2.Config, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.provider == nil {
		dctx, cancel := h.oidcTimeoutContext(ctx)
		defer cancel()
		p, err := oidc.NewProvider(dctx, strings.TrimSpace(h.cfg.IssuerURL))
		if err != nil {
			return nil, nil, oauth2.Config{}, fmt.Errorf("discover OIDC issuer: %w", err)
		}
		h.provider = p
		h.verifier = p.Verifier(&oidc.Config{
			ClientID: strings.TrimSpace(h.cfg.ClientID),
			Now:      h.nowFn,
		})
	}
	scopes := []string{oidc.ScopeOpenID, "email", "profile"}
	ocfg := oauth2.Config{
		ClientID:     strings.TrimSpace(h.cfg.ClientID),
		ClientSecret: strings.TrimSpace(h.cfg.ClientSecret),
		Endpoint:     h.provider.Endpoint(),
		RedirectURL:  h.publicBaseURL + "/auth/oidc/callback",
		Scopes:       scopes,
	}
	return h.provider, h.verifier, ocfg, nil
}

// StartLogin initiates an upstream OIDC Authorization Code + PKCE redirect, binding the transaction
// in state.db to an AEAD-sealed __Host-lectern_oidc_tx cookie and optionally preserving pendingOAuthRawQuery.
func (h *OIDCHandler) StartLogin(w http.ResponseWriter, r *http.Request, pendingOAuthRawQuery string) {
	if !h.Configured() {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC login is not configured on this server")
		return
	}
	_, _, ocfg, err := h.ensureProvider(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream OIDC discovery failed")
		return
	}

	rawState, err := randomToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate state")
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate nonce")
		return
	}
	bindToken, err := randomToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate cookie binding")
		return
	}
	codeVerifier := oauth2.GenerateVerifier()

	if err := h.cfg.Store.CreateOIDCTransaction(r.Context(), rawState, nonce, codeVerifier, pendingOAuthRawQuery, bindToken, h.cfg.TxTTL); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to persist OIDC transaction")
		return
	}

	now := h.nowFn().UTC()
	cookiePayload, _ := json.Marshal(sealedOIDCCookie{
		StateHash: sha256HexStr(rawState),
		BindToken: bindToken,
		ExpUnix:   now.Add(h.cfg.TxTTL).Unix(),
	})
	sealed, err := h.cfg.Sealer.Seal(h.oidcTxCookieName, cookiePayload)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to seal OIDC transaction cookie")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     h.oidcTxCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(h.cfg.TxTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	authURL := ocfg.AuthCodeURL(
		rawState,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(codeVerifier),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleLogin handles GET /auth/oidc/login for direct Web UI sign-in.
func (h *OIDCHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	h.StartLogin(w, r, "")
}

// HandleCallback handles GET /auth/oidc/callback, verifying the AEAD __Host-lectern_oidc_tx binding,
// consuming the single-use oidc_transactions row, exchanging the PKCE authorization code, verifying the
// ID token signature/iss/aud/nonce/email_verified/owner allowlist, and minting __Host-lectern_session.
func (h *OIDCHandler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if !h.Configured() {
		writeJSONError(w, http.StatusServiceUnavailable, "OIDC login is not configured")
		return
	}
	rawState := strings.TrimSpace(r.URL.Query().Get("state"))
	rawCode := strings.TrimSpace(r.URL.Query().Get("code"))
	if rawState == "" || rawCode == "" {
		writeJSONError(w, http.StatusBadRequest, "missing OIDC state or code")
		return
	}

	txCookie, err := r.Cookie(h.oidcTxCookieName)
	if err != nil || strings.TrimSpace(txCookie.Value) == "" {
		writeJSONError(w, http.StatusForbidden, "missing OIDC transaction binding cookie")
		return
	}
	opened, err := h.cfg.Sealer.Open(h.oidcTxCookieName, txCookie.Value)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "invalid OIDC transaction binding cookie")
		return
	}
	var sealed sealedOIDCCookie
	if err := json.Unmarshal(opened, &sealed); err != nil {
		writeJSONError(w, http.StatusForbidden, "malformed OIDC transaction binding cookie")
		return
	}
	now := h.nowFn().UTC()
	if now.Unix() >= sealed.ExpUnix {
		writeJSONError(w, http.StatusForbidden, "expired OIDC transaction binding cookie")
		return
	}
	wantStateHash := sha256HexStr(rawState)
	if subtle.ConstantTimeCompare([]byte(sealed.StateHash), []byte(wantStateHash)) != 1 {
		writeJSONError(w, http.StatusForbidden, "OIDC state does not match bound browser transaction")
		return
	}

	// Clear one-shot OIDC transaction cookie immediately once verified.
	http.SetCookie(w, &http.Cookie{
		Name:     h.oidcTxCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	txView, err := h.cfg.Store.ConsumeOIDCTransaction(r.Context(), rawState, sealed.BindToken)
	if err != nil || txView == nil {
		writeJSONError(w, http.StatusForbidden, "OIDC transaction expired or already consumed")
		return
	}

	_, idVerifier, ocfg, err := h.ensureProvider(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream OIDC discovery failed")
		return
	}

	exCtx, exCancel := h.oidcTimeoutContext(r.Context())
	oauthTok, err := ocfg.Exchange(exCtx, rawCode, oauth2.VerifierOption(txView.CodeVerifier))
	exCancel()
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "OIDC code exchange failed")
		return
	}
	rawIDToken, _ := oauthTok.Extra("id_token").(string)
	if strings.TrimSpace(rawIDToken) == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing id_token in OIDC response")
		return
	}

	vCtx, vCancel := h.oidcTimeoutContext(r.Context())
	idToken, err := idVerifier.Verify(vCtx, rawIDToken)
	vCancel()
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid OIDC id_token")
		return
	}

	var claims struct {
		Nonce         string `json:"nonce"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil {
		writeJSONError(w, http.StatusUnauthorized, "malformed OIDC claims")
		return
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(txView.Nonce)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "OIDC nonce mismatch")
		return
	}

	if allowSub := strings.TrimSpace(h.cfg.AllowedSub); allowSub != "" {
		if subtle.ConstantTimeCompare([]byte(idToken.Subject), []byte(allowSub)) != 1 {
			writeJSONError(w, http.StatusForbidden, "OIDC subject is not authorized for this wiki")
			return
		}
	}
	if allowEmail := strings.TrimSpace(h.cfg.AllowedEmail); allowEmail != "" {
		if !claims.EmailVerified || !strings.EqualFold(strings.TrimSpace(claims.Email), allowEmail) {
			writeJSONError(w, http.StatusForbidden, "OIDC verified email is not authorized for this wiki")
			return
		}
	}

	rawSess, _, err := h.cfg.Store.CreateSession(r.Context(), idToken.Subject, strings.TrimSpace(claims.Email), h.cfg.SessionTTL)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create browser session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     h.sessionCookieName,
		Value:    rawSess,
		Path:     "/",
		MaxAge:   int(h.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	if strings.TrimSpace(txView.AuthReqQuery) != "" {
		http.Redirect(w, r, "/oauth/authorize?"+txView.AuthReqQuery, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// HandleLogout handles POST /auth/logout with CSRF and same-origin verification.
func (h *OIDCHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if err := ValidateBrowserMutationOrigin(r, h.publicBaseURL, h.cfg.AllowedOrigins); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	sv, _ := h.AuthenticateRequest(r)
	if sv == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed form submission")
		return
	}
	csrf := r.PostFormValue("csrf_token")
	if csrf == "" {
		csrf = r.Header.Get("X-CSRF-Token")
	}
	if !VerifyCSRF(sv.CSRFToken, csrf) {
		writeJSONError(w, http.StatusForbidden, "invalid CSRF token")
		return
	}
	if c, err := r.Cookie(h.sessionCookieName); err == nil && c.Value != "" {
		_ = h.cfg.Store.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sha256HexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
