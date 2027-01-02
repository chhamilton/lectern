package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memOIDCStore struct {
	mu       sync.Mutex
	sessions map[string]SessionView
	txs      map[string]struct {
		bind string
		view OIDCTxView
	}
}

func newMemOIDCStore() *memOIDCStore {
	return &memOIDCStore{
		sessions: make(map[string]SessionView),
		txs: make(map[string]struct {
			bind string
			view OIDCTxView
		}),
	}
}

func (m *memOIDCStore) CreateSession(_ context.Context, subject, email string, ttl time.Duration) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, _ := randomToken(16)
	csrf, _ := randomToken(16)
	raw := "lectern_sess_" + tok
	m.sessions[raw] = SessionView{Subject: subject, Email: email, CSRFToken: csrf, ExpiresAt: time.Now().Add(ttl)}
	return raw, csrf, nil
}

func (m *memOIDCStore) VerifySession(_ context.Context, rawToken string) (*SessionView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sv, ok := m.sessions[rawToken]
	if !ok {
		return nil, ErrUnauthorized
	}
	return &sv, nil
}

func (m *memOIDCStore) DeleteSession(_ context.Context, rawToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, rawToken)
	return nil
}

func (m *memOIDCStore) CreateOIDCTransaction(_ context.Context, rawState, nonce, codeVerifier, authReqQuery, rawCookieBindToken string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txs[rawState] = struct {
		bind string
		view OIDCTxView
	}{
		bind: rawCookieBindToken,
		view: OIDCTxView{Nonce: nonce, CodeVerifier: codeVerifier, AuthReqQuery: authReqQuery},
	}
	return nil
}

func (m *memOIDCStore) ConsumeOIDCTransaction(_ context.Context, rawState, rawCookieBindToken string) (*OIDCTxView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.txs[rawState]
	if !ok || rec.bind != rawCookieBindToken {
		return nil, ErrUnauthorized
	}
	delete(m.txs, rawState)
	v := rec.view
	return &v, nil
}

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	clmJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestAEADRateLimitMultiVerifierAndOIDCLoginBridge(t *testing.T) {
	ctx := context.Background()

	// 1. CookieNames, LoadOrGenerateCookieKey (0600 + reload), AEADSealer, VerifyCSRF, ValidateBrowserMutationOrigin.
	if sName, tName, sec := CookieNames("https://wiki.example.com"); sName != HostSessionCookieName || tName != HostOIDCTxCookieName || !sec {
		t.Fatalf("unexpected HTTPS cookie names: %s, %s, %v", sName, tName, sec)
	}
	if sName, tName, sec := CookieNames("http://127.0.0.1:8080"); sName != DevSessionCookieName || tName != DevOIDCTxCookieName || sec {
		t.Fatalf("unexpected HTTP dev cookie names: %s, %s, %v", sName, tName, sec)
	}

	keyPath := filepath.Join(t.TempDir(), "cfg", "cookie.key")
	k1, err := LoadOrGenerateCookieKey(keyPath)
	if err != nil || len(k1) != 32 {
		t.Fatalf("LoadOrGenerateCookieKey create = %v", err)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 cookie key permissions, got %v (%v)", fi, err)
	}
	k2, err := LoadOrGenerateCookieKey(keyPath)
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("expected reloaded cookie key to match: %v", err)
	}
	if _, err := NewAEADSealer([]byte("short")); err == nil {
		t.Fatal("expected NewAEADSealer short key error")
	}
	sealer, err := NewAEADSealer(k1)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := sealer.Seal("aad-1", []byte("hello-oidc"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := sealer.Open("aad-1", tok); err != nil || string(pt) != "hello-oidc" {
		t.Fatalf("AEAD Open = %q, %v", pt, err)
	}
	if _, err := sealer.Open("wrong-aad", tok); err == nil {
		t.Fatal("expected AEAD AAD mismatch rejection")
	}
	if _, err := sealer.Open("aad-1", "not-base64!!!"); err == nil {
		t.Fatal("expected AEAD malformed base64 rejection")
	}

	if !VerifyCSRF("csrf-abc-123", "csrf-abc-123") || VerifyCSRF("", "") || VerifyCSRF("csrf-abc-123", "wrong") {
		t.Fatal("VerifyCSRF failed expectations")
	}

	okPost, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", nil)
	okPost.Header.Set("Origin", "https://wiki.example.com")
	okPost.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := ValidateBrowserMutationOrigin(okPost, "https://wiki.example.com", nil); err != nil {
		t.Fatalf("expected valid same-origin POST allowed, got %v", err)
	}
	crossPost, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", nil)
	crossPost.Header.Set("Sec-Fetch-Site", "cross-site")
	if err := ValidateBrowserMutationOrigin(crossPost, "https://wiki.example.com", nil); err == nil {
		t.Fatal("expected Sec-Fetch-Site=cross-site rejected")
	}
	evilOriginPost, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", nil)
	evilOriginPost.Header.Set("Origin", "https://evil.example.org")
	if err := ValidateBrowserMutationOrigin(evilOriginPost, "https://wiki.example.com", nil); err == nil {
		t.Fatal("expected foreign Origin rejected")
	}

	// 2. PreAuthRateLimiter & ExtractClientIP (anti-XFF-spoofing + bounded MaxTrackedIPs eviction).
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	untrustedReq, _ := http.NewRequest(http.MethodPost, "/oauth/token", nil)
	untrustedReq.RemoteAddr = "198.51.100.10:4444"
	untrustedReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	if got := ExtractClientIP(untrustedReq, trusted); got != "198.51.100.10" {
		t.Fatalf("expected spoofed XFF ignored for untrusted peer, got %s", got)
	}
	proxiedReq, _ := http.NewRequest(http.MethodPost, "/oauth/token", nil)
	proxiedReq.RemoteAddr = "127.0.0.1:5555"
	proxiedReq.Header.Set("X-Forwarded-For", "203.0.113.77, 127.0.0.1")
	if got := ExtractClientIP(proxiedReq, trusted); got != "203.0.113.77" {
		t.Fatalf("expected XFF extracted from trusted proxy, got %s", got)
	}

	curNow := time.Date(2026, 12, 31, 2, 0, 0, 0, time.UTC)
	rl := NewPreAuthRateLimiter(RateLimitConfig{
		GlobalRPS:     100,
		GlobalBurst:   100,
		PerIPRPS:      1,
		PerIPBurst:    2,
		MaxTrackedIPs: 2,
		Now:           func() time.Time { return curNow },
	})
	limitedSrv := rl.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize", nil)
		req.RemoteAddr = "198.51.100.25:1234"
		limitedSrv.ServeHTTP(rec, req)
		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("req %d expected 200, got %d", i, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("req 3 expected 429 Too Many Requests, got %d", rec.Code)
		}
	}
	// Overflow MaxTrackedIPs=2 to exercise eviction.
	for _, ip := range []string{"198.51.100.26:1", "198.51.100.27:1"} {
		req, _ := http.NewRequest(http.MethodGet, "/oauth/authorize", nil)
		req.RemoteAddr = ip
		_ = rl.Allow(req)
	}

	// 3. MultiVerifier dispatching PAT vs JWT.
	patV := verifierFunc(func(_ context.Context, tok string) (*Principal, time.Time, error) {
		return &Principal{ActorID: "pat-ok", AuthMethod: "pat"}, time.Time{}, nil
	})
	jwtV := verifierFunc(func(_ context.Context, tok string) (*Principal, time.Time, error) {
		return &Principal{ActorID: "jwt-ok", AuthMethod: "oauth2"}, time.Time{}, nil
	})
	mv := NewMultiVerifier(patV, jwtV)
	if p, _, err := mv.VerifyBearer(ctx, "lectern_pat_123"); err != nil || p.ActorID != "pat-ok" {
		t.Fatalf("MultiVerifier PAT = %+v, %v", p, err)
	}
	if p, _, err := mv.VerifyBearer(ctx, "eyJhbGci.eyJzdWI.sig"); err != nil || p.ActorID != "jwt-ok" {
		t.Fatalf("MultiVerifier JWT = %+v, %v", p, err)
	}

	// 4. Full OIDCHandler flow with real RS256 JWKS mock IdP, __Host-lectern_oidc_tx binding, and owner allowlist!
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var (
		idpMu       sync.Mutex
		nextSubject = "google-sub-owner-999"
		nextEmail   = "owner@example.com"
		nextVerif   = true
		lastNonce   string
	)
	var idpSrv *httptest.Server
	idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpSrv.URL,
				"authorization_endpoint": idpSrv.URL + "/authorize",
				"token_endpoint":         idpSrv.URL + "/token",
				"jwks_uri":               idpSrv.URL + "/jwks",
			})
		case "/jwks":
			nBytes := rsaKey.PublicKey.N.Bytes()
			eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"kid": "k1",
					"n":   base64.RawURLEncoding.EncodeToString(nBytes),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("code_verifier") == "" {
				http.Error(w, "missing PKCE code_verifier", http.StatusBadRequest)
				return
			}
			idpMu.Lock()
			sub, em, ev, nonce := nextSubject, nextEmail, nextVerif, lastNonce
			idpMu.Unlock()
			nowUnix := time.Now().Unix()
			idTok := signRS256JWT(t, rsaKey, "k1", map[string]any{
				"iss":            idpSrv.URL,
				"sub":            sub,
				"aud":            "lectern-web",
				"exp":            nowUnix + 300,
				"iat":            nowUnix,
				"nonce":          nonce,
				"email":          em,
				"email_verified": ev,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "idp-at",
				"token_type":   "Bearer",
				"expires_in":   300,
				"id_token":     idTok,
			})
		}
	}))
	defer idpSrv.Close()

	// Fail-closed startup guard if owner allowlist is omitted!
	if _, err := NewOIDCHandler(OIDCConfig{
		PublicBaseURL: "https://wiki.example.com",
		IssuerURL:     idpSrv.URL,
		ClientID:      "lectern-web",
		Store:         newMemOIDCStore(),
		Sealer:        sealer,
	}); err == nil {
		t.Fatal("expected NewOIDCHandler to fail closed when AllowedSub and AllowedEmail are both empty")
	}

	store := newMemOIDCStore()
	oidcH, err := NewOIDCHandler(OIDCConfig{
		PublicBaseURL: "https://wiki.example.com",
		IssuerURL:     idpSrv.URL,
		ClientID:      "lectern-web",
		ClientSecret:  "sec",
		AllowedSub:    "google-sub-owner-999",
		AllowedEmail:  "owner@example.com",
		Store:         store,
		Sealer:        sealer,
	})
	if err != nil {
		t.Fatal(err)
	}

	// StartLogin with pending /oauth/authorize query.
	loginRec := httptest.NewRecorder()
	loginReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/login", nil)
	oidcH.StartLogin(loginRec, loginReq, "client_id=c1&response_type=code")
	if loginRec.Code != http.StatusFound {
		t.Fatalf("StartLogin = %d %s", loginRec.Code, loginRec.Body.String())
	}
	locURL, _ := url.Parse(loginRec.Header().Get("Location"))
	stateParam := locURL.Query().Get("state")
	idpMu.Lock()
	lastNonce = locURL.Query().Get("nonce")
	idpMu.Unlock()

	var txCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == HostOIDCTxCookieName {
			txCookie = c
		}
	}
	if txCookie == nil || !txCookie.Secure || !txCookie.HttpOnly {
		t.Fatalf("expected Secure HttpOnly %s cookie, got %+v", HostOIDCTxCookieName, txCookie)
	}

	// Callback WITHOUT __Host-lectern_oidc_tx cookie MUST fail 403 (Login-CSRF block) and NOT burn pending transaction!
	noCookieRec := httptest.NewRecorder()
	noCookieReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state="+url.QueryEscape(stateParam)+"&code=authcode1", nil)
	oidcH.HandleCallback(noCookieRec, noCookieReq)
	if noCookieRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unbound OIDC callback, got %d", noCookieRec.Code)
	}

	// Callback WITH bound __Host-lectern_oidc_tx cookie succeeds, mints __Host-lectern_session, and redirects back to /oauth/authorize!
	cbRec := httptest.NewRecorder()
	cbReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state="+url.QueryEscape(stateParam)+"&code=authcode1", nil)
	cbReq.AddCookie(txCookie)
	oidcH.HandleCallback(cbRec, cbReq)
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/oauth/authorize?client_id=c1&response_type=code" {
		t.Fatalf("HandleCallback = %d loc=%q body=%s", cbRec.Code, cbRec.Header().Get("Location"), cbRec.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == HostSessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.Secure || !sessCookie.HttpOnly {
		t.Fatalf("expected Secure HttpOnly %s cookie, got %+v", HostSessionCookieName, sessCookie)
	}

	authedReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/", nil)
	authedReq.AddCookie(sessCookie)
	sv, principal := oidcH.AuthenticateRequest(authedReq)
	if sv == nil || principal == nil || principal.TrustLevel != TrustOwnerTrusted || !principal.HasScope(ScopeAdmin) {
		t.Fatalf("AuthenticateRequest = %+v, %+v", sv, principal)
	}

	// Wrong subject rejected with 403.
	idpMu.Lock()
	nextSubject = "attacker-sub"
	idpMu.Unlock()
	r2 := httptest.NewRecorder()
	req2, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/login", nil)
	oidcH.HandleLogin(r2, req2)
	u2, _ := url.Parse(r2.Header().Get("Location"))
	idpMu.Lock()
	lastNonce = u2.Query().Get("nonce")
	idpMu.Unlock()
	cb2 := httptest.NewRecorder()
	cbReq2, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state="+url.QueryEscape(u2.Query().Get("state"))+"&code=c2", nil)
	for _, c := range r2.Result().Cookies() {
		cbReq2.AddCookie(c)
	}
	oidcH.HandleCallback(cb2, cbReq2)
	if cb2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted OIDC subject, got %d", cb2.Code)
	}

	// Logout requires valid CSRF token!
	badLoRec := httptest.NewRecorder()
	badLoReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", strings.NewReader("csrf_token=wrong"))
	badLoReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badLoReq.Header.Set("Origin", "https://wiki.example.com")
	badLoReq.AddCookie(sessCookie)
	oidcH.HandleLogout(badLoRec, badLoReq)
	if badLoRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad logout CSRF, got %d", badLoRec.Code)
	}

	okLoRec := httptest.NewRecorder()
	okLoReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", strings.NewReader("csrf_token="+url.QueryEscape(sv.CSRFToken)))
	okLoReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okLoReq.Header.Set("Origin", "https://wiki.example.com")
	okLoReq.AddCookie(sessCookie)
	oidcH.HandleLogout(okLoRec, okLoReq)
	if okLoRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid logout, got %d", okLoRec.Code)
	}

	// 5. Additional error & boundary branches across aead.go, ratelimit.go, middleware.go, and oidc.go.
	if memKey, err := LoadOrGenerateCookieKey(""); err != nil || len(memKey) != 32 {
		t.Fatalf("LoadOrGenerateCookieKey empty path = %v", err)
	}
	badKeyFile := filepath.Join(t.TempDir(), "bad.key")
	_ = os.WriteFile(badKeyFile, []byte("too-short"), 0o600)
	if _, err := LoadOrGenerateCookieKey(badKeyFile); err == nil {
		t.Fatal("expected error for invalid cookie key length")
	}
	refReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/a", nil)
	refReq.Header.Set("Referer", "https://evil.example.org/p")
	if err := ValidateBrowserMutationOrigin(refReq, "https://wiki.example.com", nil); err == nil {
		t.Fatal("expected foreign Referer rejected")
	}
	okRefReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/a", nil)
	okRefReq.Header.Set("Referer", "https://wiki.example.com/reviews")
	if err := ValidateBrowserMutationOrigin(okRefReq, "https://wiki.example.com", []string{"https://alt.example.com"}); err != nil {
		t.Fatalf("expected same-origin Referer allowed, got %v", err)
	}
	xriReq, _ := http.NewRequest(http.MethodGet, "/", nil)
	xriReq.RemoteAddr = "127.0.0.1:9000"
	xriReq.Header.Set("X-Real-IP", "203.0.113.88")
	if got := ExtractClientIP(xriReq, trusted); got != "203.0.113.88" {
		t.Fatalf("expected X-Real-IP extracted, got %s", got)
	}
	var nilRL *PreAuthRateLimiter
	if !nilRL.Allow(xriReq) || nilRL.Wrap(http.NotFoundHandler()) == nil {
		t.Fatal("expected nil PreAuthRateLimiter pass-through")
	}
	nilMV := NewMultiVerifier(nil, nil)
	if _, _, err := nilMV.VerifyBearer(ctx, "lectern_pat_x"); err == nil {
		t.Fatal("expected error from nil PAT verifier")
	}
	if _, _, err := nilMV.VerifyBearer(ctx, "jwt.x.y"); err == nil {
		t.Fatal("expected error from nil JWT verifier")
	}

	unconfOIDC, err := NewOIDCHandler(OIDCConfig{PublicBaseURL: ""})
	if err != nil || unconfOIDC.Configured() || unconfOIDC.SessionCookieName() == "" {
		t.Fatalf("unconfigured NewOIDCHandler = %+v, %v", unconfOIDC, err)
	}
	unconfRec := httptest.NewRecorder()
	unconfOIDC.HandleLogin(unconfRec, loginReq)
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on unconfigured HandleLogin, got %d", unconfRec.Code)
	}
	unconfCBRec := httptest.NewRecorder()
	unconfOIDC.HandleCallback(unconfCBRec, loginReq)
	if unconfCBRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on unconfigured HandleCallback, got %d", unconfCBRec.Code)
	}
	if _, err := NewOIDCHandler(OIDCConfig{IssuerURL: idpSrv.URL}); err == nil {
		t.Fatal("expected error when IssuerURL is set without ClientID")
	}
	if _, err := NewOIDCHandler(OIDCConfig{IssuerURL: idpSrv.URL, ClientID: "c", AllowedSub: "s"}); err == nil {
		t.Fatal("expected error when Sealer/Store are missing")
	}

	// Nonce mismatch and email_verified=false branches on HandleCallback.
	idpMu.Lock()
	nextSubject = "google-sub-owner-999"
	nextVerif = false
	idpMu.Unlock()
	r3 := httptest.NewRecorder()
	oidcH.HandleLogin(r3, req2)
	u3, _ := url.Parse(r3.Header().Get("Location"))
	idpMu.Lock()
	lastNonce = u3.Query().Get("nonce")
	idpMu.Unlock()
	cb3 := httptest.NewRecorder()
	cbReq3, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state="+url.QueryEscape(u3.Query().Get("state"))+"&code=c3", nil)
	for _, c := range r3.Result().Cookies() {
		cbReq3.AddCookie(c)
	}
	oidcH.HandleCallback(cb3, cbReq3)
	if cb3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when email_verified=false, got %d", cb3.Code)
	}
	missingParamRec := httptest.NewRecorder()
	missingParamReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback", nil)
	oidcH.HandleCallback(missingParamRec, missingParamReq)
	if missingParamRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing state/code, got %d", missingParamRec.Code)
	}
	tamperRec := httptest.NewRecorder()
	tamperReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state=s&code=c", nil)
	tamperReq.AddCookie(&http.Cookie{Name: HostOIDCTxCookieName, Value: "tampered"})
	oidcH.HandleCallback(tamperRec, tamperReq)
	if tamperRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on tampered cookie, got %d", tamperRec.Code)
	}
	mismatchRec := httptest.NewRecorder()
	mismatchReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/auth/oidc/callback?state=wrong-state&code=c", nil)
	mismatchReq.AddCookie(txCookie)
	oidcH.HandleCallback(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on state mismatch, got %d", mismatchRec.Code)
	}
	unauthLoRec := httptest.NewRecorder()
	unauthLoReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", nil)
	unauthLoReq.Header.Set("Origin", "https://wiki.example.com")
	oidcH.HandleLogout(unauthLoRec, unauthLoReq)
	if unauthLoRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on unauthenticated logout, got %d", unauthLoRec.Code)
	}
}

type verifierFunc func(ctx context.Context, rawToken string) (*Principal, time.Time, error)

func (f verifierFunc) VerifyBearer(ctx context.Context, rawToken string) (*Principal, time.Time, error) {
	return f(ctx, rawToken)
}

func TestM4AuthAuditRegressions(t *testing.T) {
	// 1. M4-P2-1: LoadOrGenerateCookieKey must reject insecure >0600 permissions on pre-existing key files.
	keyPath := filepath.Join(t.TempDir(), "cookie.key")
	k, err := LoadOrGenerateCookieKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateCookieKey(keyPath); err == nil {
		t.Fatal("M4-P2-1: expected LoadOrGenerateCookieKey to reject 0644 key file")
	}

	// 2. M4-P2-2: ValidateBrowserMutationOrigin must reject Sec-Fetch-Site: none on POST.
	sfsNonePost, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/tokens", nil)
	sfsNonePost.Header.Set("Origin", "https://wiki.example.com")
	sfsNonePost.Header.Set("Sec-Fetch-Site", "none")
	if err := ValidateBrowserMutationOrigin(sfsNonePost, "https://wiki.example.com", nil); err == nil {
		t.Fatal("M4-P2-2: expected Sec-Fetch-Site: none rejected on POST")
	}

	// 3. M4-P1-4: IPv4-in-IPv6 prefix (::ffff:127.0.0.1/128) in TrustedProxies must match IPv4 RemoteAddr 127.0.0.1.
	v4In6Trusted := []netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.1/128")}
	proxiedReq, _ := http.NewRequest(http.MethodPost, "/oauth/token", nil)
	proxiedReq.RemoteAddr = "127.0.0.1:5555"
	proxiedReq.Header.Set("X-Forwarded-For", "203.0.113.88")
	if got := ExtractClientIP(proxiedReq, v4In6Trusted); got != "203.0.113.88" {
		t.Fatalf("M4-P1-4: expected ::ffff:127.0.0.1/128 trusted proxy to match 127.0.0.1, got %s", got)
	}

	// 4. M4-P1-3: OIDCHandler defaults to a bounded non-zero timeout *http.Client when HTTPClient is nil.
	sealer, _ := NewAEADSealer(k)
	oidcH, err := NewOIDCHandler(OIDCConfig{
		PublicBaseURL: "https://wiki.example.com",
		IssuerURL:     "https://idp.example.com",
		ClientID:      "cid",
		AllowedSub:    "sub-1",
		Store:         newMemOIDCStore(),
		Sealer:        sealer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if oidcH.cfg.HTTPClient == nil || oidcH.cfg.HTTPClient.Timeout <= 0 {
		t.Fatalf("M4-P1-3: expected non-nil default OIDCHandler HTTPClient with Timeout > 0, got %+v", oidcH.cfg.HTTPClient)
	}

	// 5. M4-P1-5: OriginGuard normalizes full URLs (such as PublicBaseURL with path) into scheme://host origins.
	og := OriginGuard([]string{"https://wiki.example.com/some/path"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Origin", "https://wiki.example.com")
	og.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("M4-P1-5: expected Origin matching PublicBaseURL origin to pass OriginGuard, got %d", rec.Code)
	}
}

func TestGrantRateLimiterIsolationAndEviction(t *testing.T) {
	var nilGL *GrantRateLimiter
	if !nilGL.Allow("pat:1") {
		t.Fatal("nil GrantRateLimiter must allow")
	}
	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if nilGL.Wrap(baseHandler) == nil {
		t.Fatal("nil GrantRateLimiter.Wrap must return next")
	}

	now := time.Date(2026, 12, 31, 7, 0, 0, 0, time.UTC)
	gl := NewGrantRateLimiter(GrantRateLimitConfig{
		PerGrantRPS:      1,
		PerGrantBurst:    2,
		MaxTrackedGrants: 2,
		Now:              func() time.Time { return now },
	})
	wrapped := gl.Wrap(baseHandler)

	// Unauthenticated request passes through.
	unauthRec := httptest.NewRecorder()
	wrapped.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if unauthRec.Code != http.StatusOK {
		t.Fatalf("expected unauthenticated pass-through 200, got %d", unauthRec.Code)
	}

	callAs := func(grantID, actorID string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.50:1234" // exact same source IP for both grants
		req = req.WithContext(WithPrincipal(req.Context(), &Principal{
			GrantID: grantID,
			ActorID: actorID,
		}))
		wrapped.ServeHTTP(rec, req)
		return rec.Code
	}

	// Exhaust pat:1 (burst=2) -> 3rd call returns 429 Too Many Requests.
	if callAs("pat:1", "a1") != http.StatusOK || callAs("pat:1", "a1") != http.StatusOK || callAs("pat:1", "a1") != http.StatusTooManyRequests {
		t.Fatal("expected pat:1 burst 2 allowed then 429")
	}
	// Distinct grant pat:2 from the exact same IP MUST still receive 200 OK!
	if code := callAs("pat:2", "a2"); code != http.StatusOK {
		t.Fatalf("expected distinct grant pat:2 isolated from pat:1 on same IP, got %d", code)
	}
	// Third grant evicts oldest bucket cleanly (ActorID fallback when GrantID empty).
	now = now.Add(time.Second)
	if code := callAs("", "actor-3"); code != http.StatusOK {
		t.Fatalf("expected actor-3 fallback allowed with eviction, got %d", code)
	}
}

func TestFailedAuthLimiterAndJobSessionTaint(t *testing.T) {
	// JobSession taint flags + JobSessionStore.IsJobTainted.
	store := NewJobSessionStore()
	if store.IsJobTainted("missing-job") {
		t.Fatal("missing job must not report tainted")
	}
	_, sess, err := store.Mint("job-t1", "w1", RoleConsolidator, t.TempDir(), time.Now().Add(time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IsTaintedUntrusted() || store.IsJobTainted("job-t1") {
		t.Fatal("fresh session must not be tainted")
	}
	sess.MarkTaintedUntrusted()
	if !sess.IsTaintedUntrusted() || !store.IsJobTainted("job-t1") {
		t.Fatal("M5-P0-1: expected session and store to report tainted after MarkTaintedUntrusted")
	}

	// FailedAuthLimiter: nil safe, empty Authorization unthrottled, valid 200 unthrottled, invalid flood 429 before next.
	var nilFL *FailedAuthLimiter
	nilFL.RecordFailure("198.51.100.1")
	okH := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer valid" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	if nilFL.Wrap(okH) == nil {
		t.Fatal("nil FailedAuthLimiter.Wrap must return next")
	}

	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	fl := NewFailedAuthLimiter(RateLimitConfig{
		PerIPRPS:      1,
		PerIPBurst:    2,
		MaxTrackedIPs: 2,
		Now:           func() time.Time { return now },
	})
	calls := 0
	counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		okH.ServeHTTP(w, r)
	})
	wrapped := fl.Wrap(counting)

	// Empty header passes through unconditionally (RFC 9728 discovery).
	for range 5 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.99:5555"
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty Authorization header must return 401 unthrottled, got %d", rec.Code)
		}
	}
	// Valid header does not consume failure tokens.
	for range 5 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.99:5555"
		req.Header.Set("Authorization", "Bearer valid")
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("valid Authorization must stay 200, got %d", rec.Code)
		}
	}
	// Two invalid Authorization calls consume burst=2; 3rd returns 429 WITHOUT invoking next.
	callsBefore := calls
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "198.51.100.99:5555"
		req.Header.Set("Authorization", "Bearer invalid")
		wrapped.ServeHTTP(rec, req)
		if i < 2 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("invalid attempt %d expected 401, got %d", i, rec.Code)
		}
		if i == 2 && (rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1") {
			t.Fatalf("invalid attempt 2 expected 429 + Retry-After: 1, got %d %q", rec.Code, rec.Header().Get("Retry-After"))
		}
	}
	if calls-callsBefore != 2 {
		t.Fatalf("expected 3rd invalid attempt blocked before next (calls=%d)", calls-callsBefore)
	}

	// Verify statusRecorder implements Flush and Unwrap.
	baseRec := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: baseRec, status: http.StatusOK}
	sr.Flush()
	if sr.Unwrap() != baseRec {
		t.Fatal("statusRecorder.Unwrap must return underlying ResponseWriter")
	}
}

func TestValidateBrowserMutationOriginNullWithSecFetchSite(t *testing.T) {
	// Accept Origin: null ONLY when Sec-Fetch-Site: same-origin is set.
	okReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	okReq.Header.Set("Origin", "null")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := ValidateBrowserMutationOrigin(okReq, "https://wiki.example.com", nil); err != nil {
		t.Fatalf("expected Origin: null with Sec-Fetch-Site: same-origin accepted, got %v", err)
	}

	// Reject Origin: null when Sec-Fetch-Site is missing, none, same-site, or cross-site.
	for _, sfs := range []string{"", "none", "same-site", "cross-site"} {
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
		req.Header.Set("Origin", "null")
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if err := ValidateBrowserMutationOrigin(req, "https://wiki.example.com", nil); err == nil {
			t.Fatalf("expected Origin: null with Sec-Fetch-Site=%q rejected", sfs)
		}
	}

	// Still reject malformed non-null Origin even when Sec-Fetch-Site: same-origin.
	badReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	badReq.Header.Set("Origin", "not-a-url")
	badReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := ValidateBrowserMutationOrigin(badReq, "https://wiki.example.com", nil); err == nil {
		t.Fatal("expected malformed non-null Origin rejected even with Sec-Fetch-Site: same-origin")
	}
}

func TestR11P21_OriginNullRefererAndLogoutHardening(t *testing.T) {
	// Origin: null + Sec-Fetch-Site: same-origin MUST fall through to Referer verification.
	evilRef, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	evilRef.Header.Set("Origin", "null")
	evilRef.Header.Set("Sec-Fetch-Site", "same-origin")
	evilRef.Header.Set("Referer", "https://evil.example.org/p")
	if err := ValidateBrowserMutationOrigin(evilRef, "https://wiki.example.com", nil); err == nil {
		t.Fatal("R11-P2-1: expected Origin: null + same-origin + foreign Referer rejected")
	}
	okRef, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	okRef.Header.Set("Origin", "null")
	okRef.Header.Set("Sec-Fetch-Site", "same-origin")
	okRef.Header.Set("Referer", "https://wiki.example.com/oauth/authorize")
	if err := ValidateBrowserMutationOrigin(okRef, "https://wiki.example.com", nil); err != nil {
		t.Fatalf("R11-P2-1: expected Origin: null + same-origin + valid Referer accepted, got %v", err)
	}
	noRef, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	noRef.Header.Set("Origin", "null")
	noRef.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := ValidateBrowserMutationOrigin(noRef, "https://wiki.example.com", nil); err != nil {
		t.Fatalf("R11-P2-1: expected Origin: null + same-origin + empty Referer accepted, got %v", err)
	}

	// HandleLogout MUST reject query-param csrf_token and bodies > 64 KiB.
	key := make([]byte, 32)
	sealer, _ := NewAEADSealer(key)
	store := newMemOIDCStore()
	rawSess, csrf, err := store.CreateSession(context.Background(), "sub-owner", "owner@example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	oidcH, err := NewOIDCHandler(OIDCConfig{
		PublicBaseURL: "https://wiki.example.com",
		IssuerURL:     "https://idp.example.com",
		ClientID:      "cid",
		AllowedSub:    "sub-owner",
		Store:         store,
		Sealer:        sealer,
	})
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: oidcH.sessionCookieName, Value: rawSess}

	qReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout?csrf_token="+url.QueryEscape(csrf), nil)
	qReq.Header.Set("Origin", "https://wiki.example.com")
	qReq.AddCookie(sessCookie)
	qRec := httptest.NewRecorder()
	oidcH.HandleLogout(qRec, qReq)
	if qRec.Code != http.StatusForbidden {
		t.Fatalf("R11-P2-1: expected 403 when csrf_token only in query string, got %d", qRec.Code)
	}

	bigBody := "csrf_token=" + url.QueryEscape(csrf) + "&pad=" + strings.Repeat("x", 65<<10)
	bigReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/auth/logout", strings.NewReader(bigBody))
	bigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bigReq.Header.Set("Origin", "https://wiki.example.com")
	bigReq.AddCookie(sessCookie)
	bigRec := httptest.NewRecorder()
	oidcH.HandleLogout(bigRec, bigReq)
	if bigRec.Code != http.StatusBadRequest {
		t.Fatalf("R11-P2-1: expected 400 on >64KiB logout POST body, got %d", bigRec.Code)
	}

	// JobSession raw read tracking (nil-safe, empty, copy-isolated, store lookup).
	var nilSess *JobSession
	nilSess.RecordRawRead("raw/ignored.md")
	if got := nilSess.ReadRawPaths(); got != nil {
		t.Fatalf("expected nil ReadRawPaths on nil session, got %v", got)
	}
	jsStore := NewJobSessionStore()
	if got := jsStore.JobRawReads("missing"); got != nil {
		t.Fatalf("expected nil JobRawReads on missing job, got %v", got)
	}
	_, sess, err := jsStore.Mint("j-raw", "w-1", RoleReviewer, "/tmp/wt", time.Now().Add(time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	sess.RecordRawRead("")
	if got := sess.ReadRawPaths(); got != nil {
		t.Fatalf("expected nil ReadRawPaths when no paths recorded, got %v", got)
	}
	sess.RecordRawRead("raw/2026/12/a.md")
	reads := jsStore.JobRawReads("j-raw")
	if _, ok := reads["raw/2026/12/a.md"]; !ok || len(reads) != 1 {
		t.Fatalf("unexpected JobRawReads: %v", reads)
	}
	delete(reads, "raw/2026/12/a.md")
	if _, ok := sess.ReadRawPaths()["raw/2026/12/a.md"]; !ok {
		t.Fatal("ReadRawPaths must return an isolated copy")
	}
}
