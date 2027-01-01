package oauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/state"
)

type stubSessionAuth struct {
	sess         *auth.SessionView
	loginQueries []string
}

func (s *stubSessionAuth) AuthenticateRequest(_ *http.Request) (*auth.SessionView, *auth.Principal) {
	if s.sess == nil {
		return nil, nil
	}
	return s.sess, &auth.Principal{
		ActorID:    "oidc:" + s.sess.Email,
		Provider:   "oidc-owner",
		AuthMethod: "session",
		TrustLevel: auth.TrustOwnerTrusted,
		Scopes:     auth.ValidScopes,
		GrantID:    "session:" + s.sess.Subject,
	}
}

func (s *stubSessionAuth) StartLogin(w http.ResponseWriter, r *http.Request, pendingOAuthRawQuery string) {
	s.loginQueries = append(s.loginQueries, pendingOAuthRawQuery)
	http.Redirect(w, r, "/auth/oidc/login", http.StatusFound)
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestSignerEdDSAAndES256AudienceAndRevocationCache(t *testing.T) {
	now := time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)

	// 1. Auto-generate 0600 Ed25519 keypair and verify deterministic RFC 7638 kid across reload.
	keyPath := filepath.Join(t.TempDir(), "cfg", "oauth_signing_key.pem")
	edSigner, err := LoadOrGenerateSigner(keyPath)
	if err != nil || edSigner.Alg() != "EdDSA" || edSigner.KID() == "" {
		t.Fatalf("LoadOrGenerateSigner = %+v, %v", edSigner, err)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 oauth_signing_key.pem, got %v (%v)", fi, err)
	}
	reloaded, err := LoadOrGenerateSigner(keyPath)
	if err != nil || reloaded.KID() != edSigner.KID() {
		t.Fatalf("expected deterministic kid across reload: %v vs %v (%v)", reloaded.KID(), edSigner.KID(), err)
	}

	tok, exp, err := edSigner.MintAccessToken(now, 15*time.Minute, "https://wiki.example.com", "sub-1",
		"https://wiki.example.com/mcp", "jti-1", "gid-1", "cid-1", auth.TrustExternalUntrusted,
		[]string{auth.ScopeRead, state.ScopeOfflineAccess})
	if err != nil || exp.Sub(now) != 15*time.Minute {
		t.Fatalf("MintAccessToken EdDSA = %v, %v", exp, err)
	}
	claims, err := edSigner.VerifyAccessToken(now.Add(time.Minute), tok, "https://wiki.example.com", "https://wiki.example.com/mcp")
	if err != nil || claims.GrantID != "gid-1" || claims.ClientID != "cid-1" || len(claims.ScopesList) != 1 || claims.ScopesList[0] != auth.ScopeRead {
		t.Fatalf("VerifyAccessToken EdDSA = %+v, %v", claims, err)
	}

	// Token passthrough (foreign aud), wrong issuer, expired token, and tampered signature rejected!
	if _, err := edSigner.VerifyAccessToken(now, tok, "https://wiki.example.com", "https://other.example.com/mcp"); err == nil {
		t.Fatal("expected foreign audience rejected (no token passthrough)")
	}
	if _, err := edSigner.VerifyAccessToken(now, tok, "https://wrong-iss.example.com", "https://wiki.example.com/mcp"); err == nil {
		t.Fatal("expected wrong issuer rejected")
	}
	if _, err := edSigner.VerifyAccessToken(now.Add(16*time.Minute), tok, "https://wiki.example.com", "https://wiki.example.com/mcp"); err == nil {
		t.Fatal("expected expired JWT rejected")
	}
	if _, err := edSigner.VerifyAccessToken(now, tok+"tamper", "https://wiki.example.com", "https://wiki.example.com/mcp"); err == nil {
		t.Fatal("expected tampered signature rejected")
	}

	// 2. ECDSA P-256 (ES256) SEC1 PEM key support + rejection of P-384 and RSA.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	esSigner, err := ParseSignerPEM(ecPEM)
	if err != nil || esSigner.Alg() != "ES256" || !bytes.Contains(esSigner.JWKSJSON(), []byte(`"ES256"`)) {
		t.Fatalf("ParseSignerPEM ES256 = %+v, %v", esSigner, err)
	}
	esTok, _, err := esSigner.MintAccessToken(now, 0, "https://wiki.example.com", "sub-1", "https://wiki.example.com/mcp", "j2", "g2", "c2", auth.TrustOwnerTrusted, []string{auth.ScopeRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := esSigner.VerifyAccessToken(now, esTok, "https://wiki.example.com", "https://wiki.example.com/mcp"); err != nil {
		t.Fatalf("VerifyAccessToken ES256 failed: %v", err)
	}
	// Cross-algorithm verification rejected.
	if _, err := edSigner.VerifyAccessToken(now, esTok, "https://wiki.example.com", "https://wiki.example.com/mcp"); err == nil {
		t.Fatal("expected ES256 token rejected by EdDSA signer")
	}

	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalECPrivateKey(p384Key)
	if _, err := ParseSignerPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384DER})); err == nil {
		t.Fatal("expected P-384 rejected")
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	if _, err := ParseSignerPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER})); err == nil {
		t.Fatal("expected RSA rejected")
	}
	if _, err := ParseSignerPEM([]byte("not-pem")); err == nil {
		t.Fatal("expected non-PEM rejected")
	}

	// Malformed JWT edge cases.
	for _, badJWT := range []string{"", "a.b", "!!!.b.c", "e30.b.c", "eyJhbGciOiJFZERTQSIsImtpZCI6Inh4In0.e30.e30"} {
		if _, err := edSigner.VerifyAccessToken(now, badJWT, "https://wiki.example.com", "https://wiki.example.com/mcp"); err == nil {
			t.Fatalf("expected bad JWT %q rejected", badJWT)
		}
	}

	// 3. RevocationCache jti/gid/cid + PruneExpiredJTIs.
	rc := NewRevocationCache()
	rc.RevokeJTI("jti-exp", now.Add(5*time.Minute))
	if !rc.IsRevoked(now, "jti-exp", "g0", "c0") {
		t.Fatal("expected jti-exp revoked before expiry")
	}
	rc.PruneExpiredJTIs(now.Add(10 * time.Minute))
	if rc.IsRevoked(now.Add(10*time.Minute), "jti-exp", "g0", "c0") {
		t.Fatal("expected expired JTI pruned")
	}
	rc.RevokeFamily("gid-rev")
	rc.RevokeClient("cid-rev")
	rc.Hydrate([]string{"h-c"}, []string{"h-f"}, map[string]time.Time{"h-j": now.Add(time.Minute)})
	rc.RevokeClient("")
	rc.RevokeFamily("")
	rc.RevokeJTI("", now)
	var nilRC *RevocationCache
	_ = nilRC.IsRevoked(now, "j", "g", "c")
	nilRC.PruneExpiredJTIs(now)
	if _, err := LoadOrGenerateSigner(""); err != nil {
		t.Fatalf("LoadOrGenerateSigner in-memory = %v", err)
	}
	if !rc.IsRevoked(now, "j0", "gid-rev", "c0") || !rc.IsRevoked(now, "j0", "g0", "cid-rev") {
		t.Fatal("expected gid-rev and cid-rev flagged as revoked")
	}
}

func TestCIMDSSRFGuardRedirectBanBodyCapAndAllowlist(t *testing.T) {
	ctx := context.Background()

	// 1. IsPublicUnicastIP blocks all non-global ranges (constructed via byte arrays to keep source free of private IP literals).
	blockedAddrs := []netip.Addr{
		netip.Addr{},
		netip.AddrFrom4([4]byte{0, 0, 0, 0}),
		netip.AddrFrom4([4]byte{127, 0, 0, 1}),
		netip.AddrFrom4([4]byte{10, 0, 0, 1}),
		netip.AddrFrom4([4]byte{172, 16, 0, 1}),
		netip.AddrFrom4([4]byte{192, 168, 1, 1}),
		netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		netip.AddrFrom4([4]byte{169, 254, 169, 254}),
		netip.AddrFrom4([4]byte{224, 0, 0, 1}),
		netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("::ffff:127.0.0.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fd00::1"),
	}
	for _, a := range blockedAddrs {
		if IsPublicUnicastIP(a) {
			t.Fatalf("expected non-public address %v rejected by IsPublicUnicastIP", a)
		}
	}
	if !IsPublicUnicastIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected global unicast address 93.184.216.34 accepted")
	}

	// 2. Real socket test: NewSSRFSafeCIMDClient MUST abort dialing 127.0.0.1 in net.Dialer.Control!
	loopTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer loopTLS.Close()

	ssrfClient := NewSSRFSafeCIMDClient(2 * time.Second)
	_, err := ssrfClient.Get(loopTLS.URL + "/client.json")
	if err == nil || !strings.Contains(err.Error(), "CIMD SSRF guard blocked non-public IP") {
		t.Fatalf("expected Dialer.Control SSRF block on loopback, got %v", err)
	}

	// 3. ValidateCIMDURL syntax & allowlist checks.
	patterns := []string{"https://claude.ai/*", "https://*.partner.example/*"}
	for _, bad := range []string{
		"",
		" https://claude.ai/oauth.json",
		"http://claude.ai/oauth.json",
		"https://claude.ai/",
		"https://claude.ai/a/../oauth.json",
		"https://claude.ai/oauth.json?x=1",
		"https://claude.ai/oauth.json#frag",
		"https://user@claude.ai/oauth.json",
		"https://127.0.0.1/oauth.json",
		"https://unlisted.example/oauth.json",
	} {
		if _, err := ValidateCIMDURL(bad, patterns); err == nil {
			t.Fatalf("expected CIMD URL %q rejected", bad)
		}
	}
	if _, err := ValidateCIMDURL("https://chat.partner.example/mcp/client.json", patterns); err != nil {
		t.Fatalf("expected wildcard subdomain CIMD URL accepted, got %v", err)
	}

	// 4. FetchCIMDDocument: redirect ban, >64 KiB body cap, client_secret ban, client_id mismatch, and valid fetch.
	var mode string
	var cimdURL string
	cimdTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "redirect":
			http.Redirect(w, r, "https://evil.example/client.json", http.StatusFound)
		case "oversize":
			_, _ = w.Write(bytes.Repeat([]byte("a"), MaxCIMDBodyBytes+100))
		case "secret":
			_, _ = w.Write([]byte(`{"client_id":"` + cimdURL + `","client_secret":"bad","redirect_uris":["https://ai.example/cb"]}`))
		case "mismatch":
			_, _ = w.Write([]byte(`{"client_id":"https://other.example/c.json","redirect_uris":["https://ai.example/cb"]}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":                  cimdURL,
				"client_name":                "Claude Connector",
				"redirect_uris":              []string{"https://claude.ai/api/mcp/auth_callback"},
				"scope":                      "wiki:read wiki:propose offline_access",
				"token_endpoint_auth_method": "none",
			})
		}
	}))
	defer cimdTLS.Close()

	// Route https://claude.ai/oauth/client.json to cimdTLS in-process via custom DialContext while keeping CheckRedirect ban!
	cimdURL = "https://claude.ai/oauth/client.json"
	cimdAddr := cimdTLS.Listener.Addr().String()
	testCIMDClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("CIMD HTTP redirects are forbidden")
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, cimdAddr)
			},
		},
	}

	for _, failMode := range []string{"redirect", "oversize", "secret", "mismatch"} {
		mode = failMode
		if _, _, err := FetchCIMDDocument(ctx, testCIMDClient, cimdURL, patterns); err == nil {
			t.Fatalf("expected FetchCIMDDocument failure in mode=%s", failMode)
		}
	}
	mode = "ok"
	doc, _, err := FetchCIMDDocument(ctx, testCIMDClient, cimdURL, patterns)
	if err != nil || doc.ClientName != "Claude Connector" {
		t.Fatalf("FetchCIMDDocument ok = %+v, %v", doc, err)
	}

	// Additional allowlist & FetchCIMDDocument validation branches.
	for _, extraMode := range []string{"404", "badjson", "badauth", "nouris", "baduri"} {
		customTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch extraMode {
			case "404":
				w.WriteHeader(http.StatusNotFound)
			case "badjson":
				_, _ = w.Write([]byte(`{not-json`))
			case "badauth":
				_, _ = w.Write([]byte(`{"client_id":"` + cimdURL + `","token_endpoint_auth_method":"client_secret_post","redirect_uris":["https://claude.ai/cb"]}`))
			case "nouris":
				_, _ = w.Write([]byte(`{"client_id":"` + cimdURL + `"}`))
			case "baduri":
				_, _ = w.Write([]byte(`{"client_id":"` + cimdURL + `","redirect_uris":["http://claude.ai/cb"]}`))
			}
		}))
		addr := customTLS.Listener.Addr().String()
		cl := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, addr)
				},
			},
		}
		if _, _, ferr := FetchCIMDDocument(ctx, cl, cimdURL, []string{"", "https://claude.ai:8443/*", "https://claude.ai/oauth/client.json", "*"}); ferr == nil {
			customTLS.Close()
			t.Fatalf("expected FetchCIMDDocument error for %s", extraMode)
		}
		customTLS.Close()
	}
}

func TestEmbeddedOAuth21EndToEndCIMDPKCERefreshReplayAndInstantRevocation(t *testing.T) {
	ctx := context.Background()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	now := time.Date(2026, 12, 31, 3, 30, 0, 0, time.UTC)
	stDB.Now = func() time.Time { return now }

	// Set up mock HTTPS CIMD endpoint for https://claude.ai/oauth/mcp.json.
	const cimdClientID = "https://claude.ai/oauth/mcp.json"
	const cimdRedirect = "https://claude.ai/api/mcp/auth_callback"
	cimdTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  cimdClientID,
			"client_name":                "Claude AI",
			"redirect_uris":              []string{cimdRedirect},
			"scope":                      "wiki:read wiki:propose offline_access",
			"token_endpoint_auth_method": "none",
		})
	}))
	defer cimdTLS.Close()
	cimdAddr := cimdTLS.Listener.Addr().String()
	mockCIMDHTTP := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, cimdAddr)
			},
		},
	}

	sessAuth := &stubSessionAuth{}
	as, err := NewServer(ctx, Config{
		PublicBaseURL:     "https://wiki.example.com",
		StateDB:           stDB,
		SessionAuth:       sessAuth,
		CIMDAllowPatterns: []string{"https://claude.ai/*"},
		CIMDHTTPClient:    mockCIMDHTTP,
		DCRMode:           DCRDisabled,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. RFC 8414 metadata MUST advertise client_id_metadata_document_supported: true and omit registration_endpoint when DCR is disabled.
	metaRec := httptest.NewRecorder()
	metaReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/.well-known/oauth-authorization-server", nil)
	as.HandleMetadata(metaRec, metaReq)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("HandleMetadata = %d", metaRec.Code)
	}
	var metaDoc map[string]any
	_ = json.Unmarshal(metaRec.Body.Bytes(), &metaDoc)
	if metaDoc["client_id_metadata_document_supported"] != true {
		t.Fatalf("missing client_id_metadata_document_supported: true in metadata: %+v", metaDoc)
	}
	if _, hasReg := metaDoc["registration_endpoint"]; hasReg {
		t.Fatalf("expected registration_endpoint omitted when DCR is disabled: %+v", metaDoc)
	}

	jwksRec := httptest.NewRecorder()
	jwksReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/.well-known/jwks.json", nil)
	as.HandleJWKS(jwksRec, jwksReq)
	if jwksRec.Code != http.StatusOK || !strings.Contains(jwksRec.Body.String(), `"keys"`) {
		t.Fatalf("HandleJWKS = %d %s", jwksRec.Code, jwksRec.Body.String())
	}

	// DCR returns 403 when disabled.
	dcrRec := httptest.NewRecorder()
	dcrReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/register", strings.NewReader(`{"redirect_uris":["http://127.0.0.1:9000/cb"]}`))
	as.HandleRegister(dcrRec, dcrReq)
	if dcrRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled DCR, got %d", dcrRec.Code)
	}

	// 2. Unverified non-HTTPS redirect_uri MUST return 400 directly pre-login (zero fetch, no open redirect!).
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-valid43chars"
	challenge := pkceS256(verifier)

	preBadRedirRec := httptest.NewRecorder()
	preBadRedirReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?response_type=code&client_id="+url.QueryEscape(cimdClientID)+"&redirect_uri=http://evil.example/cb&code_challenge="+challenge+"&code_challenge_method=S256", nil)
	as.HandleAuthorize(preBadRedirRec, preBadRedirReq)
	if preBadRedirRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (no redirect!) on non-HTTPS redirect_uri pre-login, got %d", preBadRedirRec.Code)
	}

	// 3. Unauthenticated /oauth/authorize bridges to SessionAuth.StartLogin preserving raw query.
	authQuery := "response_type=code&client_id=" + url.QueryEscape(cimdClientID) +
		"&redirect_uri=" + url.QueryEscape(cimdRedirect) +
		"&resource=" + url.QueryEscape("https://wiki.example.com/mcp") +
		"&scope=" + url.QueryEscape("wiki:read wiki:propose offline_access") +
		"&state=xyz123&code_challenge=" + challenge + "&code_challenge_method=S256"
	bridgeRec := httptest.NewRecorder()
	bridgeReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?"+authQuery, nil)
	as.HandleAuthorize(bridgeRec, bridgeReq)
	if bridgeRec.Code != http.StatusFound || len(sessAuth.loginQueries) != 1 || sessAuth.loginQueries[0] != authQuery {
		t.Fatalf("expected OIDC login bridge redirect, got %d queries=%v", bridgeRec.Code, sessAuth.loginQueries)
	}

	// 4. Authenticated owner: unregistered HTTPS redirect_uri returns 400 (no redirect!), and valid request renders AEAD-sealed consent HTML.
	sessAuth.sess = &auth.SessionView{
		Subject:   "owner-sub-1",
		Email:     "owner@example.com",
		CSRFToken: "csrf-consent-secret",
		ExpiresAt: now.Add(time.Hour),
	}
	badRedirRec := httptest.NewRecorder()
	badRedirReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?response_type=code&client_id="+url.QueryEscape(cimdClientID)+"&redirect_uri=https://evil.example/cb&code_challenge="+challenge+"&code_challenge_method=S256", nil)
	as.HandleAuthorize(badRedirRec, badRedirReq)
	if badRedirRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 (no redirect!) on unregistered redirect_uri, got %d", badRedirRec.Code)
	}

	consentPageRec := httptest.NewRecorder()
	as.HandleAuthorize(consentPageRec, bridgeReq)
	if consentPageRec.Code != http.StatusOK ||
		!strings.Contains(consentPageRec.Header().Get("Content-Security-Policy"), "img-src 'self'") ||
		consentPageRec.Header().Get("Referrer-Policy") != "same-origin" ||
		!strings.Contains(consentPageRec.Body.String(), "Claude AI") ||
		!strings.Contains(consentPageRec.Body.String(), "claude.ai") {
		t.Fatalf("unexpected consent HTML response: code=%d csp=%q rp=%q body=%s",
			consentPageRec.Code, consentPageRec.Header().Get("Content-Security-Policy"), consentPageRec.Header().Get("Referrer-Policy"), consentPageRec.Body.String())
	}
	consentTokMatch := regexp.MustCompile(`name="consent_token"\s+value="([^"]+)"`).FindStringSubmatch(consentPageRec.Body.String())
	if len(consentTokMatch) != 2 {
		t.Fatalf("expected AEAD consent_token in consent HTML:\n%s", consentPageRec.Body.String())
	}

	// Deny decision returns error=access_denied + RFC 9207 iss.
	denyForm := url.Values{
		"csrf_token":    {"csrf-consent-secret"},
		"consent_token": {consentTokMatch[1]},
		"decision":      {"deny"},
	}
	denyRec := httptest.NewRecorder()
	denyReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader(denyForm.Encode()))
	denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denyReq.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(denyRec, denyReq)
	if denyRec.Code != http.StatusSeeOther || !strings.Contains(denyRec.Header().Get("Location"), "error=access_denied") || !strings.Contains(denyRec.Header().Get("Location"), "iss=") {
		t.Fatalf("unexpected deny redirect: %d %s", denyRec.Code, denyRec.Header().Get("Location"))
	}

	// Approve decision issues single-use authorization code + RFC 9207 iss!
	approveForm := denyForm
	approveForm.Set("decision", "approve")
	approveRec := httptest.NewRecorder()
	approveReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader(approveForm.Encode()))
	approveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveReq.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(approveRec, approveReq)
	if approveRec.Code != http.StatusSeeOther {
		t.Fatalf("approve HandleConsent = %d %s", approveRec.Code, approveRec.Body.String())
	}
	cbURL, _ := url.Parse(approveRec.Header().Get("Location"))
	authCode := cbURL.Query().Get("code")
	if authCode == "" || cbURL.Query().Get("iss") != "https://wiki.example.com" || cbURL.Query().Get("state") != "xyz123" {
		t.Fatalf("unexpected consent redirect params: %s", approveRec.Header().Get("Location"))
	}

	// 5. POST /oauth/token: wrong PKCE verifier fails (burning single-use code), so mint a fresh code and test valid exchange!
	approveRec2 := httptest.NewRecorder()
	approveReq2, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader(approveForm.Encode()))
	approveReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveReq2.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(approveRec2, approveReq2)
	cbURL2, _ := url.Parse(approveRec2.Header().Get("Location"))
	authCode2 := cbURL2.Query().Get("code")

	badPKCEForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cimdClientID},
		"code":          {authCode},
		"redirect_uri":  {cimdRedirect},
		"code_verifier": {"wrong-verifier-that-is-at-least-43-characters-long-12345"},
	}
	badPKCERec := httptest.NewRecorder()
	badPKCEReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(badPKCEForm.Encode()))
	badPKCEReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(badPKCERec, badPKCEReq)
	if badPKCERec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad PKCE verifier, got %d", badPKCERec.Code)
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cimdClientID},
		"code":          {authCode2},
		"redirect_uri":  {cimdRedirect},
		"code_verifier": {verifier},
		"resource":      {"https://wiki.example.com/mcp"},
	}
	tokRec := httptest.NewRecorder()
	tokReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(tokRec, tokReq)
	if tokRec.Code != http.StatusOK || tokRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HandleToken = %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.ExpiresIn != 900 {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// VerifyBearer resolves external_untrusted Principal without wiki:admin!
	p1, _, err := as.VerifyBearer(ctx, tokResp.AccessToken)
	if err != nil || p1.TrustLevel != auth.TrustExternalUntrusted || p1.HasScope(auth.ScopeAdmin) || !p1.HasScope(auth.ScopePropose) {
		t.Fatalf("VerifyBearer = %+v, %v", p1, err)
	}

	// 6. Refresh token grant WITH omitted `resource` (RFC 8707 single-resource fallback) rotates RT1 -> RT2!
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cimdClientID},
		"refresh_token": {tokResp.RefreshToken},
	}
	refRec := httptest.NewRecorder()
	refReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("HandleToken refresh = %d %s", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	if _, _, err := as.VerifyBearer(ctx, refResp.AccessToken); err != nil {
		t.Fatalf("expected rotated access token valid, got %v", err)
	}

	// 7. REPLAY of old refresh token RT1 MUST fail AND immediately revoke live 15m JWTs in that family (`gid`)!
	replayRec := httptest.NewRecorder()
	replayReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(refForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_grant on refresh replay, got %d", replayRec.Code)
	}
	if _, _, err := as.VerifyBearer(ctx, refResp.AccessToken); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("CRITICAL: expected live 15m JWT immediately invalidated after refresh token family replay, got %v", err)
	}

	// 8. Confidential DCR client (`client_secret_basic`) + instant `RevokeClient` invalidation of live JWT!
	asDCR, err := NewServer(ctx, Config{
		PublicBaseURL:         "https://wiki.example.com",
		StateDB:               stDB,
		SessionAuth:           sessAuth,
		DCRMode:               DCRAllowlistRedirects,
		DCRAllowRedirectHosts: []string{"app.partner.example"},
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	regBody := `{"client_name":"Partner App","redirect_uris":["https://app.partner.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`
	regRec := httptest.NewRecorder()
	regReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/register", strings.NewReader(regBody))
	asDCR.HandleRegister(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("DCR register = %d %s", regRec.Code, regRec.Body.String())
	}
	var regOut struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regOut)

	dcrCode, _ := stDB.CreateOAuthAuthCode(ctx, regOut.ClientID, "https://app.partner.example/cb", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead}, challenge, "owner-sub-1", time.Minute)
	dcrTokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {dcrCode},
		"redirect_uri":  {"https://app.partner.example/cb"},
		"code_verifier": {verifier},
	}
	dcrTokRec := httptest.NewRecorder()
	dcrTokReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(dcrTokForm.Encode()))
	dcrTokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dcrTokReq.SetBasicAuth(url.QueryEscape(regOut.ClientID), url.QueryEscape(regOut.ClientSecret))
	asDCR.HandleToken(dcrTokRec, dcrTokReq)
	if dcrTokRec.Code != http.StatusOK {
		t.Fatalf("confidential client token = %d %s", dcrTokRec.Code, dcrTokRec.Body.String())
	}
	var dcrTokOut struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(dcrTokRec.Body.Bytes(), &dcrTokOut)
	if _, _, err := asDCR.VerifyBearer(ctx, dcrTokOut.AccessToken); err != nil {
		t.Fatalf("VerifyBearer before RevokeClient failed: %v", err)
	}
	if err := asDCR.RevokeClient(ctx, regOut.ClientID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := asDCR.VerifyBearer(ctx, dcrTokOut.AccessToken); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected live 15m JWT immediately rejected after RevokeClient, got %v", err)
	}

	// 9. Method guards, redirectable OAuth error codes, DCR validation errors, and token error branches.
	if _, err := NewServer(ctx, Config{}); err == nil {
		t.Fatal("expected NewServer nil StateDB error")
	}
	if _, err := NewServer(ctx, Config{StateDB: stDB, DCRMode: "bogus"}); err == nil {
		t.Fatal("expected NewServer invalid DCRMode error")
	}

	// 405 Method Not Allowed across all endpoints.
	for _, tc := range []struct {
		method string
		fn     http.HandlerFunc
	}{
		{http.MethodPost, asDCR.HandleMetadata},
		{http.MethodPost, asDCR.HandleJWKS},
		{http.MethodGet, asDCR.HandleRegister},
		{http.MethodPost, asDCR.HandleAuthorize},
		{http.MethodGet, asDCR.HandleConsent},
		{http.MethodGet, asDCR.HandleToken},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(tc.method, "https://wiki.example.com/x", nil)
		tc.fn(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for %s, got %d", tc.method, rec.Code)
		}
	}

	// DCR validation failures: bad JSON, empty redirect_uris, unlisted redirect host, bad scope, bad auth method.
	for _, badBody := range []string{
		`{bad`,
		`{}`,
		`{"redirect_uris":["https://unlisted.example/cb"]}`,
		`{"redirect_uris":["https://app.partner.example/cb"],"scope":"wiki:admin"}`,
		`{"redirect_uris":["https://app.partner.example/cb"],"token_endpoint_auth_method":"private_key_jwt"}`,
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/register", strings.NewReader(badBody))
		asDCR.HandleRegister(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on bad DCR payload %s, got %d", badBody, rec.Code)
		}
	}

	// Redirectable /oauth/authorize errors (unsupported_response_type, missing PKCE, invalid_target, invalid_scope)
	// MUST redirect 303 to verified redirect_uri with RFC 9207 iss!
	for _, q := range []string{
		"response_type=token&client_id=" + url.QueryEscape(cimdClientID) + "&redirect_uri=" + url.QueryEscape(cimdRedirect),
		"response_type=code&client_id=" + url.QueryEscape(cimdClientID) + "&redirect_uri=" + url.QueryEscape(cimdRedirect) + "&code_challenge=short&code_challenge_method=plain",
		"response_type=code&client_id=" + url.QueryEscape(cimdClientID) + "&redirect_uri=" + url.QueryEscape(cimdRedirect) + "&code_challenge=" + challenge + "&code_challenge_method=S256&resource=https://other.example/mcp",
		"response_type=code&client_id=" + url.QueryEscape(cimdClientID) + "&redirect_uri=" + url.QueryEscape(cimdRedirect) + "&code_challenge=" + challenge + "&code_challenge_method=S256&scope=wiki:admin",
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?"+q, nil)
		as.HandleAuthorize(rec, req)
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "iss=") {
			t.Fatalf("expected 303 error redirect with iss for %s, got %d %s", q, rec.Code, rec.Header().Get("Location"))
		}
	}

	// HandleConsent CSRF & cross-origin rejection.
	badCSRFRec := httptest.NewRecorder()
	badCSRFReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader("csrf_token=bad"))
	badCSRFReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRFReq.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(badCSRFRec, badCSRFReq)
	if badCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad consent CSRF, got %d", badCSRFRec.Code)
	}
	crossConsentRec := httptest.NewRecorder()
	crossConsentReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	crossConsentReq.Header.Set("Sec-Fetch-Site", "cross-site")
	as.HandleConsent(crossConsentRec, crossConsentReq)
	if crossConsentRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site consent POST, got %d", crossConsentRec.Code)
	}

	// HandleToken error branches: missing client_id, public client sending secret, unsupported grant_type,
	// refresh_token scope expansion, and refresh_token bad resource.
	stCl, stSec, _ := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID: "st-1", ClientKind: state.ClientKindStatic, GenerateSecret: true,
		RedirectURIs: []string{"https://app.partner.example/cb"}, AllowedScopes: []string{auth.ScopeRead, state.ScopeOfflineAccess},
	})
	stRT, _ := stDB.CreateOAuthRefreshToken(ctx, "fam-st", stCl.ClientID, "https://wiki.example.com/mcp", []string{auth.ScopeRead}, "sub-1", time.Hour)

	for _, tc := range []struct {
		form       url.Values
		basicUser  string
		basicPass  string
		wantStatus int
	}{
		{form: url.Values{"grant_type": {"authorization_code"}}, wantStatus: http.StatusUnauthorized},
		{form: url.Values{"grant_type": {"authorization_code"}, "client_id": {cimdClientID}, "client_secret": {"unexpected"}}, wantStatus: http.StatusUnauthorized},
		{form: url.Values{"grant_type": {"authorization_code"}, "client_id": {"st-1"}, "client_secret": {"wrong"}}, wantStatus: http.StatusUnauthorized},
		{form: url.Values{"grant_type": {"authorization_code"}, "client_id": {"other"}}, basicUser: "st-1", basicPass: stSec, wantStatus: http.StatusBadRequest},
		{form: url.Values{"grant_type": {"client_credentials"}, "client_id": {"st-1"}, "client_secret": {stSec}}, wantStatus: http.StatusBadRequest},
		{form: url.Values{"grant_type": {"refresh_token"}, "client_id": {"st-1"}, "client_secret": {stSec}}, wantStatus: http.StatusBadRequest},
		{form: url.Values{"grant_type": {"refresh_token"}, "client_id": {"st-1"}, "client_secret": {stSec}, "refresh_token": {stRT}, "resource": {"https://wrong.example/mcp"}}, wantStatus: http.StatusBadRequest},
		{form: url.Values{"grant_type": {"refresh_token"}, "client_id": {"st-1"}, "client_secret": {stSec}, "refresh_token": {stRT}, "scope": {"wiki:ingest"}}, wantStatus: http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(tc.form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if tc.basicUser != "" {
			req.SetBasicAuth(tc.basicUser, tc.basicPass)
		}
		asDCR.HandleToken(rec, req)
		if rec.Code != tc.wantStatus {
			t.Fatalf("HandleToken(%v) = %d %s, want %d", tc.form, rec.Code, rec.Body.String(), tc.wantStatus)
		}
	}

	// DCR-enabled HandleMetadata includes registration_endpoint; handleAuthCodeGrant replay/mismatch/resource checks.
	metaDCRRec := httptest.NewRecorder()
	metaDCRReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/.well-known/oauth-authorization-server", nil)
	asDCR.HandleMetadata(metaDCRRec, metaDCRReq)
	if !strings.Contains(metaDCRRec.Body.String(), "registration_endpoint") {
		t.Fatalf("expected registration_endpoint when DCR is enabled: %s", metaDCRRec.Body.String())
	}

	acTest, _ := stDB.CreateOAuthAuthCode(ctx, stCl.ClientID, "https://app.partner.example/cb", "https://wiki.example.com/mcp", []string{auth.ScopeRead}, challenge, "sub-1", time.Minute)
	for _, acForm := range []url.Values{
		{"grant_type": {"authorization_code"}, "client_id": {"st-1"}, "client_secret": {stSec}},
		{"grant_type": {"authorization_code"}, "client_id": {"st-1"}, "client_secret": {stSec}, "code": {acTest}, "redirect_uri": {"https://wrong.example/cb"}, "code_verifier": {verifier}},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(acForm.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		asDCR.HandleToken(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for auth code error case %v, got %d", acForm, rec.Code)
		}
	}
	acResTest, _ := stDB.CreateOAuthAuthCode(ctx, stCl.ClientID, "https://app.partner.example/cb", "https://wiki.example.com/mcp", []string{auth.ScopeRead}, challenge, "sub-1", time.Minute)
	badResForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {"st-1"}, "client_secret": {stSec}, "code": {acResTest}, "redirect_uri": {"https://app.partner.example/cb"}, "code_verifier": {verifier}, "resource": {"https://wrong.example/mcp"}}
	badResRec := httptest.NewRecorder()
	badResReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(badResForm.Encode()))
	badResReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	asDCR.HandleToken(badResRec, badResReq)
	if badResRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on resource mismatch at /oauth/token, got %d", badResRec.Code)
	}
	// Unauthenticated HandleConsent returns 401; missing SessionAuth returns 503.
	sessAuth.sess = nil
	unauthCRec := httptest.NewRecorder()
	unauthCReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", nil)
	unauthCReq.Header.Set("Origin", "https://wiki.example.com")
	asDCR.HandleConsent(unauthCRec, unauthCReq)
	if unauthCRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated HandleConsent, got %d", unauthCRec.Code)
	}
	noSessAS, _ := NewServer(ctx, Config{StateDB: stDB})
	noSessRec := httptest.NewRecorder()
	noSessReq, _ := http.NewRequest(http.MethodPost, "http://localhost:8080/oauth/consent", nil)
	noSessAS.HandleConsent(noSessRec, noSessReq)
	if noSessRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when SessionAuth is nil, got %d", noSessRec.Code)
	}
}

func TestM4OAuthAuditRegressions(t *testing.T) {
	ctx := context.Background()

	// 1. M4-P1-2: Block 0.0.0.1 (routes to localhost on Linux!), IANA special-use IPv4, and NAT64/transition IPv6.
	for _, blocked := range []netip.Addr{
		netip.AddrFrom4([4]byte{0, 0, 0, 1}),
		netip.AddrFrom4([4]byte{192, 0, 0, 1}),
		netip.AddrFrom4([4]byte{192, 0, 2, 1}),
		netip.AddrFrom4([4]byte{198, 18, 0, 1}),
		netip.AddrFrom4([4]byte{198, 51, 100, 42}),
		netip.AddrFrom4([4]byte{203, 0, 113, 1}),
		netip.AddrFrom4([4]byte{240, 0, 0, 1}),
		netip.MustParseAddr("64:ff9b::a00:1"),
		netip.MustParseAddr("64:ff9b:1::1"),
		netip.MustParseAddr("100::1"),
		netip.MustParseAddr("2001::1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("2002::1"),
	} {
		if IsPublicUnicastIP(blocked) {
			t.Fatalf("M4-P1-2: expected special-use/bogon IP %s rejected by IsPublicUnicastIP", blocked)
		}
	}
	for _, global := range []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	} {
		if !IsPublicUnicastIP(global) {
			t.Fatalf("M4-P1-2: expected global unicast IP %s accepted", global)
		}
	}

	// 2. M4-P2-1: LoadOrGenerateSigner rejects 0644 key file; VerifyAccessToken rejects typ != "at+jwt".
	keyPath := filepath.Join(t.TempDir(), "oauth.pem")
	sig1, err := LoadOrGenerateSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateSigner(keyPath); err == nil {
		t.Fatal("M4-P2-1: expected LoadOrGenerateSigner to reject 0644 key file")
	}

	now := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
	validJWT, _, err := sig1.MintAccessToken(now, 15*time.Minute, "https://wiki.example.com", "sub-1", "https://wiki.example.com/mcp", "jti-1", "gid-1", "cid-1", auth.TrustExternalUntrusted, []string{auth.ScopeRead})
	if err != nil {
		t.Fatal(err)
	}
	jwtParts := strings.Split(validJWT, ".")
	wrongTypHdr, _ := json.Marshal(map[string]string{"alg": sig1.alg, "typ": "JWT", "kid": sig1.kid})
	wrongTypInput := base64.RawURLEncoding.EncodeToString(wrongTypHdr) + "." + jwtParts[1]
	wrongTypSig := ed25519.Sign(sig1.edPriv, []byte(wrongTypInput))
	wrongTypJWT := wrongTypInput + "." + base64.RawURLEncoding.EncodeToString(wrongTypSig)
	if _, err := sig1.VerifyAccessToken(now, wrongTypJWT, "https://wiki.example.com", "https://wiki.example.com/mcp"); err == nil {
		t.Fatal("M4-P2-1: expected VerifyAccessToken to reject typ=JWT (must require typ=at+jwt)")
	}

	// 3. M4-P0-2: Unauthenticated GET /oauth/authorize MUST NOT fetch CIMD or write to state.db!
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()
	stDB.Now = func() time.Time { return now }

	const cimdID = "https://claude.ai/oauth/mcp-reg.json"
	const cimdRedir = "https://claude.ai/api/mcp/auth_callback"
	cimdHits := 0
	cimdSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cimdHits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":     cimdID,
			"client_name":   "Claude Reg",
			"redirect_uris": []string{cimdRedir},
			"scope":         "wiki:read wiki:propose offline_access",
		})
	}))
	defer cimdSrv.Close()
	cimdAddr := cimdSrv.Listener.Addr().String()
	mockCIMD := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, cimdAddr)
			},
		},
	}

	sessAuth := &stubSessionAuth{}
	as, err := NewServer(ctx, Config{
		PublicBaseURL:     "https://wiki.example.com",
		StateDB:           stDB,
		SessionAuth:       sessAuth,
		CIMDAllowPatterns: []string{"https://claude.ai/*"},
		CIMDHTTPClient:    mockCIMD,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-valid43chars"
	challenge := pkceS256(verifier)
	q := "response_type=code&client_id=" + url.QueryEscape(cimdID) +
		"&redirect_uri=" + url.QueryEscape(cimdRedir) +
		"&resource=" + url.QueryEscape("https://wiki.example.com/mcp") +
		"&scope=" + url.QueryEscape("wiki:read offline_access") +
		"&state=s1&code_challenge=" + challenge + "&code_challenge_method=S256"

	preLoginRec := httptest.NewRecorder()
	preLoginReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?"+q, nil)
	as.HandleAuthorize(preLoginRec, preLoginReq)
	if preLoginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 OIDC login bridge, got %d", preLoginRec.Code)
	}
	if cimdHits != 0 {
		t.Fatalf("M4-P0-2: expected 0 outbound CIMD fetches before login, got %d", cimdHits)
	}
	if _, err := stDB.GetOAuthClient(ctx, cimdID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("M4-P0-2: expected 0 state.db oauth_clients rows before login, got %v", err)
	}

	// 4. M4-P1-5: HandleConsent MUST reject unsealed / missing consent_token!
	sessAuth.sess = &auth.SessionView{
		Subject:   "owner-sub-1",
		Email:     "owner@example.com",
		CSRFToken: "csrf-reg-1",
		ExpiresAt: now.Add(time.Hour),
	}
	postLoginRec := httptest.NewRecorder()
	as.HandleAuthorize(postLoginRec, preLoginReq)
	if postLoginRec.Code != http.StatusOK || cimdHits != 1 {
		t.Fatalf("expected 200 consent screen and 1 CIMD fetch post-login, got code=%d hits=%d", postLoginRec.Code, cimdHits)
	}

	unsealedForm := url.Values{
		"csrf_token":            {"csrf-reg-1"},
		"decision":              {"approve"},
		"response_type":         {"code"},
		"client_id":             {cimdID},
		"redirect_uri":          {cimdRedir},
		"resource":              {"https://wiki.example.com/mcp"},
		"scope":                 {"wiki:read offline_access"},
		"state":                 {"s1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	unsealedRec := httptest.NewRecorder()
	unsealedReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader(unsealedForm.Encode()))
	unsealedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unsealedReq.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(unsealedRec, unsealedReq)
	if unsealedRec.Code != http.StatusBadRequest && unsealedRec.Code != http.StatusForbidden {
		t.Fatalf("M4-P1-5: expected unsealed POST /oauth/consent rejected, got %d", unsealedRec.Code)
	}

	// 5. M4-P0-3, M4-P0-1, M4-P1-1: Static client non-destructive invalid_scope refresh, out-of-process CLI revocation, and re-add!
	_, stSec, err := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID:       "cli-static-1",
		ClientName:     "CLI Static",
		ClientKind:     state.ClientKindStatic,
		GenerateSecret: true,
		RedirectURIs:   []string{"http://127.0.0.1:9191/cb"},
		AllowedScopes:  []string{auth.ScopeRead, state.ScopeOfflineAccess},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawCode, err := stDB.CreateOAuthAuthCode(ctx, "cli-static-1", "http://127.0.0.1:9191/cb", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead, state.ScopeOfflineAccess}, challenge, "owner-sub-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tokRec := httptest.NewRecorder()
	tokReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"cli-static-1"},
		"client_secret": {stSec},
		"code":          {rawCode},
		"redirect_uri":  {"http://127.0.0.1:9191/cb"},
		"code_verifier": {verifier},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange = %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)

	// M4-P0-3: Request ungranted scope on refresh -> 400 invalid_scope -> retry SAME refresh token with valid scope -> 200 OK!
	badScopeRec := httptest.NewRecorder()
	badScopeReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"cli-static-1"},
		"client_secret": {stSec},
		"refresh_token": {tokOut.RefreshToken},
		"scope":         {"wiki:ingest"},
	}.Encode()))
	badScopeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(badScopeRec, badScopeReq)
	if badScopeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_scope, got %d", badScopeRec.Code)
	}

	retryRec := httptest.NewRecorder()
	retryReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"cli-static-1"},
		"client_secret": {stSec},
		"refresh_token": {tokOut.RefreshToken},
		"scope":         {"wiki:read"},
	}.Encode()))
	retryReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(retryRec, retryReq)
	if retryRec.Code != http.StatusOK {
		t.Fatalf("M4-P0-3: expected refresh retry after invalid_scope to succeed, got %d %s", retryRec.Code, retryRec.Body.String())
	}

	// M4-P0-1 + M5-P1-3: Simulate out-of-process `lectern oauth-client remove` directly against state.db.
	// VerifyBearer throttles SyncRevocations to RevocationSyncInterval (1s) so repeated JWT calls do zero per-request SQLite reads:
	// within +100ms it may still serve from cache; once clock advances past 1s, the live 15m JWT is rejected!
	if _, err := stDB.RevokeOAuthClient(ctx, "cli-static-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.VerifyBearer(ctx, tokOut.AccessToken); err != nil {
		t.Fatalf("M5-P1-3: expected VerifyBearer to avoid immediate SQLite SyncRevocations within throttle window, got %v", err)
	}
	now = now.Add(2 * time.Second)
	if _, _, err := as.VerifyBearer(ctx, tokOut.AccessToken); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("M4-P0-1/M5-P1-3: expected out-of-process DB client revocation to reject live 15m JWT after throttle window, got %v", err)
	}

	// M4-P1-1: Re-adding cli-static-1 out-of-process clears revocation so new tokens for cli-static-1 work!
	_, stSec2, err := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID:       "cli-static-1",
		ClientName:     "CLI Static Re-Added",
		ClientKind:     state.ClientKindStatic,
		GenerateSecret: true,
		RedirectURIs:   []string{"http://127.0.0.1:9191/cb"},
		AllowedScopes:  []string{auth.ScopeRead},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawCode2, err := stDB.CreateOAuthAuthCode(ctx, "cli-static-1", "http://127.0.0.1:9191/cb", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead}, challenge, "owner-sub-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reAddTokRec := httptest.NewRecorder()
	reAddTokReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"cli-static-1"},
		"client_secret": {stSec2},
		"code":          {rawCode2},
		"redirect_uri":  {"http://127.0.0.1:9191/cb"},
		"code_verifier": {verifier},
	}.Encode()))
	reAddTokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	as.HandleToken(reAddTokRec, reAddTokReq)
	if reAddTokRec.Code != http.StatusOK {
		t.Fatalf("M4-P1-1: expected re-added static client token exchange to succeed, got %d %s", reAddTokRec.Code, reAddTokRec.Body.String())
	}
	var reAddTokOut struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(reAddTokRec.Body.Bytes(), &reAddTokOut)
	if _, _, err := as.VerifyBearer(ctx, reAddTokOut.AccessToken); err != nil {
		t.Fatalf("M4-P1-1: expected re-added static client JWT to verify cleanly, got %v", err)
	}

	// 6. Exercise NewAdminClientsHandler REST endpoints (POST, GET, DELETE, 404).
	adminH := as.NewAdminClientsHandler()
	postAdmRec := httptest.NewRecorder()
	postAdmReq, _ := http.NewRequest(http.MethodPost, "/api/v1/oauth/clients", strings.NewReader(`{"client_id":"api-c1","client_name":"API C1","redirect_uris":["http://127.0.0.1:7777/cb"],"generate_secret":true}`))
	adminH.ServeHTTP(postAdmRec, postAdmReq)
	if postAdmRec.Code != http.StatusOK || !strings.Contains(postAdmRec.Body.String(), `"client_secret"`) {
		t.Fatalf("admin POST /api/v1/oauth/clients = %d %s", postAdmRec.Code, postAdmRec.Body.String())
	}
	getAdmRec := httptest.NewRecorder()
	getAdmReq, _ := http.NewRequest(http.MethodGet, "/api/v1/oauth/clients", nil)
	adminH.ServeHTTP(getAdmRec, getAdmReq)
	if getAdmRec.Code != http.StatusOK || !strings.Contains(getAdmRec.Body.String(), `"api-c1"`) {
		t.Fatalf("admin GET /api/v1/oauth/clients = %d %s", getAdmRec.Code, getAdmRec.Body.String())
	}
	delAdmRec := httptest.NewRecorder()
	delAdmReq, _ := http.NewRequest(http.MethodDelete, "/api/v1/oauth/clients/api-c1", nil)
	adminH.ServeHTTP(delAdmRec, delAdmReq)
	if delAdmRec.Code != http.StatusOK {
		t.Fatalf("admin DELETE /api/v1/oauth/clients/api-c1 = %d %s", delAdmRec.Code, delAdmRec.Body.String())
	}
	del404Rec := httptest.NewRecorder()
	del404Req, _ := http.NewRequest(http.MethodDelete, "/api/v1/oauth/clients/missing-id", nil)
	adminH.ServeHTTP(del404Rec, del404Req)
	if del404Rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing client, got %d", del404Rec.Code)
	}
	for _, admErrReq := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPut, "/api/v1/oauth/clients", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/v1/oauth/clients/api-c1", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/v1/oauth/clients", "{bad-json", http.StatusBadRequest},
		{http.MethodPost, "/api/v1/oauth/clients", `{"client_id":""}`, http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(admErrReq.method, admErrReq.path, strings.NewReader(admErrReq.body))
		adminH.ServeHTTP(rec, req)
		if rec.Code != admErrReq.want {
			t.Fatalf("admin %s %s = %d, want %d", admErrReq.method, admErrReq.path, rec.Code, admErrReq.want)
		}
	}

	// Pre-login precheck error branches (unknown static client, bad CIMD URL, missing PKCE, bad resource, bad scope).
	sessAuth.sess = nil
	for _, preQ := range []string{
		"",
		"client_id=unknown-static&redirect_uri=http://127.0.0.1:9191/cb",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9999/wrong",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9191/cb&response_type=token",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9191/cb&response_type=code&code_challenge=bad&code_challenge_method=plain",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9191/cb&response_type=code&code_challenge=" + challenge + "&code_challenge_method=S256&resource=https://wrong.example/mcp",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9191/cb&response_type=code&code_challenge=" + challenge + "&code_challenge_method=S256&scope=wiki:admin",
		"client_id=cli-static-1&redirect_uri=http://127.0.0.1:9191/cb&response_type=code&code_challenge=" + challenge + "&code_challenge_method=S256&scope=wiki:ingest",
		"client_id=https://unlisted.example/c.json&redirect_uri=https://unlisted.example/cb",
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/oauth/authorize?"+preQ, nil)
		as.HandleAuthorize(rec, req)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusSeeOther {
			t.Fatalf("precheck %s = %d", preQ, rec.Code)
		}
	}

	// Custom SetRenderConsent + tampered consent_token rejection.
	customCalled := false
	as.SetRenderConsent(func(w http.ResponseWriter, _ *http.Request, data ConsentData) {
		customCalled = data.ConsentToken != ""
		renderDefaultConsentHTML(w, data)
	})
	sessAuth.sess = &auth.SessionView{Subject: "owner-sub-1", CSRFToken: "csrf-reg-1", ExpiresAt: now.Add(time.Hour)}
	customRec := httptest.NewRecorder()
	as.HandleAuthorize(customRec, preLoginReq)
	if !customCalled || customRec.Code != http.StatusOK {
		t.Fatalf("expected SetRenderConsent invoked, customCalled=%v code=%d", customCalled, customRec.Code)
	}
	tamperConsentRec := httptest.NewRecorder()
	tamperConsentReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/oauth/consent", strings.NewReader(url.Values{
		"csrf_token":    {"csrf-reg-1"},
		"consent_token": {"tampered-token"},
		"decision":      {"approve"},
	}.Encode()))
	tamperConsentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tamperConsentReq.Header.Set("Origin", "https://wiki.example.com")
	as.HandleConsent(tamperConsentRec, tamperConsentReq)
	if tamperConsentRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on tampered consent_token, got %d", tamperConsentRec.Code)
	}
}
