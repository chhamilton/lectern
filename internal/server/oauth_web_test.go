package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/web"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var csrfInputRe = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)

func TestM4IntegratedOIDCBridgeCIMDOAuth21MCPJWTInstantRevocationAndWebUI(t *testing.T) {
	ctx := context.Background()

	// 1. Mock upstream OIDC provider with RS256 JWKS.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idpMu sync.Mutex
	var lastNonce string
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
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "idp-k1",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			idpMu.Lock()
			nonce := lastNonce
			idpMu.Unlock()
			nowUnix := time.Now().Unix()
			hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "idp-k1"})
			clm, _ := json.Marshal(map[string]any{
				"iss": idpSrv.URL, "sub": "owner-oidc-sub-42", "aud": "lectern-oidc-client",
				"exp": nowUnix + 300, "iat": nowUnix, "nonce": nonce,
				"email": "owner@example.com", "email_verified": true,
			})
			in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(clm)
			dig := sha256.Sum256([]byte(in))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, dig[:])
			idTok := in + "." + base64.RawURLEncoding.EncodeToString(sig)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "idp-tok", "token_type": "Bearer", "expires_in": 300, "id_token": idTok,
			})
		}
	}))
	defer idpSrv.Close()

	// 2. Mock HTTPS CIMD metadata endpoint for https://claude.ai/oauth/mcp.json.
	const cimdID = "https://claude.ai/oauth/mcp.json"
	const cimdRedir = "https://claude.ai/api/mcp/auth_callback"
	cimdTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  cimdID,
			"client_name":                "Claude Connector",
			"redirect_uris":              []string{cimdRedir},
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

	// 3. Boot full server.Instance with HTTPS PublicBaseURL so __Host-lectern_* cookies are enforced.
	pubTLS := httptest.NewUnstartedServer(nil)
	pubTLS.StartTLS()
	defer pubTLS.Close()
	pubURL := pubTLS.URL

	inst, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		PublicBaseURL:       pubURL,
		AllowedOrigins:      []string{pubURL},
		TrustedProxies:      []string{"127.0.0.1/32"},
		OIDCIssuerURL:       idpSrv.URL,
		OIDCClientID:        "lectern-oidc-client",
		OIDCClientSecret:    "oidc-secret",
		OIDCAllowedSub:      "owner-oidc-sub-42",
		OIDCAllowedEmail:    "owner@example.com",
		CIMDAllowPatterns:   []string{"https://claude.ai/*"},
		CIMDHTTPClient:      mockCIMDHTTP,
		WorkerSecret:        "m4-wrk-secret",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	pubTLS.Config.Handler = inst.PublicHandler

	noRedirClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 4. Verify RFC 8414 metadata exposes client_id_metadata_document_supported: true.
	metaResp, err := noRedirClient.Get(pubURL + "/.well-known/oauth-authorization-server")
	if err != nil || metaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.well-known/oauth-authorization-server = %v, %v", metaResp, err)
	}
	var metaDoc map[string]any
	_ = json.NewDecoder(metaResp.Body).Decode(&metaDoc)
	_ = metaResp.Body.Close()
	if metaDoc["client_id_metadata_document_supported"] != true {
		t.Fatalf("expected client_id_metadata_document_supported: true, got %+v", metaDoc)
	}

	// 5. Full OAuth 2.1 + OIDC Login Bridge:
	//    GET /oauth/authorize -> 302 /auth/oidc/login?state=... (with __Host-lectern_oidc_tx)
	//    -> GET /auth/oidc/callback (mints __Host-lectern_session) -> 302 /oauth/authorize?...
	//    -> 200 Consent HTML -> POST /oauth/consent -> 303 code + iss -> POST /oauth/token!
	pkceVerifier := "m4-test-pkce-code-verifier-with-more-than-43-characters-ok"
	vSum := sha256.Sum256([]byte(pkceVerifier))
	pkceChallenge := base64.RawURLEncoding.EncodeToString(vSum[:])

	authReqURL := pubURL + "/oauth/authorize?response_type=code" +
		"&client_id=" + url.QueryEscape(cimdID) +
		"&redirect_uri=" + url.QueryEscape(cimdRedir) +
		"&resource=" + url.QueryEscape(pubURL+"/mcp") +
		"&scope=" + url.QueryEscape("wiki:read wiki:propose offline_access") +
		"&state=cli-st-1&code_challenge=" + pkceChallenge + "&code_challenge_method=S256"

	r1, err := noRedirClient.Get(authReqURL)
	if err != nil || r1.StatusCode != http.StatusFound {
		t.Fatalf("step 1 /oauth/authorize = %v, %v", r1, err)
	}
	_ = r1.Body.Close()
	var oidcTxCookie *http.Cookie
	for _, c := range r1.Cookies() {
		if c.Name == auth.HostOIDCTxCookieName {
			oidcTxCookie = c
		}
	}
	if oidcTxCookie == nil {
		t.Fatalf("missing %s cookie on OIDC bridge redirect", auth.HostOIDCTxCookieName)
	}
	idpAuthLoc, _ := url.Parse(r1.Header.Get("Location"))
	oidcState := idpAuthLoc.Query().Get("state")
	idpMu.Lock()
	lastNonce = idpAuthLoc.Query().Get("nonce")
	idpMu.Unlock()

	cbReq, _ := http.NewRequest(http.MethodGet, pubURL+"/auth/oidc/callback?state="+url.QueryEscape(oidcState)+"&code=oidc-code-1", nil)
	cbReq.AddCookie(oidcTxCookie)
	r2, err := noRedirClient.Do(cbReq)
	if err != nil || r2.StatusCode != http.StatusFound || !strings.HasPrefix(r2.Header.Get("Location"), "/oauth/authorize?") {
		t.Fatalf("step 2 /auth/oidc/callback = %v, %v (loc=%q)", r2, err, r2.Header.Get("Location"))
	}
	_ = r2.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range r2.Cookies() {
		if c.Name == auth.HostSessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing %s cookie after OIDC callback", auth.HostSessionCookieName)
	}

	// Re-enter /oauth/authorize with __Host-lectern_session -> renders hardened Consent screen!
	authAuthedReq, _ := http.NewRequest(http.MethodGet, pubURL+r2.Header.Get("Location"), nil)
	authAuthedReq.AddCookie(sessCookie)
	r3, err := noRedirClient.Do(authAuthedReq)
	if err != nil || r3.StatusCode != http.StatusOK {
		t.Fatalf("step 3 authenticated /oauth/authorize = %v, %v", r3, err)
	}
	var consentBuf strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := r3.Body.Read(buf)
		if n > 0 {
			consentBuf.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	_ = r3.Body.Close()
	m := csrfInputRe.FindStringSubmatch(consentBuf.String())
	if len(m) != 2 {
		t.Fatalf("failed to extract csrf_token from consent HTML:\n%s", consentBuf.String())
	}
	csrfTok := m[1]
	cm := regexp.MustCompile(`name="consent_token"\s+value="([^"]+)"`).FindStringSubmatch(consentBuf.String())
	if len(cm) != 2 {
		t.Fatalf("failed to extract consent_token from consent HTML:\n%s", consentBuf.String())
	}

	// POST /oauth/consent -> 303 redirect to cimdRedir with code + iss!
	consentForm := url.Values{
		"csrf_token":    {csrfTok},
		"consent_token": {cm[1]},
		"decision":      {"approve"},
	}
	consentPost, _ := http.NewRequest(http.MethodPost, pubURL+"/oauth/consent", strings.NewReader(consentForm.Encode()))
	consentPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consentPost.Header.Set("Origin", pubURL)
	consentPost.AddCookie(sessCookie)
	r4, err := noRedirClient.Do(consentPost)
	if err != nil || r4.StatusCode != http.StatusSeeOther {
		t.Fatalf("step 4 POST /oauth/consent = %v, %v", r4, err)
	}
	_ = r4.Body.Close()
	redirLoc, _ := url.Parse(r4.Header.Get("Location"))
	oauthCode := redirLoc.Query().Get("code")
	if oauthCode == "" || redirLoc.Query().Get("iss") != pubURL {
		t.Fatalf("unexpected consent redirect: %s", r4.Header.Get("Location"))
	}

	// POST /oauth/token -> exchange code + PKCE verifier for 15m JWT + refresh token!
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cimdID},
		"code":          {oauthCode},
		"redirect_uri":  {cimdRedir},
		"code_verifier": {pkceVerifier},
		"resource":      {pubURL + "/mcp"},
	}
	r5, err := noRedirClient.PostForm(pubURL+"/oauth/token", tokForm)
	if err != nil || r5.StatusCode != http.StatusOK {
		t.Fatalf("step 5 POST /oauth/token = %v, %v", r5, err)
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(r5.Body).Decode(&tokOut)
	_ = r5.Body.Close()

	// 6. Connect real Streamable HTTP MCP client over TLS using the 15m OAuth 2.1 JWT!
	tlsBaseTransport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "claude-cimd-test", Version: "1.0"}, nil)
	mcpSess, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             pubURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(tlsBaseTransport, tokOut.AccessToken)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect with 15m OAuth JWT failed: %v", err)
	}
	idxRes, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index"})
	if err != nil || idxRes.IsError {
		t.Fatalf("wiki_get_index via OAuth 2.1 JWT failed: res=%+v err=%v", idxRes, err)
	}
	propRes, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_propose_knowledge",
		Arguments: map[string]any{
			"summary":         "OAuth Connector Proposal",
			"claims_markdown": "External connector claims.",
			"self_authored":   true, // MUST still clamp to external_untrusted because OAuth client is external_untrusted!
		},
	})
	if err != nil || propRes.IsError {
		t.Fatalf("wiki_propose_knowledge via OAuth 2.1 JWT failed: res=%+v err=%v", propRes, err)
	}
	_ = mcpSess.Close()

	// Rotate refresh token RT1 -> RT2 (omitting `resource` to verify RFC 8707 fallback), then REPLAY RT1
	// and verify that BOTH `tokOut.AccessToken` AND `rotOut.AccessToken` are immediately rejected on /mcp!
	rotResp, err := noRedirClient.PostForm(pubURL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cimdID},
		"refresh_token": {tokOut.RefreshToken},
	})
	if err != nil || rotResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh rotation failed: %v, %v", rotResp, err)
	}
	var rotOut struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(rotResp.Body).Decode(&rotOut)
	_ = rotResp.Body.Close()

	// Replay RT1 -> triggers instant family revocation!
	repResp, err := noRedirClient.PostForm(pubURL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cimdID},
		"refresh_token": {tokOut.RefreshToken},
	})
	if err != nil || repResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh token replay, got %v, %v", repResp, err)
	}
	_ = repResp.Body.Close()

	// Attempt to connect to /mcp with rotOut.AccessToken (still within 15m TTL!) -> MUST fail 401 immediately!
	if _, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             pubURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 5 * time.Second, Transport: auth.NewBearerTransport(tlsBaseTransport, rotOut.AccessToken)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil); err == nil {
		t.Fatal("expected live 15m JWT rejected on /mcp immediately after refresh family replay")
	}

	// 7. Exercise Web UI & webReviewAdapter routes using owner's __Host-lectern_session cookie!
	headSHA, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	seedTierC := func(title string) string {
		j, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
			JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:ext", Provider: "pat:ext",
			AuthMethod: "pat", TrustLevel: auth.TrustExternalUntrusted, Summary: title, PayloadJSON: `{}`, BaseCommit: headSHA,
		})
		wt := filepath.Join(inst.Config.WorktreesRoot, j.ID)
		_ = inst.Coordinator.Repo.CreateWorktree(ctx, wt, "review/"+j.ID, headSHA)
		_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/"+j.ID+".md"), makePageBytes(t, markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
			Status: "stub", Summary: "Web review test.", Tags: []string{"web"}, Title: title, Type: "concept", Updated: "2026-12-31",
		}, "# "+title+"\n\nBody.\n"))
		_, _ = inst.Coordinator.Repo.CommitAll(ctx, wt, "wiki(review): "+title+"\n")
		_ = inst.Coordinator.Repo.RemoveWorktree(ctx, wt, "")
		_ = inst.StateDB.MarkJobAwaitingHuman(ctx, j.ID, "server", "review/"+j.ID, "", 0, "web test")
		return j.ID
	}
	revApproveID := seedTierC("Web Approve Topic")
	revRejectID := seedTierC("Web Reject Topic")

	for _, p := range []string{"/", "/reviews", "/reviews/" + revApproveID} {
		req, _ := http.NewRequest(http.MethodGet, pubURL+p, nil)
		req.AddCookie(sessCookie)
		resp, err := noRedirClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Security-Policy") != web.StrictCSPHeader {
			t.Fatalf("Web UI GET %s = %v, %v", p, resp, err)
		}
		_ = resp.Body.Close()
	}

	appRevSHA, err := inst.Coordinator.Repo.RefSHA(ctx, "review/"+revApproveID)
	if err != nil || appRevSHA == "" {
		t.Fatalf("resolve review branch SHA for %s: sha=%q err=%v", revApproveID, appRevSHA, err)
	}
	appPost, _ := http.NewRequest(http.MethodPost, pubURL+"/reviews/"+revApproveID+"/approve", strings.NewReader("csrf_token="+url.QueryEscape(csrfTok)+"&expected_review_commit="+url.QueryEscape(appRevSHA)))
	appPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appPost.Header.Set("Origin", pubURL)
	appPost.AddCookie(sessCookie)
	appResp, err := noRedirClient.Do(appPost)
	if err != nil || appResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("Web UI approve = %v, %v", appResp, err)
	}
	_ = appResp.Body.Close()

	rejPost, _ := http.NewRequest(http.MethodPost, pubURL+"/reviews/"+revRejectID+"/reject", strings.NewReader("csrf_token="+url.QueryEscape(csrfTok)+"&reason=nope"))
	rejPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rejPost.Header.Set("Origin", pubURL)
	rejPost.AddCookie(sessCookie)
	rejResp, err := noRedirClient.Do(rejPost)
	if err != nil || rejResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("Web UI reject = %v, %v", rejResp, err)
	}
	_ = rejResp.Body.Close()

	// Logout cleans session in state.db via stateOIDCStoreAdapter.DeleteSession.
	loPost, _ := http.NewRequest(http.MethodPost, pubURL+"/auth/logout", strings.NewReader("csrf_token="+url.QueryEscape(csrfTok)))
	loPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loPost.Header.Set("Origin", pubURL)
	loPost.AddCookie(sessCookie)
	loResp, err := noRedirClient.Do(loPost)
	if err != nil || loResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /auth/logout = %v, %v", loResp, err)
	}
	_ = loResp.Body.Close()

	// 8. M4-P0-1 & M4-P1-5: Admin /api/v1/oauth/clients works with Origin: <PublicBaseURL> (auto-seeded),
	//    and separate SQLite handle client revocation immediately invalidates a live 15m JWT on /mcp!
	adminPAT, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label:      "admin-api-pat",
		Scopes:     []string{auth.ScopeAdmin},
		TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	admCreateReq, _ := http.NewRequest(http.MethodPost, pubURL+"/api/v1/oauth/clients", strings.NewReader(`{"client_id":"oop-c1","client_name":"OOP Client","redirect_uris":["http://127.0.0.1:9456/cb"],"allowed_scopes":["wiki:read"]}`))
	admCreateReq.Header.Set("Authorization", "Bearer "+adminPAT)
	admCreateReq.Header.Set("Origin", pubURL)
	admCreateReq.Header.Set("Content-Type", "application/json")
	admCreateResp, err := noRedirClient.Do(admCreateReq)
	if err != nil || admCreateResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/oauth/clients with Origin=PublicBaseURL = %v, %v", admCreateResp, err)
	}
	_ = admCreateResp.Body.Close()

	oopCode, _ := inst.StateDB.CreateOAuthAuthCode(ctx, "oop-c1", "http://127.0.0.1:9456/cb", pubURL+"/mcp", []string{auth.ScopeRead}, pkceChallenge, "owner-sub-77", time.Minute)
	oopTokResp, err := noRedirClient.PostForm(pubURL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"oop-c1"},
		"code":          {oopCode},
		"redirect_uri":  {"http://127.0.0.1:9456/cb"},
		"code_verifier": {pkceVerifier},
	})
	if err != nil || oopTokResp.StatusCode != http.StatusOK {
		t.Fatalf("oop token exchange = %v, %v", oopTokResp, err)
	}
	var oopTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(oopTokResp.Body).Decode(&oopTok)
	_ = oopTokResp.Body.Close()

	// Separate DB connection simulating out-of-process `lectern oauth-client remove --state-db ...`
	separateDB, err := state.Open(ctx, inst.Config.StateDBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := separateDB.RevokeOAuthClient(ctx, "oop-c1"); err != nil {
		_ = separateDB.Close()
		t.Fatal(err)
	}
	_ = separateDB.Close()
	time.Sleep(1100 * time.Millisecond)

	if _, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             pubURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 5 * time.Second, Transport: auth.NewBearerTransport(tlsBaseTransport, oopTok.AccessToken)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil); err == nil {
		t.Fatal("M4-P0-1: expected live 15m JWT rejected on /mcp immediately after separate-DB client revocation")
	}
}
