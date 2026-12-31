package auth

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubVerifier struct {
	tokens map[string]*Principal
}

func (s *stubVerifier) VerifyBearer(_ context.Context, raw string) (*Principal, time.Time, error) {
	if p, ok := s.tokens[raw]; ok {
		return p, time.Time{}, nil
	}
	return nil, time.Time{}, ErrUnauthorized
}

func TestPrincipalScopesAndEffectiveTrust(t *testing.T) {
	var nilP *Principal
	if nilP.HasScope(ScopeRead) {
		t.Fatal("nil principal should not have scope")
	}
	pRead := &Principal{ActorID: "a", TrustLevel: TrustOwnerTrusted, Scopes: []string{ScopeRead}}
	if !pRead.HasScope(ScopeRead) || pRead.HasScope(ScopeIngest) {
		t.Fatal("scope check mismatch")
	}
	pAdmin := &Principal{ActorID: "owner", TrustLevel: TrustOwnerTrusted, Scopes: []string{ScopeAdmin}}
	if !pAdmin.HasScope(ScopeIngest) || !pAdmin.HasScope(ScopePropose) {
		t.Fatal("admin should imply all scopes")
	}
	if !IsValidScope(ScopeIngest) || IsValidScope("bogus") {
		t.Fatal("IsValidScope mismatch")
	}
	if !IsValidTrustLevel(TrustOwnerTrusted) || IsValidTrustLevel("root") {
		t.Fatal("IsValidTrustLevel mismatch")
	}
	if MinTrust() != TrustExternalUntrusted || MinTrust(TrustOwnerTrusted, "bogus") != TrustExternalUntrusted {
		t.Fatal("MinTrust must clamp empty/unknown to external_untrusted")
	}

	// Owner submitting external URL defaults to external_untrusted.
	if got := ComputeEffectiveSourceTrust(TrustOwnerTrusted, "https://example.org", true); got != TrustExternalUntrusted {
		t.Fatalf("expected external_untrusted when sourceURI is non-empty, got %q", got)
	}
	// Owner submitting self_authored=false defaults to external_untrusted.
	if got := ComputeEffectiveSourceTrust(TrustOwnerTrusted, "", false); got != TrustExternalUntrusted {
		t.Fatalf("expected external_untrusted when selfAuthored=false, got %q", got)
	}
	// Owner submitting self_authored=true with empty sourceURI and trusted refs -> owner_trusted.
	if got := ComputeEffectiveSourceTrust(TrustOwnerTrusted, "", true, TrustOwnerTrusted); got != TrustOwnerTrusted {
		t.Fatalf("expected owner_trusted, got %q", got)
	}
	// Untrusted source_ref downgrades owner proposal to external_untrusted.
	if got := ComputeEffectiveSourceTrust(TrustOwnerTrusted, "", true, TrustOwnerTrusted, TrustExternalUntrusted); got != TrustExternalUntrusted {
		t.Fatalf("expected source_ref to clamp trust to external_untrusted, got %q", got)
	}
	// Untrusted principal cannot self-elevate with selfAuthored=true.
	if got := ComputeEffectiveSourceTrust(TrustExternalUntrusted, "", true); got != TrustExternalUntrusted {
		t.Fatalf("untrusted principal elevated trust: %q", got)
	}
}

func TestJobSessionStoreLifecycleAndBudget(t *testing.T) {
	store := NewJobSessionStore()
	if _, _, err := store.Mint("", "w1", RoleCompiler, "/wt", time.Now().Add(time.Minute), 5); err == nil {
		t.Fatal("expected error with empty jobID")
	}
	if _, _, err := store.Mint("j1", "w1", "bad-role", "/wt", time.Now().Add(time.Minute), 5); err == nil {
		t.Fatal("expected error with invalid role")
	}

	tok1, sess1, err := store.Mint("j1", "w1", RoleCompiler, "/wt/1", time.Now().Add(time.Minute), 2)
	if err != nil || !sess1.CanMutate() || sess1.RemainingToolCalls() != 2 {
		t.Fatalf("Mint failed: %v %+v", err, sess1)
	}
	if rem, err := sess1.ConsumeToolCall(); err != nil || rem != 1 {
		t.Fatalf("ConsumeToolCall 1 = %d, %v", rem, err)
	}
	if rem, err := sess1.ConsumeToolCall(); err != nil || rem != 0 {
		t.Fatalf("ConsumeToolCall 2 = %d, %v", rem, err)
	}
	if _, err := sess1.ConsumeToolCall(); err != ErrToolBudgetExceeded {
		t.Fatalf("expected ErrToolBudgetExceeded, got %v", err)
	}

	// Re-minting for same jobID atomically revokes tok1 (e.g. retry_t1 or review phase transition).
	tok2, sess2, err := store.Mint("j1", "w1", RoleReviewer, "/wt/1", time.Now().Add(time.Minute), 0)
	if err != nil || sess2.CanMutate() {
		t.Fatalf("reviewer should be read-only: %v %+v", err, sess2)
	}
	if _, err := store.Verify(tok1); err == nil {
		t.Fatal("expected prior token tok1 to be revoked on re-mint")
	}
	if got, err := store.Verify(tok2); err != nil || got.Role != RoleReviewer {
		t.Fatalf("Verify(tok2) = %+v, %v", got, err)
	}
	store.RevokeForJob("j1")
	if _, err := store.Verify(tok2); err == nil {
		t.Fatal("expected tok2 revoked")
	}

	// Expired session auto-prunes on Verify.
	tokExp, _, err := store.Mint("j-exp", "w1", RoleConsolidator, "/wt/2", time.Now().Add(-time.Second), 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(tokExp); err == nil {
		t.Fatal("expected expired token error")
	}
	if _, err := store.Verify("not_a_job_token"); err == nil {
		t.Fatal("expected prefix check failure")
	}
}

func TestHotReloadCertLoader(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	if _, err := NewHotReloadCertLoader(certPath, keyPath); err == nil {
		t.Fatal("expected error when cert files do not exist")
	}
	if err := GenerateSelfSignedCertFiles(certPath, keyPath, "worker.internal", "127.0.0.1"); err != nil {
		t.Fatalf("GenerateSelfSignedCertFiles failed: %v", err)
	}
	loader, err := NewHotReloadCertLoader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewHotReloadCertLoader failed: %v", err)
	}
	c1, err := loader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c1 == nil {
		t.Fatalf("GetCertificate 1 = %v, %v", c1, err)
	}
	c2, err := loader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c2 != c1 {
		t.Fatal("expected cached certificate pointer when mtime unchanged")
	}

	// Regenerate cert and advance mtime to verify hot reload without restart.
	if err := GenerateSelfSignedCertFiles(certPath, keyPath, "renewed.internal"); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	c3, err := loader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c3 == c1 {
		t.Fatal("expected reloaded certificate pointer after mtime update")
	}
}

func TestGuardsAndMiddlewares(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := PrincipalFromTokenInfo(r.Context(), nil); p != nil {
			_, _ = w.Write([]byte(p.ActorID))
			return
		}
		if s := JobSessionFromTokenInfo(r.Context(), nil); s != nil {
			_, _ = w.Write([]byte(s.JobID + ":" + s.Role))
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	// 1. OriginGuard: empty allowed, matching allowed, mismatch 403.
	og := OriginGuard([]string{"https://wiki.example.com"}, okHandler)
	r1 := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	w1 := httptest.NewRecorder()
	og.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("empty Origin code = %d", w1.Code)
	}
	r2 := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r2.Header.Set("Origin", "https://wiki.example.com/")
	w2 := httptest.NewRecorder()
	og.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("allowed Origin code = %d", w2.Code)
	}
	r3 := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r3.Header.Set("Origin", "https://evil.tld")
	w3 := httptest.NewRecorder()
	og.ServeHTTP(w3, r3)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("evil Origin code = %d, want 403", w3.Code)
	}

	// 2. WorkerControlGuard + ParseAllowlistPrefixes.
	if _, err := ParseAllowlistPrefixes([]string{"bad-ip"}); err == nil {
		t.Fatal("expected ParseAllowlistPrefixes error on invalid IP")
	}
	if _, err := ParseAllowlistPrefixes([]string{"198.51.100.0/99"}); err == nil {
		t.Fatal("expected ParseAllowlistPrefixes error on invalid CIDR")
	}
	pfxs, err := ParseAllowlistPrefixes([]string{"127.0.0.1", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	wg := WorkerControlGuard("topsecret", pfxs, okHandler)

	reqBadIP := httptest.NewRequest(http.MethodPost, "/internal/jobs/claim", nil)
	reqBadIP.RemoteAddr = "203.0.113.9:4444"
	reqBadIP.Header.Set("Authorization", "Bearer topsecret")
	wBadIP := httptest.NewRecorder()
	wg.ServeHTTP(wBadIP, reqBadIP)
	if wBadIP.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed IP, got %d", wBadIP.Code)
	}

	reqBadSec := httptest.NewRequest(http.MethodPost, "/internal/jobs/claim", nil)
	reqBadSec.RemoteAddr = "198.51.100.5:4444"
	reqBadSec.Header.Set("Authorization", "Bearer wrong")
	wBadSec := httptest.NewRecorder()
	wg.ServeHTTP(wBadSec, reqBadSec)
	if wBadSec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong secret, got %d", wBadSec.Code)
	}

	reqGood := httptest.NewRequest(http.MethodPost, "/internal/jobs/claim", nil)
	reqGood.RemoteAddr = "198.51.100.5:4444"
	reqGood.Header.Set("Authorization", "Bearer topsecret")
	wGood := httptest.NewRecorder()
	wg.ServeHTTP(wGood, reqGood)
	if wGood.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid IP + secret, got %d", wGood.Code)
	}

	// 3. BearerHTTPGuard + NewMCPBearerMiddleware + NewWorkerMCPMiddleware.
	verifier := &stubVerifier{
		tokens: map[string]*Principal{
			"tok-read":   {ActorID: "reader", Scopes: []string{ScopeRead}, GrantID: "g1"},
			"tok-ingest": {ActorID: "ingester", Scopes: []string{ScopeIngest}, GrantID: "g2"},
		},
	}
	metaURL := "https://wiki.example.com/.well-known/oauth-protected-resource"
	bg := BearerHTTPGuard(verifier, metaURL, ScopeIngest, okHandler)

	wNoAuth := httptest.NewRecorder()
	bg.ServeHTTP(wNoAuth, httptest.NewRequest(http.MethodPost, "/api/v1/blobs", nil))
	if wNoAuth.Code != http.StatusUnauthorized || !strings.Contains(wNoAuth.Header().Get("WWW-Authenticate"), metaURL) {
		t.Fatalf("expected 401 with RFC 9728 WWW-Authenticate, got %d %q", wNoAuth.Code, wNoAuth.Header().Get("WWW-Authenticate"))
	}

	rReadOnly := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", nil)
	rReadOnly.Header.Set("Authorization", "Bearer tok-read")
	wForbidden := httptest.NewRecorder()
	bg.ServeHTTP(wForbidden, rReadOnly)
	if wForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing wiki:ingest scope, got %d", wForbidden.Code)
	}

	rIngest := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", nil)
	rIngest.Header.Set("Authorization", "Bearer tok-ingest")
	wOK := httptest.NewRecorder()
	bg.ServeHTTP(wOK, rIngest)
	if wOK.Code != http.StatusOK || wOK.Body.String() != "ingester" {
		t.Fatalf("expected 200 ingester, got %d %q", wOK.Code, wOK.Body.String())
	}

	mcpMW := NewMCPBearerMiddleware(verifier, metaURL)(okHandler)
	wMCP := httptest.NewRecorder()
	mcpMW.ServeHTTP(wMCP, rIngest)
	if wMCP.Code != http.StatusOK || wMCP.Body.String() != "ingester" {
		t.Fatalf("MCP bearer middleware = %d %q", wMCP.Code, wMCP.Body.String())
	}

	sessions := NewJobSessionStore()
	jTok, _, _ := sessions.Mint("job-99", "w1", RoleCompiler, "/wt", time.Now().Add(time.Minute), 10)
	workerMW := WorkerSourceIPGuard(pfxs, NewWorkerMCPMiddleware(sessions)(okHandler))
	rWorker := httptest.NewRequest(http.MethodPost, "/worker/mcp", nil)
	rWorker.RemoteAddr = "127.0.0.1:5555"
	rWorker.Header.Set("Authorization", "Bearer "+jTok)
	wWorker := httptest.NewRecorder()
	workerMW.ServeHTTP(wWorker, rWorker)
	if wWorker.Code != http.StatusOK || wWorker.Body.String() != "job-99:compiler" {
		t.Fatalf("worker MCP middleware = %d %q", wWorker.Code, wWorker.Body.String())
	}

	// WorkerSourceIPGuard rejects non-allowlisted IP with 403.
	rWorkerBadIP := httptest.NewRequest(http.MethodPost, "/worker/mcp", nil)
	rWorkerBadIP.RemoteAddr = "203.0.113.9:5555"
	rWorkerBadIP.Header.Set("Authorization", "Bearer "+jTok)
	wWorkerBadIP := httptest.NewRecorder()
	workerMW.ServeHTTP(wWorkerBadIP, rWorkerBadIP)
	if wWorkerBadIP.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from WorkerSourceIPGuard, got %d", wWorkerBadIP.Code)
	}

	// BearerHTTPGuard without metadata URL + invalid bearer token.
	bgPlain := BearerHTTPGuard(verifier, "", ScopeRead, okHandler)
	rInvalidTok := httptest.NewRequest(http.MethodGet, "/api", nil)
	rInvalidTok.Header.Set("Authorization", "Bearer invalid-tok")
	wInvalidTok := httptest.NewRecorder()
	bgPlain.ServeHTTP(wInvalidTok, rInvalidTok)
	if wInvalidTok.Code != http.StatusUnauthorized || wInvalidTok.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("expected plain Bearer WWW-Authenticate 401, got %d %q", wInvalidTok.Code, wInvalidTok.Header().Get("WWW-Authenticate"))
	}

	// NewBearerTransport clones request without mutating original headers.
	var capturedAuth string
	rt := NewBearerTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuth = req.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	}), "tok-xyz")
	origReq := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	if _, err := rt.RoundTrip(origReq); err != nil {
		t.Fatal(err)
	}
	if capturedAuth != "Bearer tok-xyz" || origReq.Header.Get("Authorization") != "" {
		t.Fatalf("NewBearerTransport auth=%q orig=%q", capturedAuth, origReq.Header.Get("Authorization"))
	}

	// CanMutate nil / consolidator / reviewer & RemainingToolCalls clamping.
	var nilSess *JobSession
	if nilSess.CanMutate() || (&JobSession{Role: RoleReviewer}).CanMutate() || !(&JobSession{Role: RoleConsolidator}).CanMutate() {
		t.Fatal("CanMutate role checks failed")
	}
	budgetSess := &JobSession{Role: RoleCompiler, MaxToolCalls: 1}
	_, _ = budgetSess.ConsumeToolCall()
	_, _ = budgetSess.ConsumeToolCall()
	if budgetSess.RemainingToolCalls() != 0 {
		t.Fatalf("expected RemainingToolCalls clamped to 0, got %d", budgetSess.RemainingToolCalls())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
