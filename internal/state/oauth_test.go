package state

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
)

func TestM4SessionsOIDCTransactionsOAuthLifecycleReplayAndHourlyGC(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 31, 2, 0, 0, 0, time.UTC)
	db.Now = func() time.Time { return now }

	// 1. Sessions: create, verify, delete, and expiry.
	if _, _, err := db.CreateSession(ctx, "", "o@example.com", time.Hour); err == nil {
		t.Fatal("expected CreateSession empty subject error")
	}
	rawSess, sessRec, err := db.CreateSession(ctx, "sub-owner-1", "owner@example.com", time.Hour)
	if err != nil || sessRec.CSRFToken == "" {
		t.Fatalf("CreateSession = %+v, %v", sessRec, err)
	}
	gotSess, err := db.VerifySession(ctx, rawSess)
	if err != nil || gotSess.Subject != "sub-owner-1" || gotSess.CSRFToken != sessRec.CSRFToken {
		t.Fatalf("VerifySession = %+v, %v", gotSess, err)
	}
	if _, err := db.VerifySession(ctx, "bad-prefix"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad session prefix, got %v", err)
	}
	if err := db.DeleteSession(ctx, rawSess); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSession(ctx, "noop"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.VerifySession(ctx, rawSess); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected deleted session rejected, got %v", err)
	}

	// 2. OIDC transactions: wrong cookie_bind_token MUST fail without burning pending transaction!
	if err := db.CreateOIDCTransaction(ctx, "", "n", "v", "", "b", time.Minute); err == nil {
		t.Fatal("expected CreateOIDCTransaction validation error")
	}
	if err := db.CreateOIDCTransaction(ctx, "state-1", "nonce-1", "verifier-1", "client_id=c1", "bind-secret-1", 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeOIDCTransaction(ctx, "state-1", "wrong-bind-token"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on wrong bind token, got %v", err)
	}
	// Legitimate caller with matching bind-secret-1 still succeeds!
	oidcTx, err := db.ConsumeOIDCTransaction(ctx, "state-1", "bind-secret-1")
	if err != nil || oidcTx.Nonce != "nonce-1" || oidcTx.AuthReqJSON != "client_id=c1" {
		t.Fatalf("ConsumeOIDCTransaction = %+v, %v", oidcTx, err)
	}
	// Second consumption fails (single-use).
	if _, err := db.ConsumeOIDCTransaction(ctx, "state-1", "bind-secret-1"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected single-use OIDC transaction rejection on replay, got %v", err)
	}

	// 3. OAuth client validation: reject wiki:admin, non-https/non-loopback redirect URIs, fragments, wildcards, and CIMD secrets.
	for _, badURI := range []string{
		"",
		" https://app.example.com/cb",
		"https://app.example.com/cb#frag",
		"https://*.example.com/cb",
		"https://user:pass@app.example.com/cb",
		"http://app.example.com/cb",
		"/relative/cb",
	} {
		if err := ValidateOAuthRedirectURI(badURI); err == nil {
			t.Fatalf("expected redirect_uri %q rejected", badURI)
		}
	}
	for _, okURI := range []string{
		"https://claude.ai/api/mcp/auth_callback",
		"http://127.0.0.1:54321/callback",
		"http://localhost:8989/cb",
	} {
		if err := ValidateOAuthRedirectURI(okURI); err != nil {
			t.Fatalf("expected redirect_uri %q accepted, got %v", okURI, err)
		}
	}
	if _, err := NormalizeOAuthScopes([]string{auth.ScopeRead, auth.ScopeAdmin}); err == nil {
		t.Fatal("expected wiki:admin rejected in NormalizeOAuthScopes")
	}
	if _, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "https://client.example/oauth.json", ClientKind: ClientKindCIMD, RawSecret: "forbidden",
		RedirectURIs: []string{"https://client.example/cb"},
	}); err == nil {
		t.Fatal("expected CIMD client with secret rejected")
	}

	// Static confidential client with generated secret + public CIMD client.
	staticCl, genSec, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID:       "static-connector",
		ClientName:     "Static Connector",
		ClientKind:     ClientKindStatic,
		GenerateSecret: true,
		RedirectURIs:   []string{"https://connector.example.com/cb"},
		AllowedScopes:  []string{auth.ScopeRead, auth.ScopePropose, ScopeOfflineAccess},
		TrustLevel:     auth.TrustOwnerTrusted,
	})
	if err != nil || genSec == "" || !staticCl.HasSecret || !staticCl.VerifySecret(genSec) || staticCl.VerifySecret("wrong") {
		t.Fatalf("UpsertOAuthClient static = %+v, sec=%q, err=%v", staticCl, genSec, err)
	}

	cimdCl, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID:     "https://ai.example.com/client.json",
		ClientName:   "AI Client",
		ClientKind:   ClientKindCIMD,
		RedirectURIs: []string{"https://ai.example.com/cb"},
		TrustLevel:   auth.TrustOwnerTrusted, // clamped to external_untrusted on initial CIMD creation!
		FetchedAt:    now,
	})
	if err != nil || cimdCl.TrustLevel != auth.TrustExternalUntrusted {
		t.Fatalf("expected CIMD client clamped to external_untrusted, got %+v (%v)", cimdCl, err)
	}

	// 4. Single-use Authorization Code + Replay detection.
	rawCode, err := db.CreateOAuthAuthCode(ctx, staticCl.ClientID, "https://connector.example.com/cb", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead, ScopeOfflineAccess}, "s256-challenge-xyz", "sub-owner-1", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	codeRec, replayed, err := db.ConsumeOAuthAuthCode(ctx, rawCode)
	if err != nil || replayed || codeRec.CodeChallenge != "s256-challenge-xyz" {
		t.Fatalf("ConsumeOAuthAuthCode = %+v, replayed=%v, err=%v", codeRec, replayed, err)
	}
	_, replayed2, err := db.ConsumeOAuthAuthCode(ctx, rawCode)
	if err != nil || !replayed2 {
		t.Fatalf("expected replayed=true on second ConsumeOAuthAuthCode, got %v (%v)", replayed2, err)
	}

	// 5. Refresh Token Rotation + Family Replay Revocation!
	famID := "fam-test-1"
	rt1, err := db.CreateOAuthRefreshToken(ctx, famID, staticCl.ClientID, "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead, ScopeOfflineAccess}, "sub-owner-1", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Normal rotation RT1 -> RT2: family MUST NOT be marked revoked!
	rt2, rotRec, famRev, err := db.RotateOAuthRefreshToken(ctx, rt1, staticCl.ClientID, []string{auth.ScopeRead}, 24*time.Hour)
	if err != nil || famRev || rt2 == "" || rotRec.FamilyID != famID {
		t.Fatalf("RotateOAuthRefreshToken RT1->RT2 = %q, famRev=%v, err=%v", rt2, famRev, err)
	}
	snap1, err := db.LoadRevocationSnapshot(ctx)
	if err != nil || len(snap1.RevokedFamilies) != 0 {
		t.Fatalf("expected 0 revoked families after normal rotation, got %+v (%v)", snap1, err)
	}

	// Replay of already-rotated RT1 MUST durably revoke the entire family (including RT2)!
	_, _, famRevReplay, err := db.RotateOAuthRefreshToken(ctx, rt1, staticCl.ClientID, nil, 24*time.Hour)
	if !errors.Is(err, auth.ErrUnauthorized) || !famRevReplay {
		t.Fatalf("expected ErrUnauthorized + familyRevoked=true on RT1 replay, got famRev=%v err=%v", famRevReplay, err)
	}
	// Subsequent attempt to use descendant RT2 MUST now also fail because the family was revoked!
	if _, _, _, err := db.RotateOAuthRefreshToken(ctx, rt2, staticCl.ClientID, nil, 24*time.Hour); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected descendant RT2 rejected after family replay revocation, got %v", err)
	}

	// RevokeJTI + RevokeOAuthClient + LoadRevocationSnapshot.
	if err := db.RevokeJTI(ctx, "jti-1", now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	revFams, err := db.RevokeOAuthClient(ctx, cimdCl.ClientID)
	if err != nil || len(revFams) != 0 {
		t.Fatalf("RevokeOAuthClient = %v, %v", revFams, err)
	}
	snap2, err := db.LoadRevocationSnapshot(ctx)
	if err != nil || len(snap2.RevokedClients) != 1 || len(snap2.RevokedFamilies) != 1 || len(snap2.RevokedJTIs) != 1 {
		t.Fatalf("LoadRevocationSnapshot = %+v, %v", snap2, err)
	}

	// 6. Hourly PurgeExpiredAuthState: purges expired sessions/OIDC/codes/JTIs/refresh tokens and unconsented >1h DCR clients,
	//    while preserving consented DCR clients and static clients!
	_, _, _ = db.CreateSession(ctx, "sub-exp", "e@example.com", 5*time.Minute)
	_ = db.CreateOIDCTransaction(ctx, "st-exp", "n", "v", "", "b", 5*time.Minute)
	_, _, _ = db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "dcr-unconsented", ClientKind: ClientKindDCR, RedirectURIs: []string{"http://127.0.0.1:9000/cb"},
	})
	_, _, _ = db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "dcr-consented", ClientKind: ClientKindDCR, RedirectURIs: []string{"http://127.0.0.1:9001/cb"},
	})
	_, _ = db.CreateOAuthRefreshToken(ctx, "fam-dcr-keep", "dcr-consented", "https://wiki.example.com/mcp", []string{auth.ScopeRead}, "sub-owner-1", 48*time.Hour)

	// Advance clock by 2 hours and sweep.
	now = now.Add(2 * time.Hour)
	purged, err := db.PurgeExpiredAuthState(ctx, now)
	if err != nil || purged < 4 {
		t.Fatalf("PurgeExpiredAuthState = %d, %v", purged, err)
	}
	if _, err := db.GetOAuthClient(ctx, "dcr-unconsented"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected unconsented >1h DCR client purged, got %v", err)
	}
	if _, err := db.GetOAuthClient(ctx, "dcr-consented"); err != nil {
		t.Fatalf("expected consented DCR client preserved, got %v", err)
	}
	clients, err := db.ListOAuthClients(ctx)
	if err != nil || len(clients) != 3 {
		t.Fatalf("expected 3 remaining clients (static, cimd, dcr-consented), got %d (%v)", len(clients), err)
	}

	// 7. Additional validation & error branches across sessions.go and oauth.go.
	if err := db.RevokeRefreshFamily(ctx, "fam-dcr-keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RevokeOAuthClient(ctx, "missing-client"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound revoking missing client, got %v", err)
	}
	if fams, err := db.RevokeOAuthClient(ctx, "dcr-consented"); err != nil || len(fams) != 1 {
		t.Fatalf("expected 1 revoked family on dcr-consented revoke, got %v (%v)", fams, err)
	}
	if _, _, err := db.ConsumeOAuthAuthCode(ctx, "bad-prefix"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on bad code prefix, got %v", err)
	}
	if _, _, _, err := db.RotateOAuthRefreshToken(ctx, "bad-prefix", "c", nil, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on bad refresh prefix, got %v", err)
	}
	rtWrongClient, _ := db.CreateOAuthRefreshToken(ctx, "", staticCl.ClientID, "https://wiki.example.com/mcp", nil, "sub", time.Minute)
	if _, _, _, err := db.RotateOAuthRefreshToken(ctx, rtWrongClient, "other-client", nil, 0); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on wrong client refresh, got %v", err)
	}
	for _, badOpts := range []UpsertOAuthClientOpts{
		{ClientID: ""},
		{ClientID: "x", ClientKind: "invalid"},
		{ClientID: "x", ClientKind: ClientKindStatic, TrustLevel: "bogus"},
		{ClientID: "x", ClientKind: ClientKindStatic},
	} {
		if _, _, err := db.UpsertOAuthClient(ctx, badOpts); err == nil {
			t.Fatalf("expected UpsertOAuthClient error for %+v", badOpts)
		}
	}
	if err := db.RevokeJTI(ctx, "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PurgeExpiredAuthState(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if recent, err := db.ListRecentJobSummaries(ctx, 0); err != nil || recent == nil && err != nil {
		t.Fatalf("ListRecentJobSummaries = %v", err)
	}
}

func TestM4StateAuditRegressions(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC)
	db.Now = func() time.Time { return now }

	// Setup static client.
	_, _, err = db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID:      "c-reg",
		ClientName:    "Regression Client",
		ClientKind:    ClientKindStatic,
		RedirectURIs:  []string{"http://127.0.0.1:8123/cb"},
		AllowedScopes: []string{auth.ScopeRead, auth.ScopePropose, ScopeOfflineAccess},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. M4-P0-3: Ungranted scope on RotateOAuthRefreshToken MUST NOT burn the refresh token or revoke the family.
	rtScope, err := db.CreateOAuthRefreshToken(ctx, "fam-scope", "c-reg", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead, ScopeOfflineAccess}, "sub-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, famRev, err := db.RotateOAuthRefreshToken(ctx, rtScope, "c-reg", []string{auth.ScopeAdmin}, time.Hour); !errors.Is(err, ErrInvalidScope) || famRev {
		t.Fatalf("M4-P0-3: expected ErrInvalidScope on wiki:admin scope, got famRev=%v err=%v", famRev, err)
	}
	if _, _, famRev, err := db.RotateOAuthRefreshToken(ctx, rtScope, "c-reg", []string{auth.ScopeIngest}, time.Hour); !errors.Is(err, ErrInvalidScope) || famRev {
		t.Fatalf("M4-P0-3: expected non-destructive error on ungranted scope, got famRev=%v err=%v", famRev, err)
	}
	if _, _, famRev, err := db.RotateOAuthRefreshToken(ctx, rtScope, "c-reg", []string{auth.ScopeRead}, time.Hour, func(*OAuthRefreshToken) error {
		return ErrInvalidTarget
	}); !errors.Is(err, ErrInvalidTarget) || famRev {
		t.Fatalf("M4-P0-3: expected non-destructive ErrInvalidTarget from checkFn, got famRev=%v err=%v", famRev, err)
	}
	rtScope2, _, famRev, err := db.RotateOAuthRefreshToken(ctx, rtScope, "c-reg", []string{auth.ScopeRead}, time.Hour)
	if err != nil || famRev || rtScope2 == "" {
		t.Fatalf("M4-P0-3: expected retry with valid scope to succeed, got rt=%q famRev=%v err=%v", rtScope2, famRev, err)
	}

	// 2. M4-P0-4: Rotated ancestor token retained across original expires_at so post-GC replay still revokes family;
	//    and revoked near-expiry family survives GC for >= 20m across restarts.
	rtNearExp, err := db.CreateOAuthRefreshToken(ctx, "fam-gc-replay", "c-reg", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead}, "sub-1", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(9 * time.Minute)
	rtChild, _, _, err := db.RotateOAuthRefreshToken(ctx, rtNearExp, "c-reg", nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Advance past rtNearExp's original 10m expires_at and run hourly GC.
	now = now.Add(2 * time.Minute)
	if _, err := db.PurgeExpiredAuthState(ctx, now); err != nil {
		t.Fatal(err)
	}
	// Replaying rtNearExp after GC MUST still detect replay and revoke fam-gc-replay (including rtChild)!
	if _, _, famRev, err := db.RotateOAuthRefreshToken(ctx, rtNearExp, "c-reg", nil, 24*time.Hour); !famRev || !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("M4-P0-4: expected post-GC replay of rotated RT1 to revoke family, got famRev=%v err=%v", famRev, err)
	}
	if _, _, _, err := db.RotateOAuthRefreshToken(ctx, rtChild, "c-reg", nil, 24*time.Hour); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("M4-P0-4: expected descendant RT2 rejected after post-GC family replay, got %v", err)
	}

	// Near-expiry revoked family must remain in LoadRevocationSnapshot for >= 20m even after original expires_at passes.
	_, err = db.CreateOAuthRefreshToken(ctx, "fam-revoked-keep", "c-reg", "https://wiki.example.com/mcp",
		[]string{auth.ScopeRead}, "sub-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeRefreshFamily(ctx, "fam-revoked-keep"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute) // past 1m expires_at, within 20m JWT grace window
	if _, err := db.PurgeExpiredAuthState(ctx, now); err != nil {
		t.Fatal(err)
	}
	snapKeep, err := db.LoadRevocationSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundFamKeep := false
	for _, fid := range snapKeep.RevokedFamilies {
		if fid == "fam-revoked-keep" {
			foundFamKeep = true
		}
	}
	if !foundFamKeep {
		t.Fatalf("M4-P0-4: expected fam-revoked-keep retained across GC within 20m JWT lifetime, got %+v", snapKeep.RevokedFamilies)
	}

	// 3. M4-P1-1: Re-adding a previously revoked static client clears revoked_at (while CIMD preserves revoked_at).
	if _, err := db.RevokeOAuthClient(ctx, "c-reg"); err != nil {
		t.Fatal(err)
	}
	reAddedStatic, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID:     "c-reg",
		ClientName:   "Regression Client Re-Added",
		ClientKind:   ClientKindStatic,
		RedirectURIs: []string{"http://127.0.0.1:8123/cb"},
	})
	if err != nil || reAddedStatic.RevokedAt != "" {
		t.Fatalf("M4-P1-1: expected static client re-add to clear RevokedAt, got %+v (%v)", reAddedStatic, err)
	}

	// 4. M4-P0-2: Unconsented CIMD client older than 24h is purged by PurgeExpiredAuthState, while revoked CIMD is kept.
	_, _, _ = db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "https://stale-cimd.example/c.json", ClientKind: ClientKindCIMD,
		RedirectURIs: []string{"https://stale-cimd.example/cb"}, FetchedAt: now,
	})
	_, _, _ = db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "https://revoked-cimd.example/c.json", ClientKind: ClientKindCIMD,
		RedirectURIs: []string{"https://revoked-cimd.example/cb"}, FetchedAt: now,
	})
	_, _ = db.RevokeOAuthClient(ctx, "https://revoked-cimd.example/c.json")
	// Refreshing revoked CIMD metadata preserves revoked_at.
	revCIMD, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "https://revoked-cimd.example/c.json", ClientKind: ClientKindCIMD,
		RedirectURIs: []string{"https://revoked-cimd.example/cb"}, FetchedAt: now,
	})
	if err != nil || revCIMD.RevokedAt == "" {
		t.Fatalf("expected revoked CIMD client to stay revoked on metadata refresh, got %+v (%v)", revCIMD, err)
	}

	now = now.Add(25 * time.Hour)
	if _, err := db.PurgeExpiredAuthState(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetOAuthClient(ctx, "https://stale-cimd.example/c.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("M4-P0-2: expected unconsented >24h CIMD client purged, got %v", err)
	}
	if _, err := db.GetOAuthClient(ctx, "https://revoked-cimd.example/c.json"); err != nil {
		t.Fatalf("M4-P0-2: expected explicitly revoked CIMD client preserved, got %v", err)
	}

	// 5. UpdateOAuthClientTrust & monotonic GetOAuthRevocationSeq.
	if err := db.UpdateOAuthClientTrust(ctx, "c-reg", "bogus"); err == nil {
		t.Fatal("expected UpdateOAuthClientTrust invalid trust error")
	}
	if err := db.UpdateOAuthClientTrust(ctx, "missing", auth.TrustOwnerTrusted); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing client trust update, got %v", err)
	}
	if err := db.UpdateOAuthClientTrust(ctx, "c-reg", auth.TrustOwnerTrusted); err != nil {
		t.Fatal(err)
	}
	updatedCl, err := db.GetOAuthClient(ctx, "c-reg")
	if err != nil || updatedCl.TrustLevel != auth.TrustOwnerTrusted {
		t.Fatalf("expected trust_level=owner_trusted, got %+v (%v)", updatedCl, err)
	}
	seq, err := db.GetOAuthRevocationSeq(ctx)
	if err != nil || seq <= 0 {
		t.Fatalf("expected positive oauth_revocation_seq, got %d (%v)", seq, err)
	}
}
