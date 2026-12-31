package public

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mockCoordinator struct{}

func (m *mockCoordinator) SubmitSource(_ context.Context, p *auth.Principal, in SubmitSourceInput) (*EnqueueOutput, error) {
	return &EnqueueOutput{
		ChangeID:       "cid-src",
		Status:         state.StatusQueued,
		EffectiveTrust: auth.ComputeEffectiveSourceTrust(p.TrustLevel, in.SourceURI, in.SelfAuthored),
		RawPath:        "raw/2026/12/test--12345678.md",
	}, nil
}

func (m *mockCoordinator) ProposeKnowledge(_ context.Context, p *auth.Principal, _ ProposeKnowledgeInput) (*EnqueueOutput, error) {
	return &EnqueueOutput{
		ChangeID:       "cid-prop",
		Status:         state.StatusQueued,
		EffectiveTrust: p.TrustLevel,
		RawPath:        "raw/2026/12/proposal-test--12345678.md",
	}, nil
}

func (m *mockCoordinator) ProposePatch(_ context.Context, _ *auth.Principal, _ ProposePatchInput) (*PatchOutput, error) {
	return &PatchOutput{
		ChangeID:     "cid-patch",
		Status:       state.StatusCommitted,
		ReviewTier:   "A",
		ResultCommit: "sha-patched",
	}, nil
}

func TestPublicMCPToolsResourcesOutgoingRedLinksAndStatusSanitization(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	repo := gitops.NewRepo(repoDir)
	if err := repo.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"schema", "raw/2026/12", "wiki/entities", "wiki/concepts", "wiki/indices"} {
		_ = os.MkdirAll(filepath.Join(repoDir, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "schema/SCHEMA.md"), schema.DefaultSchemaMarkdown(), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "schema/policy.yaml"), schema.DefaultPolicyYAML(), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "raw/2026/12/src--11111111.md"), []byte("---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: owner_trusted\n---\nRaw\n"), 0o644)

	// postgres.md links BOTH to an existing page (mvcc.md -> resolved=true) AND an unresolved red link (future-sharding.md -> resolved=false)!
	pgHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"pg"}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "PostgreSQL database.", Tags: []string{"databases"}, Title: "PostgreSQL", Type: "entity", Updated: "2026-12-30",
	})
	_ = os.WriteFile(filepath.Join(repoDir, "wiki/entities/postgres.md"), append(pgHdr, []byte("# PostgreSQL\n\nUses [MVCC](../concepts/mvcc.md) and planned [Sharding](../concepts/future-sharding.md).\n")...), 0o644)

	mvccHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "Snapshot concurrency.", Tags: []string{"databases"}, Title: "MVCC", Type: "concept", Updated: "2026-12-30",
	})
	_ = os.WriteFile(filepath.Join(repoDir, "wiki/concepts/mvcc.md"), append(mvccHdr, []byte("# MVCC\n\nMultiversion isolation.\n")...), 0o644)

	if _, err := index.GenerateIndices(repoDir); err != nil {
		t.Fatal(err)
	}
	headSHA, err := repo.CommitAll(ctx, repoDir, "seed")
	if err != nil {
		t.Fatal(err)
	}

	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if err := idxDB.RebuildFull(ctx, repoDir, headSHA); err != nil {
		t.Fatal(err)
	}

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	fullPAT, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{
		Label:      "owner-all",
		Scopes:     []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest},
		TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	readOnlyPAT, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{
		Label:      "reader-only",
		Scopes:     []string{auth.ScopeRead},
		TrustLevel: auth.TrustExternalUntrusted,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create and lease a job with internal host path / stderr errors to verify M2-P1-1 sanitization in wiki_get_change_status!
	failedJob, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeIngestSource,
		SubmittedBy: "pat:owner-all",
		Provider:    "pat:owner-all",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustExternalUntrusted,
		Summary:     "Sanitized Error Check",
		PayloadJSON: `{}`,
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "internal-vm-host-4242", Roles: []string{"compile"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stDB.FailOrRequeueLease(ctx, failedJob.ID, "internal-vm-host-4242", "open /srv/lectern/worktrees/secret-host-dir/file.md: permission denied", false); err != nil {
		t.Fatal(err)
	}

	// Enqueue one pending job targeting wiki/entities/postgres.md so include_pending surfaces it via lightweight summary column.
	pendingJob, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeProposeKnowledge,
		SubmittedBy: "pat:owner-all",
		Provider:    "pat:owner-all",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustOwnerTrusted,
		Summary:     "PostgreSQL vacuum improvements",
		PayloadJSON: `{"summary":"PostgreSQL vacuum improvements"}`,
		TargetPaths: []string{"wiki/entities/postgres.md"},
		BaseCommit:  headSHA,
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()

	mux.Handle("/.well-known/oauth-protected-resource", ProtectedResourceMetadataHandler(ts.URL))
	mux.Handle("/mcp", NewHandler(Config{
		RepoRoot:       repoDir,
		PublicBaseURL:  ts.URL,
		AllowedOrigins: []string{ts.URL},
		IndexDB:        idxDB,
		StateDB:        stDB,
		Verifier:       stDB,
		Coordinator:    &mockCoordinator{},
	}))

	// 1. RFC 9728 metadata & unauthenticated 401 WWW-Authenticate check + Origin 403 check.
	metaResp, err := http.Get(ts.URL + "/.well-known/oauth-protected-resource")
	if err != nil || metaResp.StatusCode != http.StatusOK {
		t.Fatalf("metadata endpoint = %v, %v", metaResp, err)
	}
	_ = metaResp.Body.Close()

	unauthResp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource") {
		t.Fatalf("expected 401 with RFC 9728 WWW-Authenticate, got %d %q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}

	badOriginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	badOriginReq.Header.Set("Origin", "https://evil.tld")
	badOriginReq.Header.Set("Authorization", "Bearer "+fullPAT)
	badOriginResp, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin, got %d", badOriginResp.StatusCode)
	}

	// 2. Connect real MCP client with fullPAT and exercise all 3 resources and all 9 tools.
	connectClient := func(tok string) *mcp.ClientSession {
		cl := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
		sess, cerr := cl.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:             ts.URL + "/mcp",
			HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, tok)},
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil)
		if cerr != nil {
			t.Fatalf("Connect MCP failed: %v", cerr)
		}
		return sess
	}

	sess := connectClient(fullPAT)
	defer sess.Close()

	// Resources: wiki://schema, wiki://index, wiki://page/wiki/entities/postgres.md
	for _, uri := range []string{"wiki://schema", "wiki://index", "wiki://page/wiki/entities/postgres.md"} {
		res, rerr := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if rerr != nil || len(res.Contents) == 0 || res.Contents[0].Text == "" {
			t.Fatalf("ReadResource(%s) = %+v, %v", uri, res, rerr)
		}
	}
	if _, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://page/wiki/entities/missing.md"}); err == nil {
		t.Fatal("expected not-found error on missing resource page")
	}
	if res, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://page/entities/postgres.md"}); err != nil || len(res.Contents) == 0 {
		t.Fatalf("short wiki://page/ read failed: %v", err)
	}
	if _, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://page/../../schema/SCHEMA.md"}); err == nil {
		t.Fatal("expected traversal resource URI to fail")
	}
	postMeta, err := http.Post(ts.URL+"/.well-known/oauth-protected-resource", "application/json", nil)
	if err != nil || postMeta.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST metadata, got %v %v", postMeta, err)
	}
	_ = postMeta.Body.Close()

	callJSON := func(s *mcp.ClientSession, name string, args any) string {
		t.Helper()
		res, cerr := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if cerr != nil {
			t.Fatalf("CallTool(%s) transport error: %v", name, cerr)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) returned IsError=true: %+v", name, res.Content)
		}
		raw, _ := json.Marshal(res.StructuredContent)
		return string(raw)
	}

	if out := callJSON(sess, "wiki_get_index", map[string]any{}); !strings.Contains(out, `"total_pages":2`) || !strings.Contains(out, `"unresolved_red_links":1`) {
		t.Fatalf("wiki_get_index = %s", out)
	}
	if out := callJSON(sess, "wiki_get_schema", map[string]any{}); !strings.Contains(out, "hubs") {
		t.Fatalf("wiki_get_schema = %s", out)
	}
	if out := callJSON(sess, "wiki_search", map[string]any{"query": "postgresql"}); !strings.Contains(out, pendingJob.ID) {
		t.Fatalf("wiki_search should include pending job %s, got %s", pendingJob.ID, out)
	}

	// M2-P0-3 Regression: verify wiki_get_page reports Resolved=true for mvcc.md AND Resolved=false for unresolved red link future-sharding.md!
	pageJSON := callJSON(sess, "wiki_get_page", map[string]any{"path_or_alias": "pg"})
	var pageOut GetPageOutput
	if err := json.Unmarshal([]byte(pageJSON), &pageOut); err != nil {
		t.Fatal(err)
	}
	if pageOut.Path != "wiki/entities/postgres.md" || len(pageOut.PendingChanges) == 0 {
		t.Fatalf("unexpected GetPageOutput: %+v", pageOut)
	}
	foundMVCC, foundRed := false, false
	for _, edge := range pageOut.OutgoingLinks {
		switch edge.TargetPath {
		case "wiki/concepts/mvcc.md":
			foundMVCC = true
			if !edge.Resolved {
				t.Fatalf("expected mvcc.md outgoing link Resolved=true, got %+v", edge)
			}
		case "wiki/concepts/future-sharding.md":
			foundRed = true
			if edge.Resolved {
				t.Fatalf("M2-P0-3 regression: expected unresolved red link future-sharding.md to report Resolved=false, got %+v", edge)
			}
		}
	}
	if !foundMVCC || !foundRed {
		t.Fatalf("missing expected outgoing links in %+v", pageOut.OutgoingLinks)
	}

	if out := callJSON(sess, "wiki_get_neighbors", map[string]any{"path": "wiki/entities/postgres.md", "depth": 1}); !strings.Contains(out, "wiki/concepts/mvcc.md") {
		t.Fatalf("wiki_get_neighbors = %s", out)
	}

	// M2-P1-1 Regression: verify wiki_get_change_status strips internal host paths & worker hostnames!
	roSess := connectClient(readOnlyPAT)
	defer roSess.Close()
	failedStatusJSON := callJSON(roSess, "wiki_get_change_status", map[string]any{"change_id": failedJob.ID})
	if strings.Contains(failedStatusJSON, "/srv/lectern/worktrees") || strings.Contains(failedStatusJSON, "internal-vm-host-4242") || strings.Contains(failedStatusJSON, "pat:owner-all") {
		t.Fatalf("M2-P1-1 leak: internal host path or worker/actor ID exposed in wiki_get_change_status: %s", failedStatusJSON)
	}
	if !strings.Contains(failedStatusJSON, "[redacted-path]") {
		t.Fatalf("expected [redacted-path] in sanitized LastError, got %s", failedStatusJSON)
	}

	if out := callJSON(sess, "wiki_get_change_status", map[string]any{"change_id": pendingJob.ID}); !strings.Contains(out, `"status":"queued"`) {
		t.Fatalf("wiki_get_change_status = %s", out)
	}
	if out := callJSON(sess, "wiki_submit_source", map[string]any{"title": "T", "content_markdown": "Body"}); !strings.Contains(out, "cid-src") {
		t.Fatalf("wiki_submit_source = %s", out)
	}
	if out := callJSON(sess, "wiki_propose_knowledge", map[string]any{"summary": "S", "claims_markdown": "Claims"}); !strings.Contains(out, "cid-prop") {
		t.Fatalf("wiki_propose_knowledge = %s", out)
	}
	if out := callJSON(sess, "wiki_propose_patch", map[string]any{
		"path": "wiki/entities/postgres.md", "base_commit": headSHA, "base_file_sha256": "abc", "updated_markdown": "x", "reason": "fix",
	}); !strings.Contains(out, "cid-patch") {
		t.Fatalf("wiki_propose_patch = %s", out)
	}

	// 3. Scope enforcement: read-only PAT must fail write tools.
	for _, writeTool := range []struct {
		name string
		args map[string]any
	}{
		{"wiki_submit_source", map[string]any{"title": "T", "content_markdown": "B"}},
		{"wiki_propose_knowledge", map[string]any{"summary": "S", "claims_markdown": "C"}},
		{"wiki_propose_patch", map[string]any{"path": "wiki/entities/postgres.md", "base_commit": headSHA, "base_file_sha256": "a", "updated_markdown": "x", "reason": "r"}},
		{"wiki_get_page", map[string]any{"path_or_alias": "nonexistent-page"}},
		{"wiki_get_change_status", map[string]any{"change_id": "nonexistent-job"}},
	} {
		res, err := roSess.CallTool(ctx, &mcp.CallToolParams{Name: writeTool.name, Arguments: writeTool.args})
		if err != nil || !res.IsError {
			t.Fatalf("expected tool error for %s, got res=%+v err=%v", writeTool.name, res, err)
		}
	}

	// 4. Direct unit tests for sanitizePublicError & sanitizePublicEvents branches.
	if got := sanitizePublicError(""); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
	if got := sanitizePublicError("harness failed: exit 1 (stderr: secret)"); got != "worker execution failed" {
		t.Fatalf("expected worker execution failed, got %q", got)
	}
	if got := sanitizePublicError("git push origin: remote failure"); got != "transient remote git synchronization failure" {
		t.Fatalf("expected git sync failure summary, got %q", got)
	}
	longErr := strings.Repeat("x", 300) + "\nsecond line"
	if got := sanitizePublicError(longErr); len(got) != 240 || strings.Contains(got, "second line") {
		t.Fatalf("expected single-line 240-char cap, got len=%d %q", len(got), got)
	}
	sanEvents := sanitizePublicEvents([]state.JobEvent{
		{ID: 1, JobID: "j1", EventType: "retry_t1", Actor: "server", Detail: `[{"rule_id":"T1-FM","path":"wiki/concepts/a.md","severity":"error","message":"bad /tmp/secret/file.md"}]`},
	})
	if len(sanEvents) != 1 || sanEvents[0].Actor != "system" || strings.Contains(sanEvents[0].Detail, "/tmp/secret") {
		t.Fatalf("unexpected sanitized retry_t1 event: %+v", sanEvents)
	}
}

func TestPublicMCPPerGrantRateLimiting(t *testing.T) {
	ctx := context.Background()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	pat1, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{Label: "g1", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustExternalUntrusted})
	if err != nil {
		t.Fatal(err)
	}
	pat2, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{Label: "g2", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustExternalUntrusted})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	h := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Verifier:      stDB,
		GrantLimiter: auth.NewGrantRateLimiter(auth.GrantRateLimitConfig{
			PerGrantRPS:   1,
			PerGrantBurst: 1,
			Now:           func() time.Time { return now },
		}),
	})

	postMCP := func(token string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.RemoteAddr = "198.51.100.99:4444"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := postMCP(pat1); code == http.StatusTooManyRequests {
		t.Fatalf("first pat1 call should not be rate limited, got %d", code)
	}
	if code := postMCP(pat1); code != http.StatusTooManyRequests {
		t.Fatalf("expected second pat1 call to hit 429, got %d", code)
	}
	// pat2 from the exact same RemoteAddr must still succeed!
	if code := postMCP(pat2); code == http.StatusTooManyRequests {
		t.Fatalf("expected pat2 isolated from pat1 rate limit on same IP, got %d", code)
	}
}

func TestV9Audit_P13_IndexFallbackWhenWikiIndexMissing(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	if _, err := index.BootstrapRepo(ctx, repo, false); err != nil {
		t.Fatal(err)
	}
	fm := markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Fallback entity.", Tags: []string{"fb"}, Title: "Fallback Entity", Type: "entity", Updated: "2026-01-01",
	}
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "wiki", "entities", "fallback-entity.md"), append(hdr, []byte("# Fallback Entity\n\nBody.\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "wiki", "index.md")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	r := gitops.NewRepo(repo)
	if _, err := r.CommitAll(ctx, repo, "seed without index.md"); err != nil {
		t.Fatal(err)
	}
	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if _, _, _, err := idxDB.Reconcile(ctx, r, repo, true); err != nil {
		t.Fatal(err)
	}
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()
	pat, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "reader", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(NewHandler(Config{
		RepoRoot:      repo,
		PublicBaseURL: "http://127.0.0.1",
		IndexDB:       idxDB,
		StateDB:       stDB,
		Verifier:      stDB,
	}))
	defer srv.Close()

	cl := mcp.NewClient(&mcp.Implementation{Name: "v9-test", Version: "1.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             srv.URL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 5 * time.Second, Transport: auth.NewBearerTransport(nil, pat)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	toolRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index"})
	if err != nil || toolRes.IsError {
		t.Fatalf("ADOPT-P1-3: expected wiki_get_index fallback when wiki/index.md missing, err=%v res=%+v", err, toolRes)
	}
	b, _ := json.Marshal(toolRes.StructuredContent)
	if !strings.Contains(string(b), "# Wiki Index") {
		t.Fatalf("ADOPT-P1-3: unexpected wiki_get_index content: %s", b)
	}
	resOut, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://index"})
	if err != nil || len(resOut.Contents) == 0 || !strings.Contains(resOut.Contents[0].Text, "# Wiki Index") {
		t.Fatalf("ADOPT-P1-3: expected wiki://index fallback when wiki/index.md missing, err=%v out=%+v", err, resOut)
	}

	// Symlinked wiki/index.md must still fail closed!
	outside := filepath.Join(t.TempDir(), "secret.md")
	_ = os.WriteFile(outside, []byte("SECRET"), 0o644)
	if err := os.Symlink(outside, filepath.Join(repo, "wiki", "index.md")); err == nil {
		if symRes, serr := sess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index"}); serr == nil && (symRes == nil || !symRes.IsError) {
			t.Fatalf("ADOPT-P0-1: expected wiki_get_index to reject symlinked wiki/index.md")
		}
		if _, serr := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://index"}); serr == nil {
			t.Fatalf("ADOPT-P0-1: expected wiki://index to reject symlinked wiki/index.md")
		}
	}
}
