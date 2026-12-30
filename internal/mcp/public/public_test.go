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

type authRoundTripper struct {
	token string
}

func (a *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c := req.Clone(req.Context())
	c.Header.Set("Authorization", "Bearer "+a.token)
	return http.DefaultTransport.RoundTrip(c)
}

func TestPublicMCPToolsResourcesAndRFC9728(t *testing.T) {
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

	pgHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"pg"}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "PostgreSQL database.", Tags: []string{"databases"}, Title: "PostgreSQL", Type: "entity", Updated: "2026-12-30",
	})
	_ = os.WriteFile(filepath.Join(repoDir, "wiki/entities/postgres.md"), append(pgHdr, []byte("# PostgreSQL\n\nUses [MVCC](../concepts/mvcc.md).\n")...), 0o644)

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

	// Enqueue one pending job targeting wiki/entities/postgres.md so include_pending surfaces it.
	pendingJob, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeProposeKnowledge,
		SubmittedBy: "pat:owner-all",
		Provider:    "pat:owner-all",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustOwnerTrusted,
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
			HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: &authRoundTripper{token: tok}},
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
	// Short relative resource path (without leading wiki/) works; traversal path fails.
	if res, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://page/entities/postgres.md"}); err != nil || len(res.Contents) == 0 {
		t.Fatalf("short wiki://page/ read failed: %v", err)
	}
	if _, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "wiki://page/../../schema/SCHEMA.md"}); err == nil {
		t.Fatal("expected traversal resource URI to fail")
	}
	// POST to /.well-known/oauth-protected-resource returns 405.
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

	if out := callJSON(sess, "wiki_get_index", map[string]any{}); !strings.Contains(out, `"total_pages":2`) {
		t.Fatalf("wiki_get_index = %s", out)
	}
	if out := callJSON(sess, "wiki_get_schema", map[string]any{}); !strings.Contains(out, "hubs") {
		t.Fatalf("wiki_get_schema = %s", out)
	}
	if out := callJSON(sess, "wiki_search", map[string]any{"query": "postgresql"}); !strings.Contains(out, pendingJob.ID) {
		t.Fatalf("wiki_search should include pending job %s, got %s", pendingJob.ID, out)
	}
	if out := callJSON(sess, "wiki_get_page", map[string]any{"path_or_alias": "pg"}); !strings.Contains(out, "wiki/entities/postgres.md") || !strings.Contains(out, pendingJob.ID) {
		t.Fatalf("wiki_get_page = %s", out)
	}
	if out := callJSON(sess, "wiki_get_neighbors", map[string]any{"path": "wiki/entities/postgres.md", "depth": 1}); !strings.Contains(out, "wiki/concepts/mvcc.md") {
		t.Fatalf("wiki_get_neighbors = %s", out)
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

	// 3. Scope enforcement: read-only PAT must fail wiki_submit_source and wiki_propose_knowledge.
	roSess := connectClient(readOnlyPAT)
	defer roSess.Close()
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
}
