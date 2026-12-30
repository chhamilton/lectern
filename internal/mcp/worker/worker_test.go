package worker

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

type jobBearerTransport struct {
	token string
}

func (j *jobBearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := req.Clone(req.Context())
	c.Header.Set("Authorization", "Bearer "+j.token)
	return http.DefaultTransport.RoundTrip(c)
}

func TestWorkerMCPAllToolsOverlayReadOnlyRawAndReviewerRoleACL(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	repo := gitops.NewRepo(repoDir)
	if err := repo.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"schema", "raw/2026/12", "wiki/entities", "wiki/concepts", "wiki/hubs"} {
		_ = os.MkdirAll(filepath.Join(repoDir, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "schema/SCHEMA.md"), schema.DefaultSchemaMarkdown(), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "schema/policy.yaml"), schema.DefaultPolicyYAML(), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "raw/2026/12/src--11111111.md"), []byte("---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: external_untrusted\n---\nUntrusted source content.\n"), 0o644)

	pgHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"pg"}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "PostgreSQL engine.", Tags: []string{"databases"}, Title: "PostgreSQL", Type: "entity", Updated: "2026-12-30",
	})
	_ = os.WriteFile(filepath.Join(repoDir, "wiki/entities/postgres.md"), append(pgHdr, []byte("# PostgreSQL\n\nOriginal line to replace.\n")...), 0o644)

	oldHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "Legacy page.", Tags: []string{"databases"}, Title: "Legacy", Type: "concept", Updated: "2026-12-30",
	})
	_ = os.WriteFile(filepath.Join(repoDir, "wiki/concepts/legacy.md"), append(oldHdr, []byte("# Legacy\n\nTo be split/deleted.\n")...), 0o644)

	if _, err := index.GenerateIndices(repoDir); err != nil {
		t.Fatal(err)
	}
	baseSHA, err := repo.CommitAll(ctx, repoDir, "initial")
	if err != nil {
		t.Fatal(err)
	}

	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if err := idxDB.RebuildFull(ctx, repoDir, baseSHA); err != nil {
		t.Fatal(err)
	}

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	jobRec, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeIngestSource,
		SubmittedBy: "pat:owner",
		Provider:    "pat:owner",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustExternalUntrusted,
		PayloadJSON: `{"title":"Src","raw_path":"raw/2026/12/src--11111111.md"}`,
		BaseCommit:  baseSHA,
	})
	if err != nil {
		t.Fatal(err)
	}

	wtPath := filepath.Join(t.TempDir(), "wt-"+jobRec.ID)
	if err := repo.CreateWorktree(ctx, wtPath, "job/"+jobRec.ID, baseSHA); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.RemoveWorktree(ctx, wtPath, "job/"+jobRec.ID) }()

	sessions := auth.NewJobSessionStore()
	deletions := NewDeletionTracker()
	pfxs, _ := auth.ParseAllowlistPrefixes(nil)
	handler := NewHandler(Config{
		AllowedPrefixes: pfxs,
		IndexDB:         idxDB,
		StateDB:         stDB,
		Sessions:        sessions,
		Deletions:       deletions,
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	connectWithToken := func(tok string) *mcp.ClientSession {
		cl := mcp.NewClient(&mcp.Implementation{Name: "worker-test", Version: "1.0"}, nil)
		sess, cerr := cl.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:             ts.URL,
			HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: &jobBearerTransport{token: tok}},
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil)
		if cerr != nil {
			t.Fatalf("connect worker MCP: %v", cerr)
		}
		return sess
	}

	compTok, _, err := sessions.Mint(jobRec.ID, "w1", auth.RoleCompiler, wtPath, time.Now().Add(time.Minute), 50)
	if err != nil {
		t.Fatal(err)
	}
	compSess := connectWithToken(compTok)
	defer compSess.Close()

	mustCall := func(s *mcp.ClientSession, name string, args any) string {
		t.Helper()
		res, cerr := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if cerr != nil {
			t.Fatalf("CallTool(%s) failed: %v", name, cerr)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) IsError=true: %+v", name, res.Content)
		}
		b, _ := json.Marshal(res.StructuredContent)
		return string(b)
	}

	// 1. Read & inspection tools.
	if out := mustCall(compSess, "worktree_get_job", map[string]any{}); !strings.Contains(out, jobRec.ID) {
		t.Fatalf("worktree_get_job = %s", out)
	}
	if out := mustCall(compSess, "worktree_list_files", map[string]any{"prefix": "wiki"}); !strings.Contains(out, "wiki/entities/postgres.md") {
		t.Fatalf("worktree_list_files = %s", out)
	}
	if out := mustCall(compSess, "worktree_read_file", map[string]any{"path": "wiki/entities/postgres.md"}); !strings.Contains(out, "Original line to replace.") {
		t.Fatalf("worktree_read_file = %s", out)
	}
	if out := mustCall(compSess, "read_raw_source", map[string]any{"path": "raw/2026/12/src--11111111.md"}); !strings.Contains(out, "raw_source") || !strings.Contains(out, "external_untrusted") {
		t.Fatalf("read_raw_source = %s", out)
	}

	// 2. raw/**, schema/**, and wiki/index.md must be 100% read-only across ALL mutating tools!
	for _, protected := range []string{"raw/2026/12/src--11111111.md", "raw/2026/12/evil.md", "schema/SCHEMA.md", "wiki/index.md"} {
		res, err := compSess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "worktree_write_file",
			Arguments: map[string]any{"path": protected, "content": "hacked"},
		})
		if err != nil || !res.IsError {
			t.Fatalf("expected worktree_write_file to hard-reject %s, got res=%+v err=%v", protected, res, err)
		}
	}

	// 3. Write a brand-new uncommitted page, edit postgres.md to link to it, update frontmatter,
	// and verify worktree-overlaid search_index & get_neighbors reflect dirty uncommitted edits immediately!
	newConceptHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"wal- overlay-alias"}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status: "active", Summary: "Write-ahead logging.", Tags: []string{"databases"}, Title: "WAL", Type: "concept", Updated: "2026-12-30",
	})
	mustCall(compSess, "worktree_write_file", map[string]any{
		"path":    "wiki/concepts/wal.md",
		"content": string(newConceptHdr) + "# WAL\n\nUncommitted overlay keyword zzzoverlayhit.\n",
	})
	mustCall(compSess, "worktree_edit_file", map[string]any{
		"path":     "wiki/entities/postgres.md",
		"old_text": "Original line to replace.",
		"new_text": "See [WAL](../concepts/wal.md#durability).",
	})
	mustCall(compSess, "worktree_update_frontmatter", map[string]any{
		"path":     "wiki/entities/postgres.md",
		"summary":  "PostgreSQL engine with WAL.",
		"add_tags": []string{"wal"},
	})

	if out := mustCall(compSess, "search_index", map[string]any{"query": "zzzoverlayhit"}); !strings.Contains(out, "wiki/concepts/wal.md") {
		t.Fatalf("worktree overlay search missed uncommitted page: %s", out)
	}
	if out := mustCall(compSess, "get_neighbors", map[string]any{"path": "wiki/entities/postgres.md", "depth": 1}); !strings.Contains(out, "wiki/concepts/wal.md") {
		t.Fatalf("worktree overlay get_neighbors missed uncommitted link: %s", out)
	}

	// 4. Rename wal.md -> wiki/hubs/wal.md (rewriting inbound link in postgres.md and updating type: hub),
	// delete legacy.md with replaced_by_paths: ["wiki/hubs/wal.md"], inspect diff, and verify worktree_validate passes!
	mustCall(compSess, "worktree_rename_page", map[string]any{
		"old_path": "wiki/concepts/wal.md",
		"new_path": "wiki/hubs/wal.md",
	})
	mustCall(compSess, "worktree_delete_file", map[string]any{
		"path":              "wiki/concepts/legacy.md",
		"replaced_by_paths": []string{"wiki/hubs/wal.md"},
	})
	if out := mustCall(compSess, "worktree_diff", map[string]any{}); !strings.Contains(out, "wiki/hubs/wal.md") || !strings.Contains(out, `"deletions":1`) {
		t.Fatalf("worktree_diff = %s", out)
	}
	if out := mustCall(compSess, "worktree_validate", map[string]any{}); !strings.Contains(out, `"passed":true`) {
		t.Fatalf("expected worktree_validate passed=true, got %s", out)
	}

	// 5. Mint a read-only reviewer token -> read tools succeed, mutating tools return -32003 Forbidden!
	revTok, _, err := sessions.Mint(jobRec.ID, "w-rev", auth.RoleReviewer, wtPath, time.Now().Add(time.Minute), 20)
	if err != nil {
		t.Fatal(err)
	}
	revSess := connectWithToken(revTok)
	defer revSess.Close()

	if out := mustCall(revSess, "worktree_diff", map[string]any{}); !strings.Contains(out, "wiki/hubs/wal.md") {
		t.Fatalf("reviewer worktree_diff failed: %s", out)
	}
	mutRes, mutErr := revSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "worktree_write_file",
		Arguments: map[string]any{"path": "wiki/concepts/evil.md", "content": "nope"},
	})
	if mutErr == nil && (mutRes == nil || !mutRes.IsError) {
		t.Fatalf("expected reviewer calling mutating tool to be forbidden, got res=%+v err=%v", mutRes, mutErr)
	}

	// 6. Exercise DeletionTracker.Clear, MergeDeleteChecks, and overlay search exact/OR/tag-filter branches.
	mergedDels := MergeDeleteChecks([]string{"wiki/concepts/legacy.md", "wiki/concepts/other.md"}, deletions.List(jobRec.ID))
	if len(mergedDels) != 2 {
		t.Fatalf("MergeDeleteChecks = %+v", mergedDels)
	}
	deletions.Clear(jobRec.ID)
	if len(deletions.List(jobRec.ID)) != 0 {
		t.Fatal("expected empty deletions after Clear")
	}

	// Overlay exact title hit, OR fallback hit, and tag filter exclusion via reviewer session.
	if out := mustCall(revSess, "search_index", map[string]any{"query": "WAL", "page_type": "hub", "tags": []string{"databases"}}); !strings.Contains(out, `"match_tier":"exact"`) {
		t.Fatalf("expected overlay exact match, got %s", out)
	}
	if out := mustCall(revSess, "search_index", map[string]any{"query": "zzzoverlayhit nonexistenttoken", "limit": 200}); !strings.Contains(out, `"match_tier":"or"`) {
		t.Fatalf("expected overlay OR match, got %s", out)
	}
	if out := mustCall(revSess, "search_index", map[string]any{"query": "WAL", "tags": []string{"nonexistent-tag"}}); strings.Contains(out, "wiki/hubs/wal.md") {
		t.Fatalf("expected tag filter to exclude wal.md, got %s", out)
	}

	// 7. Error & edge branches on compiler tools: non-unique/missing old_text, outside read path, non-raw read_raw_source, full frontmatter patch.
	compTok2, _, _ := sessions.Mint(jobRec.ID, "w1", auth.RoleCompiler, wtPath, time.Now().Add(time.Minute), 50)
	compSess2 := connectWithToken(compTok2)
	defer compSess2.Close()

	mustCall(compSess2, "worktree_update_frontmatter", map[string]any{
		"path":        "wiki/entities/postgres.md",
		"title":       "PostgreSQL",
		"type":        "entity",
		"status":      "active",
		"updated":     "2026-12-30",
		"remove_tags": []string{"wal"},
	})
	for _, errCall := range []struct {
		name string
		args map[string]any
	}{
		{"worktree_read_file", map[string]any{"path": "outside.txt"}},
		{"read_raw_source", map[string]any{"path": "wiki/entities/postgres.md"}},
		{"worktree_edit_file", map[string]any{"path": "wiki/entities/postgres.md", "old_text": "", "new_text": "x"}},
		{"worktree_edit_file", map[string]any{"path": "wiki/entities/postgres.md", "old_text": "does-not-exist", "new_text": "x"}},
		{"worktree_edit_file", map[string]any{"path": "wiki/entities/postgres.md", "old_text": "PostgreSQL", "new_text": "x"}}, // matches >1 times!
	} {
		res, cerr := compSess2.CallTool(ctx, &mcp.CallToolParams{Name: errCall.name, Arguments: errCall.args})
		if cerr != nil || !res.IsError {
			t.Fatalf("expected tool error on %s(%v), got res=%+v err=%v", errCall.name, errCall.args, res, cerr)
		}
	}
}
