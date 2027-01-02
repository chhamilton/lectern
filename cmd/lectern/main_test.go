package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
)

func execRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func writeWiki(t *testing.T, repo, rel string, fm markdown.WikiFrontmatter, body string) {
	t.Helper()
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, append(hdr, []byte(body)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitCommitAll(t *testing.T, dir, msg string) {
	t.Helper()
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", msg}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func TestCLILifecycle(t *testing.T) {
	if code, out, _ := execRun(t, "version"); code != 0 || !strings.Contains(out, "lectern") {
		t.Fatalf("version failed: %d %q", code, out)
	}
	if code, _, _ := execRun(t, "help"); code != 0 {
		t.Fatalf("help failed: %d", code)
	}
	if code, _, _ := execRun(t); code != 2 {
		t.Fatalf("expected exit 2 with no args, got %d", code)
	}
	if code, _, _ := execRun(t, "bogus"); code != 2 {
		t.Fatalf("expected exit 2 with unknown cmd, got %d", code)
	}

	repo := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "index.db")

	if code, _, errOut := execRun(t, "init", "--repo", repo); code != 0 {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	// Seed valid raw + concept + entity.
	rawAbs := filepath.Join(repo, "raw/2026/12/src--11111111.md")
	_ = os.MkdirAll(filepath.Dir(rawAbs), 0o755)
	_ = os.WriteFile(rawAbs, []byte("---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: owner_trusted\n---\nSrc\n"), 0o644)

	writeWiki(t, repo, "wiki/entities/sqlite.md", markdown.WikiFrontmatter{
		Aliases: []string{"sqlite3"},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Embedded relational DB.",
		Tags:    []string{"databases"},
		Title:   "SQLite",
		Type:    "entity",
		Updated: "2026-12-30",
	}, "# SQLite\n\n| Ref | Target |\n| :--- | :--- |\n| FTS | [FTS5](../concepts/fts5.md#bm25) |\n")

	writeWiki(t, repo, "wiki/concepts/fts5.md", markdown.WikiFrontmatter{
		Aliases: []string{},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Full-text search extension.",
		Tags:    []string{"databases", "search"},
		Title:   "FTS5",
		Type:    "concept",
		Updated: "2026-12-30",
	}, "# FTS5\n\nProvides ranked BM25 snippets for markdown wikis.\n")

	if code, out, errOut := execRun(t, "validate", "--repo", repo); code != 0 || !strings.Contains(out, "validation passed") {
		t.Fatalf("validate failed: %d out=%q err=%q", code, out, errOut)
	}
	gitCommitAll(t, repo, "seed")

	if code, out, errOut := execRun(t, "reindex", "--repo", repo, "--db", dbPath); code != 0 || !strings.Contains(out, "rebuilt full index") {
		t.Fatalf("reindex full failed: %d out=%q err=%q", code, out, errOut)
	}
	// M1-P1-1: lectern reindex must leave git working tree completely clean by default.
	statusCmd := exec.Command("git", "status", "--porcelain")
	statusCmd.Dir = repo
	if statusOut, err := statusCmd.CombinedOutput(); err != nil || strings.TrimSpace(string(statusOut)) != "" {
		t.Fatalf("expected clean git working tree after default reindex, got %q (%v)", statusOut, err)
	}
	if code, out, _ := execRun(t, "reindex", "--repo", repo, "--db", dbPath); code != 0 || !strings.Contains(out, "already up to date") {
		t.Fatalf("reindex up-to-date failed: %d %q", code, out)
	}

	// JSON search & text search.
	code, out, errOut := execRun(t, "search", "--db", dbPath, "--json", "--tag", "search", "snippets")
	if code != 0 {
		t.Fatalf("search json failed: %d %s", code, errOut)
	}
	var hits []index.SearchHit
	if err := json.Unmarshal([]byte(out), &hits); err != nil || len(hits) != 1 || hits[0].Path != "wiki/concepts/fts5.md" {
		t.Fatalf("unexpected search hits: %s (%v)", out, err)
	}
	if code, out, _ := execRun(t, "search", "--db", dbPath, "sqlite3"); code != 0 || !strings.Contains(out, "wiki/entities/sqlite.md") {
		t.Fatalf("text search failed: %d %q", code, out)
	}
	if code, _, _ := execRun(t, "search", "--db", dbPath); code == 0 {
		t.Fatal("expected error with missing query")
	}

	// Rename across subdirectories + incremental reindex + verify updated --type hub filter.
	if code, out, errOut := execRun(t, "rename", "--repo", repo, "wiki/concepts/fts5.md", "wiki/hubs/fts5.md"); code != 0 || !strings.Contains(out, "1 refs rewritten") {
		t.Fatalf("rename failed: %d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "validate", "--repo", repo); code != 0 || !strings.Contains(out, "validation passed") {
		t.Fatalf("post-rename validate failed: %d out=%q err=%q", code, out, errOut)
	}
	gitCommitAll(t, repo, "rename fts5 to hubs")
	if code, out, errOut := execRun(t, "reindex", "--repo", repo, "--db", dbPath); code != 0 || !strings.Contains(out, "incrementally indexed") {
		t.Fatalf("incremental reindex failed: %d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "search", "--db", dbPath, "--type", "hub", "--json", "fts5"); code != 0 || !strings.Contains(out, "wiki/hubs/fts5.md") {
		t.Fatalf("expected renamed page under --type hub, got code=%d out=%s err=%s", code, out, errOut)
	}
	// Explicit --generate-indices=true works when opted in.
	if code, _, errOut := execRun(t, "reindex", "--repo", repo, "--db", dbPath, "--generate-indices=true"); code != 0 {
		t.Fatalf("explicit --generate-indices=true failed: %d %s", code, errOut)
	}

	// Negative JSON validation check.
	writeWiki(t, repo, "wiki/concepts/bad.md", markdown.WikiFrontmatter{
		Aliases: []string{"sqlite3"},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Bad page.",
		Tags:    []string{"bad"},
		Title:   "Bad",
		Type:    "concept",
		Updated: "2026-12-30",
	}, "# Bad\n\n![leak](https://attacker.tld/img.png)\n")
	if code, out, _ := execRun(t, "validate", "--repo", repo, "--json"); code != 1 || !strings.Contains(out, "T1-ALIAS-UNIQ") || !strings.Contains(out, "T1-LINKS") {
		t.Fatalf("expected exit 1 with T1-ALIAS-UNIQ & T1-LINKS, got %d %s", code, out)
	}

	// Additional branch coverage for idempotent init, --full, --generate-indices=false, error paths.
	if e := (&exitCodeError{code: 3, msg: "boom"}); e.Error() != "boom" {
		t.Fatalf("unexpected exitCodeError.Error: %q", e.Error())
	}
	if code, _, _ := execRun(t, "init", "--repo", repo); code != 0 {
		t.Fatalf("idempotent init failed: %d", code)
	}
	if code, _, _ := execRun(t, "reindex", "--repo", repo, "--db", dbPath, "--full", "--generate-indices=false"); code == 0 {
		t.Fatal("expected error reindexing bad.md")
	}
	if code, _, _ := execRun(t, "rename", "--repo", repo, "only-one-arg"); code == 0 {
		t.Fatal("expected error with wrong rename arg count")
	}
	if code, _, _ := execRun(t, "rename", "--repo", repo, "raw/x.md", "wiki/hubs/x.md"); code == 0 {
		t.Fatal("expected error renaming raw/")
	}
	if code, _, _ := execRun(t, "validate", "--unknown-flag"); code == 0 {
		t.Fatal("expected error on unknown validate flag")
	}
	if code, _, _ := execRun(t, "search", "--unknown-flag"); code == 0 {
		t.Fatal("expected error on unknown search flag")
	}
	if code, _, _ := execRun(t, "reindex", "--unknown-flag"); code == 0 {
		t.Fatal("expected error on unknown reindex flag")
	}
	if code, _, _ := execRun(t, "init", "--unknown-flag"); code == 0 {
		t.Fatal("expected error on unknown init flag")
	}
	if code, _, _ := execRun(t, "rename", "--unknown-flag"); code == 0 {
		t.Fatal("expected error on unknown rename flag")
	}
	// Missing policy file falls back cleanly to default.
	if code, _, _ := execRun(t, "validate", "--repo", t.TempDir()); code != 0 {
		t.Fatalf("expected exit 0 on empty repo without policy.yaml, got %d", code)
	}
}

func TestM2CLITokenIngestAndWorkerOnce(t *testing.T) {
	dataDir := t.TempDir()
	stateDB := filepath.Join(dataDir, "db", "state.db")

	// token create, list, revoke + error cases.
	if code, _, _ := execRun(t, "token"); code == 0 {
		t.Fatal("expected error with missing token subcommand")
	}
	if code, _, _ := execRun(t, "token", "bogus"); code == 0 {
		t.Fatal("expected error with unknown token subcommand")
	}

	code, out, errOut := execRun(t, "token", "create", "--state-db", stateDB, "--label", "cli-owner", "--scopes", "wiki:read,wiki:ingest,wiki:propose", "--trust", "owner_trusted", "--ttl", "24h", "--json")
	if code != 0 {
		t.Fatalf("token create failed: %d %s", code, errOut)
	}
	var created struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil || !strings.HasPrefix(created.Token, "lectern_pat_") {
		t.Fatalf("unexpected token create JSON: %s (%v)", out, err)
	}
	if code, out, _ := execRun(t, "token", "create", "--state-db", stateDB, "--label", "cli-text", "--trust", "external_untrusted"); code != 0 || !strings.Contains(out, "lectern_pat_") {
		t.Fatalf("text token create failed: %d %q", code, out)
	}
	if code, out, _ := execRun(t, "token", "list", "--state-db", stateDB); code != 0 || !strings.Contains(out, "cli-owner") {
		t.Fatalf("token list text failed: %d %q", code, out)
	}
	if code, out, _ := execRun(t, "token", "list", "--state-db", stateDB, "--json"); code != 0 || !strings.Contains(out, "cli-owner") {
		t.Fatalf("token list json failed: %d %q", code, out)
	}
	if code, out, _ := execRun(t, "token", "revoke", "--state-db", stateDB, "cli-text"); code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("token revoke failed: %d %q", code, out)
	}
	if code, _, _ := execRun(t, "token", "revoke", "--state-db", stateDB); code == 0 {
		t.Fatal("expected error with missing revoke arg")
	}
	if code, _, _ := execRun(t, "ingest"); code == 0 {
		t.Fatal("expected error with missing ingest file arg")
	}
	if code, _, _ := execRun(t, "serve", "--data-dir", dataDir); code == 0 {
		t.Fatal("expected serve error without worker secret")
	}
	if code, _, _ := execRun(t, "worker"); code == 0 {
		t.Fatal("expected worker error without worker secret")
	}

	// Start in-process server.Instance with pre-bound TCP listeners (zero close-then-rebind race or sleep loop)
	// and exercise `lectern ingest` + `lectern worker --once` end-to-end via CLI run()!
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	pubAddr := pubLn.Addr().String()
	wrkAddr := wrkLn.Addr().String()

	srvData := t.TempDir()
	inst, err := server.New(context.Background(), server.Config{
		DataDir:             srvData,
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkAddr,
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "cli-wrk-sec",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inst.ServeListeners(ctx, pubLn, wrkLn) }()
	defer func() {
		cancel()
		<-done
	}()

	// Mint PAT directly in srvData's state.db using `lectern token create`.
	_, patJSON, _ := execRun(t, "token", "create", "--state-db", inst.Config.StateDBPath, "--label", "live-cli", "--trust", "owner_trusted", "--json")
	var livePAT struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(patJSON), &livePAT)

	mdFile := filepath.Join(t.TempDir(), "cli-doc.md")
	_ = os.WriteFile(mdFile, []byte("# CLI Doc\n\nSubmitted from lectern ingest CLI.\n"), 0o644)
	t.Setenv("LECTERN_PAT", livePAT.Token)
	if code, out, errOut := execRun(t, "ingest", "--server", "http://"+pubAddr, "--self-authored", "--json", mdFile); code != 0 || !strings.Contains(out, "owner_trusted") {
		t.Fatalf("cli ingest failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Exercise `lectern worker --once` against TLS :8081 (no-op shell harness completes job as noop).
	if code, out, errOut := execRun(t, "worker",
		"--server", "https://"+wrkAddr,
		"--worker-secret", "cli-wrk-sec",
		"--tls-ca", inst.Config.TLSCertPath,
		"--harness-cmd", `printf '{"summary":"noop"}' > "$LECTERN_OUTPUT_JSON"`,
		"--once",
	); code != 0 || !strings.Contains(out, "handled=true") {
		t.Fatalf("cli worker --once failed: code=%d out=%s err=%s", code, out, errOut)
	}
}

func TestM3CLIReviewListDiffApproveAndReject(t *testing.T) {
	ctx := context.Background()

	// Usage / validation errors on `lectern review`.
	for _, badArgs := range [][]string{
		{"review"},
		{"review", "bogus"},
		{"review", "diff"},
		{"review", "approve"},
		{"review", "reject"},
		{"review", "list", "--server", "http://127.0.0.1:9"},
	} {
		if code, _, _ := execRun(t, badArgs...); code == 0 {
			t.Fatalf("expected error for %v", badArgs)
		}
	}

	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	pubAddr := pubLn.Addr().String()
	wrkAddr := wrkLn.Addr().String()

	dataDir := t.TempDir()
	inst, err := server.New(ctx, server.Config{
		DataDir:             dataDir,
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkAddr,
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "rev-cli-sec",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()

	srvCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- inst.ServeListeners(srvCtx, pubLn, wrkLn) }()
	defer func() {
		cancel()
		<-done
	}()

	// Empty review list in local --data-dir mode.
	if code, out, errOut := execRun(t, "review", "list", "--data-dir", dataDir); code != 0 || !strings.Contains(out, "no Tier C changes") {
		t.Fatalf("empty review list failed: %d %q %q", code, out, errOut)
	}

	// Mint wiki:admin PAT for remote --server mode.
	adminTok, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "cli-admin", Scopes: []string{"wiki:admin"}, TrustLevel: "owner_trusted",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed two Tier C review branches & awaiting_human jobs (one approved via --server, one rejected via --data-dir).
	headSHA, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	seedTierC := func(slug, title string) string {
		job, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
			JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
			TrustLevel: "owner_trusted", Summary: title, TargetPaths: []string{"wiki/concepts/" + slug + ".md"},
			PayloadJSON: fmt.Sprintf(`{"summary":%q}`, title), BaseCommit: headSHA,
		})
		if err != nil {
			t.Fatal(err)
		}
		wt := filepath.Join(inst.Config.WorktreesRoot, job.ID)
		if err := inst.Coordinator.Repo.CreateWorktree(ctx, wt, "review/"+job.ID, headSHA); err != nil {
			t.Fatal(err)
		}
		hdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
			Status: "stub", Summary: title + " summary.", Tags: []string{"cli"}, Title: title, Type: "concept", Updated: "2026-12-31",
		})
		_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/"+slug+".md"), append(hdr, []byte("# "+title+"\n\nTier C body.\n")...))
		if _, err := inst.Coordinator.Repo.CommitAll(ctx, wt, "wiki(review): "+title+"\n\nReview-Tier: C\n"); err != nil {
			t.Fatal(err)
		}
		if err := inst.StateDB.MarkJobAwaitingHuman(ctx, job.ID, "server", "review/"+job.ID, "", 0, "tier c test"); err != nil {
			t.Fatal(err)
		}
		return job.ID
	}

	idApprove := seedTierC("cli-approve", "CLI Approve Topic")
	idReject := seedTierC("cli-reject", "CLI Reject Topic")

	// 1. Remote `--server` + `--token` mode: list (--json & text), diff, and approve!
	srvURL := "http://" + pubAddr
	if code, out, errOut := execRun(t, "review", "list", "--server", srvURL, "--token", adminTok); code != 0 || !strings.Contains(out, idApprove) {
		t.Fatalf("remote review list text failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "review", "list", "--server", srvURL, "--token", adminTok, "--json"); code != 0 || !strings.Contains(out, idReject) {
		t.Fatalf("remote review list json failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "review", "diff", "--server", srvURL, "--token", adminTok, idApprove); code != 0 || !strings.Contains(out, "+Tier C body.") {
		t.Fatalf("remote review diff failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "review", "approve", "--server", srvURL, "--token", adminTok, "--json", idApprove); code != 0 || !strings.Contains(out, `"status": "merged"`) {
		t.Fatalf("remote review approve failed: %d %s %s", code, out, errOut)
	}

	// 2. Direct `--data-dir` local mode: diff (--json), approve/reject!
	if code, out, errOut := execRun(t, "review", "diff", "--data-dir", dataDir, "--json", idReject); code != 0 || !strings.Contains(out, "CLI Reject Topic") {
		t.Fatalf("local review diff json failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "review", "reject", "--data-dir", dataDir, "--reason", "not needed", idReject); code != 0 || !strings.Contains(out, "rejected "+idReject) {
		t.Fatalf("local review reject failed: %d %s %s", code, out, errOut)
	}

	// Also test local `--data-dir` approve path directly.
	idLocalApp := seedTierC("cli-local-app", "CLI Local Approve")
	if code, out, errOut := execRun(t, "review", "approve", "--data-dir", dataDir, idLocalApp); code != 0 || !strings.Contains(out, "approved and merged "+idLocalApp) {
		t.Fatalf("local review approve failed: %d %s %s", code, out, errOut)
	}

	// Test `lectern review revise` in both --server and --data-dir modes plus mutual exclusion & diff output.
	idRevSrv := seedTierC("cli-rev-srv", "CLI Revise Server")
	idRevLoc := seedTierC("cli-rev-loc", "CLI Revise Local")
	commentFile := filepath.Join(t.TempDir(), "comment.txt")
	_ = os.WriteFile(commentFile, []byte("Revision from file"), 0o644)
	for _, badArgs := range [][]string{
		{"review", "revise"},
		{"review", "revise", "-m", "a", "--comment-file", commentFile, idRevLoc},
		{"review", "revise", "--comment-file", filepath.Join(t.TempDir(), "missing.txt"), idRevLoc},
	} {
		if code, _, _ := execRun(t, badArgs...); code == 0 {
			t.Fatalf("expected error for %v", badArgs)
		}
	}
	if code, out, errOut := execRun(t, "review", "revise", "--server", srvURL, "--token", adminTok, "-m", "Expand section", "--path", "wiki/concepts/cli-rev-srv.md", "--line", "3", idRevSrv); code != 0 || !strings.Contains(out, "queued revision for "+idRevSrv) {
		t.Fatalf("remote review revise failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "review", "revise", "--data-dir", dataDir, "--comment-file", commentFile, "--json", idRevLoc); code != 0 || !strings.Contains(out, `"status": "queued"`) {
		t.Fatalf("local review revise failed: %d %s %s", code, out, errOut)
	}
	// Simulate completed revision turn returning job to awaiting_human before calling review diff (R12-P0-1 status gate).
	if err := inst.StateDB.MarkJobAwaitingHuman(ctx, idRevLoc, "server", "review/"+idRevLoc, "", 0, "revised"); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := execRun(t, "review", "diff", "--data-dir", dataDir, idRevLoc); code != 0 || !strings.Contains(out, "Comment [owner_review]: Revision from file") {
		t.Fatalf("local review diff missing owner_review comment: %d %s %s", code, out, errOut)
	}
	// R12-P2-2: Verify --comments-file and --expect-commit CLI parity (mutual exclusion, stale commit 409, valid batch).
	commentsJSONFile := filepath.Join(t.TempDir(), "comments.json")
	_ = os.WriteFile(commentsJSONFile, []byte(`[{"path":"wiki/concepts/cli-rev-loc.md","line":0,"comment":"Batch item 1"}]`), 0o644)
	if code, _, _ := execRun(t, "review", "revise", "--data-dir", dataDir, "--comments-file", commentsJSONFile, "--path", "wiki/concepts/cli-rev-loc.md", idRevLoc); code == 0 {
		t.Fatal("expected error combining --comments-file and --path")
	}
	if code, _, errOut := execRun(t, "review", "revise", "--data-dir", dataDir, "--comments-file", commentsJSONFile, "--expect-commit", "0000000000000000000000000000000000000000", idRevLoc); code == 0 || !strings.Contains(errOut, "moved") {
		t.Fatalf("expected stale --expect-commit failure on revise, got code=%d err=%q", code, errOut)
	}
	if code, out, errOut := execRun(t, "review", "revise", "--data-dir", dataDir, "--comments-file", commentsJSONFile, idRevLoc); code != 0 || !strings.Contains(out, "queued revision for "+idRevLoc) {
		t.Fatalf("local review revise --comments-file failed: %d %s %s", code, out, errOut)
	}
	idExpApp := seedTierC("cli-exp-app", "CLI Expect Approve")
	if code, _, errOut := execRun(t, "review", "approve", "--data-dir", dataDir, "--expect-commit", "0000000000000000000000000000000000000000", idExpApp); code == 0 || !strings.Contains(errOut, "moved") {
		t.Fatalf("expected stale --expect-commit failure on approve, got code=%d err=%q", code, errOut)
	}

	// M3-P1-2: CLI `review diff --server` MUST escape path traversal characters in jobID (`../healthz` -> 404, not /healthz)!
	if code, out, errOut := execRun(t, "review", "diff", "--server", srvURL, "--token", adminTok, "../../healthz"); code == 0 {
		t.Fatalf("M3-P1-2: expected escaped path traversal jobID to fail with 404, got code=0 out=%q err=%q", out, errOut)
	}

	// M3-P0-4: Local `lectern review approve --data-dir` (WITHOUT --has-remote flag!) MUST auto-detect configured `origin` remote and push `origin/main`!
	bareOrigin := filepath.Join(t.TempDir(), "cli-origin.git")
	runGitForCLI := func(dir string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		b, cerr := c.CombinedOutput()
		if cerr != nil {
			t.Fatalf("git %v in %s failed: %v (%s)", args, dir, cerr, b)
		}
		return strings.TrimSpace(string(b))
	}
	runGitForCLI(filepath.Dir(bareOrigin), "init", "--bare", "-b", "main", bareOrigin)
	runGitForCLI(inst.Config.RepoRoot, "remote", "add", "origin", bareOrigin)
	runGitForCLI(inst.Config.RepoRoot, "push", "-u", "origin", "main")
	headSHA, _ = inst.Coordinator.Repo.HeadSHA(ctx)

	idRemoteAuto := seedTierC("cli-auto-remote", "CLI Auto Remote")
	if code, out, errOut := execRun(t, "review", "approve", "--data-dir", dataDir, idRemoteAuto); code != 0 {
		t.Fatalf("local review approve with origin failed: %d %s %s", code, out, errOut)
	}
	localTip, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	remoteTip := runGitForCLI(bareOrigin, "rev-parse", "main")
	if localTip != remoteTip {
		t.Fatalf("M3-P0-4 split-brain: local main (%s) diverged ahead of origin/main (%s) after `lectern review approve --data-dir`!", localTip, remoteTip)
	}
	t.Setenv("LECTERN_HAS_REMOTE", "true")
	if val, set := envBool("LECTERN_HAS_REMOTE", false); !val || !set {
		t.Fatalf("envBool(true) = %v, %v", val, set)
	}
	t.Setenv("LECTERN_HAS_REMOTE", "not-a-bool")
	if val, set := envBool("LECTERN_HAS_REMOTE", false); val || set {
		t.Fatalf("envBool(invalid) = %v, %v", val, set)
	}
	if code, _, _ := execRun(t, "review", "list", "--data-dir", dataDir, "--has-remote=false"); code != 0 {
		t.Fatal("expected review list --has-remote=false to succeed")
	}

	// M4: `lectern oauth-client <add|list|remove>` CLI lifecycle (both text and --json modes).
	stPath := filepath.Join(dataDir, "db", "state.db")
	if code, _, _ := execRun(t, "oauth-client"); code == 0 {
		t.Fatal("expected error when oauth-client subcommand is omitted")
	}
	if code, _, _ := execRun(t, "oauth-client", "bogus"); code == 0 {
		t.Fatal("expected error on unknown oauth-client subcommand")
	}
	if code, out, errOut := execRun(t, "oauth-client", "add", "--state-db", stPath, "--client-id", "cli-oauth-1", "--name", "CLI Connector", "--redirect-uris", "https://connector.example.com/cb", "--confidential"); code != 0 || !strings.Contains(out, "client_secret: lectern_cs_") {
		t.Fatalf("oauth-client add text failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "oauth-client", "add", "--state-db", stPath, "--client-id", "cli-oauth-2", "--redirect-uris", "http://127.0.0.1:9999/cb", "--json"); code != 0 || !strings.Contains(out, `"client_id": "cli-oauth-2"`) {
		t.Fatalf("oauth-client add json failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "oauth-client", "list", "--state-db", stPath); code != 0 || !strings.Contains(out, "cli-oauth-1") {
		t.Fatalf("oauth-client list text failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "oauth-client", "list", "--state-db", stPath, "--json"); code != 0 || !strings.Contains(out, "cli-oauth-2") {
		t.Fatalf("oauth-client list json failed: %d %s %s", code, out, errOut)
	}
	if code, _, _ := execRun(t, "oauth-client", "remove", "--state-db", stPath); code == 0 {
		t.Fatal("expected error when oauth-client remove is missing <client-id>")
	}
	if code, out, errOut := execRun(t, "oauth-client", "remove", "--state-db", stPath, "cli-oauth-1"); code != 0 || !strings.Contains(out, "revoked oauth client cli-oauth-1") {
		t.Fatalf("oauth-client remove failed: %d %s %s", code, out, errOut)
	}

	// M4-P0-1: Remote `--server` + `--token` mode for `lectern oauth-client <add|list|remove>`!
	if code, out, errOut := execRun(t, "oauth-client", "add", "--server", srvURL, "--token", adminTok, "--client-id", "remote-cli-1", "--name", "Remote CLI", "--redirect-uris", "http://127.0.0.1:9991/cb", "--confidential"); code != 0 || !strings.Contains(out, "client_secret: lectern_cs_") {
		t.Fatalf("M4-P0-1: remote oauth-client add failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "oauth-client", "list", "--server", srvURL, "--token", adminTok); code != 0 || !strings.Contains(out, "remote-cli-1") {
		t.Fatalf("M4-P0-1: remote oauth-client list failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "oauth-client", "remove", "--server", srvURL, "--token", adminTok, "remote-cli-1"); code != 0 || !strings.Contains(out, "revoked oauth client remote-cli-1") {
		t.Fatalf("M4-P0-1: remote oauth-client remove failed: %d %s %s", code, out, errOut)
	}
	if !inst.OAuth.Revocations.IsRevoked(time.Now(), "", "", "remote-cli-1") {
		t.Fatal("M4-P0-1: expected remote oauth-client remove to update running server RevocationCache synchronously")
	}

	// M5: `lectern consolidate`, `lectern gc-blobs`, and `lectern backup` CLI tests (local + remote + error paths).
	writeWiki(t, filepath.Join(dataDir, "repo"), "wiki/concepts/cli-orphan.md", markdown.WikiFrontmatter{
		Aliases: []string{"cli-orphan"}, Created: "2026-12-31", Status: "active", Summary: "CLI orphan page.", Tags: []string{"cli"}, Title: "CLI Orphan", Type: "concept", Updated: "2026-12-31",
	}, "# CLI Orphan\n\nUnlinked concept for consolidation CLI test.\n")
	gitRun := func(repo string, args ...string) {
		c := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	gitRun(filepath.Join(dataDir, "repo"), "add", "-A")
	gitRun(filepath.Join(dataDir, "repo"), "-c", "user.name=T", "-c", "user.email=t@local", "commit", "-m", "add cli orphan")

	// Local consolidate run + --list (text & json).
	localData := t.TempDir()
	localRepo := filepath.Join(localData, "repo")
	if code, _, errOut := execRun(t, "init", "--repo", localRepo); code != 0 {
		t.Fatalf("init localRepo failed: %s", errOut)
	}
	writeWiki(t, localRepo, "wiki/concepts/local-orphan.md", markdown.WikiFrontmatter{
		Aliases: []string{"local-orphan"}, Created: "2026-12-31", Status: "active", Summary: "Local orphan page.", Tags: []string{"cli"}, Title: "Local Orphan", Type: "concept", Updated: "2026-12-31",
	}, "# Local Orphan\n\nLocal consolidation test.\n")
	gitRun(localRepo, "add", "-A")
	gitRun(localRepo, "-c", "user.name=T", "-c", "user.email=t@local", "commit", "-m", "seed local orphan")
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData); code != 0 || !strings.Contains(out, "status=enqueued") {
		t.Fatalf("local consolidate text failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData, "--json"); code != 0 || !strings.Contains(out, `"status": "running"`) {
		t.Fatalf("local consolidate json while running failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData, "--list"); code != 0 || !strings.Contains(out, "[running]") {
		t.Fatalf("local consolidate --list text failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData, "--list", "--json"); code != 0 || !strings.Contains(out, `"batches"`) {
		t.Fatalf("local consolidate --list json failed: %d %s %s", code, out, errOut)
	}

	// Remote consolidate run + --list via running test server.
	if code, out, errOut := execRun(t, "consolidate", "--server", srvURL, "--token", adminTok, "--force", "--json"); code != 0 || !strings.Contains(out, `"status"`) {
		t.Fatalf("remote consolidate failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--server", srvURL, "--token", adminTok, "--list", "--json"); code != 0 || !strings.Contains(out, `"batches"`) || !strings.Contains(out, `"quarantined"`) {
		t.Fatalf("remote consolidate --list failed: %d %s %s", code, out, errOut)
	}
	// M5-P2-1: Local and remote --unquarantine CLI paths.
	localStDB, err := state.Open(context.Background(), filepath.Join(localData, "db", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = localStDB.Writer.ExecContext(context.Background(), `
		INSERT INTO consolidation_target_failures (target_key, failure_count, quarantined_at, last_error, updated_at)
		VALUES ('cli-q-target', 3, '2026-12-30T00:00:00Z', 'err', '2026-12-30T00:00:00Z')
	`)
	_ = localStDB.Close()
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData, "--list"); code != 0 || !strings.Contains(out, "QUARANTINED") || !strings.Contains(out, "cli-q-target") {
		t.Fatalf("local consolidate --list missing quarantined line: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--data-dir", localData, "--unquarantine", "cli-q-target"); code != 0 || !strings.Contains(out, "unquarantined 1") {
		t.Fatalf("local consolidate --unquarantine failed: %d %s %s", code, out, errOut)
	}
	if code, out, errOut := execRun(t, "consolidate", "--server", srvURL, "--token", adminTok, "--unquarantine", "all", "--json"); code != 0 || !strings.Contains(out, `"cleared"`) {
		t.Fatalf("remote consolidate --unquarantine all failed: %d %s %s", code, out, errOut)
	}

	// Local gc-blobs: invalid negative grace, dry-run, live --grace 0s, text & json.
	if code, _, _ := execRun(t, "gc-blobs", "--data-dir", localData, "--grace", "-1h"); code == 0 {
		t.Fatal("expected error for negative --grace")
	}
	localStore, err := blobs.NewStore(blobs.Opts{Root: filepath.Join(localData, "blobs")})
	if err != nil {
		t.Fatal(err)
	}
	putRes, err := localStore.PutStream(context.Background(), strings.NewReader("stale-cli-blob"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	staleBlobPath, _ := localStore.PathFor(putRes.BlobSHA256)
	if code, out, errOut := execRun(t, "gc-blobs", "--data-dir", localData, "--grace", "0s", "--dry-run"); code != 0 || !strings.Contains(out, "dry-run") || !strings.Contains(out, "deleted=1") {
		t.Fatalf("local gc-blobs dry-run failed: %d %s %s", code, out, errOut)
	}
	if _, serr := os.Stat(staleBlobPath); serr != nil {
		t.Fatalf("expected blob preserved after dry-run: %v", serr)
	}
	if code, out, errOut := execRun(t, "gc-blobs", "--data-dir", localData, "--grace", "0s", "--json"); code != 0 || !strings.Contains(out, `"deleted_count": 1`) {
		t.Fatalf("local gc-blobs live failed: %d %s %s", code, out, errOut)
	}
	if _, serr := os.Stat(staleBlobPath); !os.IsNotExist(serr) {
		t.Fatalf("expected blob deleted after live gc-blobs, err=%v", serr)
	}
	if code, out, errOut := execRun(t, "gc-blobs", "--server", srvURL, "--token", adminTok, "--dry-run", "--json"); code != 0 || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("remote gc-blobs dry-run failed: %d %s %s", code, out, errOut)
	}

	// Backup CLI: missing --out error, live backup text + JSON, restore drill with reindex.
	if code, _, _ := execRun(t, "backup", "--state-db", stPath); code == 0 {
		t.Fatal("expected error when --out is omitted from backup")
	}
	backupOut := filepath.Join(t.TempDir(), "state-backup.db")
	if code, out, errOut := execRun(t, "backup", "--state-db", stPath, "--out", backupOut); code != 0 || !strings.Contains(out, "integrity_ok=true") {
		t.Fatalf("backup text failed: %d %s %s", code, out, errOut)
	}
	backupJSONOut := filepath.Join(t.TempDir(), "state-backup2.db")
	if code, out, errOut := execRun(t, "backup", "--data-dir", dataDir, "--out", backupJSONOut, "--json"); code != 0 || !strings.Contains(out, `"integrity_ok": true`) {
		t.Fatalf("backup json failed: %d %s %s", code, out, errOut)
	}
	restoredIdx := filepath.Join(t.TempDir(), "index.db")
	if code, out, errOut := execRun(t, "reindex", "--repo", localRepo, "--db", restoredIdx, "--full"); code != 0 || !strings.Contains(out, "rebuilt full index") {
		t.Fatalf("restore drill reindex failed: %d %s %s", code, out, errOut)
	}
}

func TestAdoptCLI(t *testing.T) {
	// Missing flags -> exit 1.
	if code, _, _ := execRun(t, "adopt", "--data-dir", t.TempDir()); code == 0 {
		t.Fatal("expected error when neither --from nor --in-place is supplied")
	}

	// Seed a valid Lectern repo missing schema/SCHEMA.md + stale index and referencing a missing blob.
	srcRepo := t.TempDir()
	if code, out, errOut := execRun(t, "init", "--repo", srcRepo); code != 0 {
		t.Fatalf("init failed: %d %s %s", code, out, errOut)
	}
	rawPath := filepath.Join(srcRepo, "raw", "2026", "01", "doc.md")
	_ = os.MkdirAll(filepath.Dir(rawPath), 0o755)
	blobData := []byte("cli adopt archival payload")
	sum := sha256.Sum256(blobData)
	blobHex := hex.EncodeToString(sum[:])
	rawContent := "---\ntitle: Doc\nsubmitted_by: pat:owner\ntrust_level: owner_trusted\ningested_at: 2026-01-01T00:00:00Z\nblob_sha256: " + blobHex + "\nblob_mime: text/plain\n---\n\nRaw.\n"
	_ = os.WriteFile(rawPath, []byte(rawContent), 0o644)
	pageContent := "---\naliases: []\ncreated: 2026-01-01\nsources:\n  - ../../raw/2026/01/doc.md\nstatus: active\nsummary: Alpha entity.\ntags:\n  - alpha\ntitle: Alpha\ntype: entity\nupdated: 2026-01-01\n---\n\n# Alpha\n\nBody.\n"
	_ = os.WriteFile(filepath.Join(srcRepo, "wiki", "entities", "alpha.md"), []byte(pageContent), 0o644)
	_ = os.Remove(filepath.Join(srcRepo, "schema", "SCHEMA.md"))
	_ = os.WriteFile(filepath.Join(srcRepo, "wiki", "index.md"), []byte("# stale\n"), 0o644)

	gitExec := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = srcRepo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@local",
		)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, b)
		}
	}
	gitExec("add", "-A")
	gitExec("commit", "-m", "seed alpha")

	blobsDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(blobsDir, blobHex), blobData, 0o644)

	// Without --blobs-from, adopt fails with exit code 1 AND still prints full diagnostic report (text & JSON).
	dataDir := t.TempDir()
	code, out, errOut := execRun(t, "adopt", "--data-dir", dataDir, "--from", srcRepo)
	if code != 1 || !strings.Contains(out, "T1-RAW-BLOB") || !strings.Contains(errOut, "adoption halted") {
		t.Fatalf("expected exit 1 with T1-RAW-BLOB report, got code=%d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}
	code, out, errOut = execRun(t, "adopt", "--data-dir", dataDir, "--in-place", "--json")
	if code != 1 || !strings.Contains(out, `"T1-RAW-BLOB"`) || !strings.Contains(errOut, "adoption halted") {
		t.Fatalf("expected JSON exit 1 with T1-RAW-BLOB, got code=%d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}

	// Re-run --in-place with --blobs-from and --scaffold-missing + --remote-url + non-main label check -> exit 0.
	code, out, errOut = execRun(t, "adopt", "--data-dir", dataDir, "--in-place", "--blobs-from", blobsDir, "--scaffold-missing", "--remote-url", "https://github.com/acme/wiki.git")
	if code != 0 {
		t.Fatalf("expected adopt --in-place success, got %d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}
	for _, want := range []string{"adopted lectern repository", "remote:", "scaffold commit:", "imported=1", "pages=1", "last_origin_sha=", "--has-remote"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q:\n%s", want, out)
		}
	}

	// JSON output on clean idempotent re-run.
	code, out, errOut = execRun(t, "adopt", "--data-dir", dataDir, "--in-place", "--blobs-from", blobsDir, "--json")
	if code != 0 || !strings.Contains(out, `"already_present": 1`) || !strings.Contains(out, `"finalized": true`) {
		t.Fatalf("expected clean JSON adopt output, got %d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}
}

func TestV9Audit_P02_LocalReviewAutoDetectsBranchAndGuardsMismatch(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")
	if _, err := index.BootstrapRepoWithBranch(ctx, repoDir, "trunk", true); err != nil {
		t.Fatal(err)
	}
	gitExec := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@local", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@local")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	baseSHA := gitExec(repoDir, "rev-parse", "HEAD")

	stDB, err := state.Open(ctx, filepath.Join(dataDir, "db", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: "owner_trusted", Summary: "Trunk CLI Review", PayloadJSON: `{}`, BaseCommit: baseSHA,
	})
	if err != nil {
		t.Fatal(err)
	}
	revBranch := "review/" + job.ID
	wt := filepath.Join(t.TempDir(), "wt")
	gitExec(repoDir, "worktree", "add", "-b", revBranch, wt, baseSHA)
	if err := os.MkdirAll(filepath.Join(wt, "wiki", "concepts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "wiki", "concepts", "trunk-cli.md"), []byte("# Trunk CLI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitExec(wt, "add", "-A")
	gitExec(wt, "commit", "-m", "review change")
	gitExec(repoDir, "worktree", "remove", "--force", wt)

	_, _ = stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: 30 * time.Second})
	if err := stDB.MarkJobAwaitingHuman(ctx, job.ID, "w1", revBranch, "", 0, "tier c"); err != nil {
		t.Fatal(err)
	}
	_ = stDB.Close()

	t.Setenv("LECTERN_GIT_BRANCH", "")
	// Without --git-branch, must auto-detect "trunk" and succeed.
	if code, out, errOut := execRun(t, "review", "diff", "--data-dir", dataDir, job.ID); code != 0 || !strings.Contains(out, "Trunk CLI") {
		t.Fatalf("ADOPT-P0-2: expected local review diff to auto-detect trunk, code=%d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}
	// Explicit wrong --git-branch must fail fast with mismatch error.
	if code, _, errOut := execRun(t, "review", "diff", "--data-dir", dataDir, "--git-branch", "main", job.ID); code == 0 || !strings.Contains(errOut, "trunk") {
		t.Fatalf("ADOPT-P0-2: expected branch mismatch error, code=%d err=%s", code, errOut)
	}
}

func TestV9Audit_P21_P22_AdoptGitTokenEnvInitBranchAndMissingLocalFrom(t *testing.T) {
	// 1. lectern init --branch trunk
	initDir := t.TempDir()
	if code, out, errOut := execRun(t, "init", "--repo", initDir, "--branch", "trunk"); code != 0 {
		t.Fatalf("ADOPT-P2-2: expected init --branch trunk to succeed, code=%d out=%s err=%s", code, out, errOut)
	}
	brOut, err := exec.Command("git", "-C", initDir, "symbolic-ref", "--short", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(brOut)) != "trunk" {
		t.Fatalf("ADOPT-P2-2: expected branch trunk, got %q (%v)", string(brOut), err)
	}

	// 2. Mistyped local --from fails fast without invoking remote git clone.
	missingLocal := filepath.Join(t.TempDir(), "does-not-exist-wiki")
	if code, _, errOut := execRun(t, "adopt", "--data-dir", t.TempDir(), "--from", missingLocal); code == 0 || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("ADOPT-P2-2: expected fast local missing-dir error, code=%d err=%s", code, errOut)
	}

	// 3. LECTERN_GIT_TOKEN (with LECTERN_GITHUB_TOKEN unset) authenticates lectern adopt.
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	backendPath := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(backendPath); err != nil {
		t.Skip("git-http-backend unavailable")
	}
	bareRoot := t.TempDir()
	bareRepo := filepath.Join(bareRoot, "wiki.git")
	gitExec := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@local", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@local")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, b)
		}
	}
	gitExec(bareRoot, "init", "--bare", "-b", "main", bareRepo)
	seed := t.TempDir()
	if _, err := index.BootstrapRepo(context.Background(), seed, true); err != nil {
		t.Fatal(err)
	}
	gitExec(seed, "remote", "add", "origin", bareRepo)
	gitExec(seed, "push", "origin", "main")

	const tok = "lectern_env_git_token_only_555"
	cgiHandler := &cgi.Handler{
		Path: backendPath,
		Dir:  bareRoot,
		Env:  []string{"GIT_PROJECT_ROOT=" + bareRoot, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=lectern"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		cgiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	t.Setenv("LECTERN_GITHUB_TOKEN", "")
	t.Setenv("LECTERN_GIT_TOKEN", tok)
	if code, out, errOut := execRun(t, "adopt", "--data-dir", t.TempDir(), "--from", srv.URL+"/wiki.git"); code != 0 {
		t.Fatalf("ADOPT-P2-1: expected LECTERN_GIT_TOKEN to authenticate adopt, code=%d\nout:\n%s\nerr:\n%s", code, out, errOut)
	}
}

func TestR10_P2_1_ReviewReviseUpfrontAndBoundedCommentFile(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "nonexistent", "lectern", "data")

	// Empty comment fails fast BEFORE opening SQLite/Git or dialing --server.
	if code, _, errOut := execRun(t, "review", "revise", "--data-dir", missingDir, "job-1"); code == 0 || !strings.Contains(strings.ToLower(errOut), "comment") {
		t.Fatalf("R10-P2-1: expected upfront missing-comment error (local), code=%d err=%q", code, errOut)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("R10-P2-1: empty comment must fail before creating/opening --data-dir %s", missingDir)
	}
	if code, _, errOut := execRun(t, "review", "revise", "--server", "http://127.0.0.1:1", "--token", "tok", "job-1"); code == 0 || !strings.Contains(strings.ToLower(errOut), "comment") {
		t.Fatalf("R10-P2-1: expected upfront missing-comment error (remote), code=%d err=%q", code, errOut)
	}

	// Oversized --comment-file fails fast with size-limit error BEFORE opening SQLite/Git.
	bigFile := filepath.Join(t.TempDir(), "big-comment.txt")
	_ = os.WriteFile(bigFile, bytes.Repeat([]byte("a"), server.MaxReviewCommentBytes+1024), 0o644)
	if code, _, errOut := execRun(t, "review", "revise", "--data-dir", missingDir, "--comment-file", bigFile, "job-1"); code == 0 || (!strings.Contains(strings.ToLower(errOut), "limit") && !strings.Contains(strings.ToLower(errOut), "exceed")) {
		t.Fatalf("R10-P2-1: expected upfront size-limit error for --comment-file, code=%d err=%q", code, errOut)
	}
}
