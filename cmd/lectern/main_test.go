package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/server"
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

	// Start in-process server.Instance and exercise `lectern ingest` + `lectern worker --once` end-to-end via CLI run()!
	ln1, _ := net.Listen("tcp", "127.0.0.1:0")
	pubAddr := ln1.Addr().String()
	_ = ln1.Close()
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	wrkAddr := ln2.Addr().String()
	_ = ln2.Close()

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
		t.Fatal(err)
	}
	defer inst.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inst.Serve(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	for i := 0; i < 50; i++ {
		if r, err := http.Get("http://" + pubAddr + "/healthz"); err == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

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
