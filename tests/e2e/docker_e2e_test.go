//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/web"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const e2eImage = "lectern:e2e-test"

func runCmd(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("command %s %v failed: %v\nstdout:\n%s\nstderr:\n%s", name, args, err, out.String(), errBuf.String())
	}
	return out.String()
}

func runDockerExpectCode(t *testing.T, wantCode int, args ...string) (string, string) {
	t.Helper()
	cmd := exec.Command("docker", args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("docker %v execution error: %v", args, err)
		}
	}
	if code != wantCode {
		t.Fatalf("docker %v exit=%d, want %d\nstdout:\n%s\nstderr:\n%s", args, code, wantCode, out.String(), errBuf.String())
	}
	return out.String(), errBuf.String()
}

func TestDockerE2ELifecycle(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// Build container image from Dockerfile.
	runCmd(t, "docker", "build", "-t", e2eImage, repoRoot)

	// Verify image runs as non-root UID 1000 by default.
	uid := strings.TrimSpace(runCmd(t, "docker", "run", "--rm", "--entrypoint", "id", e2eImage, "-u"))
	if uid != "1000" {
		t.Fatalf("expected non-root UID 1000, got %q", uid)
	}

	hostUG := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	dataDir := t.TempDir()
	wikiDir := filepath.Join(dataDir, "wiki-repo")
	if err := os.MkdirAll(wikiDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runInData := func(wantCode int, subArgs ...string) string {
		args := append([]string{"run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir + ":/data", e2eImage}, subArgs...)
		out, _ := runDockerExpectCode(t, wantCode, args...)
		return out
	}

	// 1. lectern init inside container (running as host UID:GID so bind-mounted files work on UID 1000 and GitHub Actions UID 1001).
	out := runInData(0, "init", "--repo", "/data/wiki-repo")
	if !strings.Contains(out, "initialized lectern repository") {
		t.Fatalf("unexpected init output: %s", out)
	}

	// 2. Populate raw/ and wiki/{entities,concepts,hubs} including GFM table cell link + #fragment.
	writeHost := func(rel, content string) {
		abs := filepath.Join(wikiDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	writeHost("raw/2026/12/paper--deadbeef.md", `---
ingested_at: 2026-12-30T12:00:00Z
source_uri: https://example.org/paper
submitted_by: owner
title: Snapshot Isolation Paper
trust_level: owner_trusted
---
Original paper notes.
`)
	writeHost("wiki/entities/postgres.md", `---
aliases:
  - pg
created: 2026-12-30
sources:
  - ../../raw/2026/12/paper--deadbeef.md
status: active
summary: Open-source relational database engine.
tags:
  - databases
title: PostgreSQL
type: entity
updated: 2026-12-30
---
# PostgreSQL

| Topic | Reference |
| :--- | :--- |
| Concurrency | [MVCC](../concepts/mvcc.md#snapshot-rules) |
`)
	writeHost("wiki/concepts/mvcc.md", `---
aliases:
  - multi-version
created: 2026-12-30
sources:
  - ../../raw/2026/12/paper--deadbeef.md
status: active
summary: Multi-version concurrency control for non-blocking reads.
tags:
  - databases
title: MVCC
type: concept
updated: 2026-12-30
---
# MVCC

## Snapshot Rules

Readers never block writers during concurrent vacuum operations.
`)

	// Commit seeded wiki into git using local host git (safe.directory for container UID 1000).
	runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "add", "-A")
	runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "-c", "user.name=E2E", "-c", "user.email=e2e@local", "commit", "-m", "seed wiki")

	// 3. Validate passes cleanly.
	out = runInData(0, "validate", "--repo", "/data/wiki-repo")
	if !strings.Contains(out, "validation passed") {
		t.Fatalf("unexpected validate output: %s", out)
	}

	// 4. Full reindex inside container (must leave git working tree completely clean by default).
	out = runInData(0, "reindex", "--repo", "/data/wiki-repo", "--db", "/data/index.db")
	if !strings.Contains(out, "rebuilt full index") {
		t.Fatalf("unexpected reindex output: %s", out)
	}
	if dirty := strings.TrimSpace(runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "status", "--porcelain")); dirty != "" {
		t.Fatalf("expected clean repo after lectern reindex, got:\n%s", dirty)
	}

	// 5. Search JSON including FTS5 special characters.
	out = runInData(0, "search", "--db", "/data/index.db", "--json", `vacuum: "readers" (AND)`)
	var hits []struct {
		Path    string `json:"path"`
		Snippet string `json:"snippet"`
	}
	if err := json.Unmarshal([]byte(out), &hits); err != nil || len(hits) == 0 || hits[0].Path != "wiki/concepts/mvcc.md" {
		t.Fatalf("unexpected e2e search output: %s (err=%v)", out, err)
	}

	// 6. Cross-directory rename rewriting GFM table cell link & preserving #snapshot-rules.
	out = runInData(0, "rename", "--repo", "/data/wiki-repo", "wiki/concepts/mvcc.md", "wiki/hubs/mvcc.md")
	if !strings.Contains(out, "1 refs rewritten") {
		t.Fatalf("unexpected rename output: %s", out)
	}
	pgBytes, err := os.ReadFile(filepath.Join(wikiDir, "wiki/entities/postgres.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pgBytes), "[MVCC](../hubs/mvcc.md#snapshot-rules)") {
		t.Fatalf("GFM table link not rewritten inside container:\n%s", pgBytes)
	}

	// 7. Commit rename & run incremental reindex inside container.
	runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "add", "-A")
	runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "-c", "user.name=E2E", "-c", "user.email=e2e@local", "commit", "-m", "rename mvcc to hubs")

	out = runInData(0, "validate", "--repo", "/data/wiki-repo")
	if !strings.Contains(out, "validation passed") {
		t.Fatalf("post-rename validate failed: %s", out)
	}
	out = runInData(0, "reindex", "--repo", "/data/wiki-repo", "--db", "/data/index.db")
	if !strings.Contains(out, "incrementally indexed") {
		t.Fatalf("expected incremental reindex after rename, got: %s", out)
	}
	out = runInData(0, "search", "--db", "/data/index.db", "--type", "hub", "--json", "multi-version")
	if !strings.Contains(out, "wiki/hubs/mvcc.md") {
		t.Fatalf("expected renamed path under --type hub in search results: %s", out)
	}

	// 8. Inject reference-style external image, fake-tag bypass, & alias collision violations -> validate exits 1.
	writeHost("wiki/concepts/bad.md", `---
aliases:
  - pg
created: 2026-12-30
sources:
  - ../../raw/2026/12/paper--deadbeef.md
status: active
summary: Invalid test page.
tags:
  - test
title: Bad Page
type: concept
updated: 2026-12-30
---
# Bad Page

<x ![exfil](https://attacker.tld/leak.png) >

![refimg][1]

[1]: https://attacker.tld/ref.png
`)
	out = runInData(1, "validate", "--repo", "/data/wiki-repo", "--json")
	if !strings.Contains(out, "T1-LINKS") || !strings.Contains(out, "T1-ALIAS-UNIQ") {
		t.Fatalf("expected T1-LINKS and T1-ALIAS-UNIQ errors, got:\n%s", out)
	}
}

func reserveHostPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	return port
}

func TestDockerE2EM2MultiContainerServeIngestWorkerAndFastPath(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// Ensure container image is up to date & compile static Linux E2E worker harness binary.
	runCmd(t, "docker", "build", "-t", e2eImage, repoRoot)

	harnessDir := t.TempDir()
	if err := os.Chmod(harnessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	harnessBin := filepath.Join(harnessDir, "e2e-harness")
	buildCmd := exec.Command("go", "build", "-tags=e2e", "-trimpath", "-o", harnessBin, "./harness")
	buildCmd.Dir = filepath.Join(repoRoot, "tests", "e2e")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2e-harness failed: %v\n%s", err, out)
	}
	if err := os.Chmod(harnessBin, 0o755); err != nil {
		t.Fatal(err)
	}

	// Prepare isolated server /data volume and dedicated Docker bridge network.
	dataDir := t.TempDir()
	for _, sub := range []string{"", "db", "config", "repo", "blobs", "worktrees"} {
		p := filepath.Join(dataDir, sub)
		if err := os.MkdirAll(p, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o777)
	}

	netName := fmt.Sprintf("lectern-e2e-net-%d", os.Getpid())
	srvName := fmt.Sprintf("lectern-e2e-srv-%d", os.Getpid())
	runCmd(t, "docker", "network", "create", netName)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", srvName).Run()
		_ = exec.Command("docker", "network", "rm", netName).Run()
	})

	hostUG := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	// 1. Mint owner_trusted PAT inside container.
	patOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir+":/data", e2eImage,
		"token", "create",
		"--state-db", "/data/db/state.db",
		"--label", "e2e-owner",
		"--scopes", "wiki:read,wiki:propose,wiki:ingest,wiki:admin",
		"--trust", "owner_trusted",
		"--json",
	)
	var patDoc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(patOut), &patDoc); err != nil || !strings.HasPrefix(patDoc.Token, "lectern_pat_") {
		t.Fatalf("unexpected PAT JSON: %s (%v)", patOut, err)
	}

	// 2. Start lectern-server container publishing :8080 to host and serving TLS :8081 on the Docker network.
	hostPubPort := reserveHostPort(t)
	runCmd(t, "docker", "run", "-d",
		"--name", srvName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"--network-alias", "lectern-server",
		"-p", "127.0.0.1:"+hostPubPort+":8080",
		"-v", dataDir+":/data",
		e2eImage, "serve",
		"--data-dir", "/data",
		"--public-addr", "0.0.0.0:8080",
		"--worker-addr", "0.0.0.0:8081",
		"--public-url", "http://lectern-server:8080",
		"--worker-secret", "e2e-worker-secret",
		"--worker-allow-ips", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1",
		"--tls-self-signed",
		"--tls-san-hosts", "lectern-server",
	)

	hostServerURL := "http://127.0.0.1:" + hostPubPort
	ready := false
	for i := 0; i < 60; i++ {
		if resp, err := http.Get(hostServerURL + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		logs, _ := exec.Command("docker", "logs", srvName).CombinedOutput()
		t.Fatalf("lectern-server container failed to become healthy:\n%s", logs)
	}

	// 3. Run separate `lectern ingest` container streaming a PDF blob + Markdown source to http://lectern-server:8080!
	ingestDir := t.TempDir()
	_ = os.Chmod(ingestDir, 0o755)
	_ = os.WriteFile(filepath.Join(ingestDir, "snapshots.md"), []byte("# Distributed Snapshots\n\nChandy and Lamport 1985 global state recording over FIFO channels.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ingestDir, "chandy-lamport.pdf"), []byte("%PDF-1.7 Chandy-Lamport archival binary payload"), 0o644)

	ingOut, _ := runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"-v", ingestDir+":/ingest:ro",
		e2eImage, "ingest",
		"--server", "http://lectern-server:8080",
		"--token", patDoc.Token,
		"--title", "Distributed Snapshots",
		"--blob", "/ingest/chandy-lamport.pdf",
		"--self-authored",
		"--json",
		"/ingest/snapshots.md",
	)
	var ingRes struct {
		ChangeID   string `json:"change_id"`
		RawPath    string `json:"raw_path"`
		BlobSHA256 string `json:"blob_sha256"`
	}
	if err := json.Unmarshal([]byte(ingOut), &ingRes); err != nil || ingRes.ChangeID == "" || ingRes.BlobSHA256 == "" {
		t.Fatalf("unexpected ingest output: %s (%v)", ingOut, err)
	}

	// 4. Run isolated `lectern worker --once` container with ZERO /data mount (only harness binary + TLS CA cert!).
	// Turn 0 triggers in-place retry_t1 (skipped H1->H4 heading); Turn 1 repairs via worktree_edit_file + worktree_update_frontmatter and commits!
	tlsCertHost := filepath.Join(dataDir, "config", "worker-tls.crt")
	wrkOut, _ := runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"-v", harnessBin+":/usr/local/bin/e2e-harness:ro",
		"-v", tlsCertHost+":/certs/ca.crt:ro",
		e2eImage, "worker",
		"--server", "https://lectern-server:8081",
		"--worker-secret", "e2e-worker-secret",
		"--tls-ca", "/certs/ca.crt",
		"--harness-cmd", "/usr/local/bin/e2e-harness",
		"--worker-model", "e2e-harness/v1",
		"--once",
	)
	if !strings.Contains(wrkOut, "handled=true") {
		t.Fatalf("unexpected worker output: %s", wrkOut)
	}

	// 5. Connect real MCP client to hostServerURL/mcp: verify compiled page, execute synchronous owner_trusted wiki_propose_patch fast path, and verify FTS5 search!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cl := mcp.NewClient(&mcp.Implementation{Name: "e2e-host-mcp", Version: "0.2.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             hostServerURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, patDoc.Token)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect host MCP failed: %v", err)
	}
	defer sess.Close()

	// Check change status shows committed Tier A.
	stRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "wiki_get_change_status",
		Arguments: map[string]any{"change_id": ingRes.ChangeID},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("wiki_get_change_status failed: err=%v res=%+v", err, stRes)
	}
	stJSON, _ := json.Marshal(stRes.StructuredContent)
	if !strings.Contains(string(stJSON), `"status":"committed"`) {
		t.Fatalf("expected committed status after isolated worker container completed retry_t1 loop, got: %s", stJSON)
	}

	// Read compiled page via wiki_get_page (by alias "chandy-lamport") to obtain head_commit & file_sha256.
	pgRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "wiki_get_page",
		Arguments: map[string]any{"path_or_alias": "chandy-lamport"},
	})
	if err != nil || pgRes.IsError {
		t.Fatalf("wiki_get_page failed: err=%v res=%+v", err, pgRes)
	}
	pgJSON, _ := json.Marshal(pgRes.StructuredContent)
	var gotPage public.GetPageOutput
	if err := json.Unmarshal(pgJSON, &gotPage); err != nil || gotPage.Path != "wiki/sources/distributed-snapshots.md" {
		t.Fatalf("unexpected wiki_get_page: %s (%v)", pgJSON, err)
	}

	// Execute synchronous owner_trusted wiki_propose_patch fast path (zero worker container running!).
	patchedMD := strings.Replace(gotPage.Markdown, "FIFO channels.", "FIFO channels with marker messages (fastpathverifiedtoken).", 1)
	patchRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_propose_patch",
		Arguments: public.ProposePatchInput{
			Path:            gotPage.Path,
			BaseCommit:      gotPage.HeadCommit,
			BaseFileSHA256:  gotPage.FileSHA256,
			UpdatedMarkdown: patchedMD,
			Reason:          "clarify marker messages via fast path",
		},
	})
	if err != nil || patchRes.IsError {
		t.Fatalf("wiki_propose_patch fast path failed: err=%v res=%+v", err, patchRes)
	}
	patchJSON, _ := json.Marshal(patchRes.StructuredContent)
	if !strings.Contains(string(patchJSON), `"status":"committed"`) {
		t.Fatalf("expected synchronous committed status on owner_trusted patch, got: %s", patchJSON)
	}

	// Search immediately reflects fast-path patch in FTS5 index!
	srchRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "wiki_search",
		Arguments: map[string]any{"query": "fastpathverifiedtoken"},
	})
	if err != nil || srchRes.IsError {
		t.Fatalf("wiki_search after fast-path failed: err=%v res=%+v", err, srchRes)
	}
	srchJSON, _ := json.Marshal(srchRes.StructuredContent)
	if !strings.Contains(string(srchJSON), "wiki/sources/distributed-snapshots.md") {
		t.Fatalf("expected fast-path patched page in FTS5 search results, got: %s", srchJSON)
	}

	// 6. Milestone 3 E2E: owner PAT submits EXTERNAL source (source_uri set -> effective_trust = external_untrusted) ->
	// isolated worker compiles -> routes to Tier B review_queued -> read-only reviewer escalates to Tier C awaiting_human ->
	// CLI `lectern review list|diff|approve` approves & merges onto main!
	extSubRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_submit_source",
		Arguments: public.SubmitSourceInput{
			Title:           "Untrusted Claim",
			ContentMarkdown: "External web claim requiring adversarial Tier B review.",
			SourceURI:       "https://external.example.org/claim",
			SelfAuthored:    false,
			Notes:           "ESCALATE_TIER_C",
		},
	})
	if err != nil || extSubRes.IsError {
		t.Fatalf("wiki_submit_source external failed: err=%v res=%+v", err, extSubRes)
	}
	extJSON, _ := json.Marshal(extSubRes.StructuredContent)
	var extEnq public.EnqueueOutput
	if err := json.Unmarshal(extJSON, &extEnq); err != nil || extEnq.EffectiveTrust != "external_untrusted" {
		t.Fatalf("expected external_untrusted effective_trust, got %s (%v)", extJSON, err)
	}

	runWorkerOnce := func() {
		out, _ := runDockerExpectCode(t, 0, "run", "--rm",
			"--user", hostUG,
			"-e", "HOME=/tmp",
			"--network", netName,
			"-v", harnessBin+":/usr/local/bin/e2e-harness:ro",
			"-v", tlsCertHost+":/certs/ca.crt:ro",
			e2eImage, "worker",
			"--server", "https://lectern-server:8081",
			"--worker-secret", "e2e-worker-secret",
			"--tls-ca", "/certs/ca.crt",
			"--harness-cmd", "/usr/local/bin/e2e-harness",
			"--worker-model", "e2e-harness/v1",
			"--once",
		)
		if !strings.Contains(out, "handled=true") {
			t.Fatalf("expected worker handled=true, got: %s", out)
		}
	}

	// Worker turn 1: compile -> Tier B review_queued (never auto-commits external_untrusted!).
	runWorkerOnce()
	stTierB, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "wiki_get_change_status",
		Arguments: map[string]any{"change_id": extEnq.ChangeID},
	})
	if err != nil || stTierB.IsError {
		t.Fatalf("wiki_get_change_status Tier B failed: %v %+v", err, stTierB)
	}
	stTierBJSON, _ := json.Marshal(stTierB.StructuredContent)
	if !strings.Contains(string(stTierBJSON), `"status":"review_queued"`) || !strings.Contains(string(stTierBJSON), `"review_tier":"B"`) {
		t.Fatalf("expected status=review_queued review_tier=B, got: %s", stTierBJSON)
	}

	// Worker turn 2: read-only Tier B reviewer -> escalate_human -> Tier C awaiting_human on review/<id>!
	runWorkerOnce()

	revListOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--network", netName, e2eImage,
		"review", "list", "--server", "http://lectern-server:8080", "--token", patDoc.Token,
	)
	if !strings.Contains(revListOut, extEnq.ChangeID) || !strings.Contains(revListOut, "awaiting_human") {
		t.Fatalf("expected Tier C change in `lectern review list`, got: %s", revListOut)
	}

	revDiffOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--network", netName, e2eImage,
		"review", "diff", "--server", "http://lectern-server:8080", "--token", patDoc.Token, extEnq.ChangeID,
	)
	if !strings.Contains(revDiffOut, "+# Untrusted Claim") {
		t.Fatalf("expected unified diff in `lectern review diff`, got: %s", revDiffOut)
	}

	revAppOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--network", netName, e2eImage,
		"review", "approve", "--server", "http://lectern-server:8080", "--token", patDoc.Token, extEnq.ChangeID,
	)
	if !strings.Contains(revAppOut, "approved and merged "+extEnq.ChangeID) {
		t.Fatalf("expected `lectern review approve` success, got: %s", revAppOut)
	}

	mergedPgRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "wiki_get_page",
		Arguments: map[string]any{"path_or_alias": "untrusted-e2e"},
	})
	if err != nil || mergedPgRes.IsError {
		t.Fatalf("expected approved Tier C page on main via wiki_get_page, got err=%v res=%+v", err, mergedPgRes)
	}
}

var (
	e2eCSRFInputRe    = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)
	e2eConsentTokenRe = regexp.MustCompile(`name="consent_token"\s+value="([^"]+)"`)
)

func TestDockerE2EM4OIDCOAuth21AndWebUI(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	runCmd(t, "docker", "build", "-t", e2eImage, repoRoot)

	harnessDir := t.TempDir()
	if err := os.Chmod(harnessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	harnessBin := filepath.Join(harnessDir, "e2e-harness")
	buildCmd := exec.Command("go", "build", "-tags=e2e", "-trimpath", "-o", harnessBin, "./harness")
	buildCmd.Dir = filepath.Join(repoRoot, "tests", "e2e")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2e-harness failed: %v\n%s", err, out)
	}
	if err := os.Chmod(harnessBin, 0o755); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	for _, sub := range []string{"", "db", "config", "repo", "blobs", "worktrees"} {
		p := filepath.Join(dataDir, sub)
		if err := os.MkdirAll(p, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o777)
	}

	netName := fmt.Sprintf("lectern-e2e-m4-net-%d", os.Getpid())
	oidcName := fmt.Sprintf("lectern-e2e-m4-oidc-%d", os.Getpid())
	srvName := fmt.Sprintf("lectern-e2e-m4-srv-%d", os.Getpid())
	runCmd(t, "docker", "network", "create", netName)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", srvName).Run()
		_ = exec.Command("docker", "rm", "-f", oidcName).Run()
		_ = exec.Command("docker", "network", "rm", netName).Run()
	})

	hostUG := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	// 1. Start mock upstream OIDC provider container on the Docker bridge network.
	hostOIDCPort := reserveHostPort(t)
	runCmd(t, "docker", "run", "-d",
		"--name", oidcName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"--network-alias", "mock-oidc",
		"-p", "127.0.0.1:"+hostOIDCPort+":9090",
		"-v", harnessBin+":/usr/local/bin/e2e-harness:ro",
		"--entrypoint", "/usr/local/bin/e2e-harness",
		e2eImage, "mock-oidc",
		"--addr", "0.0.0.0:9090",
		"--issuer", "http://mock-oidc:9090",
		"--sub", "owner-sub-e2e",
		"--email", "owner@example.org",
	)

	hostOIDCURL := "http://127.0.0.1:" + hostOIDCPort
	oidcReady := false
	for i := 0; i < 60; i++ {
		if resp, err := http.Get(hostOIDCURL + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				oidcReady = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !oidcReady {
		logs, _ := exec.Command("docker", "logs", oidcName).CombinedOutput()
		t.Fatalf("mock-oidc container failed to become healthy:\n%s", logs)
	}

	// 2. Provision pre-registered confidential OAuth 2.1 client inside container via `lectern oauth-client add`.
	redirectURI := "http://127.0.0.1:54321/cb"
	clAddOut, _ := runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"-v", dataDir+":/data",
		e2eImage, "oauth-client", "add",
		"--state-db", "/data/db/state.db",
		"--client-id", "e2e-mcp-client",
		"--name", "E2E MCP Connector",
		"--redirect-uris", redirectURI,
		"--scopes", "wiki:read,wiki:propose,offline_access",
		"--confidential",
		"--json",
	)
	var clientAddDoc struct {
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal([]byte(clAddOut), &clientAddDoc); err != nil || clientAddDoc.ClientSecret == "" {
		t.Fatalf("unexpected oauth-client add JSON: %s (%v)", clAddOut, err)
	}

	clListOut, _ := runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"-v", dataDir+":/data",
		e2eImage, "oauth-client", "list",
		"--state-db", "/data/db/state.db",
	)
	if !strings.Contains(clListOut, "e2e-mcp-client") {
		t.Fatalf("expected e2e-mcp-client in `lectern oauth-client list`, got: %s", clListOut)
	}

	// 3. Start lectern-server container configured with upstream OIDC & embedded OAuth 2.1 AS.
	hostPubPort := reserveHostPort(t)
	hostServerURL := "http://127.0.0.1:" + hostPubPort
	runCmd(t, "docker", "run", "-d",
		"--name", srvName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"--network-alias", "lectern-server",
		"-p", "127.0.0.1:"+hostPubPort+":8080",
		"-v", dataDir+":/data",
		e2eImage, "serve",
		"--data-dir", "/data",
		"--public-addr", "0.0.0.0:8080",
		"--worker-addr", "0.0.0.0:8081",
		"--public-url", hostServerURL,
		"--oidc-issuer", "http://mock-oidc:9090",
		"--oidc-client-id", "lectern-web-e2e",
		"--oidc-client-secret", "e2e-oidc-secret",
		"--oidc-allowed-sub", "owner-sub-e2e",
		"--oidc-allowed-email", "owner@example.org",
		"--cimd-allow-patterns", "https://mock-oidc:9090/*",
		"--worker-secret", "e2e-worker-secret",
		"--worker-allow-ips", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1",
		"--tls-self-signed",
	)

	srvReady := false
	for i := 0; i < 60; i++ {
		if resp, err := http.Get(hostServerURL + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				srvReady = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !srvReady {
		logs, _ := exec.Command("docker", "logs", srvName).CombinedOutput()
		t.Fatalf("lectern-server container failed to become healthy:\n%s", logs)
	}

	// Verify 0600 permissions on auto-generated signing & cookie keys.
	for _, keyFile := range []string{"oauth_signing_key.pem", "cookie_secret.key"} {
		st, err := os.Stat(filepath.Join(dataDir, "config", keyFile))
		if err != nil {
			t.Fatalf("stat %s: %v", keyFile, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 mode on %s, got %o", keyFile, st.Mode().Perm())
		}
	}

	// 4. Verify RFC 8414 metadata advertises client_id_metadata_document_supported: true & DCR defaults to disabled.
	metaResp, err := http.Get(hostServerURL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var metaDoc map[string]any
	_ = json.NewDecoder(metaResp.Body).Decode(&metaDoc)
	_ = metaResp.Body.Close()
	if metaDoc["client_id_metadata_document_supported"] != true {
		t.Fatalf("expected client_id_metadata_document_supported=true, got %+v", metaDoc)
	}

	dcrResp, err := http.Post(hostServerURL+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"DCR","redirect_uris":["https://app.example.com/cb"]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = dcrResp.Body.Close()
	if dcrResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected DCR disabled 403 by default, got %d", dcrResp.StatusCode)
	}

	// 5. Verify pre-login /oauth/authorize for a CIMD URL redirects to OIDC login without fetching CIMD (M4-P0-2).
	pkceVerifier := "e2e-pkce-verifier-0123456789abcdef0123456789abcdef"
	pkceSum := sha256.Sum256([]byte(pkceVerifier))
	pkceChallenge := base64.RawURLEncoding.EncodeToString(pkceSum[:])

	ssrfQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {"https://mock-oidc:9090/client.json"},
		"redirect_uri":          {"https://mock-oidc:9090/cb"},
		"code_challenge":        {pkceChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {hostServerURL + "/mcp"},
	}
	noFollow := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	preSSRFResp, err := noFollow.Get(hostServerURL + "/oauth/authorize?" + ssrfQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = preSSRFResp.Body.Close()
	if preSSRFResp.StatusCode != http.StatusFound || !strings.HasPrefix(preSSRFResp.Header.Get("Location"), "http://mock-oidc:9090/authorize?") {
		t.Fatalf("M4-P0-2: expected pre-login CIMD /oauth/authorize to bridge 302 to OIDC without fetching CIMD, got %d %q", preSSRFResp.StatusCode, preSSRFResp.Header.Get("Location"))
	}

	// 6. Drive full browser OIDC login bridge -> OAuth 2.1 consent -> PKCE S256 token exchange.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	authQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {"e2e-mcp-client"},
		"redirect_uri":          {redirectURI},
		"scope":                 {"wiki:read wiki:propose offline_access"},
		"state":                 {"e2e-oauth-state-77"},
		"code_challenge":        {pkceChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {hostServerURL + "/mcp"},
	}
	r1, err := browser.Get(hostServerURL + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 to mock-oidc, got %d", r1.StatusCode)
	}
	oidcAuthLoc := r1.Header.Get("Location")
	if !strings.HasPrefix(oidcAuthLoc, "http://mock-oidc:9090/authorize?") {
		t.Fatalf("unexpected OIDC authorize redirect: %s", oidcAuthLoc)
	}

	// Route mock-oidc container URL through published host loopback port for browser step.
	hostOIDCAuthURL := strings.Replace(oidcAuthLoc, "http://mock-oidc:9090", hostOIDCURL, 1)
	r2, err := browser.Get(hostOIDCAuthURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from mock-oidc /authorize, got %d", r2.StatusCode)
	}
	cbLoc := r2.Header.Get("Location")

	// Verify unbound callback without AEAD transaction cookie fails closed without burning transaction.
	unboundResp, err := noFollow.Get(cbLoc)
	if err != nil {
		t.Fatal(err)
	}
	_ = unboundResp.Body.Close()
	if unboundResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on unbound OIDC callback, got %d", unboundResp.StatusCode)
	}

	// Complete bound OIDC callback with browser cookie jar -> issues lectern_session and resumes /oauth/authorize.
	r3, err := browser.Get(cbLoc)
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 after OIDC callback, got %d", r3.StatusCode)
	}
	nextLoc := r3.Header.Get("Location")
	if strings.HasPrefix(nextLoc, "/") {
		nextLoc = hostServerURL + nextLoc
	}

	// Authenticated post-DNS CIMD SSRF guard MUST block real internal Docker bridge hostname (even when allowlisted!).
	ssrfResp, err := browser.Get(hostServerURL + "/oauth/authorize?" + ssrfQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = ssrfResp.Body.Close()
	if ssrfResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected post-DNS CIMD SSRF block (400) against internal Docker bridge host, got %d", ssrfResp.StatusCode)
	}

	r4, err := browser.Get(nextLoc)
	if err != nil {
		t.Fatal(err)
	}
	consentBody, _ := io.ReadAll(r4.Body)
	_ = r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 consent screen, got %d:\n%s", r4.StatusCode, consentBody)
	}
	if r4.Header.Get("Content-Security-Policy") != web.StrictCSPHeader {
		t.Fatalf("unexpected consent CSP header: %q", r4.Header.Get("Content-Security-Policy"))
	}
	m := e2eCSRFInputRe.FindStringSubmatch(string(consentBody))
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in consent HTML:\n%s", consentBody)
	}
	consentCSRF := m[1]
	cm := e2eConsentTokenRe.FindStringSubmatch(string(consentBody))
	if len(cm) != 2 {
		t.Fatalf("consent_token not found in consent HTML:\n%s", consentBody)
	}

	consentForm := url.Values{
		"csrf_token":    {consentCSRF},
		"consent_token": {cm[1]},
		"decision":      {"approve"},
	}
	consentReq, _ := http.NewRequest(http.MethodPost, hostServerURL+"/oauth/consent", strings.NewReader(consentForm.Encode()))
	consentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consentReq.Header.Set("Origin", hostServerURL)
	r5, err := browser.Do(consentReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = r5.Body.Close()
	if r5.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect after consent approval, got %d", r5.StatusCode)
	}
	parsedRedir, err := url.Parse(r5.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if parsedRedir.Query().Get("state") != "e2e-oauth-state-77" || parsedRedir.Query().Get("iss") != hostServerURL {
		t.Fatalf("missing state or RFC 9207 iss on consent redirect: %s", r5.Header.Get("Location"))
	}
	authCode := parsedRedir.Query().Get("code")
	if authCode == "" {
		t.Fatalf("missing authorization code on consent redirect: %s", r5.Header.Get("Location"))
	}

	// Exchange authorization code + PKCE verifier + client secret at POST /oauth/token.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {redirectURI},
		"client_id":     {"e2e-mcp-client"},
		"client_secret": {clientAddDoc.ClientSecret},
		"code_verifier": {pkceVerifier},
		"resource":      {hostServerURL + "/mcp"},
	}
	tokResp, err := http.PostForm(hostServerURL+"/oauth/token", tokForm)
	if err != nil {
		t.Fatal(err)
	}
	var tok1 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok1)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tok1.AccessToken == "" || tok1.RefreshToken == "" {
		t.Fatalf("expected 200 token exchange, got status=%d tok=%+v", tokResp.StatusCode, tok1)
	}

	// 7. Connect real MCP client authenticated with 15m OAuth 2.1 JWT access token!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "e2e-oauth-mcp", Version: "0.4.0"}, nil)
	mcpSess, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             hostServerURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, tok1.AccessToken)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect /mcp with OAuth 2.1 JWT failed: %v", err)
	}
	defer mcpSess.Close()

	idxRes, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index", Arguments: map[string]any{}})
	if err != nil || idxRes.IsError {
		t.Fatalf("wiki_get_index via OAuth JWT failed: err=%v res=%+v", err, idxRes)
	}

	propRes, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_propose_knowledge",
		Arguments: public.ProposeKnowledgeInput{
			Summary:        "OAuth 2.1 connector proposal",
			ClaimsMarkdown: "OAuth 2.1 connector knowledge proposal defaults to external_untrusted.",
		},
	})
	if err != nil || propRes.IsError {
		t.Fatalf("wiki_propose_knowledge via OAuth JWT failed: err=%v res=%+v", err, propRes)
	}
	propJSON, _ := json.Marshal(propRes.StructuredContent)
	if !strings.Contains(string(propJSON), `"effective_trust":"external_untrusted"`) {
		t.Fatalf("expected external_untrusted effective_trust for OAuth client proposal, got: %s", propJSON)
	}

	// 8. M4-P0-3 non-destructive invalid_scope refresh + refresh rotation + replay detection revoking live 15m JWTs!
	badScopeResp, err := http.PostForm(hostServerURL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok1.RefreshToken},
		"client_id":     {"e2e-mcp-client"},
		"client_secret": {clientAddDoc.ClientSecret},
		"scope":         {"wiki:ingest"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = badScopeResp.Body.Close()
	if badScopeResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_scope on ungranted refresh scope, got %d", badScopeResp.StatusCode)
	}

	rotResp, err := http.PostForm(hostServerURL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok1.RefreshToken},
		"client_id":     {"e2e-mcp-client"},
		"client_secret": {clientAddDoc.ClientSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok2 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(rotResp.Body).Decode(&tok2)
	_ = rotResp.Body.Close()
	if rotResp.StatusCode != http.StatusOK || tok2.AccessToken == "" || tok2.RefreshToken == "" {
		t.Fatalf("expected 200 refresh rotation after non-destructive invalid_scope, got status=%d tok=%+v", rotResp.StatusCode, tok2)
	}

	// Original unexpired 15m JWT remains valid after normal rotation.
	if schRes, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_schema", Arguments: map[string]any{}}); err != nil || schRes.IsError {
		t.Fatalf("expected unexpired AT1 to remain valid after normal refresh rotation: err=%v res=%+v", err, schRes)
	}

	// Replay spent RT1 -> triggers durable family revocation + in-memory gid revocation cache!
	replayResp, err := http.PostForm(hostServerURL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok1.RefreshToken},
		"client_id":     {"e2e-mcp-client"},
		"client_secret": {clientAddDoc.ClientSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_grant on refresh token replay, got %d", replayResp.StatusCode)
	}

	// Live 15m JWTs (both AT1 and AT2) must now be rejected immediately on /mcp!
	if _, err := mcpSess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index", Arguments: map[string]any{}}); err == nil {
		t.Fatalf("expected live 15m JWT AT1 to be immediately rejected after refresh family replay revocation")
	}

	// 8b. M4-P0-1 & M4-P1-1: Mint a fresh grant for e2e-mcp-client, revoke it from a SEPARATE CLI container
	//     (`lectern oauth-client remove --state-db ...`), verify live 15m JWT is immediately rejected on /mcp,
	//     then re-add e2e-mcp-client and verify /oauth/authorize works again!
	r4b, err := browser.Get(hostServerURL + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	cb4b, _ := io.ReadAll(r4b.Body)
	_ = r4b.Body.Close()
	cm4b := e2eConsentTokenRe.FindStringSubmatch(string(cb4b))
	if len(cm4b) != 2 {
		t.Fatalf("consent_token not found on second consent: %s", cb4b)
	}
	creq4b, _ := http.NewRequest(http.MethodPost, hostServerURL+"/oauth/consent", strings.NewReader(url.Values{
		"csrf_token":    {consentCSRF},
		"consent_token": {cm4b[1]},
		"decision":      {"approve"},
	}.Encode()))
	creq4b.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	creq4b.Header.Set("Origin", hostServerURL)
	r5b, err := browser.Do(creq4b)
	if err != nil {
		t.Fatal(err)
	}
	_ = r5b.Body.Close()
	pr5b, _ := url.Parse(r5b.Header.Get("Location"))
	tokResp3, err := http.PostForm(hostServerURL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {pr5b.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"client_id":     {"e2e-mcp-client"},
		"client_secret": {clientAddDoc.ClientSecret},
		"code_verifier": {pkceVerifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok3 struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(tokResp3.Body).Decode(&tok3)
	_ = tokResp3.Body.Close()
	if tokResp3.StatusCode != http.StatusOK || tok3.AccessToken == "" {
		t.Fatalf("expected 200 on second token exchange, got %d", tokResp3.StatusCode)
	}

	// Separate container runs `lectern oauth-client remove` directly on /data/db/state.db while lectern-server runs!
	runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"-v", dataDir+":/data",
		e2eImage, "oauth-client", "remove",
		"--state-db", "/data/db/state.db",
		"e2e-mcp-client",
	)
	time.Sleep(1100 * time.Millisecond)
	if _, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             hostServerURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 5 * time.Second, Transport: auth.NewBearerTransport(nil, tok3.AccessToken)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil); err == nil {
		t.Fatalf("M4-P0-1: expected live 15m JWT rejected immediately after separate-container CLI client removal")
	}

	// Re-adding static client clears revocation so /oauth/authorize renders 200 consent screen again!
	runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"-v", dataDir+":/data",
		e2eImage, "oauth-client", "add",
		"--state-db", "/data/db/state.db",
		"--client-id", "e2e-mcp-client",
		"--name", "E2E MCP Connector Re-Added",
		"--redirect-uris", redirectURI,
		"--scopes", "wiki:read,wiki:propose,offline_access",
		"--confidential",
	)
	reAddedAuthResp, err := browser.Get(hostServerURL + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = reAddedAuthResp.Body.Close()
	if reAddedAuthResp.StatusCode != http.StatusOK {
		t.Fatalf("M4-P1-1: expected 200 consent screen after re-adding static client, got %d", reAddedAuthResp.StatusCode)
	}

	// 9. Verify hardened Web UI dashboard, CSRF enforcement, and POST /auth/logout.
	dashResp, err := browser.Get(hostServerURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	dashBody, _ := io.ReadAll(dashResp.Body)
	_ = dashResp.Body.Close()
	if dashResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Web UI dashboard, got %d", dashResp.StatusCode)
	}
	if dashResp.Header.Get("Content-Security-Policy") != web.StrictCSPHeader {
		t.Fatalf("expected strict CSP on Web UI dashboard, got %q", dashResp.Header.Get("Content-Security-Policy"))
	}
	dashCSRFMatch := e2eCSRFInputRe.FindStringSubmatch(string(dashBody))
	if len(dashCSRFMatch) != 2 {
		t.Fatalf("expected logout csrf_token on Web UI dashboard")
	}

	// Missing CSRF token on mutating admin POST is rejected (403).
	badCSRFReq, _ := http.NewRequest(http.MethodPost, hostServerURL+"/admin/tokens", strings.NewReader("label=evil"))
	badCSRFReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRFReq.Header.Set("Origin", hostServerURL)
	badCSRFResp, err := browser.Do(badCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badCSRFResp.Body.Close()
	if badCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF token, got %d", badCSRFResp.StatusCode)
	}

	// Valid CSRF POST /auth/logout destroys session.
	logoutReq, _ := http.NewRequest(http.MethodPost, hostServerURL+"/auth/logout", strings.NewReader(url.Values{"csrf_token": {dashCSRFMatch[1]}}.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Origin", hostServerURL)
	logoutResp, err := browser.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on /auth/logout, got %d", logoutResp.StatusCode)
	}

	postLogoutResp, err := browser.Get(hostServerURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = postLogoutResp.Body.Close()
	if postLogoutResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect to /login after logout, got %d", postLogoutResp.StatusCode)
	}
}

func TestDockerE2EM5ConsolidationBlobGCAndBackupRestore(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	runCmd(t, "docker", "build", "-t", e2eImage, repoRoot)

	harnessDir := t.TempDir()
	if err := os.Chmod(harnessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	harnessBin := filepath.Join(harnessDir, "e2e-harness")
	buildCmd := exec.Command("go", "build", "-tags=e2e", "-trimpath", "-o", harnessBin, "./harness")
	buildCmd.Dir = filepath.Join(repoRoot, "tests", "e2e")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2e-harness failed: %v\n%s", err, out)
	}
	if err := os.Chmod(harnessBin, 0o755); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	for _, sub := range []string{"", "db", "config", "repo", "blobs", "worktrees", "backups"} {
		p := filepath.Join(dataDir, sub)
		if err := os.MkdirAll(p, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o777)
	}
	hostUG := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	// Seed repo with committed raw/ file referencing blobRaw, plus hub and orphan concept.
	rawBlobBytes := "e2e-m5-raw-referenced-blob"
	rawBlobHash := fmt.Sprintf("%x", sha256.Sum256([]byte(rawBlobBytes)))
	runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir+":/data", e2eImage, "init", "--repo", "/data/repo")

	writeSeed := func(rel, content string) {
		abs := filepath.Join(dataDir, "repo", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	writeSeed("raw/2026/12/raw-ref--aaaa1111.md", fmt.Sprintf(`---
blob_sha256: %s
ingested_at: 2026-12-31T00:00:00Z
submitted_by: pat:e2e-m5-admin
title: E2E Raw Ref
trust_level: owner_trusted
---
Raw reference content for M5 consolidation and blob GC verification.
`, rawBlobHash))
	writeSeed("wiki/hubs/overview.md", `---
aliases:
  - overview
created: 2026-12-31
sources:
  - ../../raw/2026/12/raw-ref--aaaa1111.md
status: active
summary: Overview hub page for M5 E2E wiki.
tags:
  - hub
title: Overview
type: hub
updated: 2026-12-31
---
# Overview

Central hub page.
`)
	writeSeed("wiki/concepts/orphan-note.md", `---
aliases:
  - orphan-note
created: 2026-12-31
sources:
  - ../../raw/2026/12/raw-ref--aaaa1111.md
status: active
summary: Isolated orphan concept awaiting hub backlink.
tags:
  - notes
title: Orphan Note
type: concept
updated: 2026-12-31
---
# Orphan Note

Orphan topic body waiting to be linked from the overview hub.
`)
	runCmd(t, "git", "-c", "safe.directory=*", "-C", filepath.Join(dataDir, "repo"), "add", "-A")
	runCmd(t, "git", "-c", "safe.directory=*", "-C", filepath.Join(dataDir, "repo"), "-c", "user.name=E2E", "-c", "user.email=e2e@local", "commit", "-m", "seed m5 e2e wiki")

	mintPAT := func(label, scopes string) string {
		out, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir+":/data", e2eImage,
			"token", "create",
			"--state-db", "/data/db/state.db",
			"--label", label,
			"--scopes", scopes,
			"--trust", "owner_trusted",
			"--json",
		)
		var doc struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || !strings.HasPrefix(doc.Token, "lectern_pat_") {
			t.Fatalf("unexpected PAT JSON for %s: %s (%v)", label, out, err)
		}
		return doc.Token
	}
	patAdmin := mintPAT("e2e-m5-admin", "wiki:read,wiki:propose,wiki:ingest,wiki:admin")
	patRateA := mintPAT("e2e-m5-rate-a", "wiki:read")
	patRateB := mintPAT("e2e-m5-rate-b", "wiki:read")

	netName := fmt.Sprintf("lectern-e2e-m5-net-%d", os.Getpid())
	srvName := fmt.Sprintf("lectern-e2e-m5-srv-%d", os.Getpid())
	srvRestoreName := fmt.Sprintf("lectern-e2e-m5-rst-%d", os.Getpid())
	runCmd(t, "docker", "network", "create", netName)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", srvName, srvRestoreName).Run()
		_ = exec.Command("docker", "network", "rm", netName).Run()
	})

	hostPubPort := reserveHostPort(t)
	runCmd(t, "docker", "run", "-d",
		"--name", srvName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"--network-alias", "lectern-server",
		"-p", "127.0.0.1:"+hostPubPort+":8080",
		"-v", dataDir+":/data",
		e2eImage, "serve",
		"--data-dir", "/data",
		"--public-addr", "0.0.0.0:8080",
		"--worker-addr", "0.0.0.0:8081",
		"--public-url", "http://lectern-server:8080",
		"--worker-secret", "e2e-m5-worker-secret",
		"--worker-allow-ips", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1",
		"--mcp-grant-rps", "0.05",
		"--mcp-grant-burst", "12",
		"--tls-self-signed",
		"--tls-san-hosts", "lectern-server",
	)
	waitHealthy := func(baseURL, cname string) {
		for range 60 {
			if resp, err := http.Get(baseURL + "/healthz"); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		logs, _ := exec.Command("docker", "logs", cname).CombinedOutput()
		t.Fatalf("%s failed to become healthy:\n%s", cname, logs)
	}
	hostServerURL := "http://127.0.0.1:" + hostPubPort
	waitHealthy(hostServerURL, srvName)

	uploadBlob := func(payload string) string {
		req, _ := http.NewRequest(http.MethodPost, hostServerURL+"/api/v1/blobs", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+patAdmin)
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("blob upload failed %d: %s", resp.StatusCode, b)
		}
		var doc struct {
			BlobSHA256 string `json:"blob_sha256"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc.BlobSHA256
	}
	blobRaw := uploadBlob(rawBlobBytes)
	if blobRaw != rawBlobHash {
		t.Fatalf("blobRaw mismatch: got %s want %s", blobRaw, rawBlobHash)
	}

	// 1. Per-grant /mcp rate limiting: unauthenticated 401 + WWW-Authenticate, PATRateA 429, PATRateB 200 on same IP.
	unauthReq, _ := http.NewRequest(http.MethodPost, hostServerURL+"/mcp", strings.NewReader(`{}`))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected 401 + resource_metadata, got %d %q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}
	mcpInit := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e-rl","version":"1.0"}}}`
	saw429 := false
	for range 20 {
		req, _ := http.NewRequest(http.MethodPost, hostServerURL+"/mcp", strings.NewReader(mcpInit))
		req.Header.Set("Authorization", "Bearer "+patRateA)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected PATRateA to hit 429 Too Many Requests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl := mcp.NewClient(&mcp.Implementation{Name: "e2e-m5-client", Version: "1.0"}, nil)
	sessB, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             hostServerURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, patRateB)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("expected PATRateB unaffected by PATRateA rate limit: %v", err)
	}
	if _, err := sessB.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_index", Arguments: map[string]any{}}); err != nil {
		t.Fatalf("PATRateB wiki_get_index failed: %v", err)
	}
	_ = sessB.Close()

	// 2. Incremental consolidation -> isolated consolidator worker -> batch completed -> noop cursor advance.
	consOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "--network", netName, e2eImage,
		"consolidate", "--server", "http://lectern-server:8080", "--token", patAdmin, "--json",
	)
	var consRes struct {
		Status        string   `json:"status"`
		SpawnedJobIDs []string `json:"spawned_job_ids"`
	}
	if err := json.Unmarshal([]byte(consOut), &consRes); err != nil || consRes.Status != "enqueued" || len(consRes.SpawnedJobIDs) == 0 {
		t.Fatalf("unexpected consolidate output: %s (%v)", consOut, err)
	}

	tlsCertHost := filepath.Join(dataDir, "config", "worker-tls.crt")
	wrkOut, _ := runDockerExpectCode(t, 0, "run", "--rm",
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"-v", harnessBin+":/usr/local/bin/e2e-harness:ro",
		"-v", tlsCertHost+":/certs/ca.crt:ro",
		e2eImage, "worker",
		"--server", "https://lectern-server:8081",
		"--worker-secret", "e2e-m5-worker-secret",
		"--tls-ca", "/certs/ca.crt",
		"--roles", "compile",
		"--harness-cmd", "/usr/local/bin/e2e-harness",
		"--worker-model", "e2e-harness/m5",
		"--once",
	)
	if !strings.Contains(wrkOut, "handled=true") {
		t.Fatalf("unexpected consolidator worker output: %s", wrkOut)
	}

	listOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "--network", netName, e2eImage,
		"consolidate", "--list", "--server", "http://lectern-server:8080", "--token", patAdmin, "--json",
	)
	if !strings.Contains(listOut, `"completed"`) {
		t.Fatalf("expected completed consolidation batch in --list output:\n%s", listOut)
	}
	consOut2, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "--network", netName, e2eImage,
		"consolidate", "--server", "http://lectern-server:8080", "--token", patAdmin, "--json",
	)
	if !strings.Contains(consOut2, `"status": "noop"`) {
		t.Fatalf("expected noop on second consolidate after cursor advance:\n%s", consOut2)
	}

	// 3. Reference-counted blob GC: raw-ref, active-job, recent, re-uploaded (dedup mtime refresh), and expired unref.
	blobPath := func(h string) string {
		return filepath.Join(dataDir, "blobs", "sha256", h[:2], h[2:4], h)
	}

	blobActiveJob := uploadBlob("e2e-m5-active-job-blob")
	blobRecent := uploadBlob("e2e-m5-recent-unref-blob")
	blobReuploaded := uploadBlob("e2e-m5-reuploaded-unref-blob")
	blobExpired := uploadBlob("e2e-m5-expired-unref-blob")

	// Queue an active source job referencing blobActiveJob (do not run worker so it stays queued).
	sessAdmin, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             hostServerURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, patAdmin)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect admin MCP failed: %v", err)
	}
	subRes, err := sessAdmin.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_submit_source",
		Arguments: map[string]any{
			"title":            "Pending Blob Holder",
			"content_markdown": "Holds active blob during GC.",
			"blob_sha256":      blobActiveJob,
			"blob_mime":        "text/plain",
			"self_authored":    true,
		},
	})
	_ = sessAdmin.Close()
	if err != nil || subRes.IsError {
		t.Fatalf("wiki_submit_source for active blob failed: err=%v res=%+v", err, subRes)
	}

	// Backdate blobReuploaded and blobExpired by 10 days; then re-upload blobReuploaded to verify dedup mtime refresh.
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(blobPath(blobReuploaded), oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(blobPath(blobExpired), oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if got := uploadBlob("e2e-m5-reuploaded-unref-blob"); got != blobReuploaded {
		t.Fatalf("re-upload hash mismatch: %s vs %s", got, blobReuploaded)
	}

	dryOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "--network", netName, e2eImage,
		"gc-blobs", "--server", "http://lectern-server:8080", "--token", patAdmin, "--dry-run", "--json",
	)
	var dryRes struct {
		DryRun        bool     `json:"dry_run"`
		DeletedCount  int      `json:"deleted_count"`
		DeletedHashes []string `json:"deleted_hashes"`
	}
	if err := json.Unmarshal([]byte(dryOut), &dryRes); err != nil || !dryRes.DryRun || dryRes.DeletedCount != 1 || dryRes.DeletedHashes[0] != blobExpired {
		t.Fatalf("unexpected dry-run gc-blobs output: %s (%v)", dryOut, err)
	}
	if _, serr := os.Stat(blobPath(blobExpired)); serr != nil {
		t.Fatalf("expected blobExpired still present after dry-run: %v", serr)
	}

	liveOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "--network", netName, e2eImage,
		"gc-blobs", "--server", "http://lectern-server:8080", "--token", patAdmin, "--json",
	)
	var liveRes struct {
		DryRun        bool     `json:"dry_run"`
		DeletedCount  int      `json:"deleted_count"`
		DeletedHashes []string `json:"deleted_hashes"`
	}
	if err := json.Unmarshal([]byte(liveOut), &liveRes); err != nil || liveRes.DryRun || liveRes.DeletedCount != 1 || liveRes.DeletedHashes[0] != blobExpired {
		t.Fatalf("unexpected live gc-blobs output: %s (%v)", liveOut, err)
	}
	if _, serr := os.Stat(blobPath(blobExpired)); !os.IsNotExist(serr) {
		t.Fatalf("expected blobExpired deleted after live GC, err=%v", serr)
	}
	for _, kept := range []string{blobRaw, blobActiveJob, blobRecent, blobReuploaded} {
		if _, serr := os.Stat(blobPath(kept)); serr != nil {
			t.Fatalf("expected blob %s preserved after GC: %v", kept, serr)
		}
	}

	// 4. Live online SQLite backup while lectern-server is running + clean-directory restore drill.
	bkpOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir+":/data", e2eImage,
		"backup", "--state-db", "/data/db/state.db", "--out", "/data/backups/state-backup.db", "--json",
	)
	var bkpRes struct {
		Bytes       int64  `json:"bytes"`
		SHA256      string `json:"sha256"`
		IntegrityOK bool   `json:"integrity_ok"`
	}
	if err := json.Unmarshal([]byte(bkpOut), &bkpRes); err != nil || !bkpRes.IntegrityOK || bkpRes.Bytes <= 0 || bkpRes.SHA256 == "" {
		t.Fatalf("unexpected backup output: %s (%v)", bkpOut, err)
	}
	bkpHostPath := filepath.Join(dataDir, "backups", "state-backup.db")
	bkpInfo, err := os.Stat(bkpHostPath)
	if err != nil {
		t.Fatal(err)
	}
	if bkpInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup mode 0600, got %o", bkpInfo.Mode().Perm())
	}

	restoreDir := t.TempDir()
	for _, sub := range []string{"", "db", "config", "repo", "blobs", "worktrees"} {
		p := filepath.Join(restoreDir, sub)
		if err := os.MkdirAll(p, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, 0o777)
	}
	copyDir := func(src, dst string) {
		if err := filepath.WalkDir(src, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, _ := filepath.Rel(src, p)
			target := filepath.Join(dst, rel)
			if d.IsDir() {
				return os.MkdirAll(target, 0o777)
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			info, ierr := d.Info()
			if ierr != nil {
				return ierr
			}
			return os.WriteFile(target, data, info.Mode().Perm())
		}); err != nil {
			t.Fatal(err)
		}
	}
	copyDir(filepath.Join(dataDir, "repo"), filepath.Join(restoreDir, "repo"))
	copyDir(filepath.Join(dataDir, "blobs"), filepath.Join(restoreDir, "blobs"))
	copyDir(filepath.Join(dataDir, "config"), filepath.Join(restoreDir, "config"))
	rawBkp, err := os.ReadFile(bkpHostPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "db", "state.db"), rawBkp, 0o600); err != nil {
		t.Fatal(err)
	}

	// Rebuild index.db strictly from restored repo/.
	reidxOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", restoreDir+":/data", e2eImage,
		"reindex", "--repo", "/data/repo", "--db", "/data/db/index.db", "--full",
	)
	if !strings.Contains(reidxOut, "rebuilt full index") {
		t.Fatalf("unexpected restore reindex output: %s", reidxOut)
	}

	// Boot a fresh lectern-server on restoreDir and verify restored PAT auth + rebuilt FTS5 search.
	restorePort := reserveHostPort(t)
	runCmd(t, "docker", "run", "-d",
		"--name", srvRestoreName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"--network", netName,
		"-p", "127.0.0.1:"+restorePort+":8080",
		"-v", restoreDir+":/data",
		e2eImage, "serve",
		"--data-dir", "/data",
		"--public-addr", "0.0.0.0:8080",
		"--worker-addr", "0.0.0.0:8081",
		"--public-url", "http://127.0.0.1:"+restorePort,
		"--worker-secret", "e2e-m5-worker-secret",
		"--tls-self-signed",
	)
	restoreURL := "http://127.0.0.1:" + restorePort
	waitHealthy(restoreURL, srvRestoreName)

	rSess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             restoreURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, patAdmin)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("restored lectern-server rejected backed-up PAT: %v", err)
	}
	defer rSess.Close()
	searchRes, err := rSess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_search", Arguments: map[string]any{"query": "orphan"}})
	if err != nil || searchRes.IsError {
		t.Fatalf("restored wiki_search failed: err=%v res=%+v", err, searchRes)
	}
	searchJSON, _ := json.Marshal(searchRes.StructuredContent)
	if !strings.Contains(string(searchJSON), "wiki/concepts/orphan-note.md") {
		t.Fatalf("expected orphan-note.md in restored FTS5 search results, got %s", searchJSON)
	}
}

func TestDockerE2EAdoptExistingWiki(t *testing.T) {
	ctx := context.Background()
	hostUG := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	tmp := t.TempDir()
	bareRemote := filepath.Join(tmp, "origin.git")
	seedDir := filepath.Join(tmp, "seed")
	blobsBackup := filepath.Join(tmp, "blobs-backup")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{seedDir, blobsBackup, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	gitIn := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=E2E",
			"GIT_AUTHOR_EMAIL=e2e@local",
			"GIT_COMMITTER_NAME=E2E",
			"GIT_COMMITTER_EMAIL=e2e@local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	gitIn(tmp, "init", "--bare", "-b", "main", bareRemote)

	// Seed a realistic existing Lectern wiki with a raw/ archival blob reference.
	runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", seedDir+":/repo", e2eImage,
		"init", "--repo", "/repo",
	)
	blobData := []byte("adopted archival document bytes")
	sum := sha256.Sum256(blobData)
	blobHash := fmt.Sprintf("%x", sum)
	blobDst := filepath.Join(blobsBackup, "sha256", blobHash[:2], blobHash[2:4], blobHash)
	if err := os.MkdirAll(filepath.Dir(blobDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobDst, blobData, 0o644); err != nil {
		t.Fatal(err)
	}
	rawPath := filepath.Join(seedDir, "raw", "2026", "01", "legacy-note.md")
	if err := os.MkdirAll(filepath.Dir(rawPath), 0o755); err != nil {
		t.Fatal(err)
	}
	rawContent := fmt.Sprintf("---\ntitle: Legacy Note\nsubmitted_by: pat:owner\ntrust_level: owner_trusted\ningested_at: 2026-01-01T00:00:00Z\nblob_sha256: %s\nblob_mime: text/plain\n---\n\nLegacy raw notes.\n", blobHash)
	if err := os.WriteFile(rawPath, []byte(rawContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pageContent := "---\naliases:\n  - Old Entity\ncreated: 2026-01-01\nsources:\n  - ../../raw/2026/01/legacy-note.md\nstatus: active\nsummary: Adopted legacy entity.\ntags:\n  - legacy\ntitle: Legacy Entity\ntype: entity\nupdated: 2026-01-01\n---\n\n# Legacy Entity\n\nOriginal adopted content.\n"
	if err := os.WriteFile(filepath.Join(seedDir, "wiki", "entities", "legacy-entity.md"), []byte(pageContent), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(seedDir, "init", "-b", "main")
	gitIn(seedDir, "add", "-A")
	gitIn(seedDir, "commit", "-m", "seed existing lectern wiki")
	gitIn(seedDir, "remote", "add", "origin", bareRemote)
	gitIn(seedDir, "push", "origin", "main")
	initialRemoteSHA := gitIn(bareRemote, "rev-parse", "main")

	// 1. Run `lectern adopt` inside container against file:// remote + backup blobs mount.
	adoptOut, adoptErr := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp",
		"-v", dataDir+":/data",
		"-v", bareRemote+":/remote.git",
		"-v", blobsBackup+":/blobs:ro",
		e2eImage, "adopt",
		"--data-dir", "/data",
		"--from", "file:///remote.git",
		"--blobs-from", "/blobs",
		"--json",
	)
	var adoptRep struct {
		HeadSHA string `json:"head_sha"`
		Blobs   struct {
			Referenced int `json:"referenced"`
			Present    int `json:"present"`
			Imported   int `json:"imported"`
		} `json:"blobs"`
		Index struct {
			Finalized    bool `json:"finalized"`
			IndexedPages int  `json:"indexed_pages"`
			RawFiles     int  `json:"raw_files"`
		} `json:"index"`
		State struct {
			Finalized            bool   `json:"finalized"`
			LastOriginSHA        string `json:"last_origin_sha"`
			LastConsolidationSHA string `json:"last_consolidation_sha"`
		} `json:"state"`
	}
	if err := json.Unmarshal([]byte(adoptOut), &adoptRep); err != nil {
		t.Fatalf("parse adopt JSON failed: %v\nstdout:\n%s\nstderr:\n%s", err, adoptOut, adoptErr)
	}
	if adoptRep.HeadSHA != initialRemoteSHA ||
		adoptRep.Blobs.Referenced != 1 || adoptRep.Blobs.Present != 1 || adoptRep.Blobs.Imported != 1 ||
		!adoptRep.Index.Finalized || adoptRep.Index.IndexedPages != 1 || adoptRep.Index.RawFiles != 1 ||
		!adoptRep.State.Finalized || adoptRep.State.LastOriginSHA != initialRemoteSHA || adoptRep.State.LastConsolidationSHA != initialRemoteSHA {
		t.Fatalf("unexpected adopt JSON report: %+v", adoptRep)
	}

	// 2. Mint an owner PAT and start `lectern serve --has-remote` with bareRemote mounted at /remote.git.
	patOut, _ := runDockerExpectCode(t, 0, "run", "--rm", "--user", hostUG, "-e", "HOME=/tmp", "-v", dataDir+":/data", e2eImage,
		"token", "create", "--state-db", "/data/db/state.db", "--label", "adopt-owner",
		"--scopes", "wiki:read,wiki:propose,wiki:ingest,wiki:admin", "--trust", "owner_trusted", "--json",
	)
	var patDoc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(patOut), &patDoc); err != nil || patDoc.Token == "" {
		t.Fatalf("parse PAT failed: %v (%s)", err, patOut)
	}

	srvName := fmt.Sprintf("lectern-e2e-adopt-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", srvName).Run() })
	pubPort := reserveHostPort(t)
	runCmd(t, "docker", "run", "-d",
		"--name", srvName,
		"--user", hostUG,
		"-e", "HOME=/tmp",
		"-p", "127.0.0.1:"+pubPort+":8080",
		"-v", dataDir+":/data",
		"-v", bareRemote+":/remote.git",
		e2eImage, "serve",
		"--data-dir", "/data",
		"--public-addr", "0.0.0.0:8080",
		"--worker-addr", "0.0.0.0:8081",
		"--public-url", "http://127.0.0.1:"+pubPort,
		"--worker-secret", "e2e-adopt-worker-secret",
		"--has-remote",
		"--tls-self-signed",
	)
	srvURL := "http://127.0.0.1:" + pubPort
	deadline := time.Now().Add(15 * time.Second)
	healthy := false
	for time.Now().Before(deadline) {
		resp, err := http.Get(srvURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				healthy = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !healthy {
		logs, _ := exec.Command("docker", "logs", srvName).CombinedOutput()
		t.Fatalf("adopted server failed health check:\n%s", logs)
	}

	// 3. Verify adopted page is searchable and readable immediately via MCP.
	cl := mcp.NewClient(&mcp.Implementation{Name: "e2e-adopt", Version: "1.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             srvURL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: auth.NewBearerTransport(nil, patDoc.Token)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect failed: %v", err)
	}
	defer sess.Close()

	sRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_search", Arguments: map[string]any{"query": "Legacy Entity"}})
	if err != nil || sRes.IsError {
		t.Fatalf("wiki_search failed: err=%v res=%+v", err, sRes)
	}
	sJSON, _ := json.Marshal(sRes.StructuredContent)
	if !strings.Contains(string(sJSON), "wiki/entities/legacy-entity.md") {
		t.Fatalf("expected legacy-entity.md in search results, got %s", sJSON)
	}

	rRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_get_page", Arguments: map[string]any{"path_or_alias": "wiki/entities/legacy-entity.md"}})
	if err != nil || rRes.IsError {
		t.Fatalf("wiki_get_page failed: err=%v res=%+v", err, rRes)
	}
	rJSON, _ := json.Marshal(rRes.StructuredContent)
	if !strings.Contains(string(rJSON), "Original adopted content.") {
		t.Fatalf("unexpected get_page result: %s", rJSON)
	}
	var gotPage struct {
		FileSHA256 string `json:"file_sha256"`
		HeadCommit string `json:"head_commit"`
	}
	if err := json.Unmarshal(rJSON, &gotPage); err != nil || gotPage.FileSHA256 == "" || gotPage.HeadCommit == "" {
		t.Fatalf("missing file_sha256/head_commit in get_page response: %s", rJSON)
	}

	// 4. Submit an owner_trusted fast-path patch and confirm it commits and pushes to the adopted remote.
	updatedPage := strings.Replace(pageContent, "Original adopted content.", "Updated after adoption.", 1)
	pRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_propose_patch",
		Arguments: map[string]any{
			"path":             "wiki/entities/legacy-entity.md",
			"base_commit":      gotPage.HeadCommit,
			"base_file_sha256": gotPage.FileSHA256,
			"updated_markdown": updatedPage,
			"reason":           "verify adopted push",
		},
	})
	if err != nil || pRes.IsError {
		t.Fatalf("wiki_propose_patch failed: err=%v res=%+v", err, pRes)
	}
	newRemoteSHA := gitIn(bareRemote, "rev-parse", "main")
	if newRemoteSHA == initialRemoteSHA {
		t.Fatalf("expected adopted patch pushed to remote; remote HEAD stayed at %s", initialRemoteSHA)
	}
	remoteBlob := gitIn(bareRemote, "show", newRemoteSHA+":wiki/entities/legacy-entity.md")
	if !strings.Contains(remoteBlob, "Updated after adoption.") {
		t.Fatalf("expected updated text on remote, got:\n%s", remoteBlob)
	}
}
