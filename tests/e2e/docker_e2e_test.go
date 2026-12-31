//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/mcp/public"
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
