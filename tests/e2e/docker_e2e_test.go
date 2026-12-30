//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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

	// Verify image runs as non-root UID 1000.
	uid := strings.TrimSpace(runCmd(t, "docker", "run", "--rm", "--entrypoint", "id", e2eImage, "-u"))
	if uid != "1000" {
		t.Fatalf("expected non-root UID 1000, got %q", uid)
	}

	// Prepare host temp directory mounted as /data (chmod 0777 so UID 1000 in container can write regardless of host UID).
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o777); err != nil {
		t.Fatal(err)
	}
	wikiDir := filepath.Join(dataDir, "wiki-repo")
	if err := os.MkdirAll(wikiDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wikiDir, 0o777); err != nil {
		t.Fatal(err)
	}

	// 1. lectern init inside container.
	out, _ := runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "init", "--repo", "/data/wiki-repo")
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
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "validate", "--repo", "/data/wiki-repo")
	if !strings.Contains(out, "validation passed") {
		t.Fatalf("unexpected validate output: %s", out)
	}

	// 4. Full reindex inside container (must leave git working tree completely clean by default).
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "reindex", "--repo", "/data/wiki-repo", "--db", "/data/index.db")
	if !strings.Contains(out, "rebuilt full index") {
		t.Fatalf("unexpected reindex output: %s", out)
	}
	if dirty := strings.TrimSpace(runCmd(t, "git", "-c", "safe.directory=*", "-C", wikiDir, "status", "--porcelain")); dirty != "" {
		t.Fatalf("expected clean repo after lectern reindex, got:\n%s", dirty)
	}

	// 5. Search JSON including FTS5 special characters.
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "search", "--db", "/data/index.db", "--json", `vacuum: "readers" (AND)`)
	var hits []struct {
		Path    string `json:"path"`
		Snippet string `json:"snippet"`
	}
	if err := json.Unmarshal([]byte(out), &hits); err != nil || len(hits) == 0 || hits[0].Path != "wiki/concepts/mvcc.md" {
		t.Fatalf("unexpected e2e search output: %s (err=%v)", out, err)
	}

	// 6. Cross-directory rename rewriting GFM table cell link & preserving #snapshot-rules.
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "rename", "--repo", "/data/wiki-repo", "wiki/concepts/mvcc.md", "wiki/hubs/mvcc.md")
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

	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "validate", "--repo", "/data/wiki-repo")
	if !strings.Contains(out, "validation passed") {
		t.Fatalf("post-rename validate failed: %s", out)
	}
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "reindex", "--repo", "/data/wiki-repo", "--db", "/data/index.db")
	if !strings.Contains(out, "incrementally indexed") {
		t.Fatalf("expected incremental reindex after rename, got: %s", out)
	}
	out, _ = runDockerExpectCode(t, 0, "run", "--rm", "-v", dataDir+":/data", e2eImage, "search", "--db", "/data/index.db", "--type", "hub", "--json", "multi-version")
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
	out, _ = runDockerExpectCode(t, 1, "run", "--rm", "-v", dataDir+":/data", e2eImage, "validate", "--repo", "/data/wiki-repo", "--json")
	if !strings.Contains(out, "T1-LINKS") || !strings.Contains(out, "T1-ALIAS-UNIQ") {
		t.Fatalf("expected T1-LINKS and T1-ALIAS-UNIQ errors, got:\n%s", out)
	}
}
