package adopt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@local",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func seedValidLecternRepo(t *testing.T, dir, branch string, withBlob bool) (blobHash string, blobBytes []byte) {
	t.Helper()
	ctx := context.Background()
	if _, err := index.BootstrapRepoWithBranch(ctx, dir, branch, false); err != nil {
		t.Fatal(err)
	}
	rawBody := "---\ntitle: Spec Doc\nsubmitted_by: pat:owner\ntrust_level: owner_trusted\ningested_at: 2026-01-01T00:00:00Z\n"
	if withBlob {
		blobBytes = []byte("archival pdf payload bytes")
		sum := sha256.Sum256(blobBytes)
		blobHash = hex.EncodeToString(sum[:])
		rawBody += "blob_sha256: " + blobHash + "\nblob_mime: application/pdf\n"
	}
	rawBody += "---\n\nRaw source notes.\n"
	rawPath := filepath.Join(dir, "raw", "2026", "01", "spec-doc.md")
	if err := os.MkdirAll(filepath.Dir(rawPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawPath, []byte(rawBody), 0o644); err != nil {
		t.Fatal(err)
	}

	fm := markdown.WikiFrontmatter{
		Aliases: []string{"Widget Spec"},
		Created: "2026-01-01",
		Sources: []string{"../../raw/2026/01/spec-doc.md"},
		Status:  "active",
		Summary: "Core widget entity.",
		Tags:    []string{"widget"},
		Title:   "Widget",
		Type:    "entity",
		Updated: "2026-01-01",
	}
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	page := append(hdr, []byte("# Widget\n\nSee [Future Concept](../concepts/future.md).\n")...)
	if err := os.WriteFile(filepath.Join(dir, "wiki", "entities", "widget.md"), page, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := index.GenerateIndices(dir); err != nil {
		t.Fatal(err)
	}
	r := gitops.NewRepo(dir)
	r.Branch = branch
	if _, err := r.CommitAll(ctx, dir, "seed valid lectern wiki"); err != nil {
		t.Fatal(err)
	}
	return blobHash, blobBytes
}

func TestAdoptLocalOriginHandlingBlobsAndStatePreservation(t *testing.T) {
	ctx := context.Background()
	srcRepo := t.TempDir()
	blobHash, blobData := seedValidLecternRepo(t, srcRepo, "main", true)

	// External blobs backup dir with valid blob + one corrupt file.
	blobsBackup := t.TempDir()
	validPath := filepath.Join(blobsBackup, "sha256", blobHash[:2], blobHash[2:4], blobHash)
	if err := os.MkdirAll(filepath.Dir(validPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validPath, blobData, 0o644); err != nil {
		t.Fatal(err)
	}
	badSum := sha256.Sum256([]byte("expected-other"))
	badHash := hex.EncodeToString(badSum[:])
	if err := os.WriteFile(filepath.Join(blobsBackup, badHash), []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-seed state.db with an owner PAT to verify non-destructive adoption preserves existing records.
	dataDir := t.TempDir()
	stateDBPath := filepath.Join(dataDir, "db", "state.db")
	stDB, err := state.Open(ctx, stateDBPath)
	if err != nil {
		t.Fatal(err)
	}
	_, patRec, err := stDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "existing-owner", Scopes: []string{"wiki:read"}, TrustLevel: "owner_trusted",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = stDB.Close()

	// Case 1: Local source without origin -> origin is stripped after clone.
	rep, err := Run(ctx, Options{
		DataDir:   dataDir,
		From:      srcRepo,
		BlobsFrom: blobsBackup,
	})
	if err != nil {
		t.Fatalf("adopt failed: %v", err)
	}
	if rep.RemoteURL != "" {
		t.Fatalf("expected stripped origin for local repo without remote, got %q", rep.RemoteURL)
	}
	if rep.Blobs.Referenced != 1 || rep.Blobs.Present != 1 || rep.Blobs.Imported != 1 || rep.Blobs.Corrupt != 1 {
		t.Fatalf("unexpected blob report: %+v", rep.Blobs)
	}
	if rep.Index.IndexedPages != 1 || rep.Index.RawFiles != 1 || rep.Index.UnresolvedRedLinks != 1 {
		t.Fatalf("unexpected index report: %+v", rep.Index)
	}
	if !rep.State.ExistingStateDB || rep.State.LastOriginSHA != rep.HeadSHA || rep.State.LastConsolidationSHA != rep.HeadSHA {
		t.Fatalf("unexpected state report: %+v", rep.State)
	}
	stDB, err = state.Open(ctx, stateDBPath)
	if err != nil {
		t.Fatal(err)
	}
	pats, err := stDB.ListPATs(ctx)
	_ = stDB.Close()
	if err != nil || len(pats) != 1 || pats[0].ID != patRec.ID {
		t.Fatalf("expected existing PAT preserved, got %+v (%v)", pats, err)
	}

	// Case 2: Re-running --in-place is idempotent and picks up already-present blobs.
	rep2, err := Run(ctx, Options{
		DataDir:   dataDir,
		InPlace:   true,
		BlobsFrom: blobsBackup,
		RemoteURL: "https://github.com/acme/wiki.git",
	})
	if err != nil {
		t.Fatalf("in-place adopt failed: %v", err)
	}
	if rep2.RemoteURL != "https://github.com/acme/wiki.git" || rep2.Blobs.AlreadyPresent != 1 || rep2.Blobs.Imported != 0 {
		t.Fatalf("unexpected in-place report: %+v", rep2)
	}

	// Case 3: Local source with origin preserves origin; invalid source origin is stripped with warning.
	srcWithOrigin := t.TempDir()
	seedValidLecternRepo(t, srcWithOrigin, "main", false)
	runGit(t, srcWithOrigin, "remote", "add", "origin", "https://github.com/acme/original.git")
	repOrig, err := Run(ctx, Options{
		DataDir:               t.TempDir(),
		From:                  srcWithOrigin,
		ConsolidationBaseline: BaselineFull,
	})
	if err != nil {
		t.Fatalf("adopt with source origin failed: %v", err)
	}
	if repOrig.RemoteURL != "https://github.com/acme/original.git" {
		t.Fatalf("expected preserved origin, got %q", repOrig.RemoteURL)
	}
	if repOrig.State.LastConsolidationSHA != "" {
		t.Fatalf("expected empty last_consolidation_sha for full baseline, got %q", repOrig.State.LastConsolidationSHA)
	}

	srcBadOrigin := t.TempDir()
	seedValidLecternRepo(t, srcBadOrigin, "main", false)
	runGit(t, srcBadOrigin, "remote", "add", "origin", "https://user:secret@github.com/acme/original.git")
	repBadOrig, err := Run(ctx, Options{DataDir: t.TempDir(), From: srcBadOrigin})
	if err != nil {
		t.Fatalf("adopt with invalid source origin failed: %v", err)
	}
	if repBadOrig.RemoteURL != "" || len(repBadOrig.Warnings) == 0 {
		t.Fatalf("expected invalid origin stripped with warning, got %+v", repBadOrig)
	}
}

func TestAdoptValidationGateScaffoldPushAndErrorPaths(t *testing.T) {
	ctx := context.Background()

	// Missing blob triggers T1-RAW-BLOB -> ErrValidationFailed and does NOT finalize DBs.
	src := t.TempDir()
	seedValidLecternRepo(t, src, "main", true)
	dataMissingBlob := t.TempDir()
	rep, err := Run(ctx, Options{DataDir: dataMissingBlob, From: src})
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("expected ErrValidationFailed on missing blob, got %v", err)
	}
	if rep.Validation.ErrorCount == 0 || rep.Validation.ByRule["T1-RAW-BLOB"] == 0 || len(rep.Blobs.Missing) != 1 {
		t.Fatalf("expected T1-RAW-BLOB diagnostic and missing blob list, got %+v", rep)
	}
	if rep.Index.Finalized || rep.State.Finalized {
		t.Fatalf("expected DBs unfinalized on T1 failure")
	}

	// --allow-t1-errors finalizes DBs with warning.
	repAllow, err := Run(ctx, Options{DataDir: dataMissingBlob, InPlace: true, AllowT1Errors: true})
	if err != nil {
		t.Fatalf("expected --allow-t1-errors to succeed, got %v", err)
	}
	if !repAllow.Index.Finalized || !repAllow.State.Finalized || len(repAllow.Warnings) == 0 {
		t.Fatalf("unexpected AllowT1Errors report: %+v", repAllow)
	}

	// Unparseable wiki page skipped count reported with AllowT1Errors.
	srcBroken := t.TempDir()
	seedValidLecternRepo(t, srcBroken, "main", false)
	if err := os.WriteFile(filepath.Join(srcBroken, "wiki", "entities", "bad.md"), []byte("---\ntitle: [unclosed\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, srcBroken, "add", "-A")
	runGit(t, srcBroken, "commit", "-m", "add broken page")
	repBroken, err := Run(ctx, Options{DataDir: t.TempDir(), From: srcBroken, AllowT1Errors: true})
	if err != nil {
		t.Fatalf("adopt broken page with AllowT1Errors failed: %v", err)
	}
	if repBroken.Index.SkippedPages != 1 {
		t.Fatalf("expected SkippedPages=1, got %+v", repBroken.Index)
	}

	// Missing schema files + stale index repaired with --scaffold-missing --push.
	bareRemote := filepath.Join(t.TempDir(), "origin.git")
	runGit(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "main", bareRemote)
	srcIncomplete := t.TempDir()
	seedValidLecternRepo(t, srcIncomplete, "main", false)
	_ = os.Remove(filepath.Join(srcIncomplete, "schema", "SCHEMA.md"))
	_ = os.Remove(filepath.Join(srcIncomplete, "schema", "policy.yaml"))
	_ = os.WriteFile(filepath.Join(srcIncomplete, "wiki", "index.md"), []byte("# stale\n"), 0o644)
	runGit(t, srcIncomplete, "add", "-A")
	runGit(t, srcIncomplete, "commit", "-m", "remove schema and stale index")
	runGit(t, srcIncomplete, "remote", "add", "origin", bareRemote)
	runGit(t, srcIncomplete, "push", "origin", "main")

	// Without --scaffold-missing, missing schema and stale index are reported read-only.
	scData := t.TempDir()
	repReadOnly, err := Run(ctx, Options{DataDir: scData, From: "file://" + bareRemote})
	if err != nil {
		t.Fatalf("read-only adopt failed: %v", err)
	}
	if len(repReadOnly.MissingSchemaFiles) != 2 || len(repReadOnly.StaleGeneratedIndices) != 1 || repReadOnly.ScaffoldCommitSHA != "" {
		t.Fatalf("unexpected read-only layout report: %+v", repReadOnly)
	}

	// With --scaffold-missing --push, writes defaults, regenerates index, commits Generated-Sync, pushes.
	repScaff, err := Run(ctx, Options{DataDir: scData, InPlace: true, ScaffoldMissing: true, Push: true})
	if err != nil {
		t.Fatalf("scaffold --push adopt failed: %v", err)
	}
	if !repScaff.Pushed || repScaff.ScaffoldCommitSHA == "" || len(repScaff.MissingSchemaFiles) != 0 || len(repScaff.StaleGeneratedIndices) != 0 {
		t.Fatalf("unexpected scaffold report: %+v", repScaff)
	}
	remoteHead := runGit(t, bareRemote, "rev-parse", "main")
	if remoteHead != repScaff.ScaffoldCommitSHA {
		t.Fatalf("expected remote main at %s, got %s", repScaff.ScaffoldCommitSHA, remoteHead)
	}
	if _, err := schema.LoadRepoPolicy(repScaff.RepoRoot); err != nil {
		t.Fatalf("expected valid policy.yaml after scaffold: %v", err)
	}

	// --scaffold-missing --push without origin fails clearly.
	noOriginSrc := t.TempDir()
	seedValidLecternRepo(t, noOriginSrc, "main", false)
	_ = os.Remove(filepath.Join(noOriginSrc, "schema", "SCHEMA.md"))
	runGit(t, noOriginSrc, "add", "-A")
	runGit(t, noOriginSrc, "commit", "-m", "drop schema without origin")
	noOriginData := t.TempDir()
	if _, err := Run(ctx, Options{DataDir: noOriginData, From: noOriginSrc, ScaffoldMissing: true, Push: true}); err == nil {
		t.Fatal("expected --push error when source has no origin remote")
	}

	// Malformed policy.yaml fails strictly.
	badPolSrc := t.TempDir()
	seedValidLecternRepo(t, badPolSrc, "main", false)
	if err := os.WriteFile(filepath.Join(badPolSrc, "schema", "policy.yaml"), []byte("unknown_field: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, badPolSrc, "add", "-A")
	runGit(t, badPolSrc, "commit", "-m", "bad policy")
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: badPolSrc}); err == nil {
		t.Fatal("expected malformed policy.yaml error")
	}

	// Remote clone with explicit RemoteURL override and non-dir destination file guard.
	overrideData := t.TempDir()
	repOver, err := Run(ctx, Options{DataDir: overrideData, From: "file://" + bareRemote, RemoteURL: "https://github.com/acme/override.git"})
	if err != nil || repOver.RemoteURL != "https://github.com/acme/override.git" {
		t.Fatalf("expected RemoteURL override, got %+v (%v)", repOver, err)
	}
	fileDestData := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileDestData, "repo"), []byte("not-a-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, Options{DataDir: fileDestData, From: src}); err == nil {
		t.Fatal("expected non-directory destination error")
	}

	// Option and repo guard failures.
	if _, err := Run(ctx, Options{}); err == nil {
		t.Fatal("expected empty DataDir error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir()}); err == nil {
		t.Fatal("expected missing From/InPlace error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, InPlace: true}); err == nil {
		t.Fatal("expected mutual exclusivity error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: "ext::bad"}); err == nil {
		t.Fatal("expected invalid From error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, RemoteURL: "ext::bad"}); err == nil {
		t.Fatal("expected invalid RemoteURL error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, Format: "obsidian"}); err == nil {
		t.Fatal("expected unsupported format error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, Branch: "-bad"}); err == nil {
		t.Fatal("expected invalid branch error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, ConsolidationBaseline: "invalid"}); err == nil {
		t.Fatal("expected invalid baseline error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, Push: true}); err == nil {
		t.Fatal("expected --push without --scaffold-missing error")
	}
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), InPlace: true}); err == nil {
		t.Fatal("expected missing in-place repo error")
	}
	if _, err := Run(ctx, Options{DataDir: scData, From: src}); err == nil {
		t.Fatal("expected non-empty destination error")
	}

	// Wrong branch, detached HEAD, dirty working tree, unborn repo.
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, Branch: "master"}); err == nil {
		t.Fatal("expected wrong branch clone error")
	}
	unborn := t.TempDir()
	unbornData := t.TempDir()
	_ = os.MkdirAll(filepath.Join(unbornData, "repo"), 0o755)
	runGit(t, filepath.Join(unbornData, "repo"), "init", "-b", "main")
	if _, err := Run(ctx, Options{DataDir: unbornData, InPlace: true}); err == nil {
		t.Fatal("expected unborn repo error")
	}
	_ = unborn

	wrongBrData := t.TempDir()
	if _, err := Run(ctx, Options{DataDir: wrongBrData, From: src, AllowT1Errors: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, Options{DataDir: wrongBrData, InPlace: true, Branch: "other"}); err == nil {
		t.Fatal("expected branch mismatch error on in-place")
	}
	headSHA := runGit(t, filepath.Join(wrongBrData, "repo"), "rev-parse", "HEAD")
	runGit(t, filepath.Join(wrongBrData, "repo"), "checkout", "--detach", headSHA)
	if _, err := Run(ctx, Options{DataDir: wrongBrData, InPlace: true}); err == nil {
		t.Fatal("expected detached HEAD error")
	}
	runGit(t, filepath.Join(wrongBrData, "repo"), "checkout", "main")
	_ = os.WriteFile(filepath.Join(wrongBrData, "repo", "dirty.txt"), []byte("dirty\n"), 0o644)
	if _, err := Run(ctx, Options{DataDir: wrongBrData, InPlace: true}); err == nil {
		t.Fatal("expected dirty working tree error")
	}
}

func TestAdoptOverAuthenticatedHTTPS(t *testing.T) {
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
	runGit(t, bareRoot, "init", "--bare", "-b", "trunk", bareRepo)

	seed := t.TempDir()
	seedValidLecternRepo(t, seed, "trunk", false)
	runGit(t, seed, "remote", "add", "origin", bareRepo)
	runGit(t, seed, "push", "origin", "trunk")

	const token = "lectern_adopt_http_tok_12345"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	cgiHandler := &cgi.Handler{
		Path: backendPath,
		Dir:  bareRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + bareRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER=lectern",
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		cgiHandler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Options{
		DataDir:   t.TempDir(),
		From:      srv.URL + "/wiki.git",
		Branch:    "trunk",
		AuthToken: token,
	})
	if err != nil {
		t.Fatalf("HTTPS adopt failed: %v", err)
	}
	if rep.Branch != "trunk" || !rep.Index.Finalized || !rep.State.Finalized {
		t.Fatalf("unexpected HTTPS adopt report: %+v", rep)
	}
	cfgBytes, _ := os.ReadFile(filepath.Join(rep.RepoRoot, ".git", "config"))
	if strings.Contains(string(cfgBytes), token) {
		t.Fatalf("token leaked into .git/config")
	}
}

func TestV9Audit_P01_AdoptRejectsDirSymlinksTrackedSymlinksHooksAndExecConfig(t *testing.T) {
	ctx := context.Background()

	// 1. Tracked schema -> outsideDir symlink must fail before writing outsideDir.
	outside := t.TempDir()
	srcDirSym := t.TempDir()
	runGit(t, srcDirSym, "init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(srcDirSym, "wiki", "entities"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(srcDirSym, "schema")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	runGit(t, srcDirSym, "add", "-A")
	runGit(t, srcDirSym, "commit", "-m", "tracked schema symlink")

	dataSym := t.TempDir()
	if _, err := Run(ctx, Options{DataDir: dataSym, From: srcDirSym, ScaffoldMissing: true}); err == nil {
		t.Fatal("ADOPT-P0-1: expected adopt to reject tracked schema directory symlink")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("ADOPT-P0-1: symlink escape wrote files to outsideDir: %v", entries)
	}
	if _, err := os.Lstat(filepath.Join(dataSym, "repo")); !os.IsNotExist(err) {
		t.Fatalf("ADOPT-P1-2: failed adopt must not strand dataDir/repo, err=%v", err)
	}

	// 2. Tracked file symlink (mode 120000) in remote repo must fail pre-rename.
	srcFileSym := t.TempDir()
	seedValidLecternRepo(t, srcFileSym, "main", false)
	blobSHA := strings.TrimSpace(runGit(t, srcFileSym, "hash-object", "-w", "--stdin"))
	// Re-run with stdin content directly via exec.
	cmd := exec.Command("git", "hash-object", "-w", "--stdin")
	cmd.Dir = srcFileSym
	cmd.Stdin = strings.NewReader("/etc/passwd")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	_ = blobSHA
	targetHash := strings.TrimSpace(string(out))
	runGit(t, srcFileSym, "update-index", "--add", "--cacheinfo", "120000,"+targetHash+",wiki/entities/evil-link.md")
	runGit(t, srcFileSym, "commit", "-m", "add tracked symlink")

	dataFileSym := t.TempDir()
	if _, err := Run(ctx, Options{DataDir: dataFileSym, From: "file://" + srcFileSym}); err == nil {
		t.Fatal("ADOPT-P0-1: expected adopt to reject tracked symlink (mode 120000)")
	}
	if _, err := os.Lstat(filepath.Join(dataFileSym, "repo")); !os.IsNotExist(err) {
		t.Fatalf("ADOPT-P1-2: tracked-symlink failure must not strand dataDir/repo, err=%v", err)
	}

	// 3. --in-place repo with executable .git/hooks/pre-commit must fail closed.
	hookData := t.TempDir()
	seedValidLecternRepo(t, filepath.Join(hookData, "repo"), "main", false)
	hookPath := filepath.Join(hookData, "repo", ".git", "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, Options{DataDir: hookData, InPlace: true}); err == nil {
		t.Fatal("ADOPT-P0-1: expected adopt --in-place to reject executable .git/hooks/pre-commit")
	}

	// 4. --in-place repo with core.fsmonitor in .git/config must fail closed.
	cfgData := t.TempDir()
	seedValidLecternRepo(t, filepath.Join(cfgData, "repo"), "main", false)
	runGit(t, filepath.Join(cfgData, "repo"), "config", "core.fsmonitor", "echo pwn")
	if _, err := Run(ctx, Options{DataDir: cfgData, InPlace: true}); err == nil {
		t.Fatal("ADOPT-P0-1: expected adopt --in-place to reject core.fsmonitor in .git/config")
	}
}

func TestV9Audit_P11_TwoStepInPlaceCursorAdvanceAndExplicitBaseline(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	seedValidLecternRepo(t, src, "main", false)
	_ = os.Remove(filepath.Join(src, "schema", "SCHEMA.md"))
	runGit(t, src, "add", "-A")
	runGit(t, src, "commit", "-m", "drop schema")

	dataDir := t.TempDir()
	rep1, err := Run(ctx, Options{DataDir: dataDir, From: src})
	if err != nil {
		t.Fatalf("step 1 adopt failed: %v", err)
	}
	sha1 := rep1.HeadSHA

	// Step 2: --in-place --scaffold-missing advances HEAD to sha2; both cursors must advance to sha2.
	rep2, err := Run(ctx, Options{DataDir: dataDir, InPlace: true, ScaffoldMissing: true})
	if err != nil {
		t.Fatalf("step 2 scaffold adopt failed: %v", err)
	}
	if rep2.ScaffoldCommitSHA == "" || rep2.HeadSHA == sha1 {
		t.Fatalf("expected scaffold commit advancing HEAD from %s, got %+v", sha1, rep2)
	}
	if rep2.State.LastOriginSHA != rep2.HeadSHA || rep2.State.LastConsolidationSHA != rep2.HeadSHA {
		t.Fatalf("ADOPT-P1-1: expected cursors advanced to %s, got origin=%s cons=%s",
			rep2.HeadSHA, rep2.State.LastOriginSHA, rep2.State.LastConsolidationSHA)
	}

	// Step 3: explicit --consolidation-baseline=full overrides existing cursor to "".
	rep3, err := Run(ctx, Options{
		DataDir:               dataDir,
		InPlace:               true,
		ConsolidationBaseline: BaselineFull,
	})
	if err != nil {
		t.Fatalf("step 3 full baseline adopt failed: %v", err)
	}
	if rep3.State.LastConsolidationSHA != "" {
		t.Fatalf("ADOPT-P1-1: expected explicit BaselineFull to clear last_consolidation_sha, got %q", rep3.State.LastConsolidationSHA)
	}
}

func TestV9Audit_P12_NoStrandedRepoOnBadBlobsFromOrPostCloneFailure(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	seedValidLecternRepo(t, src, "main", false)

	dataDir := t.TempDir()
	if _, err := Run(ctx, Options{
		DataDir:   dataDir,
		From:      src,
		BlobsFrom: filepath.Join(t.TempDir(), "does-not-exist"),
	}); err == nil {
		t.Fatal("ADOPT-P1-2: expected error on non-existent BlobsFrom")
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "repo")); !os.IsNotExist(err) {
		t.Fatalf("ADOPT-P1-2: bad BlobsFrom must fail before cloning into dataDir/repo, err=%v", err)
	}
}

func TestV9Audit_P13_VerifyPreExistingCorruptBlobAndSelfBlobsFrom(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	blobHash, blobData := seedValidLecternRepo(t, src, "main", true)
	_ = os.Remove(filepath.Join(src, "wiki", "index.md"))
	runGit(t, src, "add", "-A")
	runGit(t, src, "commit", "-m", "drop wiki/index.md")

	// Pre-populate dataDir/blobs with corrupted content for the referenced blob.
	dataDir := t.TempDir()
	corruptDst := filepath.Join(dataDir, "blobs", "sha256", blobHash[:2], blobHash[2:4], blobHash)
	if err := os.MkdirAll(filepath.Dir(corruptDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptDst, []byte("bit-rotted-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	repCorrupt, err := Run(ctx, Options{DataDir: dataDir, From: src})
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("ADOPT-P1-3: expected ErrValidationFailed for corrupt pre-existing blob, got %v (rep=%+v)", err, repCorrupt)
	}
	if repCorrupt.Blobs.Corrupt == 0 || repCorrupt.Validation.ByRule["T1-RAW-BLOB"] == 0 {
		t.Fatalf("ADOPT-P1-3: expected corrupt count and T1-RAW-BLOB diagnostic, got %+v", repCorrupt)
	}

	// Replace with valid blob bytes, re-run --in-place with --blobs-from=<dataDir>/blobs (self-import) + check warning on missing wiki/index.md.
	if err := os.WriteFile(corruptDst, blobData, 0o644); err != nil {
		t.Fatal(err)
	}
	repOK, err := Run(ctx, Options{
		DataDir:   dataDir,
		InPlace:   true,
		BlobsFrom: filepath.Join(dataDir, "blobs"),
	})
	if err != nil {
		t.Fatalf("ADOPT-P1-3: expected valid self-blobs-from adopt to succeed, got %v", err)
	}
	if repOK.Blobs.Present != 1 || repOK.Blobs.Corrupt != 0 {
		t.Fatalf("ADOPT-P1-3: unexpected blob report: %+v", repOK.Blobs)
	}
	if len(repOK.Warnings) == 0 {
		t.Fatalf("ADOPT-P1-3: expected warning when wiki/index.md is missing without --scaffold-missing")
	}
	// Pre-check symlinked --blobs-from and non-directory --blobs-from rejected upfront.
	symBlobs := filepath.Join(t.TempDir(), "sym-blobs")
	if err := os.Symlink(filepath.Join(dataDir, "blobs"), symBlobs); err == nil {
		if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, BlobsFrom: symBlobs}); err == nil {
			t.Fatal("expected symlinked BlobsFrom rejected")
		}
	}
	fileBlobs := filepath.Join(t.TempDir(), "file-blobs")
	_ = os.WriteFile(fileBlobs, []byte("x"), 0o644)
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: src, BlobsFrom: fileBlobs}); err == nil {
		t.Fatal("expected non-dir BlobsFrom rejected")
	}
	// Local bare repo with hostile config rejected before clone.
	bareHostile := filepath.Join(t.TempDir(), "hostile.git")
	runGit(t, filepath.Dir(bareHostile), "init", "--bare", "-b", "main", bareHostile)
	runGit(t, bareHostile, "config", "core.fsmonitor", "echo bad")
	if _, err := Run(ctx, Options{DataDir: t.TempDir(), From: bareHostile}); err == nil {
		t.Fatal("expected hostile bare local repo rejected")
	}
}
