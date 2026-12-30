package gitops

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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

func setupRepoWithRemote(t *testing.T) (repo *Repo, bareDir, workDir string) {
	t.Helper()
	bareDir = filepath.Join(t.TempDir(), "remote.git")
	runGit(t, filepath.Dir(bareDir), "init", "--bare", "-b", "main", bareDir)

	workDir = filepath.Join(t.TempDir(), "repo")
	repo = NewRepo(workDir)
	if err := repo.InitRepo(context.Background()); err != nil {
		t.Fatal(err)
	}
	runGit(t, workDir, "remote", "add", "origin", bareDir)
	if err := os.WriteFile(filepath.Join(workDir, "a.md"), []byte("line 1\nline 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sha, err := repo.CommitAll(context.Background(), workDir, "initial commit")
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, workDir, "push", "-u", "origin", "main")
	if sha == "" {
		t.Fatal("expected non-empty initial sha")
	}
	return repo, bareDir, workDir
}

func TestMergeFile3WayAndGitPrimitives(t *testing.T) {
	ctx := context.Background()
	merged, conflict, err := MergeFile3Way(ctx,
		[]byte("l1\nl2\nl3\n"),
		[]byte("l1-ours\nl2\nl3\n"),
		[]byte("l1\nl2\nl3-theirs\n"),
	)
	if err != nil || conflict || !strings.Contains(string(merged), "l1-ours") || !strings.Contains(string(merged), "l3-theirs") {
		t.Fatalf("clean 3-way merge failed: conflict=%v err=%v out=%q", conflict, err, merged)
	}

	_, conflict, err = MergeFile3Way(ctx,
		[]byte("same\n"),
		[]byte("ours\n"),
		[]byte("theirs\n"),
	)
	if err != nil || !conflict {
		t.Fatalf("expected conflict=true, got conflict=%v err=%v", conflict, err)
	}

	repo, _, workDir := setupRepoWithRemote(t)
	sha1, err := repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := repo.ReadBlobAtCommit(ctx, sha1, "a.md")
	if err != nil || string(blob) != "line 1\nline 2\n" {
		t.Fatalf("ReadBlobAtCommit = %q, %v", blob, err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "b.md"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sha2, err := repo.CommitAll(ctx, workDir, "add b")
	if err != nil {
		t.Fatal(err)
	}
	if !repo.IsAncestor(ctx, sha1, sha2) || repo.IsAncestor(ctx, sha2, sha1) {
		t.Fatal("IsAncestor mismatch")
	}
	diffs, err := repo.DiffNameStatus(ctx, sha1, sha2)
	if err != nil || len(diffs) != 1 || diffs[0].Status != "A" || diffs[0].Path != "b.md" {
		t.Fatalf("DiffNameStatus = %+v, %v", diffs, err)
	}
	// InitRepo on existing repo is idempotent.
	if err := repo.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCommitWorktree4StepAndConflictAndTransientPush(t *testing.T) {
	ctx := context.Background()
	repo, bareDir, workDir := setupRepoWithRemote(t)
	baseSHA, err := repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex

	// 1. Clean worktree returns ErrNoChanges.
	wtEmpty := filepath.Join(t.TempDir(), "wt-empty")
	if err := repo.CreateWorktree(ctx, wtEmpty, "job/empty", baseSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtEmpty, BranchName: "job/empty", Message: "noop", HasRemote: true,
	}); !errors.Is(err, ErrNoChanges) {
		t.Fatalf("expected ErrNoChanges, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wtEmpty, "job/empty")

	// 2. Successful 4-step commit with concurrent non-conflicting remote advance.
	wtOK := filepath.Join(t.TempDir(), "wt-ok")
	if err := repo.CreateWorktree(ctx, wtOK, "job/ok", baseSHA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtOK, "wiki-page.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate remote commit (e.g., GitHub PR merge) advancing origin/main.
	other := filepath.Join(t.TempDir(), "other")
	runGit(t, filepath.Dir(other), "clone", bareDir, other)
	if err := os.WriteFile(filepath.Join(other, "remote.md"), []byte("remote\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, other, "add", "-A")
	runGit(t, other, "commit", "-m", "remote merge")
	runGit(t, other, "push", "origin", "main")

	var reindexed []DiffEntry
	msg := FormatCommitMessage("wiki: add page", map[string]string{"Change-Id": "1", "Review-Tier": "A"}, []string{"Change-Id", "Review-Tier"})
	newSHA, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex:        &mu,
		WorktreePath: wtOK,
		BranchName:   "job/ok",
		Message:      msg,
		HasRemote:    true,
		ValidateFn:   func(ctx context.Context, wt string) error { return nil },
		GenerateFn: func(ctx context.Context, wt string) error {
			return os.WriteFile(filepath.Join(wt, "index.md"), []byte("gen\n"), 0o644)
		},
		ReindexFn: func(ctx context.Context, sha string, changes []DiffEntry) error {
			reindexed = changes
			return nil
		},
	})
	if err != nil {
		t.Fatalf("CommitWorktreeToMain failed: %v", err)
	}
	if newSHA == "" || len(reindexed) == 0 {
		t.Fatalf("expected newSHA and reindex diffs, got %q %+v", newSHA, reindexed)
	}
	if remoteHEAD := runGit(t, bareDir, "rev-parse", "main"); remoteHEAD != newSHA {
		t.Fatalf("remote main %s != local main %s", remoteHEAD, newSHA)
	}

	// 3. Rebase conflict aborts mutex cleanly and returns RebaseConflictError with NewOriginSHA.
	wtConf := filepath.Join(t.TempDir(), "wt-conf")
	curSHA, _ := repo.HeadSHA(ctx)
	if err := repo.CreateWorktree(ctx, wtConf, "job/conf", curSHA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtConf, "a.md"), []byte("worker edit\nline 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, other, "pull", "--rebase", "origin", "main")
	if err := os.WriteFile(filepath.Join(other, "a.md"), []byte("remote conflict edit\nline 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, other, "add", "a.md")
	runGit(t, other, "commit", "-m", "conflict commit")
	runGit(t, other, "push", "origin", "main")
	wantOriginSHA := runGit(t, other, "rev-parse", "HEAD")

	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtConf, BranchName: "job/conf", Message: "conf", HasRemote: true,
	})
	var rce *RebaseConflictError
	if !errors.As(err, &rce) || rce.NewOriginSHA != wantOriginSHA {
		t.Fatalf("expected RebaseConflictError with NewOriginSHA=%s, got %v", wantOriginSHA, err)
	}
	_ = repo.RemoveWorktree(ctx, wtConf, "job/conf")

	// 4. Post-rebase validation error also returns RebaseConflictError.
	wtVal := filepath.Join(t.TempDir(), "wt-val")
	if err := repo.CreateWorktree(ctx, wtVal, "job/val", curSHA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtVal, "val.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtVal, BranchName: "job/val", Message: "val", HasRemote: true,
		ValidateFn: func(ctx context.Context, wt string) error { return errors.New("T1-ALIAS-UNIQ") },
	})
	if !errors.As(err, &rce) {
		t.Fatalf("expected RebaseConflictError on ValidateFn error, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wtVal, "job/val")

	// 5. Transient push failure preserves worktree and job branch (commit_ready).
	wtPush := filepath.Join(t.TempDir(), "wt-push")
	if err := repo.CreateWorktree(ctx, wtPush, "job/push", wantOriginSHA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtPush, "keep.md"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, workDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "does-not-exist.git"))
	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtPush, BranchName: "job/push", Message: "push fail", HasRemote: true,
	})
	var tpe *TransientPushError
	if !errors.As(err, &tpe) {
		t.Fatalf("expected TransientPushError, got %v", err)
	}
	if _, serr := os.Stat(wtPush); serr != nil {
		t.Fatalf("expected worktree to remain preserved in commit_ready state: %v", serr)
	}
	// Restore remote and retry CommitWorktreeToMain directly on preserved commit_ready worktree (clean status, ahead of main).
	runGit(t, workDir, "remote", "set-url", "origin", bareDir)
	repo.RemoteTimeout = 0 // exercises DefaultRemoteTimeout fallback
	recoveredSHA, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtPush, BranchName: "job/push", Message: "push recovered", HasRemote: true,
	})
	if err != nil || recoveredSHA == "" {
		t.Fatalf("expected commit_ready retry to succeed without re-editing worktree, got sha=%q err=%v", recoveredSHA, err)
	}

	// SyncGeneratedIndicesAfterPull commits Generated-Sync: true.
	_, synced, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(ctx context.Context, p string) error {
		return os.WriteFile(filepath.Join(p, "index.md"), []byte("updated-index\n"), 0o644)
	})
	if err != nil || !synced {
		t.Fatalf("SyncGeneratedIndicesAfterPull failed: synced=%v err=%v", synced, err)
	}
	logOut := runGit(t, workDir, "log", "-1", "--format=%B")
	if !strings.Contains(logOut, "Generated-Sync: true") {
		t.Fatalf("expected Generated-Sync trailer, got:\n%s", logOut)
	}
	// Second sync is a no-op.
	if _, synced2, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(ctx context.Context, p string) error {
		return os.WriteFile(filepath.Join(p, "index.md"), []byte("updated-index\n"), 0o644)
	}); err != nil || synced2 {
		t.Fatalf("expected no-op sync, got synced=%v err=%v", synced2, err)
	}
}

func TestErrorMethodsLocalCommitAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	rce := &RebaseConflictError{NewOriginSHA: "abc", Reason: "boom"}
	if !strings.Contains(rce.Error(), "abc") || !strings.Contains(rce.Error(), "boom") {
		t.Fatalf("unexpected RebaseConflictError.Error: %q", rce.Error())
	}
	baseErr := errors.New("network down")
	tpe := &TransientPushError{Err: baseErr}
	if !strings.Contains(tpe.Error(), "network down") || !errors.Is(tpe, baseErr) {
		t.Fatalf("unexpected TransientPushError: %q", tpe.Error())
	}

	repo, _, workDir := setupRepoWithRemote(t)
	head, _ := repo.HeadSHA(ctx)
	var mu sync.Mutex

	// Missing mutex check.
	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{}); err == nil {
		t.Fatal("expected error without mutex")
	}
	// Missing blob & bad diff refs.
	if _, err := repo.ReadBlobAtCommit(ctx, head, "missing.md"); err == nil {
		t.Fatal("expected ReadBlobAtCommit error")
	}
	if _, err := repo.DiffNameStatus(ctx, "deadbeef", head); err == nil {
		t.Fatal("expected DiffNameStatus error")
	}
	if repo.IsAncestor(ctx, "", head) {
		t.Fatal("expected false for empty ancestor")
	}
	if _, err := repo.RefSHA(ctx, "refs/heads/does-not-exist"); err != nil {
		t.Fatal(err)
	}
	if err := repo.PruneWorktrees(ctx); err != nil {
		t.Fatalf("PruneWorktrees failed: %v", err)
	}

	// Local-only CommitWorktreeToMain (HasRemote: false) + RemoveWorktree fallback on missing dir.
	wt := filepath.Join(t.TempDir(), "wt-local")
	if err := repo.CreateWorktree(ctx, wt, "job/local", head); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "local.md"), []byte("local only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	newSHA, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt, BranchName: "job/local", Message: "local commit", HasRemote: false,
	})
	if err != nil || newSHA == "" || newSHA == head {
		t.Fatalf("local CommitWorktreeToMain failed: sha=%q err=%v", newSHA, err)
	}

	// RemoveWorktree fallback on non-worktree directory.
	if err := repo.RemoveWorktree(ctx, filepath.Join(t.TempDir(), "ghost"), "job/ghost"); err != nil {
		t.Fatalf("expected fallback cleanup on ghost worktree, got %v", err)
	}

	// Local-only SyncGeneratedIndicesAfterPull.
	if _, synced, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, false, func(ctx context.Context, p string) error {
		return os.WriteFile(filepath.Join(p, "wiki-gen.md"), []byte("g\n"), 0o644)
	}); err != nil || !synced {
		t.Fatalf("local sync failed: synced=%v err=%v", synced, err)
	}
	_ = workDir
}

func TestPushRetryHooksAndCallbackErrors(t *testing.T) {
	ctx := context.Background()
	repo, bareDir, workDir := setupRepoWithRemote(t)
	var mu sync.Mutex

	hookPath := filepath.Join(bareDir, "hooks", "pre-receive")
	writeHook := func(script string) {
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Non-FF rejection on attempt 0 succeeds automatically on attempt 1 retry.
	marker := filepath.Join(t.TempDir(), "once")
	writeHook(`if [ ! -f "` + marker + `" ]; then touch "` + marker + `"; echo "rejected non-fast-forward" >&2; exit 1; fi; exit 0`)
	head, _ := repo.HeadSHA(ctx)
	wt1 := filepath.Join(t.TempDir(), "wt-retry-ok")
	if err := repo.CreateWorktree(ctx, wt1, "job/retry-ok", head); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt1, "r1.md"), []byte("retry ok\n"), 0o644)
	sha1, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt1, BranchName: "job/retry-ok", Message: "retry ok", HasRemote: true,
	})
	if err != nil || sha1 == "" {
		t.Fatalf("expected non-FF retry to succeed, got sha=%q err=%v", sha1, err)
	}

	// 2. Persistent non-FF rejection exhausts retry and returns RebaseConflictError.
	writeHook(`echo "rejected - fetch first" >&2; exit 1`)
	wt2 := filepath.Join(t.TempDir(), "wt-retry-fail")
	if err := repo.CreateWorktree(ctx, wt2, "job/retry-fail", sha1); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt2, "r2.md"), []byte("retry fail\n"), 0o644)
	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt2, BranchName: "job/retry-fail", Message: "retry fail", HasRemote: true,
	})
	var rce *RebaseConflictError
	if !errors.As(err, &rce) {
		t.Fatalf("expected RebaseConflictError after persistent non-FF, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wt2, "job/retry-fail")

	// 3. Non-FF-unrelated push hook failure returns TransientPushError and preserves worktree.
	writeHook(`echo "storage quota exceeded" >&2; exit 1`)
	wt3 := filepath.Join(t.TempDir(), "wt-push-err")
	if err := repo.CreateWorktree(ctx, wt3, "job/push-err", sha1); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt3, "r3.md"), []byte("push err\n"), 0o644)
	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt3, BranchName: "job/push-err", Message: "push err", HasRemote: true,
	})
	var tpe *TransientPushError
	if !errors.As(err, &tpe) {
		t.Fatalf("expected TransientPushError on push hook error, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wt3, "job/push-err")

	// 4. SyncGeneratedIndicesAfterPull push failure when pre-receive hook fails.
	if _, synced, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(ctx context.Context, p string) error {
		return os.WriteFile(filepath.Join(p, "gen-fail.md"), []byte("x\n"), 0o644)
	}); err == nil || !synced {
		t.Fatalf("expected push error after local sync commit, got synced=%v err=%v", synced, err)
	}
	_ = os.Remove(hookPath)
	// Push local commit so origin and local match again.
	runGit(t, workDir, "push", "origin", "main")

	// 5. GenerateFn and ReindexFn errors propagate cleanly.
	cur, _ := repo.HeadSHA(ctx)
	wt4 := filepath.Join(t.TempDir(), "wt-gen-err")
	if err := repo.CreateWorktree(ctx, wt4, "job/gen-err", cur); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt4, "r4.md"), []byte("gen err\n"), 0o644)
	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt4, BranchName: "job/gen-err", Message: "gen err", HasRemote: false,
		GenerateFn: func(ctx context.Context, wt string) error { return errors.New("gen boom") },
	}); err == nil || !strings.Contains(err.Error(), "gen boom") {
		t.Fatalf("expected GenerateFn error, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wt4, "job/gen-err")

	wt5 := filepath.Join(t.TempDir(), "wt-reidx-err")
	if err := repo.CreateWorktree(ctx, wt5, "job/reidx-err", cur); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt5, "r5.md"), []byte("reidx err\n"), 0o644)
	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt5, BranchName: "job/reidx-err", Message: "reidx err", HasRemote: false,
		ReindexFn: func(ctx context.Context, sha string, changes []DiffEntry) error { return errors.New("reidx boom") },
	}); err == nil || !strings.Contains(err.Error(), "reidx boom") {
		t.Fatalf("expected ReindexFn error, got %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wt5, "job/reidx-err")

	// 6. SyncGeneratedIndicesAfterPull generateFn error and fetch error.
	if _, _, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, false, func(ctx context.Context, p string) error {
		return errors.New("sync gen err")
	}); err == nil {
		t.Fatal("expected SyncGeneratedIndicesAfterPull generateFn error")
	}
	runGit(t, workDir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))
	if _, _, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(ctx context.Context, p string) error {
		return nil
	}); err == nil {
		t.Fatal("expected SyncGeneratedIndicesAfterPull fetch error")
	}
}
