package gitops

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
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

	// 4. SyncGeneratedIndicesAfterPull push failure rolls back local main when pre-receive hook fails.
	if _, synced, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(ctx context.Context, p string) error {
		return os.WriteFile(filepath.Join(p, "gen-fail.md"), []byte("x\n"), 0o644)
	}); err == nil || synced {
		t.Fatalf("expected push error with rollback (synced=false), got synced=%v err=%v", synced, err)
	}
	_ = os.Remove(hookPath)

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

func TestM1P04LaggingZeroChangeAndM1P05GenerateResetOnRetry(t *testing.T) {
	ctx := context.Background()
	repo, bareDir, workDir := setupRepoWithRemote(t)
	var mu sync.Mutex

	shaA, err := repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Create lagging worktree wtLag at commit A and never edit any files in it.
	wtLag := filepath.Join(t.TempDir(), "wt-lag")
	if err := repo.CreateWorktree(ctx, wtLag, "job/lag", shaA); err != nil {
		t.Fatal(err)
	}

	// Advance main & origin/main to commit B ("job2: legitimate tip").
	wt2 := filepath.Join(t.TempDir(), "wt-job2")
	if err := repo.CreateWorktree(ctx, wt2, "job/2", shaA); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt2, "job2.md"), []byte("from job 2\n"), 0o644)
	shaB, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wt2, BranchName: "job/2", Message: "job2: legitimate tip", HasRemote: true,
	})
	if err != nil || shaB == shaA {
		t.Fatalf("job2 commit failed: sha=%q err=%v", shaB, err)
	}

	// M1-P0-4 Case 1: Untouched lagging worktree (jobSHA=A != baseSHA=B) must return ErrNoChanges
	// and NEVER amend commit B on local main or origin/main.
	for _, hasRemote := range []bool{true, false} {
		if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
			Mutex: &mu, WorktreePath: wtLag, BranchName: "job/lag", Message: "WRONG MESSAGE", HasRemote: hasRemote,
		}); !errors.Is(err, ErrNoChanges) {
			t.Fatalf("HasRemote=%v: expected ErrNoChanges on lagging worktree, got %v", hasRemote, err)
		}
		if cur, _ := repo.HeadSHA(ctx); cur != shaB {
			t.Fatalf("HasRemote=%v: lagging worktree rewrote main HEAD from %s to %s", hasRemote, shaB, cur)
		}
	}
	_ = repo.RemoveWorktree(ctx, wtLag, "job/lag")

	// M1-P0-4 Case 2: Duplicate-patch worktree whose commit collapses to 0 commits ahead after rebase.
	other := filepath.Join(t.TempDir(), "other-dup")
	runGit(t, filepath.Dir(other), "clone", bareDir, other)
	wtDup := filepath.Join(t.TempDir(), "wt-dup")
	if err := repo.CreateWorktree(ctx, wtDup, "job/dup", shaB); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wtDup, "same.md"), []byte("identical content\n"), 0o644)
	_ = os.WriteFile(filepath.Join(other, "same.md"), []byte("identical content\n"), 0o644)
	runGit(t, other, "add", "same.md")
	runGit(t, other, "commit", "-m", "upstream landed same patch")
	runGit(t, other, "push", "origin", "main")
	shaUpstream := runGit(t, other, "rev-parse", "HEAD")

	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtDup, BranchName: "job/dup", Message: "SHOULD NOT AMEND UPSTREAM", HasRemote: true,
	}); !errors.Is(err, ErrNoChanges) {
		t.Fatalf("expected ErrNoChanges when rebase drops duplicate patch, got %v", err)
	}
	if remoteTip := runGit(t, bareDir, "rev-parse", "main"); remoteTip != shaUpstream {
		t.Fatalf("origin/main tip changed from %s to %s", shaUpstream, remoteTip)
	}
	_ = repo.RemoveWorktree(ctx, wtDup, "job/dup")
	// Sync local main with origin/main.
	runGit(t, workDir, "pull", "--ff-only", "origin", "main")

	// M1-P0-5: GenerateFn modifies shared hotspot files (index.md & log.md).
	// On attempt 0 push, pre-receive hook advances origin/main with conflicting index.md/log.md edits
	// and rejects attempt 0 as non-fast-forward. Because CommitWorktreeToMain resets to preGenSHA before
	// retrying, attempt 1 rebases ONLY pure content and regenerates cleanly with zero conflict or duplicate logs.
	curHead, _ := repo.HeadSHA(ctx)
	wtHot := filepath.Join(t.TempDir(), "wt-hotspot")
	if err := repo.CreateWorktree(ctx, wtHot, "job/hotspot", curHead); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wtHot, "content.md"), []byte("pure content\n"), 0o644)

	hookPath := filepath.Join(bareDir, "hooks", "pre-receive")
	marker := filepath.Join(t.TempDir(), "raced-once")
	// First push fails transiently (storage error); verify resetPreGen stripped generated files in commit_ready.
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'transient outage' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	genFn := func(ctx context.Context, wt string) error {
		if err := os.WriteFile(filepath.Join(wt, "hotspot-index.md"), []byte("generated-by-job\n"), 0o644); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(wt, "monthly-log.md"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString("- entry cid-hotspot\n")
		_ = f.Close()
		return werr
	}
	_, err = repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtHot, BranchName: "job/hotspot", Message: "hotspot commit", HasRemote: true,
		GenerateFn: genFn,
	})
	var tpe *TransientPushError
	if !errors.As(err, &tpe) {
		t.Fatalf("expected TransientPushError, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(wtHot, "monthly-log.md")); !os.IsNotExist(statErr) {
		t.Fatalf("expected resetPreGen to remove generated monthly-log.md on push failure, statErr=%v", statErr)
	}
	_ = os.Remove(hookPath)

	// Meanwhile, another commit updates hotspot-index.md and monthly-log.md on origin/main,
	// AND pre-receive also simulates one non-FF race before succeeding.
	runGit(t, other, "pull", "--rebase", "origin", "main")
	_ = os.WriteFile(filepath.Join(other, "hotspot-index.md"), []byte("generated-by-other\n"), 0o644)
	_ = os.WriteFile(filepath.Join(other, "monthly-log.md"), []byte("- entry cid-other\n"), 0o644)
	runGit(t, other, "add", "-A")
	runGit(t, other, "commit", "-m", "other updated hotspot files")
	runGit(t, other, "push", "origin", "main")

	hookScript := "#!/bin/sh\nif [ ! -f \"" + marker + "\" ]; then touch \"" + marker + "\"; echo 'non-fast-forward' >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
		t.Fatal(err)
	}
	finalSHA, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtHot, BranchName: "job/hotspot", Message: "hotspot commit", HasRemote: true,
		GenerateFn: genFn,
	})
	if err != nil || finalSHA == "" {
		t.Fatalf("expected hotspot retry to succeed cleanly, got sha=%q err=%v", finalSHA, err)
	}
	logData, err := os.ReadFile(filepath.Join(workDir, "monthly-log.md"))
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(logData), "cid-hotspot"); count != 1 {
		t.Fatalf("expected cid-hotspot exactly once in monthly-log.md across 3 GenerateFn runs, got %d:\n%s", count, logData)
	}
}

func TestResolveCommitSHABranchHelpersAndFlagGuards(t *testing.T) {
	ctx := context.Background()
	repo, _, workDir := setupRepoWithRemote(t)
	head, err := repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if !IsHexCommitSHA(head) || !IsHexCommitSHA(head[:8]) || IsHexCommitSHA("--flag") || IsHexCommitSHA("HEAD~1") {
		t.Fatal("IsHexCommitSHA classification mismatch")
	}
	resolved, err := repo.ResolveCommitSHA(ctx, strings.ToUpper(head[:10]))
	if err != nil || resolved != head {
		t.Fatalf("ResolveCommitSHA short upper = %q, %v (want %q)", resolved, err, head)
	}
	for _, bad := range []string{"", "--output=/tmp/x", "HEAD", strings.Repeat("deadbeef", 5)} {
		if _, err := repo.ResolveCommitSHA(ctx, bad); err == nil {
			t.Fatalf("expected ResolveCommitSHA(%q) to fail", bad)
		}
	}
	if _, err := repo.ReadBlobAtCommit(ctx, "--flag", "a.md"); err == nil {
		t.Fatal("expected ReadBlobAtCommit flag rejection")
	}
	if _, err := repo.DiffNameStatus(ctx, "--flag", head); err == nil {
		t.Fatal("expected DiffNameStatus flag rejection")
	}
	if _, err := repo.RevListCount(ctx, workDir, "--flag"); err == nil {
		t.Fatal("expected RevListCount flag rejection")
	}
	if cnt, err := repo.RevListCount(ctx, workDir, "HEAD"); err != nil || cnt < 1 {
		t.Fatalf("RevListCount HEAD = %d, %v", cnt, err)
	}
	if sha, err := repo.RefSHA(ctx, "-bad"); err != nil || sha != "" {
		t.Fatalf("expected empty RefSHA for flag, got %q %v", sha, err)
	}
	if repo.IsAncestor(ctx, "-bad", head) {
		t.Fatal("expected false IsAncestor for flag")
	}

	wt := filepath.Join(t.TempDir(), "wt-branch")
	if err := repo.CreateWorktree(ctx, wt, "job/br1", head); err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckoutBranchInWorktree(ctx, wt, "review/br1"); err != nil {
		t.Fatalf("CheckoutBranchInWorktree failed: %v", err)
	}
	_ = repo.DeleteBranch(ctx, "job/br1")
	_ = repo.DeleteBranch(ctx, "-ignored")
	revs, err := repo.ListBranches(ctx, "review/*")
	if err != nil || len(revs) != 1 || revs[0] != "review/br1" {
		t.Fatalf("ListBranches review/* = %v, %v", revs, err)
	}
	// CommitAll no-op vs dirty worktree + StatusPorcelain + HeadSHAIn + PruneWorktrees + CreateWorktree overwrite.
	if noopSHA, err := repo.CommitAll(ctx, wt, "noop"); err != nil || noopSHA != "" {
		t.Fatalf("expected empty SHA on clean CommitAll, got %q %v", noopSHA, err)
	}
	_ = os.WriteFile(filepath.Join(wt, "review-note.md"), []byte("note\n"), 0o644)
	if st, err := repo.StatusPorcelain(ctx, wt); err != nil || st == "" {
		t.Fatalf("expected dirty StatusPorcelain, got %q %v", st, err)
	}
	cSHA, err := repo.CommitAll(ctx, wt, "review note")
	if err != nil || cSHA == "" {
		t.Fatalf("CommitAll dirty = %q, %v", cSHA, err)
	}
	if inSHA, err := repo.HeadSHAIn(ctx, wt); err != nil || inSHA != cSHA {
		t.Fatalf("HeadSHAIn = %q, %v (want %q)", inSHA, err, cSHA)
	}
	// Re-creating a worktree at the same path & branch name cleans up stale worktree/branch automatically.
	if err := repo.CreateWorktree(ctx, wt, "review/br1", head); err != nil {
		t.Fatalf("CreateWorktree overwrite failed: %v", err)
	}
	_ = repo.RemoveWorktree(ctx, wt, "review/br1")
	if err := repo.PruneWorktrees(ctx); err != nil {
		t.Fatalf("PruneWorktrees failed: %v", err)
	}
	// Idempotent InitRepo on existing repository + MergeFile3Way clean vs conflict.
	if err := repo.InitRepo(ctx); err != nil {
		t.Fatalf("idempotent InitRepo failed: %v", err)
	}
	mergedClean, conflict, err := MergeFile3Way(ctx,
		[]byte("line1\nline2\nline3\n"),
		[]byte("ours1\nline2\nline3\n"),
		[]byte("line1\nline2\ntheirs3\n"),
	)
	if err != nil || conflict || !strings.Contains(string(mergedClean), "ours1") || !strings.Contains(string(mergedClean), "theirs3") {
		t.Fatalf("expected clean 3-way merge, got conflict=%v err=%v merged=%q", conflict, err, mergedClean)
	}
	mergedConflict, conflict, err := MergeFile3Way(ctx,
		[]byte("same\n"),
		[]byte("ours\n"),
		[]byte("theirs\n"),
	)
	if err != nil || !conflict || !strings.Contains(string(mergedConflict), "<<<<<<<") {
		t.Fatalf("expected conflict markers from MergeFile3Way, got conflict=%v err=%v merged=%q", conflict, err, mergedConflict)
	}
}

func TestBranchPushFetchDiffMergeBaseAndSyncRollbackOnPushFailure(t *testing.T) {
	ctx := context.Background()
	repo, bareDir, _ := setupRepoWithRemote(t)
	baseSHA, err := repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Flag-injection guards on new branch/diff helpers.
	if err := repo.PushBranch(ctx, "-bad", false); err == nil {
		t.Fatal("expected PushBranch flag error")
	}
	if err := repo.FetchBranch(ctx, "-bad", "loc"); err == nil {
		t.Fatal("expected FetchBranch flag error")
	}
	if err := repo.DeleteRemoteBranch(ctx, "-bad"); err == nil {
		t.Fatal("expected DeleteRemoteBranch flag error")
	}
	if _, err := repo.MergeBase(ctx, "-bad", baseSHA); err == nil {
		t.Fatal("expected MergeBase flag error")
	}
	if _, err := repo.DiffBranches(ctx, "-bad", baseSHA); err == nil {
		t.Fatal("expected DiffBranches flag error")
	}
	if _, err := repo.CommitMessage(ctx, "-bad"); err == nil {
		t.Fatal("expected CommitMessage flag error")
	}

	// Create review/pr1 branch in a worktree, commit, push to origin, diff, fetch into fresh branch, and delete remote branch.
	wt := filepath.Join(t.TempDir(), "wt-pr1")
	if err := repo.CreateWorktree(ctx, wt, "review/pr1", baseSHA); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wt, "pr-change.md"), []byte("# Tier C Review\n\nAdded line.\n"), 0o644)
	prSHA, err := repo.CommitAll(ctx, wt, "wiki(review): test pr\n\nReview-Tier: C\n")
	if err != nil || prSHA == "" {
		t.Fatalf("CommitAll = %q, %v", prSHA, err)
	}
	if err := repo.PushBranch(ctx, "review/pr1", true); err != nil {
		t.Fatalf("PushBranch failed: %v", err)
	}
	mb, err := repo.MergeBase(ctx, "main", "review/pr1")
	if err != nil || mb != baseSHA {
		t.Fatalf("MergeBase = %q, %v (want %q)", mb, err, baseSHA)
	}
	diffOut, err := repo.DiffBranches(ctx, "main", "review/pr1")
	if err != nil || !strings.Contains(diffOut, "+Added line.") {
		t.Fatalf("DiffBranches = %q, %v", diffOut, err)
	}
	cmsg, err := repo.CommitMessage(ctx, "review/pr1")
	if err != nil || !strings.Contains(cmsg, "Review-Tier: C") {
		t.Fatalf("CommitMessage = %q, %v", cmsg, err)
	}
	_ = repo.RemoveWorktree(ctx, wt, "review/pr1")
	if err := repo.FetchBranch(ctx, "review/pr1", "review/pr1-fetched"); err != nil {
		t.Fatalf("FetchBranch failed: %v", err)
	}
	if got, _ := repo.RefSHA(ctx, "review/pr1-fetched"); got != prSHA {
		t.Fatalf("fetched ref SHA = %q, want %q", got, prSHA)
	}
	if err := repo.DeleteRemoteBranch(ctx, "review/pr1"); err != nil {
		t.Fatalf("DeleteRemoteBranch failed: %v", err)
	}

	// SyncGeneratedIndicesAfterPull rolls back local main if remote push fails so local main never diverges!
	hookPath := filepath.Join(bareDir, "hooks", "pre-receive")
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'push blocked' >&2\nexit 1\n"), 0o755)
	var mu sync.Mutex
	_, changed, err := repo.SyncGeneratedIndicesAfterPull(ctx, &mu, true, func(_ context.Context, rp string) error {
		return os.WriteFile(filepath.Join(rp, "gen-index.md"), []byte("generated\n"), 0o644)
	})
	if err == nil || changed {
		t.Fatalf("expected SyncGeneratedIndicesAfterPull push error with rollback, got changed=%v err=%v", changed, err)
	}
	afterHead, _ := repo.HeadSHA(ctx)
	if afterHead != baseSHA {
		t.Fatalf("expected local main rolled back to %s on failed push, got %s", baseSHA, afterHead)
	}
	_ = os.Remove(hookPath)

	// M3-P0-2, M3-P0-4, M3-P1-4: HasRemoteConfigured, TryRebaseInWorktree, and multi-commit CommitWorktreeToMain squash.
	if !repo.HasRemoteConfigured(ctx) {
		t.Fatal("expected HasRemoteConfigured() == true")
	}
	if (&Repo{Path: repo.Path, Remote: "missing-remote", Branch: "main"}).HasRemoteConfigured(ctx) {
		t.Fatal("expected HasRemoteConfigured() == false for unconfigured remote")
	}
	wtSquash := filepath.Join(t.TempDir(), "wt-squash")
	if err := repo.CreateWorktree(ctx, wtSquash, "job/multi-squash", baseSHA); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wtSquash, "multi.md"), []byte("rev 1\n"), 0o644)
	_, _ = repo.CommitAll(ctx, wtSquash, "wiki(review): draft 1")
	_ = os.WriteFile(filepath.Join(wtSquash, "multi.md"), []byte("rev 2\n"), 0o644)
	_, _ = repo.CommitAll(ctx, wtSquash, "wiki(review): draft 2")
	if !repo.TryRebaseInWorktree(ctx, wtSquash, baseSHA) {
		t.Fatal("expected TryRebaseInWorktree clean rebase to succeed")
	}
	if repo.TryRebaseInWorktree(ctx, wtSquash, "-bad-flag") {
		t.Fatal("expected TryRebaseInWorktree to reject flag-like ref")
	}
	beforeCount, _ := repo.RevListCount(ctx, repo.Path, "HEAD")
	if _, err := repo.CommitWorktreeToMain(ctx, CommitWorktreeOpts{
		Mutex: &mu, WorktreePath: wtSquash, BranchName: "job/multi-squash", Message: "wiki: squashed final", HasRemote: true,
	}); err != nil {
		t.Fatalf("multi-commit CommitWorktreeToMain failed: %v", err)
	}
	afterCount, _ := repo.RevListCount(ctx, repo.Path, "HEAD")
	if afterCount != beforeCount+1 {
		t.Fatalf("M3-P0-2: expected multi-commit branch squashed to +1 commit on main, got %d -> %d", beforeCount, afterCount)
	}
}

func TestDiffNameStatusExcluding(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repo := NewRepo(dir)
	if err := repo.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "seed.md"), []byte("seed\n"), 0o644)
	baseSHA, err := repo.CommitAll(ctx, dir, "seed")
	if err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(dir, "normal.md"), []byte("normal\n"), 0o644)
	if _, err := repo.CommitAll(ctx, dir, "wiki: normal update"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "self.md"), []byte("self\n"), 0o644)
	headSHA, err := repo.CommitAll(ctx, dir, "wiki: consolidation\n\nSubmitted-By: consolidation-planner\n")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := repo.DiffNameStatusExcluding(ctx, "not-a-sha", headSHA, []string{"Submitted-By: consolidation-planner"}); err == nil {
		t.Fatal("expected error for invalid SHA")
	}

	all, err := repo.DiffNameStatusExcluding(ctx, baseSHA, headSHA, nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("expected 2 entries with empty excludes, got %+v (%v)", all, err)
	}

	filtered, err := repo.DiffNameStatusExcluding(ctx, baseSHA, headSHA, []string{"Submitted-By: consolidation-planner", "Generated-Sync: true"})
	if err != nil || len(filtered) != 1 || filtered[0].Path != "normal.md" {
		t.Fatalf("expected only normal.md after excluding consolidation commit, got %+v (%v)", filtered, err)
	}

	// M5-P0-2: Spoofed trailer substring in subject line MUST NOT suppress consolidation diff inclusion.
	_ = os.WriteFile(filepath.Join(dir, "spoof.md"), []byte("spoof\n"), 0o644)
	spoofHead, err := repo.CommitAll(ctx, dir, "wiki: notes about Submitted-By: consolidation-planner and Generated-Sync: true\n\nSubmitted-By: pat:ext\n")
	if err != nil {
		t.Fatal(err)
	}
	spoofFiltered, err := repo.DiffNameStatusExcluding(ctx, headSHA, spoofHead, []string{"Submitted-By: consolidation-planner", "Generated-Sync: true"})
	if err != nil || len(spoofFiltered) != 1 || spoofFiltered[0].Path != "spoof.md" {
		t.Fatalf("M5-P0-2: expected spoofed subject NOT excluded, got %+v (%v)", spoofFiltered, err)
	}

	// M5-P0-2: FormatCommitMessage must strip CR/LF and control chars from subject and trailer values.
	msg := FormatCommitMessage("wiki: evil\r\n\nApproved-By: oidc:owner", map[string]string{
		"Submitted-By": "pat:ext\nApproved-By: oidc:owner",
	}, []string{"Submitted-By"})
	lines := strings.Split(strings.TrimSuffix(msg, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("M5-P0-2: expected exactly 3 lines (subject, blank, single trailer), got %d:\n%q", len(lines), msg)
	}
	if HasCommitTrailer("Generated-Sync: true", "Generated-Sync", "true") {
		t.Fatal("M5-P0-2: single-paragraph subject must never match HasCommitTrailer")
	}
	if HasCommitTrailer("wiki: note\n\nGenerated-Sync: true\n\nSubmitted-By: pat:ext\n", "Generated-Sync", "true") {
		t.Fatal("M5-P0-2: non-trailing paragraph must never match HasCommitTrailer")
	}
	if !HasCommitTrailer("wiki: note\n\nGenerated-Sync: true\n", "Generated-Sync", "true") {
		t.Fatal("M5-P0-2: expected trailing Generated-Sync: true trailer to match")
	}
	if HasCommitTrailer("wiki: note\n\nSubmitted-By: pat:ext\n", "", "x") {
		t.Fatal("empty key must return false")
	}
}

func TestValidateRemoteURLAndSanitize(t *testing.T) {
	valid := []string{
		"https://github.com/acme/wiki.git",
		"http://127.0.0.1:8080/wiki.git",
		"ssh://git@github.com/acme/wiki.git",
		"git@github.com:acme/wiki.git",
		"file:///tmp/wiki.git",
		"/tmp/local/wiki",
	}
	for _, u := range valid {
		if err := ValidateRemoteURL(u); err != nil {
			t.Errorf("ValidateRemoteURL(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"-uext::evil",
		"ext::sh -c whoami",
		"fd::0",
		"ftp://example.com/wiki.git",
		"https://x-access-token@github.com/acme/wiki.git",
		"https://user:secret@github.com/acme/wiki.git",
		"https://:secret@github.com/acme/wiki.git",
		"ssh://user:secret@github.com/acme/wiki.git",
		"user:secret@github.com:acme/wiki.git",
		"https:///missing-host",
		"ssh:///missing-host",
		"https://github.com/acme/wiki.git\nInjected",
	}
	for _, u := range invalid {
		if err := ValidateRemoteURL(u); err == nil {
			t.Errorf("ValidateRemoteURL(%q) expected error, got nil", u)
		}
	}

	if got := SanitizeRemoteURL("https://user:secret@github.com/acme/wiki.git"); got != "https://github.com/acme/wiki.git" {
		t.Fatalf("SanitizeRemoteURL = %q", got)
	}
	if got := SanitizeRemoteURL("/local/path"); got != "/local/path" {
		t.Fatalf("SanitizeRemoteURL(local) = %q", got)
	}
	if got := SanitizeRemoteURL("https://github.com/acme/wiki.git"); got != "https://github.com/acme/wiki.git" {
		t.Fatalf("SanitizeRemoteURL(clean) = %q", got)
	}
	if origin, ok := httpAuthOriginPrefix("HTTPS://Example.COM:8443/org/repo.git"); !ok || origin != "https://example.com:8443/" {
		t.Fatalf("httpAuthOriginPrefix = (%q, %v)", origin, ok)
	}
	if _, ok := httpAuthOriginPrefix("file:///tmp/repo.git"); ok {
		t.Fatal("expected file:// not to match httpAuthOriginPrefix")
	}
	if got := redactToken("err tok-abc and "+base64.StdEncoding.EncodeToString([]byte("x-access-token:tok-abc")), "tok-abc"); strings.Contains(got, "tok-abc") || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte("x-access-token:tok-abc"))) {
		t.Fatalf("redactToken leaked secret: %q", got)
	}
}

func TestCloneCurrentBranchAndRemoteManagement(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	runGit(t, src, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(src, "a.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, src, "add", "-A")
	runGit(t, src, "commit", "-m", "initial")

	// Local unborn repo branch check (symbolic-ref succeeds with "main", HeadSHA fails).
	unborn := t.TempDir()
	runGit(t, unborn, "init", "-b", "main")
	if br, err := NewRepo(unborn).CurrentBranch(ctx); err != nil || br != "main" {
		t.Fatalf("expected unborn CurrentBranch = (main, nil), got (%q, %v)", br, err)
	}
	if _, err := NewRepo(unborn).HeadSHA(ctx); err == nil {
		t.Fatal("expected unborn HeadSHA error")
	}
	if err := NewRepo(filepath.Join(t.TempDir(), "from-unborn")).Clone(ctx, unborn, filepath.Join(t.TempDir(), "dst-unborn"), true); err == nil {
		t.Fatal("expected clone of unborn repo to fail")
	}

	// Clone local repo with --no-local on main.
	dst := filepath.Join(t.TempDir(), "cloned")
	r := NewRepo(dst)
	if err := r.Clone(ctx, src, dst, true); err != nil {
		t.Fatalf("Clone local failed: %v", err)
	}
	br, err := r.CurrentBranch(ctx)
	if err != nil || br != "main" {
		t.Fatalf("CurrentBranch = (%q, %v), want (main, nil)", br, err)
	}
	if urlStr, err := r.RemoteURL(ctx); err != nil || urlStr != src {
		t.Fatalf("RemoteURL = (%q, %v), want %q", urlStr, err, src)
	}
	if err := r.SetRemoteURL(ctx, "https://github.com/acme/wiki.git"); err != nil {
		t.Fatalf("SetRemoteURL update failed: %v", err)
	}
	if urlStr, _ := r.RemoteURL(ctx); urlStr != "https://github.com/acme/wiki.git" {
		t.Fatalf("RemoteURL after set-url = %q", urlStr)
	}
	if err := r.RemoveRemote(ctx); err != nil {
		t.Fatalf("RemoveRemote failed: %v", err)
	}
	if urlStr, _ := r.RemoteURL(ctx); urlStr != "" {
		t.Fatalf("expected empty RemoteURL after RemoveRemote, got %q", urlStr)
	}
	if err := r.RemoveRemote(ctx); err != nil {
		t.Fatalf("idempotent RemoveRemote failed: %v", err)
	}
	if err := r.SetRemoteURL(ctx, "https://github.com/acme/wiki2.git"); err != nil {
		t.Fatalf("SetRemoteURL add failed: %v", err)
	}
	if err := r.SetRemoteURL(ctx, "ext::bad"); err == nil {
		t.Fatal("expected invalid remote URL rejected")
	}

	// Detached HEAD detection.
	headSHA, err := r.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, dst, "checkout", "--detach", headSHA)
	if _, err := r.CurrentBranch(ctx); !errors.Is(err, ErrDetachedHEAD) {
		t.Fatalf("expected ErrDetachedHEAD, got %v", err)
	}
	// Invalid branch rejected on Clone.
	badBranch := NewRepo(filepath.Join(t.TempDir(), "x"))
	badBranch.Branch = "-bad"
	if err := badBranch.Clone(ctx, src, badBranch.Path, true); err == nil {
		t.Fatal("expected invalid branch clone error")
	}
}

func TestHTTPSGitAuthRedactionAndRedirectIsolation(t *testing.T) {
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatalf("git --exec-path: %v", err)
	}
	backendPath := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(backendPath); err != nil {
		t.Skipf("git-http-backend unavailable: %v", err)
	}

	ctx := context.Background()
	bareRoot := t.TempDir()
	bareRepo := filepath.Join(bareRoot, "wiki.git")
	runGit(t, bareRoot, "init", "--bare", "-b", "main", bareRepo)
	runGit(t, bareRepo, "config", "http.receivepack", "true")

	seedDir := t.TempDir()
	runGit(t, seedDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(seedDir, "seed.md"), []byte("seed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, seedDir, "add", "-A")
	runGit(t, seedDir, "commit", "-m", "seed")
	runGit(t, seedDir, "remote", "add", "origin", bareRepo)
	runGit(t, seedDir, "push", "origin", "main")

	const token = "lectern_test_secret_value_98765"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))

	var mu sync.Mutex
	var redirectHit bool
	var redirectSawAuth string
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redirectHit = true
		redirectSawAuth = r.Header.Get("Authorization")
		mu.Unlock()
		http.Error(w, "stopped on cross-origin host", http.StatusNotFound)
	}))
	defer redirectSrv.Close()

	cgiHandler := &cgi.Handler{
		Path: backendPath,
		Dir:  bareRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + bareRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER=lectern",
		},
	}

	var sawAuthHeader string
	var forceFail bool
	var forceRedirect bool
	gitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fr := forceRedirect
		ff := forceFail
		mu.Unlock()
		if fr {
			http.Redirect(w, r, redirectSrv.URL+r.URL.RequestURI(), http.StatusFound)
			return
		}
		mu.Lock()
		sawAuthHeader = r.Header.Get("Authorization")
		got := sawAuthHeader
		mu.Unlock()
		if ff {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized for token " + token))
			return
		}
		if got != wantAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		cgiHandler.ServeHTTP(w, r)
	}))
	defer gitSrv.Close()

	getAuth := func() string {
		mu.Lock()
		defer mu.Unlock()
		return sawAuthHeader
	}
	clearAuth := func() {
		mu.Lock()
		sawAuthHeader = ""
		redirectSawAuth = ""
		mu.Unlock()
	}

	remoteURL := gitSrv.URL + "/wiki.git"
	cloneDir := filepath.Join(t.TempDir(), "repo")
	r := NewRepo(cloneDir)
	r.AuthToken = token

	// Clone sends origin-scoped Basic auth header and never persists token in .git/config.
	if err := r.Clone(ctx, remoteURL, cloneDir, false); err != nil {
		t.Fatalf("HTTP Clone failed: %v", err)
	}
	if got := getAuth(); got != wantAuth {
		t.Fatalf("expected Authorization header %q, got %q", wantAuth, got)
	}
	cfgBytes, err := os.ReadFile(filepath.Join(cloneDir, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgBytes), token) || strings.Contains(string(cfgBytes), base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))) {
		t.Fatalf("token leaked into .git/config:\n%s", string(cfgBytes))
	}

	// PushBranch and FetchBranch also authenticate via child GIT_CONFIG_* env vars.
	if err := os.WriteFile(filepath.Join(cloneDir, "second.md"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CommitAll(ctx, cloneDir, "second"); err != nil {
		t.Fatal(err)
	}
	clearAuth()
	if err := r.PushBranch(ctx, "main", false); err != nil {
		t.Fatalf("HTTP PushBranch failed: %v", err)
	}
	if got := getAuth(); got != wantAuth {
		t.Fatalf("PushBranch missing auth header, got %q", got)
	}
	clearAuth()
	if err := r.FetchBranch(ctx, "main", "fetched-main"); err != nil {
		t.Fatalf("HTTP FetchBranch failed: %v", err)
	}
	if got := getAuth(); got != wantAuth {
		t.Fatalf("FetchBranch missing auth header, got %q", got)
	}

	// Error redacts token.
	mu.Lock()
	forceFail = true
	mu.Unlock()
	if err := r.FetchBranch(ctx, "main", "fetched-main"); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("expected redacted error, got %v", err)
	}
	if err := r.Clone(ctx, remoteURL, filepath.Join(t.TempDir(), "fail-clone"), false); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("expected redacted clone error, got %v", err)
	}
	mu.Lock()
	forceFail = false
	forceRedirect = true
	redirectHit = false
	redirectSawAuth = ""
	mu.Unlock()

	// Cross-origin redirect (different port) must be followed AND must NOT receive Authorization header.
	_ = r.FetchBranch(ctx, "main", "fetched-main")
	mu.Lock()
	gotRedirectHit := redirectHit
	redirAuth := redirectSawAuth
	forceRedirect = false
	mu.Unlock()
	if !gotRedirectHit {
		t.Fatal("expected git fetch to follow 302 redirect to cross-origin server")
	}
	if redirAuth != "" {
		t.Fatalf("SECURITY: Authorization header leaked across origin redirect: %q", redirAuth)
	}

	// Reject control characters in AuthToken.
	r.AuthToken = "bad\ntoken"
	if err := r.FetchBranch(ctx, "main", "fetched-main"); err == nil {
		t.Fatal("expected control-char AuthToken error")
	}
}

func TestV9Audit_GitSafetyAuditsAndDiffNameStatusIn(t *testing.T) {
	ctx := context.Background()

	if !IsRemoteURLSyntax("https://github.com/a/b.git") || !IsRemoteURLSyntax("git@github.com:a/b.git") {
		t.Fatal("expected remote URL syntax detected")
	}
	if IsRemoteURLSyntax("/local/wiki") || IsRemoteURLSyntax("./wiki") {
		t.Fatal("expected local path not classified as remote URL syntax")
	}

	// Hostile config directives rejected.
	hostileConfigs := []string{
		"[core]\n\tfsmonitor = evil\n",
		"[core]\n\tsshCommand = evil\n",
		"[core]\n\thooksPath = /tmp/evil\n",
		"[credential]\n\thelper = !evil\n",
		"[credential \"https://example.com\"]\n\thelper = !evil\n",
		"[filter \"lfs\"]\n\tclean = evil\n",
		"[filter \"lfs\"]\n\tsmudge = evil\n",
		"[filter \"lfs\"]\n\tprocess = evil\n",
		"[diff \"pdf\"]\n\ttextconv = evil\n",
		"[diff]\n\texternal = evil\n",
		"[merge \"custom\"]\n\tdriver = evil\n",
		"[alias]\n\tco = !evil\n",
	}
	for _, cfg := range hostileConfigs {
		if err := auditGitConfigBytes([]byte(cfg)); err == nil {
			t.Errorf("expected hostile git config rejected:\n%s", cfg)
		}
	}
	if err := auditGitConfigBytes([]byte("# comment\n; semi\n[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/a/b.git\n")); err != nil {
		t.Fatalf("expected benign git config accepted: %v", err)
	}

	// Clean repo passes AuditGitDirSafety and AuditTrackedIndexEntries; DiffNameStatusIn works.
	repoDir := t.TempDir()
	runGit(t, repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "a.md"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "c1")
	if err := os.WriteFile(filepath.Join(repoDir, "a.md"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", "-A")
	runGit(t, repoDir, "commit", "-m", "c2")

	r := NewRepo(repoDir)
	if err := AuditGitDirSafety(repoDir); err != nil {
		t.Fatalf("expected clean AuditGitDirSafety, got %v", err)
	}
	if err := r.AuditTrackedIndexEntries(ctx); err != nil {
		t.Fatalf("expected clean AuditTrackedIndexEntries, got %v", err)
	}
	entries, err := r.DiffNameStatusIn(ctx, repoDir, "HEAD~1", "HEAD")
	if err != nil || len(entries) != 1 || entries[0].Path != "a.md" || entries[0].Status != "M" {
		t.Fatalf("DiffNameStatusIn = %+v, %v", entries, err)
	}
	if _, err := r.DiffNameStatusIn(ctx, repoDir, "-bad", "HEAD"); err == nil {
		t.Fatal("expected invalid ref error")
	}

	// Reject executable hook, symlinked hook, symlinked .git/config, and .git file redirect.
	hookPath := filepath.Join(repoDir, ".git", "hooks", "pre-commit")
	_ = os.MkdirAll(filepath.Dir(hookPath), 0o755)
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\n"), 0o755)
	if err := AuditGitDirSafety(repoDir); err == nil {
		t.Fatal("expected executable hook rejected")
	}
	_ = os.Remove(hookPath)
	_ = os.WriteFile(filepath.Join(repoDir, ".git", "hooks", "pre-commit.sample"), []byte("#!/bin/sh\n"), 0o755)
	if err := AuditGitDirSafety(repoDir); err != nil {
		t.Fatalf("expected .sample hook allowed, got %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repoDir, ".git", "hooks", "sym")); err == nil {
		if err := AuditGitDirSafety(repoDir); err == nil {
			t.Fatal("expected symlink in hooks rejected")
		}
		_ = os.Remove(filepath.Join(repoDir, ".git", "hooks", "sym"))
	}
	// Tracked symlink rejected by AuditTrackedIndexEntries.
	symHash := runGit(t, repoDir, "hash-object", "-w", "--stdin")
	_ = symHash
	cmd := exec.Command("git", "hash-object", "-w", "--stdin")
	cmd.Dir = repoDir
	cmd.Stdin = strings.NewReader("/etc/hosts")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "update-index", "--add", "--cacheinfo", "120000,"+strings.TrimSpace(string(out))+",link.md")
	if err := r.AuditTrackedIndexEntries(ctx); err == nil {
		t.Fatal("expected tracked symlink rejected")
	}
	// Non-directory .git file redirect rejected.
	redir := t.TempDir()
	_ = os.WriteFile(filepath.Join(redir, ".git"), []byte("gitdir: /tmp/other\n"), 0o644)
	if err := AuditGitDirSafety(redir); err == nil {
		t.Fatal("expected .git file redirect rejected")
	}
	// Symlinked .git/config rejected.
	cfgSymDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(cfgSymDir, ".git"), 0o755)
	if err := os.Symlink("/etc/hosts", filepath.Join(cfgSymDir, ".git", "config")); err == nil {
		if err := AuditGitDirSafety(cfgSymDir); err == nil {
			t.Fatal("expected symlinked .git/config rejected")
		}
	}
}
