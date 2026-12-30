package gitops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ErrNoChanges is returned when a worktree has zero staged or unstaged edits to commit.
var ErrNoChanges = errors.New("worktree has no changes to commit")

// RebaseConflictError signals that pre-push rebase or post-rebase validation failed.
// Callers must advance jobs.base_commit to NewOriginSHA and requeue with escalate_tier_b = 1.
type RebaseConflictError struct {
	NewOriginSHA string
	Reason       string
}

func (e *RebaseConflictError) Error() string {
	return fmt.Sprintf("rebase conflict against %s: %s", e.NewOriginSHA, e.Reason)
}

// TransientPushError signals a remote push failure where the verified worktree and job branch
// were intentionally preserved in commit_ready state so retries do not re-run LLMs.
type TransientPushError struct {
	Err error
}

func (e *TransientPushError) Error() string {
	return fmt.Sprintf("transient push failure (worktree preserved in commit_ready): %v", e.Err)
}

func (e *TransientPushError) Unwrap() error { return e.Err }

// CommitWorktreeOpts configures the 4-step worktree commit/rebase/push/ff-only protocol.
type CommitWorktreeOpts struct {
	Mutex        *sync.Mutex
	WorktreePath string
	BranchName   string // e.g. "job/<id>"
	Message      string
	HasRemote    bool // when false (local-only mode/tests), skips fetch/push
	// ValidateFn runs Tier 1 against worktreePath after rebase. Returning a non-nil error triggers abort + RebaseConflictError.
	ValidateFn func(ctx context.Context, worktreePath string) error
	// GenerateFn regenerates deterministic wiki/index.md, wiki/indices/*.md, and wiki/logs/YYYY-MM.md inside worktreePath.
	GenerateFn func(ctx context.Context, worktreePath string) error
	// ReindexFn runs after local repo `merge --ff-only` succeeds.
	ReindexFn func(ctx context.Context, newSHA string, changes []DiffEntry) error
}

// CommitWorktreeToMain executes the 4-step worktree transaction protocol:
//  1. Pre-mutex: commit dirty worktree edits onto job/<id> (returns ErrNoChanges if clean).
//  2. Under repo mutex: fetch origin main -> rebase -> ValidateFn -> GenerateFn -> commit --amend.
//  3. Remote-first atomic push: git push origin job/<id>:refs/heads/main (retries Step 2 once on non-FF).
//  4. Local fast-forward & reindex: git merge --ff-only job/<id>, ReindexFn, remove worktree & branch.
func (r *Repo) CommitWorktreeToMain(ctx context.Context, opts CommitWorktreeOpts) (string, error) {
	if opts.Mutex == nil {
		return "", errors.New("repo mutex is required")
	}

	// Step 1 (pre-mutex): commit dirty worktree changes onto temporary job branch if not already committed.
	status, err := r.StatusPorcelain(ctx, opts.WorktreePath)
	if err != nil {
		return "", err
	}
	if status != "" {
		if _, err := r.CommitAll(ctx, opts.WorktreePath, opts.Message); err != nil {
			return "", err
		}
	} else {
		// Detect empty/lagging job branch with zero commits ahead of repo HEAD (no-op).
		baseSHA, berr := r.HeadSHA(ctx)
		jobSHA, jerr := r.HeadSHAIn(ctx, opts.WorktreePath)
		if berr == nil && jerr == nil && (baseSHA == jobSHA || r.IsAncestor(ctx, jobSHA, baseSHA)) {
			return "", ErrNoChanges
		}
	}

	const maxNonFFRetries = 1
	for attempt := 0; attempt <= maxNonFFRetries; attempt++ {
		opts.Mutex.Lock()
		oldMainSHA, err := r.HeadSHA(ctx)
		if err != nil {
			opts.Mutex.Unlock()
			return "", err
		}

		targetRef := r.Branch
		if opts.HasRemote {
			if _, stderr, ferr := r.runRemote(ctx, r.Path, "fetch", r.Remote, r.Branch); ferr != nil {
				opts.Mutex.Unlock()
				return "", &TransientPushError{Err: fmt.Errorf("git fetch %s %s: %w (%s)", r.Remote, r.Branch, ferr, strings.TrimSpace(stderr))}
			}
			targetRef = r.Remote + "/" + r.Branch
		}

		newOriginSHA, err := r.RefSHA(ctx, targetRef)
		if err != nil || newOriginSHA == "" {
			newOriginSHA = oldMainSHA
		}

		// Step 2: rebase job branch onto targetRef (never run an LLM inside mutex).
		if _, stderr, rerr := r.run(ctx, opts.WorktreePath, "rebase", targetRef); rerr != nil {
			_, _, _ = r.run(ctx, opts.WorktreePath, "rebase", "--abort")
			opts.Mutex.Unlock()
			return "", &RebaseConflictError{
				NewOriginSHA: newOriginSHA,
				Reason:       fmt.Sprintf("git rebase %s failed: %s", targetRef, strings.TrimSpace(stderr)),
			}
		}

		// Guard against zero net commits ahead of targetRef after rebase so commit --amend
		// can never rewrite targetRef's tip commit.
		ahead, aerr := r.RevListCount(ctx, opts.WorktreePath, targetRef+"..HEAD")
		if aerr != nil {
			opts.Mutex.Unlock()
			return "", aerr
		}
		if ahead == 0 {
			opts.Mutex.Unlock()
			return "", ErrNoChanges
		}

		// Re-run Tier 1 validation after rebase.
		if opts.ValidateFn != nil {
			if verr := opts.ValidateFn(ctx, opts.WorktreePath); verr != nil {
				opts.Mutex.Unlock()
				return "", &RebaseConflictError{
					NewOriginSHA: newOriginSHA,
					Reason:       fmt.Sprintf("post-rebase validation failed: %v", verr),
				}
			}
		}

		// Snapshot pure content commit SHA before GenerateFn + commit --amend so any
		// generation or push failure resets the worktree cleanly back to pure content.
		preGenSHA, err := r.HeadSHAIn(ctx, opts.WorktreePath)
		if err != nil {
			opts.Mutex.Unlock()
			return "", err
		}
		resetPreGen := func() {
			_, _, _ = r.run(ctx, opts.WorktreePath, "reset", "--hard", preGenSHA)
			_, _, _ = r.run(ctx, opts.WorktreePath, "clean", "-fd")
		}

		// Regenerate deterministic index/indices/logs and amend into the same single commit.
		if opts.GenerateFn != nil {
			if gerr := opts.GenerateFn(ctx, opts.WorktreePath); gerr != nil {
				resetPreGen()
				opts.Mutex.Unlock()
				return "", fmt.Errorf("generate indices/logs: %w", gerr)
			}
		}
		if _, stderr, aerr := r.run(ctx, opts.WorktreePath, "add", "-A"); aerr != nil {
			resetPreGen()
			opts.Mutex.Unlock()
			return "", fmt.Errorf("git add generated files: %w (%s)", aerr, strings.TrimSpace(stderr))
		}
		if _, stderr, cerr := r.run(ctx, opts.WorktreePath, "commit", "--amend", "-m", opts.Message); cerr != nil {
			resetPreGen()
			opts.Mutex.Unlock()
			return "", fmt.Errorf("git commit --amend: %w (%s)", cerr, strings.TrimSpace(stderr))
		}

		// Step 3: remote-first atomic push before mutating local main.
		if opts.HasRemote {
			refspec := opts.BranchName + ":refs/heads/" + r.Branch
			_, stderr, perr := r.runRemote(ctx, opts.WorktreePath, "push", r.Remote, refspec)
			if perr != nil {
				resetPreGen()
				lowerErr := strings.ToLower(stderr)
				isNonFF := strings.Contains(lowerErr, "non-fast-forward") ||
					strings.Contains(lowerErr, "fetch first") ||
					strings.Contains(lowerErr, "stale info")
				opts.Mutex.Unlock()
				if isNonFF && attempt < maxNonFFRetries {
					continue
				}
				if isNonFF {
					freshSHA, _ := r.RefSHA(ctx, r.Remote+"/"+r.Branch)
					return "", &RebaseConflictError{
						NewOriginSHA: freshSHA,
						Reason:       fmt.Sprintf("push rejected as non-fast-forward after retry: %s", strings.TrimSpace(stderr)),
					}
				}
				return "", &TransientPushError{Err: fmt.Errorf("git push %s %s: %w (%s)", r.Remote, refspec, perr, strings.TrimSpace(stderr))}
			}
		}

		// Step 4: local fast-forward + incremental reindex + prune worktree & temporary branch.
		if _, stderr, merr := r.run(ctx, r.Path, "merge", "--ff-only", opts.BranchName); merr != nil {
			opts.Mutex.Unlock()
			return "", fmt.Errorf("git merge --ff-only %s: %w (%s)", opts.BranchName, merr, strings.TrimSpace(stderr))
		}
		newSHA, err := r.HeadSHA(ctx)
		if err != nil {
			opts.Mutex.Unlock()
			return "", err
		}

		var changes []DiffEntry
		if oldMainSHA != "" && oldMainSHA != newSHA {
			changes, err = r.DiffNameStatus(ctx, oldMainSHA, newSHA)
			if err != nil {
				opts.Mutex.Unlock()
				return "", err
			}
		}
		if opts.ReindexFn != nil {
			if rerr := opts.ReindexFn(ctx, newSHA, changes); rerr != nil {
				opts.Mutex.Unlock()
				return newSHA, fmt.Errorf("reindex after commit %s: %w", newSHA, rerr)
			}
		}
		_ = r.RemoveWorktree(ctx, opts.WorktreePath, opts.BranchName)
		opts.Mutex.Unlock()
		return newSHA, nil
	}

	return "", errors.New("exhausted commit retries")
}

// SyncGeneratedIndicesAfterPull pulls remote main (if hasRemote), runs generateFn, and if any
// generated files changed commits and pushes a single `Generated-Sync: true` commit.
func (r *Repo) SyncGeneratedIndicesAfterPull(ctx context.Context, mu *sync.Mutex, hasRemote bool, generateFn func(ctx context.Context, repoPath string) error) (string, bool, error) {
	mu.Lock()
	defer mu.Unlock()

	if hasRemote {
		if _, stderr, err := r.runRemote(ctx, r.Path, "fetch", r.Remote, r.Branch); err != nil {
			return "", false, fmt.Errorf("git fetch: %w (%s)", err, strings.TrimSpace(stderr))
		}
		if _, stderr, err := r.run(ctx, r.Path, "merge", "--ff-only", r.Remote+"/"+r.Branch); err != nil {
			return "", false, fmt.Errorf("git merge --ff-only: %w (%s)", err, strings.TrimSpace(stderr))
		}
	}
	if err := generateFn(ctx, r.Path); err != nil {
		return "", false, err
	}
	status, err := r.StatusPorcelain(ctx, r.Path)
	if err != nil {
		return "", false, err
	}
	if status == "" {
		head, err := r.HeadSHA(ctx)
		return head, false, err
	}
	msg := FormatCommitMessage(
		"wiki: update generated indices",
		map[string]string{"Generated-Sync": "true"},
		[]string{"Generated-Sync"},
	)
	sha, err := r.CommitAll(ctx, r.Path, msg)
	if err != nil {
		return "", false, err
	}
	if hasRemote {
		if _, stderr, err := r.runRemote(ctx, r.Path, "push", r.Remote, "HEAD:refs/heads/"+r.Branch); err != nil {
			return sha, true, fmt.Errorf("git push generated sync: %w (%s)", err, strings.TrimSpace(stderr))
		}
	}
	return sha, true, nil
}
