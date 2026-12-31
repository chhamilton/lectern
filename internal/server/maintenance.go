package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// RetryCommitReadyJobs attempts to push and fast-forward any jobs preserved in commit_ready state
// after a TransientPushError, without re-invoking any LLM worker.
func (c *Coordinator) RetryCommitReadyJobs(ctx context.Context) (int, error) {
	ready, err := c.StateDB.ListCommitReadyJobs(ctx)
	if err != nil {
		return 0, err
	}
	completed := 0
	for i := range ready {
		job := &ready[i]
		wtPath := filepath.Join(c.WorktreesRoot, job.ID)
		if _, serr := os.Stat(wtPath); serr != nil {
			continue
		}
		tier := job.ReviewTier
		if tier == "" {
			tier = "A"
		}
		summary := summarizeJob(job)
		msg := formatJobCommitMessage("wiki: ", summary, job.SubmittedBy, job.Provider, job.AuthMethod, job.TrustLevel, job.ID, tier, "")
		resp, cerr := c.commitJobWorktree(ctx, job, wtPath, tier, job.ReviewNotes, msg, summary, job.TargetPaths)
		if cerr == nil && (resp.Outcome == workerapi.OutcomeCommitted || resp.Outcome == workerapi.OutcomeNoop) {
			completed++
		}
	}
	return completed, nil
}

// ReapExpiredLeases recovers expired 'leased' (resetting compile worktree) and 'review_leased'
// (preserving compiled worktree untouched, or committing review/<id> on exhaustion) jobs.
func (c *Coordinator) ReapExpiredLeases(ctx context.Context, now time.Time) (int, error) {
	expired, err := c.StateDB.ListExpiredLeases(ctx, now)
	if err != nil {
		return 0, err
	}
	return c.recoverLeasedJobs(ctx, expired, "lease-reaper", "worker lease expired"), nil
}

func (c *Coordinator) recoverLeasedJobs(ctx context.Context, jobs []state.JobRecord, actor, reason string) int {
	recovered := 0
	for i := range jobs {
		job := &jobs[i]
		c.Sessions.RevokeForJob(job.ID)
		newStatus, phase, ferr := c.StateDB.FailOrRequeueLease(ctx, job.ID, actor, reason, true)
		if ferr != nil {
			continue
		}
		recovered++
		c.cleanupFailedOrRequeuedLease(ctx, job.ID, newStatus, phase, job)
	}
	return recovered
}

func (c *Coordinator) cleanupFailedOrRequeuedLease(ctx context.Context, jobID, newStatus, phase string, job *state.JobRecord) {
	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	if phase == state.PhaseCompile {
		c.Deletions.Clear(jobID)
		_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+jobID)
	} else if newStatus == state.StatusAwaitingHuman {
		if job == nil {
			job, _, _ = c.StateDB.GetJob(ctx, jobID)
		}
		if job != nil {
			_ = c.commitReviewWorktreeIfPresent(ctx, job, wtPath)
		}
		c.Deletions.Clear(jobID)
	}
	if newStatus == state.StatusQueued || newStatus == state.StatusReviewQueued {
		c.notifyJobAvailable()
	}
}

// RecoverStartupState executes deterministic startup reconciliation on server boot:
//  1. Removes stale pre-commit fast-path reservations ('reserving').
//  2. Immediately recovers all in-flight 'leased' and 'review_leased' jobs (since ephemeral tokens are in-memory).
//  3. Retries any 'commit_ready' jobs without re-invoking LLM workers.
//  4. Prunes orphaned directories in worktrees/ and orphaned temporary job/* branches.
func (c *Coordinator) RecoverStartupState(ctx context.Context) error {
	if err := c.StateDB.DeleteStaleReservations(ctx); err != nil {
		return err
	}

	inFlight, err := c.StateDB.ListInFlightLeases(ctx)
	if err != nil {
		return err
	}
	c.recoverLeasedJobs(ctx, inFlight, "startup-recovery", "server restarted during active lease")

	_, _ = c.RetryCommitReadyJobs(ctx)

	holders, err := c.StateDB.ListWorktreeHoldingJobIDs(ctx)
	if err != nil {
		return err
	}

	if entries, rerr := os.ReadDir(c.WorktreesRoot); rerr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if _, keep := holders[name]; !keep {
				_ = c.Repo.RemoveWorktree(ctx, filepath.Join(c.WorktreesRoot, name), "job/"+name)
			}
		}
	}
	_ = c.Repo.PruneWorktrees(ctx)

	if branches, berr := c.Repo.ListBranches(ctx, "job/*"); berr == nil {
		for _, br := range branches {
			jobID := strings.TrimPrefix(br, "job/")
			if _, keep := holders[jobID]; !keep {
				_ = c.Repo.DeleteBranch(ctx, br)
			}
		}
	}
	return nil
}
