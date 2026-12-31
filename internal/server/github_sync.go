package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

const syncKeyLastOriginSHA = "last_origin_sha"

type tierCTransitionOpts struct {
	Reason        string
	Diff          *worker.DiffMetrics
	Verdict       *workerapi.ReviewerVerdict
	T1Diagnostics []markdown.Diagnostic
}

func (c *Coordinator) transitionToAwaitingHuman(ctx context.Context, job *state.JobRecord, wtPath, actor string, opts tierCTransitionOpts) error {
	c.commitReviewWorktreeIfPresent(ctx, job, wtPath)
	c.Deletions.Clear(job.ID)

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	payloadDirty := false
	if opts.Verdict != nil {
		payload.ReviewerSummary = opts.Verdict.Summary
		payload.ReviewerFindings = opts.Verdict.Findings
		payloadDirty = true
	}
	if len(opts.T1Diagnostics) > 0 {
		payload.T1Diagnostics = opts.T1Diagnostics
		payloadDirty = true
	} else if len(payload.T1Diagnostics) > 0 {
		payload.T1Diagnostics = nil
		payloadDirty = true
	}
	if payloadDirty {
		if b, merr := json.Marshal(payload); merr == nil {
			job.PayloadJSON = string(b)
			_ = c.StateDB.UpdateJobBaseAndPayload(ctx, job.ID, job.BaseCommit, job.PayloadJSON, job.TargetPaths)
		}
	}

	reviewBranch := "review/" + job.ID
	if err := c.StateDB.MarkJobAwaitingHuman(ctx, job.ID, actor, reviewBranch, job.PRURL, job.PRNumber, opts.Reason); err != nil {
		return err
	}

	// Best-effort push review/<job.ID> and open/update GitHub PR; transient failures are retried by SyncGitHubPRs.
	freshJob, _, err := c.StateDB.GetJob(ctx, job.ID)
	if err == nil && freshJob != nil {
		c.publishTierCPR(ctx, freshJob, opts.Diff)
	}
	return nil
}

func (c *Coordinator) publishTierCPR(ctx context.Context, job *state.JobRecord, diff *worker.DiffMetrics) {
	if !c.HasRemote && c.GitHub == nil {
		return
	}
	reviewBranch := job.PRBranch
	if reviewBranch == "" {
		reviewBranch = "review/" + job.ID
	}
	if revSHA, _ := c.Repo.RefSHA(ctx, reviewBranch); revSHA == "" {
		return
	}
	if c.HasRemote {
		if err := c.Repo.PushBranch(ctx, reviewBranch, true); err != nil {
			_ = c.StateDB.UpdateJobPRMetadata(ctx, job.ID, reviewBranch, job.PRURL, job.PRNumber, err.Error())
			return
		}
	}
	if c.GitHub == nil {
		return
	}

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	if diff == nil {
		wtPath := filepath.Join(c.WorktreesRoot, job.ID)
		diff, _ = worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)
	}

	var rawSources []string
	if payload.RawPath != "" {
		rawSources = append(rawSources, payload.RawPath)
	}
	for _, sr := range payload.SourceRefs {
		if !slices.Contains(rawSources, sr) {
			rawSources = append(rawSources, sr)
		}
	}

	bodyIn := github.PRBodyInput{
		ChangeID:         job.ID,
		JobType:          job.JobType,
		SubmittedBy:      job.SubmittedBy,
		Provider:         job.Provider,
		AuthMethod:       job.AuthMethod,
		EffectiveTrust:   job.TrustLevel,
		EscalationReason: job.ReviewNotes,
		RevisionCount:    job.PRRevisionCount,
		RawSources:       rawSources,
		ReviewerSummary:  payload.ReviewerSummary,
		ReviewerFindings: payload.ReviewerFindings,
		T1Diagnostics:    payload.T1Diagnostics,
	}
	if diff != nil {
		addedLines, deletedLines := countUnifiedDiffLines(diff.UnifiedDiff)
		bodyIn.PagesModified = diff.PagesModified
		bodyIn.ExistingWikiModified = diff.ExistingWikiModified
		bodyIn.LinesAdded = addedLines
		bodyIn.LinesDeleted = deletedLines
		bodyIn.MaxDeletionRatio = diff.MaxDeletionRatio
		bodyIn.ModifiedPaths = diff.ModifiedPaths
		bodyIn.DeletedPaths = diff.DeletedPaths
	}

	pr, err := c.GitHub.EnsurePullRequest(ctx, github.EnsurePROpts{
		ExistingPRNumber: job.PRNumber,
		HeadBranch:       reviewBranch,
		Title:            "Wiki review: " + summarizeJob(job),
		Body:             github.FormatTierCPRBody(bodyIn),
	})
	if err != nil {
		_ = c.StateDB.UpdateJobPRMetadata(ctx, job.ID, reviewBranch, job.PRURL, job.PRNumber, err.Error())
		return
	}
	_ = c.StateDB.UpdateJobPRMetadata(ctx, job.ID, reviewBranch, pr.HTMLURL, pr.Number, "")
}

// SyncGitHubPRs executes outbound GitHub PR polling (no inbound webhooks):
//   - Publishes any awaiting_human Tier C branches whose initial PR creation failed transiently.
//   - Pulls, regenerates indices/logs (`Generated-Sync: true`), and marks jobs `merged` when a PR merges.
//   - Cleans up worktrees/branches and marks jobs `rejected` when a PR closes unmerged.
//   - Polls owner review/comment feedback strictly by numeric OwnerUserID and monotonic integer cursors,
//     enqueueing `pr_revision` up to MaxPRRevisions (default 3).
//   - Reconciles external direct commits on origin/main (ignoring `Generated-Sync: true` commits).
func (c *Coordinator) SyncGitHubPRs(ctx context.Context) (int, error) {
	reviews, err := c.StateDB.ListHumanReviewJobs(ctx)
	if err != nil {
		return 0, err
	}
	actions := 0

	for i := range reviews {
		job := &reviews[i]
		if job.PRNumber == 0 && job.Status == state.StatusAwaitingHuman && (c.HasRemote || c.GitHub != nil) {
			c.publishTierCPR(ctx, job, nil)
			if refreshed, _, rerr := c.StateDB.GetJob(ctx, job.ID); rerr == nil && refreshed != nil {
				job = refreshed
			}
		}
		if c.GitHub == nil || job.PRNumber <= 0 {
			continue
		}

		pr, err := c.GitHub.GetPullRequest(ctx, job.PRNumber)
		if err != nil {
			continue
		}

		if pr.Merged {
			mergedSHA, serr := c.syncMergedRemoteMain(ctx, job)
			if serr != nil {
				continue
			}
			c.cleanupReviewArtifacts(ctx, job.ID, job.PRBranch, true)
			if err := c.StateDB.MarkJobMerged(ctx, job.ID, "github-poller", mergedSHA); err == nil {
				actions++
			}
			continue
		}

		if strings.EqualFold(pr.State, "closed") {
			c.cleanupReviewArtifacts(ctx, job.ID, job.PRBranch, true)
			if err := c.StateDB.MarkJobRejected(ctx, job.ID, "github-poller", "pull request closed without merge"); err == nil {
				actions++
			}
			continue
		}

		if job.Status != state.StatusAwaitingHuman {
			continue
		}

		batch, ferr := c.GitHub.ListNewOwnerFeedback(ctx, job.PRNumber, github.FeedbackCursors{
			LastReviewID:        job.LastPRReviewID,
			LastIssueCommentID:  job.LastPRCommentID,
			LastReviewCommentID: job.LastPRReviewCommentID,
		})
		if ferr != nil || batch == nil {
			continue
		}
		if len(batch.Items) == 0 {
			if batch.Cursors.LastReviewID > job.LastPRReviewID ||
				batch.Cursors.LastIssueCommentID > job.LastPRCommentID ||
				batch.Cursors.LastReviewCommentID > job.LastPRReviewCommentID {
				_ = c.StateDB.AdvanceJobPRCursors(ctx, job.ID, batch.Cursors.LastReviewID, batch.Cursors.LastIssueCommentID, batch.Cursors.LastReviewCommentID)
			}
			continue
		}

		if job.PRRevisionCount >= c.MaxPRRevisions {
			if err := c.StateDB.MarkJobRevisionCapReached(ctx, job.ID, batch.Cursors.LastReviewID, batch.Cursors.LastIssueCommentID, batch.Cursors.LastReviewCommentID, c.MaxPRRevisions); err == nil {
				actions++
			}
			continue
		}

		var payload StoredJobPayload
		_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
		payload.PRComments = batch.Items
		payloadBytes, merr := json.Marshal(payload)
		if merr != nil {
			continue
		}
		if err := c.StateDB.SchedulePRRevision(ctx, job.ID, string(payloadBytes), batch.Cursors.LastReviewID, batch.Cursors.LastIssueCommentID, batch.Cursors.LastReviewCommentID); err == nil {
			c.notifyJobAvailable()
			actions++
		}
	}

	if c.HasRemote {
		if synced, _ := c.syncExternalOriginMain(ctx); synced {
			actions++
		}
	}
	return actions, nil
}

func (c *Coordinator) syncMergedRemoteMain(ctx context.Context, mergedJob *state.JobRecord) (string, error) {
	newSHA, _, err := c.Repo.SyncGeneratedIndicesAfterPull(ctx, &c.RepoMu, c.HasRemote, func(_ context.Context, repoPath string) error {
		if _, err := index.GenerateIndices(repoPath); err != nil {
			return err
		}
		if mergedJob != nil {
			_, err := index.AppendMonthlyLog(repoPath, index.LogEntry{
				Timestamp:   c.nowUTC(),
				ChangeID:    mergedJob.ID,
				SubmittedBy: mergedJob.SubmittedBy,
				ReviewTier:  "C",
				Summary:     summarizeJob(mergedJob),
				Paths:       mergedJob.TargetPaths,
			})
			return err
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if _, _, _, rerr := c.IndexDB.Reconcile(ctx, c.Repo, c.RepoRoot, false); rerr != nil {
		return "", rerr
	}
	_ = c.StateDB.SetSyncState(ctx, syncKeyLastOriginSHA, newSHA)
	return newSHA, nil
}

func (c *Coordinator) syncExternalOriginMain(ctx context.Context) (bool, error) {
	lastSHA, _ := c.StateDB.GetSyncState(ctx, syncKeyLastOriginSHA)
	localHead, err := c.Repo.HeadSHA(ctx)
	if err != nil {
		return false, err
	}
	// Check latest commit message when local main already moved via Generated-Sync so pollers never self-trigger.
	newSHA, changed, err := c.Repo.SyncGeneratedIndicesAfterPull(ctx, &c.RepoMu, c.HasRemote, func(gctx context.Context, repoPath string) error {
		curHead, herr := c.Repo.HeadSHA(gctx)
		if herr == nil && curHead == lastSHA {
			return nil
		}
		if msg, merr := c.Repo.CommitMessage(gctx, "HEAD"); merr == nil && strings.Contains(msg, "Generated-Sync: true") {
			return nil
		}
		_, gerr := index.GenerateIndices(repoPath)
		return gerr
	})
	if err != nil {
		return false, err
	}
	if newSHA != localHead || changed {
		_, _, _, _ = c.IndexDB.Reconcile(ctx, c.Repo, c.RepoRoot, false)
	}
	if newSHA != "" && newSHA != lastSHA {
		_ = c.StateDB.SetSyncState(ctx, syncKeyLastOriginSHA, newSHA)
	}
	return changed || newSHA != localHead, nil
}

func (c *Coordinator) cleanupReviewArtifacts(ctx context.Context, jobID, prBranch string, deleteRemote bool) {
	if prBranch == "" {
		prBranch = "review/" + jobID
	}
	c.Deletions.Clear(jobID)
	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	_ = c.Repo.RemoveWorktree(ctx, wtPath, prBranch)
	_ = c.Repo.DeleteBranch(ctx, "job/"+jobID)
	_ = c.Repo.DeleteBranch(ctx, prBranch)
	if deleteRemote && c.HasRemote {
		_ = c.Repo.DeleteRemoteBranch(ctx, prBranch)
	}
}

func countUnifiedDiffLines(unified string) (added, deleted int) {
	for _, line := range strings.Split(unified, "\n") {
		switch {
		case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---"):
			continue
		case strings.HasPrefix(line, "+"):
			added++
		case strings.HasPrefix(line, "-"):
			deleted++
		}
	}
	return added, deleted
}
