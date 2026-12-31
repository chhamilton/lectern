package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/gitops"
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
	if err := c.commitReviewWorktreeIfPresent(ctx, job, wtPath); err != nil {
		return err
	}
	c.Deletions.Clear(job.ID)

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	payloadDirty := false
	if opts.Verdict != nil {
		payload.ReviewerSummary = opts.Verdict.Summary
		payload.ReviewerFindings = opts.Verdict.Findings
		payloadDirty = true
	} else if (job.JobType == state.JobTypePRRevision || job.PRRevisionCount > 0) && (payload.ReviewerSummary != "" || len(payload.ReviewerFindings) > 0) {
		// Clear pre-revision Tier B findings after a pr_revision compile turn updates the branch.
		payload.ReviewerSummary = ""
		payload.ReviewerFindings = nil
		payloadDirty = true
	}
	if len(opts.T1Diagnostics) > 0 {
		payload.T1Diagnostics = opts.T1Diagnostics
		payloadDirty = true
	} else if len(payload.T1Diagnostics) > 0 {
		payload.T1Diagnostics = nil
		payloadDirty = true
	}

	reviewBranch := reviewBranchName(job.ID, job.PRBranch)
	branchDiff := c.computeReviewBranchDiffMetrics(ctx, reviewBranch, payload.RawPath)
	if branchDiff != nil && opts.Diff != nil && opts.Diff.MaxDeletionRatio > branchDiff.MaxDeletionRatio {
		branchDiff.MaxDeletionRatio = opts.Diff.MaxDeletionRatio
	}
	diffForTargets := branchDiff
	if diffForTargets == nil {
		diffForTargets = opts.Diff
	}

	mergedTargets := mergeUniquePaths(job.TargetPaths, payload.RawPath, diffForTargets)
	targetsDirty := !slices.Equal(mergedTargets, job.TargetPaths)
	if payloadDirty {
		if b, merr := json.Marshal(payload); merr == nil {
			job.PayloadJSON = string(b)
		}
	}
	if payloadDirty || targetsDirty {
		job.TargetPaths = mergedTargets
		if err := c.StateDB.UpdateJobBaseAndPayload(ctx, job.ID, job.BaseCommit, job.PayloadJSON, job.TargetPaths); err != nil {
			return err
		}
	}

	if err := c.StateDB.MarkJobAwaitingHuman(ctx, job.ID, actor, reviewBranch, job.PRURL, job.PRNumber, opts.Reason); err != nil {
		return err
	}

	// Best-effort push review/<job.ID> and open/update GitHub PR; transient failures are retried by SyncGitHubPRs.
	freshJob, _, err := c.StateDB.GetJob(ctx, job.ID)
	if err == nil && freshJob != nil {
		c.publishTierCPR(ctx, freshJob, branchDiff)
	}
	return nil
}

func mergeUniquePaths(existing []string, rawPath string, diff *worker.DiffMetrics) []string {
	out := make([]string, 0, len(existing)+4)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range existing {
		add(p)
	}
	add(rawPath)
	if diff != nil {
		for _, p := range diff.ModifiedPaths {
			add(p)
		}
		for _, p := range diff.DeletedPaths {
			add(p)
		}
	}
	return out
}

func (c *Coordinator) publishTierCPR(ctx context.Context, job *state.JobRecord, diff *worker.DiffMetrics) {
	if !c.HasRemote && c.GitHub == nil {
		return
	}
	reviewBranch := reviewBranchName(job.ID, job.PRBranch)
	if revSHA, _ := c.Repo.RefSHA(ctx, reviewBranch); revSHA == "" {
		return
	}
	// Never force-push over a PR that was already closed or merged on GitHub while a revision worker was running.
	if c.GitHub != nil && job.PRNumber > 0 {
		if existingPR, gerr := c.GitHub.GetPullRequest(ctx, job.PRNumber); gerr == nil && existingPR != nil {
			if existingPR.Merged || strings.EqualFold(existingPR.State, "closed") {
				return
			}
		}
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
		diff = c.computeReviewBranchDiffMetrics(ctx, reviewBranch, payload.RawPath)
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
		Title:            github.SanitizePRTitle("Wiki review: " + summarizeJob(job)),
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
	// Reconcile index.db unconditionally even if pushing the follow-up Generated-Sync commit failed,
	// because local /data/repo already fast-forwarded to the pulled remote merge commit.
	_, _, _, rerr := c.IndexDB.Reconcile(ctx, c.Repo, c.RepoRoot, false)
	if err != nil {
		return "", err
	}
	if rerr != nil {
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
		if msg, merr := c.Repo.CommitMessage(gctx, "HEAD"); merr == nil && gitops.HasCommitTrailer(msg, "Generated-Sync", "true") {
			return nil
		}
		_, gerr := index.GenerateIndices(repoPath)
		return gerr
	})
	// Reconcile index.db unconditionally (O(1) no-op when indexed_commit_sha == HEAD) so a transient
	// Generated-Sync push error never leaves index.db behind an already-pulled local main HEAD.
	_, _, _, _ = c.IndexDB.Reconcile(ctx, c.Repo, c.RepoRoot, false)
	if err != nil {
		return false, err
	}
	if newSHA != "" && newSHA != lastSHA {
		_ = c.StateDB.SetSyncState(ctx, syncKeyLastOriginSHA, newSHA)
	}
	return changed || newSHA != localHead, nil
}

func (c *Coordinator) computeReviewBranchDiffMetrics(ctx context.Context, reviewBranch, serverRawPath string) *worker.DiffMetrics {
	revSHA, err := c.Repo.RefSHA(ctx, reviewBranch)
	if err != nil || revSHA == "" {
		return nil
	}
	baseSHA, err := c.Repo.MergeBase(ctx, "main", revSHA)
	if err != nil || baseSHA == "" {
		return nil
	}
	unified, _ := c.Repo.DiffBranches(ctx, "main", reviewBranch)
	entries, _ := c.Repo.DiffNameStatus(ctx, baseSHA, revSHA)
	dm := &worker.DiffMetrics{UnifiedDiff: unified}
	for _, ent := range entries {
		if ent.Path == serverRawPath || markdown.IsGeneratedPath(ent.Path) {
			continue
		}
		if ent.Status == "D" {
			dm.DeletedPaths = append(dm.DeletedPaths, ent.Path)
			if strings.HasPrefix(ent.Path, "wiki/") {
				dm.PagesModified++
				dm.ExistingWikiModified++
				if dm.MaxDeletionRatio < 1.0 {
					dm.MaxDeletionRatio = 1.0
				}
			}
			continue
		}
		dm.ModifiedPaths = append(dm.ModifiedPaths, ent.Path)
		if strings.HasPrefix(ent.Path, "wiki/") {
			dm.PagesModified++
			if ent.Status != "A" {
				dm.ExistingWikiModified++
			}
		}
	}
	return dm
}

func (c *Coordinator) cleanupReviewArtifacts(ctx context.Context, jobID, prBranch string, deleteRemote bool) {
	prBranch = reviewBranchName(jobID, prBranch)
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
