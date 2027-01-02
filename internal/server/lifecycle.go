package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func reviewBranchName(jobID, prBranch string) string {
	if b := strings.TrimSpace(prBranch); b != "" {
		return b
	}
	return "review/" + jobID
}

// resolveLocalReviewBranch returns (branchName, commitSHA), fetching from origin when HasRemote is true
// and the branch is not yet present locally.
func (c *Coordinator) resolveLocalReviewBranch(ctx context.Context, jobID, prBranch string) (string, string) {
	branch := reviewBranchName(jobID, prBranch)
	sha, _ := c.Repo.RefSHA(ctx, branch)
	if sha == "" && c.HasRemote {
		if ferr := c.Repo.FetchBranch(ctx, branch, branch); ferr == nil {
			sha, _ = c.Repo.RefSHA(ctx, branch)
		}
	}
	return branch, sha
}

func (c *Coordinator) prepareClaimedJob(ctx context.Context, job *state.JobRecord, workerID string) (*ClaimResponse, error) {
	wtPath := filepath.Join(c.WorktreesRoot, job.ID)
	role := roleForJob(job)

	if role != auth.RoleReviewer {
		c.Deletions.Clear(job.ID)

		headSHA, err := c.Repo.HeadSHA(ctx)
		if err != nil {
			return nil, err
		}
		startRef := headSHA
		targetBase := headSHA
		if job.JobType == state.JobTypePRRevision || job.PRBranch != "" {
			if _, revSHA := c.resolveLocalReviewBranch(ctx, job.ID, job.PRBranch); revSHA != "" {
				startRef = revSHA
				if mb, merr := c.Repo.MergeBase(ctx, headSHA, revSHA); merr == nil && mb != "" {
					targetBase = mb
				}
			}
		}
		if err := c.Repo.CreateWorktree(ctx, wtPath, "job/"+job.ID, startRef); err != nil {
			return nil, err
		}
		// Rebase lagging pr_revision worktrees onto current main HEAD when conflict-free so the worktree matches index.db.
		if (job.JobType == state.JobTypePRRevision || job.PRBranch != "") && startRef != headSHA && !c.Repo.IsAncestor(ctx, headSHA, startRef) {
			if c.Repo.TryRebaseInWorktree(ctx, wtPath, headSHA) {
				targetBase = headSHA
			}
		}

		var payload StoredJobPayload
		_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
		if payload.RawPath != "" && payload.RawMarkdown != "" {
			rawAbs := filepath.Join(wtPath, filepath.FromSlash(payload.RawPath))
			if err := markdown.WriteFileAtomic(rawAbs, []byte(payload.RawMarkdown)); err != nil {
				return nil, fmt.Errorf("materialize server raw/ %s: %w", payload.RawPath, err)
			}
		}
		if job.JobType == state.JobTypePatchPage && payload.Path != "" && payload.UpdatedMarkdown != "" {
			origBase := payload.OrigBaseCommit
			if origBase == "" {
				origBase = job.BaseCommit
			}
			if err := c.stagePatchPageWorktree(ctx, wtPath, origBase, headSHA, payload.Path, []byte(payload.UpdatedMarkdown)); err != nil {
				return nil, err
			}
		}
		if targetBase != job.BaseCommit {
			if err := c.StateDB.UpdateJobBaseAndPayload(ctx, job.ID, targetBase, job.PayloadJSON, job.TargetPaths); err != nil {
				return nil, err
			}
			job.BaseCommit = targetBase
		}
	}

	hardDeadline := c.nowUTC().Add(c.JobHardTimeout)
	tok, _, err := c.Sessions.Mint(job.ID, workerID, role, wtPath, hardDeadline, c.MaxToolCalls)
	if err != nil {
		return nil, err
	}
	return &ClaimResponse{
		JobID:          job.ID,
		JobType:        job.JobType,
		Phase:          job.Phase,
		Role:           role,
		EphemeralToken: tok,
		LeaseExpires:   job.LeaseExpires,
		Deadline:       state.FormatTimestamp(hardDeadline),
		InitialContext: c.buildInitialTurnContext(ctx, job, role, wtPath),
	}, nil
}

const (
	maxInlineSchemaBytes = 32 << 10
	maxInlineWikiFiles   = 200
	maxInlineDiffBytes   = 64 << 10
)

func (c *Coordinator) buildInitialTurnContext(ctx context.Context, job *state.JobRecord, role, wtPath string) *workerapi.TurnContext {
	metaBytes, _ := json.Marshal(worker.SanitizeJobPayload(job.PayloadJSON))
	tc := &workerapi.TurnContext{
		TrustLevel:       job.TrustLevel,
		BaseCommit:       job.BaseCommit,
		PRNumber:         job.PRNumber,
		PRRevisionCount:  job.PRRevisionCount,
		RoleInstructions: worker.RoleInstructionsFor(role, job.JobType, job.TrustLevel),
		JobMetadataJSON:  metaBytes,
	}
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)

	if role == auth.RoleReviewer {
		if diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath); derr == nil {
			if diffBytes, merr := json.Marshal(diff); merr == nil && len(diffBytes) <= maxInlineDiffBytes {
				tc.WorktreeDiffJSON = diffBytes
			}
		}
		return tc
	}

	if schemaBytes, rerr := markdown.ReadRegularFile(filepath.Join(wtPath, "schema", "SCHEMA.md"), "schema/SCHEMA.md"); rerr == nil && len(schemaBytes) <= maxInlineSchemaBytes {
		tc.SchemaMarkdown = string(schemaBytes)
	}
	if files, ferr := worker.ListWorktreeFiles(wtPath, "wiki"); ferr == nil {
		if len(files) > maxInlineWikiFiles {
			tc.WikiFiles = files[:maxInlineWikiFiles]
			tc.WikiFilesTruncated = true
		} else {
			tc.WikiFiles = files
		}
	}
	if job.JobType == state.JobTypePRRevision {
		if diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath); derr == nil {
			if diffBytes, merr := json.Marshal(diff); merr == nil && len(diffBytes) <= maxInlineDiffBytes {
				tc.WorktreeDiffJSON = diffBytes
			}
		}
	}
	return tc
}

// stagePatchPageWorktree materializes payload.UpdatedMarkdown (or its 3-way merge / conflict markers
// between origBase:cleanPath and headSHA:cleanPath) into wtPath/cleanPath before advancing BaseCommit.
func (c *Coordinator) stagePatchPageWorktree(ctx context.Context, wtPath, origBase, headSHA, cleanPath string, theirs []byte) error {
	dstAbs := filepath.Join(wtPath, filepath.FromSlash(cleanPath))
	if origBase == "" || origBase == headSHA {
		return markdown.WriteFileAtomic(dstAbs, theirs)
	}
	headBlob, headErr := c.Repo.ReadBlobAtCommit(ctx, headSHA, cleanPath)
	if headErr != nil {
		return markdown.WriteFileAtomic(dstAbs, theirs)
	}
	var baseBlob []byte
	if b, berr := c.Repo.ReadBlobAtCommit(ctx, origBase, cleanPath); berr == nil {
		baseBlob = b
	}
	if string(headBlob) == string(baseBlob) {
		return markdown.WriteFileAtomic(dstAbs, theirs)
	}
	merged, _, merr := gitops.MergeFile3Way(ctx, baseBlob, headBlob, theirs)
	if merr != nil {
		return merr
	}
	return markdown.WriteFileAtomic(dstAbs, merged)
}

func (c *Coordinator) completeCompilePhase(w http.ResponseWriter, r *http.Request, job *state.JobRecord, wtPath string, req CompleteRequest, sessionTainted bool) {
	ctx := r.Context()
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)

	var diags []markdown.Diagnostic
	pol := c.loadPolicy()

	// 1. Cryptographically verify server-materialized raw/ file was not altered or deleted.
	if payload.RawPath != "" && payload.RawSHA256 != "" {
		rawAbs := filepath.Join(wtPath, filepath.FromSlash(payload.RawPath))
		rawBytes, rerr := markdown.ReadRegularFile(rawAbs, payload.RawPath)
		if rerr != nil || markdown.SHA256Hex(rawBytes) != payload.RawSHA256 {
			_ = markdown.WriteFileAtomic(rawAbs, []byte(payload.RawMarkdown))
			diags = append(diags, markdown.Diagnostic{
				RuleID:   "T1-PATH",
				Path:     payload.RawPath,
				Severity: markdown.SeverityError,
				Message:  "server-materialized raw/ file is immutable and cannot be modified by workers",
			})
		} else if !pol.IsSecretIgnored(payload.RawPath) {
			// Gate 4: ComputeWorktreeDiff omits payload.RawPath, so scan raw/ explicitly here.
			diags = append(diags, markdown.ScanSecrets(payload.RawPath, rawBytes)...)
		}
	}

	diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)
	if derr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": derr.Error()})
		return
	}
	deletes := worker.MergeDeleteChecks(diff.DeletedPaths, c.Deletions.List(job.ID))

	vDiags, verr := markdown.ValidateWorktreeChanges(markdown.ValidateChangesOpts{
		RepoRoot:     wtPath,
		BlobsRoot:    c.blobsRootPath(),
		Policy:       pol,
		Modified:     diff.ModifiedPaths,
		Deleted:      deletes,
		EnforceRoles: true,
	})
	if verr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": verr.Error()})
		return
	}
	cleanRaw := ""
	if payload.RawPath != "" {
		cleanRaw = markdown.CleanCanonicalPath(payload.RawPath)
	}
	modifiedSet := make(map[string]struct{}, len(diff.ModifiedPaths))
	for _, mp := range diff.ModifiedPaths {
		modifiedSet[markdown.CleanCanonicalPath(mp)] = struct{}{}
	}
	isJobTouched := func(p string) bool {
		cp := markdown.CleanCanonicalPath(p)
		if cleanRaw != "" && cp == cleanRaw {
			return true
		}
		_, ok := modifiedSet[cp]
		return ok
	}
	// When the worker modified/deleted 0 wiki files, ValidateWorktreeChanges returns full-repo
	// diagnostics; keep only symlink T1-PATH errors and diagnostics for this job's own raw file
	// so untouched legacy files on main cannot fail unrelated clean jobs.
	if len(diff.ModifiedPaths) == 0 && len(deletes) == 0 {
		filtered := make([]markdown.Diagnostic, 0, len(vDiags))
		for _, d := range vDiags {
			if (d.RuleID == "T1-PATH" && strings.Contains(d.Message, "symbolic link")) ||
				(cleanRaw != "" && markdown.CleanCanonicalPath(d.Path) == cleanRaw) {
				filtered = append(filtered, d)
			}
		}
		vDiags = filtered
	}
	diags = append(diags, vDiags...)

	// 2. Gate 4 fail-closed T1-SECRET quarantine & in-place retry_t1 loop.
	if markdown.HasErrors(diags) {
		var secretDiags []markdown.Diagnostic
		seenSecret := make(map[string]struct{})
		rawSecretHit := false
		for _, d := range diags {
			if d.Severity == markdown.SeverityError && d.RuleID == "T1-SECRET" && isJobTouched(d.Path) {
				key := d.Path + "\x00" + d.Message
				if _, dup := seenSecret[key]; dup {
					continue
				}
				seenSecret[key] = struct{}{}
				secretDiags = append(secretDiags, d)
				if cleanRaw != "" && markdown.CleanCanonicalPath(d.Path) == cleanRaw {
					rawSecretHit = true
				}
			}
		}
		if rawSecretHit || (len(secretDiags) > 0 && job.T1Retries >= c.MaxT1Retries) {
			detailText := formatTier1Errors(secretDiags)
			lastErr := "T1-SECRET quarantine: " + detailText
			isReviewJob := job.JobType == state.JobTypePRRevision || strings.TrimSpace(job.PRBranch) != ""
			preserveReview := false
			if !rawSecretHit && isReviewJob {
				_, revSHA := c.resolveLocalReviewBranch(ctx, job.ID, job.PRBranch)
				preserveReview = revSHA != ""
			}
			targetStatus := state.StatusFailed
			if preserveReview {
				targetStatus = state.StatusRevisionNeeded
			}
			detail := map[string]any{
				"worker_id":               req.WorkerID,
				"t1_retries":              job.T1Retries,
				"worktree_wiped":          true,
				"target_status":           targetStatus,
				"review_branch_preserved": preserveReview,
				"diagnostics":             secretDiags,
			}
			if err := c.StateDB.MarkJobSecretQuarantined(ctx, job.ID, "server", targetStatus, lastErr, detail); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			log.Printf("SECURITY [T1-SECRET] QUARANTINE job=%s type=%s worker=%q submitted_by=%q provider=%q status=%s review_branch_preserved=%t worktree_wiped=true git_committed=false detail=%q",
				job.ID, job.JobType, req.WorkerID, job.SubmittedBy, job.Provider, targetStatus, preserveReview, detailText)
			if preserveReview {
				// Wipe only the tainted ephemeral worktree/job branch; keep clean review/<id> intact.
				c.Deletions.Clear(job.ID)
				_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			} else if isReviewJob {
				c.cleanupReviewArtifacts(ctx, job.ID, job.PRBranch, true)
			} else {
				c.Deletions.Clear(job.ID)
				_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:     workerapi.OutcomeFailed,
				Diagnostics: secretDiags,
			})
			return
		}
		if job.T1Retries < c.MaxT1Retries {
			if len(secretDiags) > 0 {
				log.Printf("SECURITY [T1-SECRET] worker retry_t1 job=%s worker=%q attempt=%d detail=%q",
					job.ID, req.WorkerID, job.T1Retries+1, formatTier1Errors(secretDiags))
			}
			now := c.nowUTC()
			nextExp := now.Add(c.LeaseDuration)
			hardDeadline := now.Add(c.JobHardTimeout)
			diagBytes, _ := json.Marshal(diags)
			if _, err := c.StateDB.RecordT1Retry(ctx, job.ID, req.WorkerID, string(diagBytes), nextExp); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			newTok, newSess, merr := c.Sessions.Mint(job.ID, req.WorkerID, roleForJob(job), wtPath, hardDeadline, c.MaxToolCalls)
			if merr != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": merr.Error()})
				return
			}
			if sessionTainted {
				newSess.MarkTaintedUntrusted()
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:        workerapi.OutcomeRetryT1,
				Diagnostics:    diags,
				EphemeralToken: newTok,
				LeaseExpires:   state.FormatTimestamp(nextExp),
				Deadline:       state.FormatTimestamp(hardDeadline),
			})
			return
		}
		// T1 retries exhausted -> commit dirty worktree onto review/<job.ID> and escalate to Tier C awaiting_human.
		if err := c.transitionToAwaitingHuman(ctx, job, wtPath, req.WorkerID, tierCTransitionOpts{
			Reason:        "tier 1 validation retries exhausted",
			Diff:          diff,
			T1Diagnostics: diags,
		}); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:     workerapi.OutcomeAwaitingHuman,
			ReviewTier:  "C",
			Diagnostics: diags,
		})
		return
	}

	// 3. Classify Tier A vs Tier B vs Tier C (defense-in-depth taint gate for M5-P0-1).
	forceTierB := sessionTainted
	taintReason := ""
	if sessionTainted {
		taintReason = "session read non-owner_trusted raw/ source via read_raw_source"
	} else if c.modifiedWikiCitesUntrustedRaw(wtPath, diff.ModifiedPaths) {
		forceTierB = true
		taintReason = "modified wiki page cites non-owner_trusted raw/ source"
	}
	tier, tierReason := classifyReviewTier(job, diff, deletes, pol, forceTierB, taintReason)
	switch tier {
	case "C":
		if err := c.transitionToAwaitingHuman(ctx, job, wtPath, req.WorkerID, tierCTransitionOpts{
			Reason: tierReason,
			Diff:   diff,
		}); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    workerapi.OutcomeAwaitingHuman,
			ReviewTier: "C",
		})
		return
	case "B":
		// Preserve compiled worktree intact and queue for fresh-context read-only Tier B review.
		if err := c.StateDB.MarkJobReviewQueued(ctx, job.ID, req.WorkerID, tierReason); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		c.notifyJobAvailable()
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    workerapi.OutcomeReviewQueued,
			ReviewTier: "B",
		})
		return
	}

	// Tier A -> commit_ready -> 4-step Git commit/rebase/push/ff-only.
	c.finalizeAndCommitJob(w, ctx, job, wtPath, "A", "", req.WorkerID, req.WorkerModel, req.Summary, diff, payload.RawPath)
}

func hasBlockerFinding(findings []workerapi.ReviewerFinding) bool {
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Severity), "blocker") {
			return true
		}
	}
	return false
}

func collectWarnFindings(findings []workerapi.ReviewerFinding) []workerapi.ReviewerFinding {
	var warns []workerapi.ReviewerFinding
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Severity), "warn") && strings.TrimSpace(f.Issue) != "" {
			warns = append(warns, f)
		}
	}
	return warns
}

func (c *Coordinator) missingReviewerRawReads(wtPath string, payload *StoredJobPayload, modified []string, rawReads map[string]struct{}) []string {
	req := make(map[string]struct{})
	if payload != nil && strings.TrimSpace(payload.RawPath) != "" {
		clean := markdown.CleanCanonicalPath(payload.RawPath)
		if strings.HasPrefix(clean, "raw/") {
			req[clean] = struct{}{}
		}
	}
	for _, rawRel := range c.untrustedRawRefsCitedByModified(wtPath, modified) {
		req[rawRel] = struct{}{}
	}
	var missing []string
	for p := range req {
		if _, ok := rawReads[p]; !ok {
			missing = append(missing, p)
		}
	}
	slices.Sort(missing)
	return missing
}

func (c *Coordinator) completeReviewPhase(w http.ResponseWriter, r *http.Request, job *state.JobRecord, wtPath string, req CompleteRequest, rawReads map[string]struct{}) {
	ctx := r.Context()
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)

	var verdict ReviewerVerdict
	if len(req.AgentOutputJSON) > 0 {
		_ = json.Unmarshal(req.AgentOutputJSON, &verdict)
	}
	hasBlocker := hasBlockerFinding(verdict.Findings)
	var missingRaw []string
	if verdict.Verdict == "approve" && !hasBlocker && derr == nil {
		missingRaw = c.missingReviewerRawReads(wtPath, &payload, diff.ModifiedPaths, rawReads)
	}
	if verdict.Verdict != "approve" || hasBlocker || len(missingRaw) > 0 {
		reason := strings.TrimSpace(verdict.Summary)
		switch {
		case verdict.Verdict != "approve":
			if reason == "" {
				reason = "escalated by Tier B adversarial reviewer"
			}
		case hasBlocker:
			if reason != "" {
				reason = "Tier B reviewer reported blocker finding(s): " + reason
			} else {
				reason = "Tier B reviewer reported blocker finding(s)"
			}
		default:
			reason = fmt.Sprintf("Tier B reviewer approved without reading required raw/ sources (%s)", strings.Join(missingRaw, ", "))
		}
		if err := c.transitionToAwaitingHuman(ctx, job, wtPath, req.WorkerID, tierCTransitionOpts{
			Reason:  reason,
			Diff:    diff,
			Verdict: &verdict,
		}); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    workerapi.OutcomeAwaitingHuman,
			ReviewTier: "C",
		})
		return
	}

	if derr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": derr.Error()})
		return
	}
	if warns := collectWarnFindings(verdict.Findings); len(warns) > 0 {
		_ = c.StateDB.RecordJobEvent(ctx, job.ID, "review_warnings", req.WorkerID, map[string]any{
			"summary":  verdict.Summary,
			"findings": warns,
		})
	}
	c.finalizeAndCommitJob(w, ctx, job, wtPath, "B", verdict.Summary, req.WorkerID, req.WorkerModel, req.Summary, diff, payload.RawPath)
}

// commitReviewWorktreeIfPresent switches wtPath onto branch review/<job.ID>, commits any dirty
// edits with structured trailers, deletes temporary job/<job.ID>, and removes the idle worktree directory
// on disk while preserving refs/heads/review/<job.ID>.
func (c *Coordinator) commitReviewWorktreeIfPresent(ctx context.Context, job *state.JobRecord, wtPath string) error {
	fi, err := os.Stat(wtPath)
	if err != nil || !fi.IsDir() {
		return nil
	}
	reviewBranch := reviewBranchName(job.ID, job.PRBranch)
	if err := c.Repo.CheckoutBranchInWorktree(ctx, wtPath, reviewBranch); err != nil {
		return err
	}
	_ = c.Repo.DeleteBranch(ctx, "job/"+job.ID)

	msg := formatJobCommitMessage("wiki(review): ", summarizeJob(job), job.SubmittedBy, job.Provider, job.AuthMethod, job.TrustLevel, job.ID, "C", "")
	if _, err := c.Repo.CommitAll(ctx, wtPath, msg); err != nil {
		return err
	}
	_ = c.Repo.RemoveWorktree(ctx, wtPath, "")
	return nil
}

func (c *Coordinator) finalizeAndCommitJob(w http.ResponseWriter, ctx context.Context, job *state.JobRecord, wtPath, tier, reviewNotes, workerID, workerModel, reqSummary string, diff *worker.DiffMetrics, rawPath string) {
	var touched []string
	if rawPath != "" {
		touched = append(touched, rawPath)
	}
	touched = append(touched, diff.ModifiedPaths...)

	summary := strings.TrimSpace(reqSummary)
	if summary == "" {
		summary = summarizeJob(job)
	}
	model := strings.TrimSpace(workerModel)
	if model == "" {
		model = "worker-harness"
	}

	if err := c.StateDB.MarkJobCommitReady(ctx, job.ID, workerID, tier, reviewNotes, ""); err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	commitMsg := formatJobCommitMessage("wiki: ", summary, job.SubmittedBy, job.Provider, job.AuthMethod, job.TrustLevel, job.ID, tier, model)
	resp, cerr := c.commitJobWorktree(ctx, job, wtPath, tier, reviewNotes, commitMsg, summary, touched)
	if cerr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": cerr.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

// commitJobWorktree runs the 4-step Git commit/rebase/push/ff-only transaction on wtPath ("job/<id>")
// and applies the corresponding state.db transition (Committed, Noop, CommitReady, or RequeuedConflict).
func (c *Coordinator) commitJobWorktree(ctx context.Context, job *state.JobRecord, wtPath, tier, reviewNotes, commitMsg, summary string, touched []string) (CompleteResponse, error) {
	newSHA, cerr := c.commitWorktree(ctx, wtPath, "job/"+job.ID, commitMsg, job.ID, job.SubmittedBy, tier, summary, touched)
	if cerr == nil {
		c.Deletions.Clear(job.ID)
		if err := c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, newSHA, touched); err != nil {
			return CompleteResponse{}, err
		}
		return CompleteResponse{
			Outcome:      workerapi.OutcomeCommitted,
			ReviewTier:   tier,
			ResultCommit: newSHA,
		}, nil
	}
	if errors.Is(cerr, gitops.ErrNoChanges) {
		headSHA, _ := c.Repo.HeadSHA(ctx)
		_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
		c.Deletions.Clear(job.ID)
		if err := c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, headSHA, touched); err != nil {
			return CompleteResponse{}, err
		}
		return CompleteResponse{
			Outcome:      workerapi.OutcomeNoop,
			ReviewTier:   tier,
			ResultCommit: headSHA,
		}, nil
	}
	var tpe *gitops.TransientPushError
	if errors.As(cerr, &tpe) {
		// Leave worktree & job/<id> intact in commit_ready so background push retries never re-run LLMs.
		if err := c.StateDB.MarkJobCommitReady(ctx, job.ID, "server", tier, reviewNotes, tpe.Error()); err != nil {
			return CompleteResponse{}, err
		}
		return CompleteResponse{
			Outcome:    workerapi.OutcomeCommitReady,
			ReviewTier: tier,
		}, nil
	}
	var rce *gitops.RebaseConflictError
	if errors.As(cerr, &rce) {
		_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
		c.Deletions.Clear(job.ID)
		if err := c.StateDB.RequeueJobAfterRebaseConflict(ctx, job.ID, rce.NewOriginSHA, rce.Error()); err != nil {
			return CompleteResponse{}, err
		}
		c.notifyJobAvailable()
		return CompleteResponse{
			Outcome:       workerapi.OutcomeRequeuedConflict,
			NewBaseCommit: rce.NewOriginSHA,
		}, nil
	}
	return CompleteResponse{}, cerr
}

func (c *Coordinator) untrustedRawRefsCitedByModified(wtPath string, modified []string) []string {
	seen := make(map[string]struct{})
	for _, rel := range modified {
		if !strings.HasPrefix(rel, "wiki/") || !strings.HasSuffix(rel, ".md") || markdown.IsGeneratedPath(rel) {
			continue
		}
		data, err := markdown.ReadRegularFile(filepath.Join(wtPath, filepath.FromSlash(rel)), rel)
		if err != nil {
			continue
		}
		for _, rawRel := range markdown.ResolveWikiRawRefs(rel, data) {
			rawBytes, rerr := markdown.ReadRegularFile(filepath.Join(wtPath, filepath.FromSlash(rawRel)), rawRel)
			if rerr != nil {
				seen[rawRel] = struct{}{}
				continue
			}
			fmBytes, _, _, serr := markdown.SplitFrontmatter(rawBytes)
			if serr != nil || len(fmBytes) == 0 {
				seen[rawRel] = struct{}{}
				continue
			}
			rfm, derr := markdown.DecodeRawFrontmatter(fmBytes)
			if derr != nil || rfm == nil || rfm.TrustLevel != auth.TrustOwnerTrusted {
				seen[rawRel] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func (c *Coordinator) modifiedWikiCitesUntrustedRaw(wtPath string, modified []string) bool {
	return len(c.untrustedRawRefsCitedByModified(wtPath, modified)) > 0
}

func classifyReviewTier(job *state.JobRecord, diff *worker.DiffMetrics, deletes []markdown.DeleteCheck, pol *schema.Policy, forceTierB bool, taintReason string) (tier, reason string) {
	if job.JobType == state.JobTypePRRevision || job.ReviewTier == "C" || job.PRBranch != "" {
		if strings.TrimSpace(job.ReviewNotes) != "" {
			return "C", ""
		}
		return "C", "escalated to Tier C human review"
	}
	maxPages := pol.TierAMaxPagesModified
	tierADel := pol.TierAMaxDeletionRatio
	tierCDel := pol.TierCDeletionRatio

	for _, dc := range deletes {
		if len(dc.ReplacedByPaths) == 0 {
			return "C", fmt.Sprintf("bare page deletion %s requires human Tier C review", dc.Path)
		}
	}
	if diff.MaxDeletionRatio >= tierCDel {
		return "C", fmt.Sprintf("max deletion ratio %.2f >= Tier C threshold %.2f", diff.MaxDeletionRatio, tierCDel)
	}
	if job.TrustLevel != auth.TrustOwnerTrusted {
		return "B", "external_untrusted effective_trust requires Tier B adversarial review"
	}
	if job.EscalateTierB {
		return "B", "escalate_tier_b set on job"
	}
	if forceTierB {
		if taintReason != "" {
			return "B", taintReason
		}
		return "B", "untrusted raw/ source taint requires Tier B adversarial review"
	}
	if len(deletes) > 0 {
		return "B", "verified T1-DELETE split/merge deletion requires Tier B review"
	}
	if diff.PagesModified > maxPages {
		return "B", fmt.Sprintf("pages_modified (%d) > Tier A limit (%d)", diff.PagesModified, maxPages)
	}
	if diff.MaxDeletionRatio >= tierADel {
		return "B", fmt.Sprintf("max deletion ratio %.2f >= Tier A threshold %.2f", diff.MaxDeletionRatio, tierADel)
	}
	return "A", ""
}

// RequeueFailedJob validates that a failed job passes Gate 2 T1-SECRET preflight (including referenced
// textual blobs) and still has its review branch (for pr_revision jobs), then resets it to queued/compile.
func (c *Coordinator) RequeueFailedJob(ctx context.Context, jobID, actor string) (*state.JobRecord, error) {
	job, _, err := c.StateDB.GetJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != state.StatusFailed {
		return nil, fmt.Errorf("%w: job status is %q, expected failed", state.ErrLeaseConflict, job.Status)
	}
	var payload StoredJobPayload
	if raw := strings.TrimSpace(job.PayloadJSON); raw != "" {
		if uerr := json.Unmarshal([]byte(raw), &payload); uerr != nil {
			return nil, fmt.Errorf("%w: invalid stored job payload: %v", state.ErrLeaseConflict, uerr)
		}
	}
	pol := c.loadPolicy()
	fields := []preflightField{
		{"title", payload.Title},
		{"summary", payload.Summary},
		{"reason", payload.Reason},
		{"notes", payload.Notes},
		{"source_uri", payload.SourceURI},
	}
	for i, pc := range payload.PRComments {
		fields = append(fields, preflightField{fmt.Sprintf("pr_comments[%d]", i), pc.Body})
	}
	if payload.RawMarkdown != "" {
		cleanRaw := markdown.CleanCanonicalPath(payload.RawPath)
		if cleanRaw == "" || !pol.IsSecretIgnored(cleanRaw) {
			fields = append(fields, preflightField{"raw_markdown", payload.RawMarkdown})
		}
	}
	if payload.UpdatedMarkdown != "" {
		cleanPath := markdown.CleanCanonicalPath(payload.Path)
		if cleanPath == "" || !pol.IsSecretIgnored(cleanPath) {
			fields = append(fields, preflightField{"updated_markdown", payload.UpdatedMarkdown})
		}
	}
	if secDiags := checkPreflightSecrets("requeue_failed_job", actor, job.Provider, job.AuthMethod, job.ID, fields...); len(secDiags) > 0 {
		return nil, fmt.Errorf("%w: T1-SECRET preflight failed: %s", state.ErrLeaseConflict, formatTier1Errors(secDiags))
	}
	if blobSHA := strings.ToLower(strings.TrimSpace(payload.BlobSHA256)); blobSHA != "" && c.BlobStore != nil && c.BlobStore.Has(blobSHA) {
		blobAbs, perr := c.BlobStore.PathFor(blobSHA)
		if perr != nil {
			return nil, fmt.Errorf("%w: invalid referenced blob: %v", state.ErrLeaseConflict, perr)
		}
		bDiags, berr := markdown.ScanTextualBlobFile("blob:"+blobSHA, blobAbs, payload.BlobMime, c.BlobStore.MaxBlobBytes)
		if berr != nil {
			return nil, fmt.Errorf("%w: referenced blob failed scan: %v", state.ErrLeaseConflict, berr)
		}
		if len(bDiags) > 0 {
			return nil, fmt.Errorf("%w: T1-SECRET preflight failed: %s", state.ErrLeaseConflict, formatTier1Errors(bDiags))
		}
	}
	if job.JobType == state.JobTypePRRevision {
		branch, sha := c.resolveLocalReviewBranch(ctx, job.ID, job.PRBranch)
		if sha == "" {
			return nil, fmt.Errorf("%w: cannot requeue pr_revision job without review branch %q", state.ErrLeaseConflict, branch)
		}
	}

	rec, err := c.StateDB.RequeueFailedJob(ctx, jobID, actor)
	if err != nil {
		return nil, err
	}
	c.notifyJobAvailable()
	return rec, nil
}
