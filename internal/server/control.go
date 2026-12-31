package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// Type aliases re-exporting leaf workerapi wire DTOs for backwards compatibility.
type (
	ClaimRequest      = workerapi.ClaimRequest
	ClaimResponse     = workerapi.ClaimResponse
	HeartbeatRequest  = workerapi.HeartbeatRequest
	HeartbeatResponse = workerapi.HeartbeatResponse
	CompleteRequest   = workerapi.CompleteRequest
	CompleteResponse  = workerapi.CompleteResponse
	FailRequest       = workerapi.FailRequest
	ReviewerVerdict   = workerapi.ReviewerVerdict
)

// MaxControlBodyBytes bounds incoming JSON request bodies on /internal/jobs/* (4 MiB).
const MaxControlBodyBytes int64 = 4 << 20

// NewWorkerControlHandler mounts POST /internal/jobs/claim and POST /internal/jobs/{id}/{heartbeat,complete,fail}.
func (c *Coordinator) NewWorkerControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/jobs/claim", c.handleClaim)
	mux.HandleFunc("POST /internal/jobs/{id}/heartbeat", c.handleHeartbeat)
	mux.HandleFunc("POST /internal/jobs/{id}/complete", c.handleComplete)
	mux.HandleFunc("POST /internal/jobs/{id}/fail", c.handleFail)
	return mux
}

func (c *Coordinator) handleClaim(w http.ResponseWriter, r *http.Request) {
	var req ClaimRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	workerID := strings.TrimSpace(req.WorkerID)
	if workerID == "" {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "worker_id is required"})
		return
	}

	var waitDur time.Duration
	if rawWait := strings.TrimSpace(r.URL.Query().Get("wait")); rawWait != "" {
		if d, err := time.ParseDuration(rawWait); err == nil && d > 0 {
			if d > 30*time.Second {
				d = 30 * time.Second
			}
			waitDur = d
		}
	}

	deadlineTimer := time.NewTimer(waitDur)
	defer deadlineTimer.Stop()

	for {
		sig := c.waitJobSignal()
		job, err := c.StateDB.ClaimNextJob(r.Context(), state.ClaimOpts{
			WorkerID:               workerID,
			Roles:                  req.Roles,
			LeaseDuration:          c.LeaseDuration,
			MaxConcurrentMutators:  c.MaxMutators,
			MaxConcurrentReviewers: c.MaxReviewers,
		})
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if job != nil {
			resp, serr := c.prepareClaimedJob(r.Context(), job, workerID)
			if serr != nil {
				_, _, _ = c.StateDB.FailOrRequeueLease(r.Context(), job.ID, "server", serr.Error(), true)
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": serr.Error()})
				return
			}
			writeControlJSON(w, http.StatusOK, resp)
			return
		}
		if waitDur <= 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadlineTimer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-sig:
			// New job enqueued; retry claim immediately.
		}
	}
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
			revBranch := job.PRBranch
			if revBranch == "" {
				revBranch = "review/" + job.ID
			}
			revSHA, _ := c.Repo.RefSHA(ctx, revBranch)
			if revSHA == "" && c.HasRemote {
				if ferr := c.Repo.FetchBranch(ctx, revBranch, revBranch); ferr == nil {
					revSHA, _ = c.Repo.RefSHA(ctx, revBranch)
				}
			}
			if revSHA != "" {
				startRef = revSHA
				if mb, merr := c.Repo.MergeBase(ctx, headSHA, revSHA); merr == nil && mb != "" {
					targetBase = mb
				}
			}
		}
		if err := c.Repo.CreateWorktree(ctx, wtPath, "job/"+job.ID, startRef); err != nil {
			return nil, err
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
		Deadline:       hardDeadline.Format(time.RFC3339Nano),
	}, nil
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

func (c *Coordinator) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req HeartbeatRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	nextExp, cancel, err := c.StateDB.HeartbeatJob(r.Context(), jobID, strings.TrimSpace(req.WorkerID), c.LeaseDuration, c.nowUTC().Add(c.JobHardTimeout))
	if errors.Is(err, state.ErrNotFound) {
		writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var expStr string
	if !nextExp.IsZero() {
		expStr = nextExp.UTC().Format(time.RFC3339Nano)
	}
	writeControlJSON(w, http.StatusOK, HeartbeatResponse{
		LeaseExpires: expStr,
		Cancel:       cancel,
	})
}

func (c *Coordinator) handleComplete(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req CompleteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	workerID := strings.TrimSpace(req.WorkerID)
	job, _, err := c.StateDB.GetJob(r.Context(), jobID)
	if errors.Is(err, state.ErrNotFound) {
		writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if job.LeaseOwner != workerID || (job.Status != state.StatusLeased && job.Status != state.StatusReviewLeased) {
		writeControlJSON(w, http.StatusConflict, map[string]string{"error": "job is not actively leased by this worker"})
		return
	}

	// Revoke current ephemeral token immediately upon /complete.
	c.Sessions.RevokeForJob(jobID)

	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	if job.Phase == state.PhaseReview || job.Status == state.StatusReviewLeased {
		c.completeReviewPhase(w, r, job, wtPath, req)
		return
	}
	c.completeCompilePhase(w, r, job, wtPath, req)
}

func (c *Coordinator) completeCompilePhase(w http.ResponseWriter, r *http.Request, job *state.JobRecord, wtPath string, req CompleteRequest) {
	ctx := r.Context()
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)

	var diags []markdown.Diagnostic

	// 1. Cryptographically verify server-materialized raw/ file was not altered or deleted.
	if payload.RawPath != "" && payload.RawSHA256 != "" {
		rawAbs := filepath.Join(wtPath, filepath.FromSlash(payload.RawPath))
		rawBytes, rerr := markdown.ReadRegularFile(rawAbs, payload.RawPath)
		if rerr != nil || markdown.SHA256Hex(rawBytes) != payload.RawSHA256 {
			// Restore authoritative server raw/ file and report T1-PATH error.
			_ = markdown.WriteFileAtomic(rawAbs, []byte(payload.RawMarkdown))
			diags = append(diags, markdown.Diagnostic{
				RuleID:   "T1-PATH",
				Path:     payload.RawPath,
				Severity: markdown.SeverityError,
				Message:  "server-materialized raw/ file is immutable and cannot be modified by workers",
			})
		}
	}

	diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)
	if derr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": derr.Error()})
		return
	}
	pol := c.loadPolicy()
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
	diags = append(diags, vDiags...)

	// 2. In-place retry_t1 loop: preserve dirty worktree and mint a fresh compiler token while t1_retries < MaxT1Retries.
	if markdown.HasErrors(diags) {
		if job.T1Retries < c.MaxT1Retries {
			now := c.nowUTC()
			nextExp := now.Add(c.LeaseDuration)
			hardDeadline := now.Add(c.JobHardTimeout)
			diagBytes, _ := json.Marshal(diags)
			if _, err := c.StateDB.RecordT1Retry(ctx, job.ID, req.WorkerID, string(diagBytes), nextExp); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			newTok, _, merr := c.Sessions.Mint(job.ID, req.WorkerID, roleForJob(job), wtPath, hardDeadline, c.MaxToolCalls)
			if merr != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": merr.Error()})
				return
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:        workerapi.OutcomeRetryT1,
				Diagnostics:    diags,
				EphemeralToken: newTok,
				LeaseExpires:   nextExp.Format(time.RFC3339Nano),
				Deadline:       hardDeadline.Format(time.RFC3339Nano),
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

	// 3. Classify Tier A vs Tier B vs Tier C.
	tier, tierReason := classifyReviewTier(job, diff, deletes, pol)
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

func (c *Coordinator) completeReviewPhase(w http.ResponseWriter, r *http.Request, job *state.JobRecord, wtPath string, req CompleteRequest) {
	ctx := r.Context()
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	diff, derr := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)

	var verdict ReviewerVerdict
	if len(req.AgentOutputJSON) > 0 {
		_ = json.Unmarshal(req.AgentOutputJSON, &verdict)
	}
	if verdict.Verdict != "approve" {
		reason := strings.TrimSpace(verdict.Summary)
		if reason == "" {
			reason = "escalated by Tier B adversarial reviewer"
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
	c.finalizeAndCommitJob(w, ctx, job, wtPath, "B", verdict.Summary, req.WorkerID, req.WorkerModel, req.Summary, diff, payload.RawPath)
}

// commitReviewWorktreeIfPresent switches wtPath onto branch review/<job.ID>, commits any dirty
// edits with structured trailers, and deletes temporary job/<job.ID> so Tier C edits are durable in Git.
func (c *Coordinator) commitReviewWorktreeIfPresent(ctx context.Context, job *state.JobRecord, wtPath string) {
	fi, err := os.Stat(wtPath)
	if err != nil || !fi.IsDir() {
		return
	}
	reviewBranch := "review/" + job.ID
	if err := c.Repo.CheckoutBranchInWorktree(ctx, wtPath, reviewBranch); err != nil {
		return
	}
	_ = c.Repo.DeleteBranch(ctx, "job/"+job.ID)

	msg := formatJobCommitMessage("wiki(review): ", summarizeJob(job), job.SubmittedBy, job.Provider, job.AuthMethod, job.TrustLevel, job.ID, "C", "")
	_, _ = c.Repo.CommitAll(ctx, wtPath, msg)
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

	newSHA, cerr := c.commitWorktree(ctx, wtPath, "job/"+job.ID, commitMsg, job.ID, job.SubmittedBy, tier, summary, touched)
	if cerr != nil {
		if errors.Is(cerr, gitops.ErrNoChanges) {
			headSHA, _ := c.Repo.HeadSHA(ctx)
			_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			c.Deletions.Clear(job.ID)
			if err := c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, headSHA, touched); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:      workerapi.OutcomeNoop,
				ReviewTier:   tier,
				ResultCommit: headSHA,
			})
			return
		}
		var tpe *gitops.TransientPushError
		if errors.As(cerr, &tpe) {
			// Leave worktree & job/<id> intact in commit_ready so background push retries never re-run LLMs.
			if err := c.StateDB.MarkJobCommitReady(ctx, job.ID, "server", tier, reviewNotes, tpe.Error()); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:    workerapi.OutcomeCommitReady,
				ReviewTier: tier,
			})
			return
		}
		var rce *gitops.RebaseConflictError
		if errors.As(cerr, &rce) {
			_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			c.Deletions.Clear(job.ID)
			if err := c.StateDB.RequeueJobAfterRebaseConflict(ctx, job.ID, rce.NewOriginSHA, rce.Error()); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			c.notifyJobAvailable()
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:       workerapi.OutcomeRequeuedConflict,
				NewBaseCommit: rce.NewOriginSHA,
			})
			return
		}
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": cerr.Error()})
		return
	}

	c.Deletions.Clear(job.ID)
	if err := c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, newSHA, touched); err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeControlJSON(w, http.StatusOK, CompleteResponse{
		Outcome:      workerapi.OutcomeCommitted,
		ReviewTier:   tier,
		ResultCommit: newSHA,
	})
}

func (c *Coordinator) handleFail(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req FailRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	c.Sessions.RevokeForJob(jobID)
	newStatus, phase, err := c.StateDB.FailOrRequeueLease(r.Context(), jobID, strings.TrimSpace(req.WorkerID), req.Error, req.Retryable)
	if errors.Is(err, state.ErrNotFound) {
		writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	c.cleanupFailedOrRequeuedLease(r.Context(), jobID, newStatus, phase, nil)
	writeControlJSON(w, http.StatusOK, map[string]string{
		"status": newStatus,
		"phase":  phase,
	})
}

func classifyReviewTier(job *state.JobRecord, diff *worker.DiffMetrics, deletes []markdown.DeleteCheck, pol *schema.Policy) (tier, reason string) {
	if job.JobType == state.JobTypePRRevision || job.ReviewTier == "C" || job.PRBranch != "" {
		return "C", "updated Tier C human review branch"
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

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	var reader io.Reader
	if w != nil {
		reader = http.MaxBytesReader(w, r.Body, MaxControlBodyBytes)
	} else {
		reader = io.LimitReader(r.Body, MaxControlBodyBytes)
	}
	dec := json.NewDecoder(reader)
	return dec.Decode(dst)
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
