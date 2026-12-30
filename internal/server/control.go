package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

// ClaimRequest is sent by lectern worker to POST /internal/jobs/claim.
type ClaimRequest struct {
	WorkerID string   `json:"worker_id"`
	Roles    []string `json:"roles,omitempty"`
}

// ClaimResponse is returned by POST /internal/jobs/claim when a job is leased (200 OK; 204 No Content when idle).
type ClaimResponse struct {
	JobID          string `json:"job_id"`
	JobType        string `json:"job_type"`
	Phase          string `json:"phase"`
	Role           string `json:"role"`
	EphemeralToken string `json:"ephemeral_token"`
	LeaseExpires   string `json:"lease_expires"`
	Deadline       string `json:"deadline"`
}

// HeartbeatRequest is sent to POST /internal/jobs/{id}/heartbeat.
type HeartbeatRequest struct {
	WorkerID string `json:"worker_id"`
}

// HeartbeatResponse is returned by POST /internal/jobs/{id}/heartbeat.
type HeartbeatResponse struct {
	LeaseExpires string `json:"lease_expires"`
	Cancel       bool   `json:"cancel"`
}

// CompleteRequest is sent to POST /internal/jobs/{id}/complete.
type CompleteRequest struct {
	WorkerID        string          `json:"worker_id"`
	WorkerModel     string          `json:"worker_model,omitempty"`
	Summary         string          `json:"summary,omitempty"`
	AgentOutputJSON json.RawMessage `json:"agent_output_json,omitempty"`
}

// CompleteResponse is returned by POST /internal/jobs/{id}/complete.
type CompleteResponse struct {
	Outcome        string                `json:"outcome"` // "retry_t1" | "committed" | "commit_ready" | "review_queued" | "awaiting_human" | "requeued_conflict" | "noop"
	ReviewTier     string                `json:"review_tier,omitempty"`
	ResultCommit   string                `json:"result_commit,omitempty"`
	NewBaseCommit  string                `json:"new_base_commit,omitempty"`
	Diagnostics    []markdown.Diagnostic `json:"diagnostics,omitempty"`
	EphemeralToken string                `json:"ephemeral_token,omitempty"`
	LeaseExpires   string                `json:"lease_expires,omitempty"`
	Deadline       string                `json:"deadline,omitempty"`
}

// FailRequest is sent to POST /internal/jobs/{id}/fail.
type FailRequest struct {
	WorkerID  string `json:"worker_id"`
	Error     string `json:"error"`
	Retryable bool   `json:"retryable"`
}

// ReviewerVerdict represents the strict JSON output of a Tier B read-only reviewer.
type ReviewerVerdict struct {
	Verdict string `json:"verdict"` // "approve" | "escalate_human"
	Summary string `json:"summary"`
}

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
	if err := decodeJSONBody(r, &req); err != nil {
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
	var role string

	if job.Phase == state.PhaseReview || job.Status == state.StatusReviewLeased {
		// Preserve compiled worktree completely untouched for Tier B read-only reviewer!
		role = auth.RoleReviewer
	} else {
		role = auth.RoleCompiler
		if strings.HasPrefix(job.JobType, "consolidate_") {
			role = auth.RoleConsolidator
		}
		c.Deletions.Clear(job.ID)

		headSHA, err := c.Repo.HeadSHA(ctx)
		if err != nil {
			return nil, err
		}
		baseSHA := headSHA
		if job.BaseCommit != "" {
			// Advance compile worktree to latest main HEAD when claiming fresh so we minimize rebase drift.
			baseSHA = headSHA
		}
		if err := c.Repo.CreateWorktree(ctx, wtPath, "job/"+job.ID, baseSHA); err != nil {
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
		if baseSHA != job.BaseCommit {
			_ = c.StateDB.UpdateJobBaseAndPayload(ctx, job.ID, baseSHA, job.PayloadJSON, job.TargetPaths)
			job.BaseCommit = baseSHA
		}
	}

	hardDeadline := time.Now().UTC().Add(c.JobHardTimeout)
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

func (c *Coordinator) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req HeartbeatRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	nextExp, cancel, err := c.StateDB.HeartbeatJob(r.Context(), jobID, strings.TrimSpace(req.WorkerID), c.LeaseDuration, time.Now().UTC().Add(c.JobHardTimeout))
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
	if err := decodeJSONBody(r, &req); err != nil {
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
			nextExp := time.Now().UTC().Add(c.LeaseDuration)
			hardDeadline := time.Now().UTC().Add(c.JobHardTimeout)
			diagBytes, _ := json.Marshal(diags)
			if _, err := c.StateDB.RecordT1Retry(ctx, job.ID, req.WorkerID, string(diagBytes), nextExp); err != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			role := auth.RoleCompiler
			if strings.HasPrefix(job.JobType, "consolidate_") {
				role = auth.RoleConsolidator
			}
			newTok, _, merr := c.Sessions.Mint(job.ID, req.WorkerID, role, wtPath, hardDeadline, c.MaxToolCalls)
			if merr != nil {
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": merr.Error()})
				return
			}
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:        "retry_t1",
				Diagnostics:    diags,
				EphemeralToken: newTok,
				LeaseExpires:   nextExp.Format(time.RFC3339Nano),
				Deadline:       hardDeadline.Format(time.RFC3339Nano),
			})
			return
		}
		// T1 retries exhausted -> escalate to Tier C awaiting_human.
		_ = c.StateDB.MarkJobAwaitingHuman(ctx, job.ID, req.WorkerID, "review/"+job.ID, "", 0, "tier 1 validation retries exhausted")
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:     "awaiting_human",
			ReviewTier:  "C",
			Diagnostics: diags,
		})
		return
	}

	// 3. Classify Tier A vs Tier B vs Tier C.
	tier, tierReason := classifyReviewTier(job, diff, deletes, pol)
	switch tier {
	case "C":
		_ = c.StateDB.MarkJobAwaitingHuman(ctx, job.ID, req.WorkerID, "review/"+job.ID, "", 0, tierReason)
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    "awaiting_human",
			ReviewTier: "C",
		})
		return
	case "B":
		// Preserve compiled worktree intact and queue for fresh-context read-only Tier B review!
		if err := c.StateDB.MarkJobReviewQueued(ctx, job.ID, req.WorkerID, tierReason); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		c.notifyJobAvailable()
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    "review_queued",
			ReviewTier: "B",
		})
		return
	}

	// Tier A -> commit_ready -> 4-step Git commit/rebase/push/ff-only.
	c.finalizeAndCommitJob(w, ctx, job, wtPath, "A", "", req.WorkerID, req.WorkerModel, req.Summary, diff, payload.RawPath)
}

func (c *Coordinator) completeReviewPhase(w http.ResponseWriter, r *http.Request, job *state.JobRecord, wtPath string, req CompleteRequest) {
	ctx := r.Context()
	var verdict ReviewerVerdict
	if len(req.AgentOutputJSON) > 0 {
		_ = json.Unmarshal(req.AgentOutputJSON, &verdict)
	}
	if verdict.Verdict != "approve" {
		reason := strings.TrimSpace(verdict.Summary)
		if reason == "" {
			reason = "escalated by Tier B adversarial reviewer"
		}
		_ = c.StateDB.MarkJobAwaitingHuman(ctx, job.ID, req.WorkerID, "review/"+job.ID, "", 0, reason)
		writeControlJSON(w, http.StatusOK, CompleteResponse{
			Outcome:    "awaiting_human",
			ReviewTier: "C",
		})
		return
	}

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	diff, err := worker.ComputeWorktreeDiff(ctx, wtPath, job.BaseCommit, payload.RawPath)
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	c.finalizeAndCommitJob(w, ctx, job, wtPath, "B", verdict.Summary, req.WorkerID, req.WorkerModel, req.Summary, diff, payload.RawPath)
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

	commitMsg := gitops.FormatCommitMessage(
		"wiki: "+summary,
		map[string]string{
			"Submitted-By": job.SubmittedBy,
			"Provider":     job.Provider,
			"Auth-Method":  job.AuthMethod,
			"Trust-Level":  job.TrustLevel,
			"Change-Id":    job.ID,
			"Worker-Model": model,
			"Review-Tier":  tier,
		},
		commitTrailerOrder,
	)

	newSHA, cerr := c.commitWorktree(ctx, wtPath, "job/"+job.ID, commitMsg, job.ID, job.SubmittedBy, tier, summary, touched)
	if cerr != nil {
		if errors.Is(cerr, gitops.ErrNoChanges) {
			headSHA, _ := c.Repo.HeadSHA(ctx)
			_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			c.Deletions.Clear(job.ID)
			_ = c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, headSHA, touched)
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:      "noop",
				ReviewTier:   tier,
				ResultCommit: headSHA,
			})
			return
		}
		var tpe *gitops.TransientPushError
		if errors.As(cerr, &tpe) {
			// Leave worktree & job/<id> intact in commit_ready so background push retries never re-run LLMs.
			_ = c.StateDB.MarkJobCommitReady(ctx, job.ID, "server", tier, reviewNotes, tpe.Error())
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:    "commit_ready",
				ReviewTier: tier,
			})
			return
		}
		var rce *gitops.RebaseConflictError
		if errors.As(cerr, &rce) {
			_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			c.Deletions.Clear(job.ID)
			_ = c.StateDB.RequeueJobAfterRebaseConflict(ctx, job.ID, rce.NewOriginSHA, rce.Error())
			c.notifyJobAvailable()
			writeControlJSON(w, http.StatusOK, CompleteResponse{
				Outcome:       "requeued_conflict",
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
		Outcome:      "committed",
		ReviewTier:   tier,
		ResultCommit: newSHA,
	})
}

func (c *Coordinator) handleFail(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req FailRequest
	if err := decodeJSONBody(r, &req); err != nil {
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
	// Clean compile worktree on failure; preserve compiled worktree untouched if review lease failed!
	if phase == state.PhaseCompile {
		c.Deletions.Clear(jobID)
		_ = c.Repo.RemoveWorktree(r.Context(), filepath.Join(c.WorktreesRoot, jobID), "job/"+jobID)
	}
	if newStatus == state.StatusQueued || newStatus == state.StatusReviewQueued {
		c.notifyJobAvailable()
	}
	writeControlJSON(w, http.StatusOK, map[string]string{
		"status": newStatus,
		"phase":  phase,
	})
}

func classifyReviewTier(job *state.JobRecord, diff *worker.DiffMetrics, deletes []markdown.DeleteCheck, pol *schema.Policy) (tier, reason string) {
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

func decodeJSONBody(r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
