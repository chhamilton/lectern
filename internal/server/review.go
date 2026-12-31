package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// ErrInvalidReviewState signals that a job is not in an actionable Tier C human-review state.
var ErrInvalidReviewState = errors.New("job is not awaiting human Tier C review")

// ReviewSummary represents one Tier C human-review item returned by ListReviews / `lectern review list`.
type ReviewSummary struct {
	ChangeID        string   `json:"change_id"`
	JobType         string   `json:"job_type"`
	Status          string   `json:"status"`
	SubmittedBy     string   `json:"submitted_by"`
	Provider        string   `json:"provider"`
	EffectiveTrust  string   `json:"effective_trust"`
	Summary         string   `json:"summary"`
	ReviewNotes     string   `json:"review_notes,omitempty"`
	PRNumber        int      `json:"pr_number,omitempty"`
	PRBranch        string   `json:"pr_branch"`
	PRURL           string   `json:"pr_url,omitempty"`
	PRRevisionCount int      `json:"pr_revision_count"`
	TargetPaths     []string `json:"target_paths,omitempty"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// ReviewDiff contains full provenance, Tier B findings, and unified Git diff for `lectern review diff <id>`.
type ReviewDiff struct {
	ReviewSummary
	BaseCommit       string                      `json:"base_commit"`
	ReviewCommit     string                      `json:"review_commit"`
	ReviewerSummary  string                      `json:"reviewer_summary,omitempty"`
	ReviewerFindings []workerapi.ReviewerFinding `json:"reviewer_findings,omitempty"`
	T1Diagnostics    []markdown.Diagnostic       `json:"t1_diagnostics,omitempty"`
	UnifiedDiff      string                      `json:"unified_diff"`
}

// ReviewActionResult summarizes a completed `approve` or `reject` action on a Tier C review job.
type ReviewActionResult struct {
	ChangeID     string `json:"change_id"`
	Status       string `json:"status"`
	ResultCommit string `json:"result_commit,omitempty"`
}

// RejectReviewRequest is accepted by POST /api/v1/reviews/{id}/reject.
type RejectReviewRequest struct {
	Reason string `json:"reason,omitempty"`
}

// ListReviews returns all jobs currently in `awaiting_human` or `revision_needed` state.
func (c *Coordinator) ListReviews(ctx context.Context) ([]ReviewSummary, error) {
	jobs, err := c.StateDB.ListHumanReviewJobs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ReviewSummary, 0, len(jobs))
	for i := range jobs {
		out = append(out, toReviewSummary(&jobs[i]))
	}
	return out, nil
}

// GetReviewDiff computes the unified Git diff and Tier B/Tier 1 metadata for a Tier C review job.
func (c *Coordinator) GetReviewDiff(ctx context.Context, jobID string) (*ReviewDiff, error) {
	job, _, err := c.StateDB.GetJob(ctx, strings.TrimSpace(jobID))
	if err != nil {
		return nil, err
	}
	branch, revSHA, err := c.ensureLocalReviewBranch(ctx, job)
	if err != nil {
		return nil, err
	}
	diffText, err := c.Repo.DiffBranches(ctx, "main", branch)
	if err != nil {
		return nil, err
	}
	baseSHA, _ := c.Repo.MergeBase(ctx, "main", branch)
	if baseSHA == "" {
		baseSHA = job.BaseCommit
	}
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	return &ReviewDiff{
		ReviewSummary:    toReviewSummary(job),
		BaseCommit:       baseSHA,
		ReviewCommit:     revSHA,
		ReviewerSummary:  payload.ReviewerSummary,
		ReviewerFindings: payload.ReviewerFindings,
		T1Diagnostics:    payload.T1Diagnostics,
		UnifiedDiff:      diffText,
	}, nil
}

// ApproveReviewJob merges `review/<jobID>` onto `main` under the repo mutex + OS flock,
// re-runs Tier 1 validation, regenerates `wiki/index.md` / `wiki/indices/*.md` / `wiki/logs/YYYY-MM.md`,
// pushes `origin/main` (if HasRemote), incrementally re-indexes `index.db`, closes any open GitHub PR,
// and transitions the job to `merged`.
func (c *Coordinator) ApproveReviewJob(ctx context.Context, jobID, actor string) (*ReviewActionResult, error) {
	id := strings.TrimSpace(jobID)
	job, _, err := c.StateDB.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.Status != state.StatusAwaitingHuman && job.Status != state.StatusRevisionNeeded {
		return nil, fmt.Errorf("%w: current status is %q", ErrInvalidReviewState, job.Status)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "cli:owner"
	}

	reviewBranch, revSHA, err := c.ensureLocalReviewBranch(ctx, job)
	if err != nil {
		return nil, err
	}

	approveBranch := "job/approve-" + job.ID
	approveWT := filepath.Join(c.WorktreesRoot, "approve-"+job.ID)
	if err := c.Repo.CreateWorktree(ctx, approveWT, approveBranch, revSHA); err != nil {
		return nil, err
	}
	defer func() {
		_ = c.Repo.RemoveWorktree(ctx, approveWT, approveBranch)
	}()

	summary := summarizeJob(job)
	trailers := map[string]string{
		"Submitted-By": job.SubmittedBy,
		"Provider":     job.Provider,
		"Auth-Method":  job.AuthMethod,
		"Trust-Level":  job.TrustLevel,
		"Change-Id":    job.ID,
		"Approved-By":  actor,
		"Review-Tier":  "C",
	}
	commitMsg := gitops.FormatCommitMessage("wiki: "+summary, trailers, commitTrailerOrder)

	newSHA, cerr := c.commitWorktree(ctx, approveWT, approveBranch, commitMsg, job.ID, job.SubmittedBy, "C", summary, job.TargetPaths)
	if errors.Is(cerr, gitops.ErrNoChanges) {
		newSHA, _ = c.Repo.HeadSHA(ctx)
		cerr = nil
	}
	if cerr != nil {
		return nil, cerr
	}

	if c.GitHub != nil && job.PRNumber > 0 {
		_ = c.GitHub.ClosePullRequest(ctx, job.PRNumber, fmt.Sprintf("Approved and merged locally as `%s` by `%s`.", newSHA, actor))
	}
	c.cleanupReviewArtifacts(ctx, job.ID, reviewBranch, true)
	if c.HasRemote && newSHA != "" {
		_ = c.StateDB.SetSyncState(ctx, syncKeyLastOriginSHA, newSHA)
	}
	if err := c.StateDB.MarkJobMerged(ctx, job.ID, actor, newSHA); err != nil {
		return nil, err
	}
	return &ReviewActionResult{
		ChangeID:     job.ID,
		Status:       state.StatusMerged,
		ResultCommit: newSHA,
	}, nil
}

// RejectReviewJob closes any open GitHub PR, removes the Tier C worktree and `review/<jobID>` branch,
// and marks the job `rejected`.
func (c *Coordinator) RejectReviewJob(ctx context.Context, jobID, actor, reason string) (*ReviewActionResult, error) {
	id := strings.TrimSpace(jobID)
	job, _, err := c.StateDB.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.Status != state.StatusAwaitingHuman && job.Status != state.StatusRevisionNeeded {
		return nil, fmt.Errorf("%w: current status is %q", ErrInvalidReviewState, job.Status)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "cli:owner"
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "rejected by owner"
	}

	if c.GitHub != nil && job.PRNumber > 0 {
		_ = c.GitHub.ClosePullRequest(ctx, job.PRNumber, fmt.Sprintf("Rejected locally by `%s`: %s", actor, reason))
	}
	c.cleanupReviewArtifacts(ctx, job.ID, job.PRBranch, true)
	if err := c.StateDB.MarkJobRejected(ctx, job.ID, actor, reason); err != nil {
		return nil, err
	}
	return &ReviewActionResult{
		ChangeID: job.ID,
		Status:   state.StatusRejected,
	}, nil
}

// NewAdminReviewHandler mounts wiki:admin-scoped Tier C review management endpoints on /api/v1/reviews*.
func (c *Coordinator) NewAdminReviewHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/reviews", func(w http.ResponseWriter, r *http.Request) {
		list, err := c.ListReviews(r.Context())
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, map[string]any{"reviews": list})
	})

	mux.HandleFunc("GET /api/v1/reviews/{id}/diff", func(w http.ResponseWriter, r *http.Request) {
		diff, err := c.GetReviewDiff(r.Context(), r.PathValue("id"))
		if errors.Is(err, state.ErrNotFound) {
			writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "review job not found"})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, diff)
	})

	mux.HandleFunc("POST /api/v1/reviews/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		actor := "admin"
		if p := auth.PrincipalFromContext(r.Context()); p != nil && p.ActorID != "" {
			actor = p.ActorID
		}
		res, err := c.ApproveReviewJob(r.Context(), r.PathValue("id"), actor)
		if errors.Is(err, state.ErrNotFound) {
			writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "review job not found"})
			return
		}
		if errors.Is(err, ErrInvalidReviewState) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/v1/reviews/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		actor := "admin"
		if p := auth.PrincipalFromContext(r.Context()); p != nil && p.ActorID != "" {
			actor = p.ActorID
		}
		var req RejectReviewRequest
		if r.ContentLength != 0 {
			_ = decodeJSONBody(w, r, &req)
		}
		res, err := c.RejectReviewJob(r.Context(), r.PathValue("id"), actor, req.Reason)
		if errors.Is(err, state.ErrNotFound) {
			writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "review job not found"})
			return
		}
		if errors.Is(err, ErrInvalidReviewState) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, res)
	})

	return mux
}

func (c *Coordinator) ensureLocalReviewBranch(ctx context.Context, job *state.JobRecord) (string, string, error) {
	branch := job.PRBranch
	if branch == "" {
		branch = "review/" + job.ID
	}
	sha, _ := c.Repo.RefSHA(ctx, branch)
	if sha == "" && c.HasRemote {
		if ferr := c.Repo.FetchBranch(ctx, branch, branch); ferr == nil {
			sha, _ = c.Repo.RefSHA(ctx, branch)
		}
	}
	if sha == "" {
		return "", "", fmt.Errorf("review branch %q not found in repository", branch)
	}
	return branch, sha, nil
}

func toReviewSummary(job *state.JobRecord) ReviewSummary {
	branch := job.PRBranch
	if branch == "" {
		branch = "review/" + job.ID
	}
	return ReviewSummary{
		ChangeID:        job.ID,
		JobType:         job.JobType,
		Status:          job.Status,
		SubmittedBy:     job.SubmittedBy,
		Provider:        job.Provider,
		EffectiveTrust:  job.TrustLevel,
		Summary:         summarizeJob(job),
		ReviewNotes:     job.ReviewNotes,
		PRNumber:        job.PRNumber,
		PRBranch:        branch,
		PRURL:           job.PRURL,
		PRRevisionCount: job.PRRevisionCount,
		TargetPaths:     job.TargetPaths,
		CreatedAt:       job.CreatedAt,
		UpdatedAt:       job.UpdatedAt,
	}
}
