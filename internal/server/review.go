package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// MaxReviewCommentBytes caps owner review revision comments submitted via REST API, Web UI, or CLI.
const MaxReviewCommentBytes = 16384

// ErrInvalidReviewState signals that a job is not in an actionable Tier C human-review state.
var ErrInvalidReviewState = errors.New("job is not awaiting human Tier C review")

// ErrInvalidReviewInput signals invalid owner review revision input (including T1-SECRET rejection).
var ErrInvalidReviewInput = errors.New("invalid review input")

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
	PRComments       []workerapi.PRCommentView   `json:"pr_comments,omitempty"`
	UnifiedDiff      string                      `json:"unified_diff"`
}

// ReviewActionResult summarizes a completed `approve`, `reject`, or `revise` action on a Tier C review job.
type ReviewActionResult struct {
	ChangeID     string `json:"change_id"`
	Status       string `json:"status"`
	ResultCommit string `json:"result_commit,omitempty"`
}

// ReviseReviewRequest is accepted by POST /api/v1/reviews/{id}/revise.
type ReviseReviewRequest struct {
	Comment string `json:"comment"`
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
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
	baseBranch := c.targetBranch()
	diffText, err := c.Repo.DiffBranches(ctx, baseBranch, branch)
	if err != nil {
		return nil, err
	}
	baseSHA, _ := c.Repo.MergeBase(ctx, baseBranch, branch)
	if baseSHA == "" {
		baseSHA = job.BaseCommit
	}
	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	var prComments []workerapi.PRCommentView
	if len(payload.PRComments) > 0 {
		prComments = make([]workerapi.PRCommentView, 0, len(payload.PRComments))
		for _, item := range payload.PRComments {
			prComments = append(prComments, workerapi.PRCommentView{
				Kind:  item.Kind,
				ID:    item.ID,
				State: item.State,
				Path:  item.Path,
				Line:  item.Line,
				Body:  item.Body,
			})
		}
	}
	return &ReviewDiff{
		ReviewSummary:    toReviewSummary(job),
		BaseCommit:       baseSHA,
		ReviewCommit:     revSHA,
		ReviewerSummary:  payload.ReviewerSummary,
		ReviewerFindings: payload.ReviewerFindings,
		T1Diagnostics:    payload.T1Diagnostics,
		PRComments:       prComments,
		UnifiedDiff:      diffText,
	}, nil
}

// ApproveReviewJob merges `review/<jobID>` onto `main` under the repo mutex + OS flock,
// re-runs Tier 1 validation, regenerates `wiki/index.md` / `wiki/indices/*.md` / `wiki/logs/YYYY-MM.md`,
// pushes `origin/main` (if HasRemote), incrementally re-indexes `index.db`, closes any open GitHub PR,
// and transitions the job to `merged`.
func (c *Coordinator) ApproveReviewJob(ctx context.Context, jobID, actor string) (*ReviewActionResult, error) {
	id := strings.TrimSpace(jobID)
	release, lerr := c.acquireIdempotencySlot(ctx, "__review__", "action", id)
	if lerr != nil {
		return nil, lerr
	}
	defer release()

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

	// Squash multi-commit review/<id> branches onto merge-base(main, revSHA) before rebase so
	// rebasing onto main replays only the single net tree change and leaves zero intermediate draft commits.
	if mb, merr := c.Repo.MergeBase(ctx, c.targetBranch(), revSHA); merr == nil && mb != "" {
		if ahead, aerr := c.Repo.RevListCount(ctx, approveWT, mb+"..HEAD"); aerr == nil && ahead > 1 {
			if serr := c.Repo.SquashOntoInWorktree(ctx, approveWT, mb, commitMsg); serr != nil && !errors.Is(serr, gitops.ErrNoChanges) {
				return nil, serr
			}
		}
	}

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
	if err := c.StateDB.MarkJobMerged(ctx, job.ID, actor, newSHA); err != nil {
		if errors.Is(err, state.ErrInvalidTransition) {
			return nil, fmt.Errorf("%w: concurrent review transition", ErrInvalidReviewState)
		}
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
	release, lerr := c.acquireIdempotencySlot(ctx, "__review__", "action", id)
	if lerr != nil {
		return nil, lerr
	}
	defer release()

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
		if err := c.GitHub.ClosePullRequest(ctx, job.PRNumber, fmt.Sprintf("Rejected locally by `%s`: %s", actor, reason)); err != nil {
			return nil, fmt.Errorf("close GitHub PR #%d: %w", job.PRNumber, err)
		}
	}
	c.cleanupReviewArtifacts(ctx, job.ID, job.PRBranch, true)
	if err := c.StateDB.MarkJobRejected(ctx, job.ID, actor, reason); err != nil {
		if errors.Is(err, state.ErrInvalidTransition) {
			return nil, fmt.Errorf("%w: concurrent review transition", ErrInvalidReviewState)
		}
		return nil, err
	}
	return &ReviewActionResult{
		ChangeID: job.ID,
		Status:   state.StatusRejected,
	}, nil
}

// ReviseReviewJob queues an owner-requested local pr_revision compile turn on review/<jobID>
// for a Tier C job in either awaiting_human or revision_needed, bypassing unattended GitHub polling caps.
func (c *Coordinator) ReviseReviewJob(ctx context.Context, jobID, actor string, req ReviseReviewRequest) (*ReviewActionResult, error) {
	id := strings.TrimSpace(jobID)
	release, lerr := c.acquireIdempotencySlot(ctx, "__review__", "action", id)
	if lerr != nil {
		return nil, lerr
	}
	defer release()

	if strings.TrimSpace(actor) == "" {
		actor = "cli:owner"
	}
	comment := strings.TrimSpace(req.Comment)
	if comment == "" {
		return nil, fmt.Errorf("%w: comment is required", ErrInvalidReviewInput)
	}
	if !utf8.ValidString(comment) {
		return nil, fmt.Errorf("%w: comment must be valid UTF-8", ErrInvalidReviewInput)
	}
	if len(comment) > MaxReviewCommentBytes {
		return nil, fmt.Errorf("%w: comment exceeds %d byte limit", ErrInvalidReviewInput, MaxReviewCommentBytes)
	}
	if secDiags := checkPreflightSecrets("review_revise", actor, "owner", "local_review", id,
		preflightField{"review_comment", comment},
	); len(secDiags) > 0 {
		return nil, fmt.Errorf("%w: T1-SECRET preflight failed: %s", ErrInvalidReviewInput, formatTier1Errors(secDiags))
	}

	if req.Line < 0 {
		return nil, fmt.Errorf("%w: line must be >= 0", ErrInvalidReviewInput)
	}
	rawPath := strings.TrimSpace(req.Path)
	cleanPath := ""
	if rawPath != "" {
		if strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, `\`) || strings.Contains(rawPath, "..") {
			return nil, fmt.Errorf("%w: path must be a relative wiki/ path without '..'", ErrInvalidReviewInput)
		}
		cleanPath = markdown.CleanCanonicalPath(rawPath)
		pol := c.loadPolicy()
		if msg := markdown.CheckWorkerWritePath(cleanPath, pol); msg != "" {
			return nil, fmt.Errorf("%w: %s", ErrInvalidReviewInput, msg)
		}
		baseName := cleanPath
		if idx := strings.LastIndexByte(cleanPath, '/'); idx >= 0 {
			baseName = cleanPath[idx+1:]
		}
		if !markdown.IsValidSlug(baseName) {
			return nil, fmt.Errorf("%w: filename %q must be lowercase ASCII kebab-case ending in .md", ErrInvalidReviewInput, baseName)
		}
	}
	if req.Line > 0 && cleanPath == "" {
		return nil, fmt.Errorf("%w: line requires a non-empty path", ErrInvalidReviewInput)
	}

	job, _, err := c.StateDB.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.Status != state.StatusAwaitingHuman && job.Status != state.StatusRevisionNeeded {
		return nil, fmt.Errorf("%w: current status is %q", ErrInvalidReviewState, job.Status)
	}
	if _, _, err := c.ensureLocalReviewBranch(ctx, job); err != nil {
		return nil, err
	}

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	payload.PRComments = []github.FeedbackItem{{
		Kind:  "owner_review",
		ID:    int64(job.PRRevisionCount + 1),
		State: "CHANGES_REQUESTED",
		Path:  cleanPath,
		Line:  req.Line,
		Body:  comment,
	}}
	payload.T1Diagnostics = nil
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := c.StateDB.ScheduleOwnerReviewRevision(ctx, job.ID, actor, string(payloadBytes), cleanPath != ""); err != nil {
		if errors.Is(err, state.ErrInvalidTransition) {
			return nil, fmt.Errorf("%w: concurrent review transition", ErrInvalidReviewState)
		}
		return nil, err
	}
	c.notifyJobAvailable()
	return &ReviewActionResult{
		ChangeID: job.ID,
		Status:   state.StatusQueued,
	}, nil
}

// NewAdminReviewHandler mounts wiki:admin-scoped Tier C review management endpoints on /api/v1/reviews*.
func (c *Coordinator) NewAdminReviewHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/reviews", func(w http.ResponseWriter, r *http.Request) {
		list, err := c.ListReviews(r.Context())
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": c.redactHostPaths(err.Error())})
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
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": c.redactHostPaths(err.Error())})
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
		if errors.Is(err, ErrInvalidReviewState) || errors.Is(err, state.ErrInvalidTransition) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		var rce *gitops.RebaseConflictError
		if errors.As(err, &rce) {
			status := http.StatusConflict
			if strings.Contains(rce.Reason, "post-rebase validation failed:") {
				status = http.StatusUnprocessableEntity
			}
			writeControlJSON(w, status, map[string]string{"error": c.redactHostPaths(rce.Error())})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": c.redactHostPaths(err.Error())})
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
		if err := decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
				return
			}
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
			return
		}
		res, err := c.RejectReviewJob(r.Context(), r.PathValue("id"), actor, req.Reason)
		if errors.Is(err, state.ErrNotFound) {
			writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "review job not found"})
			return
		}
		if errors.Is(err, ErrInvalidReviewState) || errors.Is(err, state.ErrInvalidTransition) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		writeControlJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/v1/reviews/{id}/revise", func(w http.ResponseWriter, r *http.Request) {
		actor := "admin"
		if p := auth.PrincipalFromContext(r.Context()); p != nil && p.ActorID != "" {
			actor = p.ActorID
		}
		var req ReviseReviewRequest
		if err := decodeJSONBody(w, r, &req); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
				return
			}
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
			return
		}
		res, err := c.ReviseReviewJob(r.Context(), r.PathValue("id"), actor, req)
		if errors.Is(err, ErrInvalidReviewInput) {
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		if errors.Is(err, state.ErrNotFound) {
			writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "review job not found"})
			return
		}
		if errors.Is(err, ErrInvalidReviewState) || errors.Is(err, state.ErrInvalidTransition) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": c.redactHostPaths(err.Error())})
			return
		}
		writeControlJSON(w, http.StatusOK, res)
	})

	return mux
}

func (c *Coordinator) redactHostPaths(msg string) string {
	for _, p := range []string{c.WorktreesRoot, c.RepoRoot, c.blobsRootPath(), filepath.Dir(c.RepoRoot)} {
		clean := strings.TrimSpace(p)
		if clean != "" && clean != "/" && clean != "." {
			msg = strings.ReplaceAll(msg, clean, "<redacted>")
		}
	}
	return msg
}

func (c *Coordinator) ensureLocalReviewBranch(ctx context.Context, job *state.JobRecord) (string, string, error) {
	branch, sha := c.resolveLocalReviewBranch(ctx, job.ID, job.PRBranch)
	if sha == "" {
		return "", "", fmt.Errorf("review branch %q not found in repository", branch)
	}
	return branch, sha, nil
}

func toReviewSummary(job *state.JobRecord) ReviewSummary {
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
		PRBranch:        reviewBranchName(job.ID, job.PRBranch),
		PRURL:           job.PRURL,
		PRRevisionCount: job.PRRevisionCount,
		TargetPaths:     job.TargetPaths,
		CreatedAt:       job.CreatedAt,
		UpdatedAt:       job.UpdatedAt,
	}
}
