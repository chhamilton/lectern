package server

import (
	"bytes"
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

// MaxReviewCommentsPerBatch bounds the number of inline comments accepted in one revise batch.
const MaxReviewCommentsPerBatch = 50

const (
	maxReviewSnapshotBytes      = 2 << 20
	maxReviewTotalSnapshotBytes = 4 << 20
	maxReviewInlineFiles        = 50
	maxReviewUnifiedDiffBytes   = 4 << 20
)

func isBinaryBytes(b []byte) bool {
	return !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0
}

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

// ReviewFileSnapshot captures base and proposed UTF-8 file contents for one changed file in a Tier C review.
type ReviewFileSnapshot struct {
	Path        string `json:"path"`
	OldPath     string `json:"old_path,omitempty"`
	ChangeType  string `json:"change_type"` // "added" | "modified" | "deleted" | "renamed"
	BaseRaw     string `json:"base_raw,omitempty"`
	ProposedRaw string `json:"proposed_raw,omitempty"`
	Oversized   bool   `json:"oversized,omitempty"`
	Binary      bool   `json:"binary,omitempty"`
}

// ReviewDiff contains full provenance, Tier B findings, per-file snapshots, and unified Git diff for `lectern review diff <id>`.
type ReviewDiff struct {
	ReviewSummary
	BaseCommit       string                      `json:"base_commit"`
	ReviewCommit     string                      `json:"review_commit"`
	ReviewerSummary  string                      `json:"reviewer_summary,omitempty"`
	ReviewerFindings []workerapi.ReviewerFinding `json:"reviewer_findings,omitempty"`
	T1Diagnostics    []markdown.Diagnostic       `json:"t1_diagnostics,omitempty"`
	PRComments       []workerapi.PRCommentView   `json:"pr_comments,omitempty"`
	UnifiedDiff      string                      `json:"unified_diff"`
	Files            []ReviewFileSnapshot        `json:"files,omitempty"`
}

// ReviewActionResult summarizes a completed `approve`, `reject`, or `revise` action on a Tier C review job.
type ReviewActionResult struct {
	ChangeID     string `json:"change_id"`
	Status       string `json:"status"`
	ResultCommit string `json:"result_commit,omitempty"`
}

// ReviseCommentItem represents one anchored inline comment within a batched Tier C revision request.
type ReviseCommentItem struct {
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
	Comment string `json:"comment"`
}

// ReviseReviewRequest is accepted by POST /api/v1/reviews/{id}/revise.
type ReviseReviewRequest struct {
	Comment              string              `json:"comment,omitempty"`
	Path                 string              `json:"path,omitempty"`
	Line                 int                 `json:"line,omitempty"`
	Comments             []ReviseCommentItem `json:"comments,omitempty"`
	ExpectedReviewCommit string              `json:"expected_review_commit,omitempty"`
}

// ApproveReviewRequest is optionally accepted by POST /api/v1/reviews/{id}/approve.
type ApproveReviewRequest struct {
	ExpectedReviewCommit string `json:"expected_review_commit,omitempty"`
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
	if job.Status != state.StatusAwaitingHuman && job.Status != state.StatusRevisionNeeded {
		return nil, fmt.Errorf("%w: review diff is only available for awaiting_human or revision_needed jobs (current status: %s)", ErrInvalidReviewState, job.Status)
	}
	branch, revSHA, err := c.ensureLocalReviewBranch(ctx, job)
	if err != nil {
		return nil, err
	}
	baseBranch := c.targetBranch()
	diffText, _, err := c.Repo.DiffBranchesBounded(ctx, baseBranch, branch, maxReviewUnifiedDiffBytes)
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
	var files []ReviewFileSnapshot
	if baseSHA != "" && revSHA != "" {
		if entries, derr := c.Repo.DiffNameStatus(ctx, baseSHA, revSHA); derr == nil {
			files = make([]ReviewFileSnapshot, 0, len(entries))
			var totalSnapshotBytes int64
			for i, ent := range entries {
				snap := ReviewFileSnapshot{Path: ent.Path}
				switch ent.Status {
				case "A":
					snap.ChangeType = "added"
				case "D":
					snap.ChangeType = "deleted"
				default:
					snap.ChangeType = "modified"
				}
				if i >= maxReviewInlineFiles || totalSnapshotBytes >= maxReviewTotalSnapshotBytes {
					snap.Oversized = true
					files = append(files, snap)
					continue
				}
				readSnap := func(sha string) (string, bool, bool) {
					b, rerr := c.Repo.ReadBlobAtCommitBounded(ctx, sha, ent.Path, maxReviewSnapshotBytes)
					if errors.Is(rerr, gitops.ErrBlobTooLarge) {
						return "", true, false
					}
					if rerr != nil {
						return "", false, false
					}
					if isBinaryBytes(b) {
						return "", false, true
					}
					if totalSnapshotBytes+int64(len(b)) > maxReviewTotalSnapshotBytes {
						return "", true, false
					}
					totalSnapshotBytes += int64(len(b))
					return string(b), false, false
				}
				switch snap.ChangeType {
				case "added":
					if s, ov, bin := readSnap(revSHA); ov {
						snap.Oversized = true
					} else if bin {
						snap.Binary = true
					} else {
						snap.ProposedRaw = s
					}
				case "deleted":
					if s, ov, bin := readSnap(baseSHA); ov {
						snap.Oversized = true
					} else if bin {
						snap.Binary = true
					} else {
						snap.BaseRaw = s
					}
				default:
					baseStart := totalSnapshotBytes
					sBase, ovBase, binBase := readSnap(baseSHA)
					if ovBase {
						snap.Oversized = true
						totalSnapshotBytes = baseStart
					} else if binBase {
						snap.Binary = true
						totalSnapshotBytes = baseStart
					} else {
						sProp, ovProp, binProp := readSnap(revSHA)
						if ovProp {
							snap.Oversized = true
							totalSnapshotBytes = baseStart
						} else if binProp {
							snap.Binary = true
							totalSnapshotBytes = baseStart
						} else {
							snap.BaseRaw = sBase
							snap.ProposedRaw = sProp
						}
					}
				}
				files = append(files, snap)
			}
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
		Files:            files,
	}, nil
}

// ApproveReviewJob merges `review/<jobID>` onto `main` under the repo mutex + OS flock,
// re-runs Tier 1 validation, regenerates `wiki/index.md` / `wiki/indices/*.md` / `wiki/logs/YYYY-MM.md`,
// pushes `origin/main` (if HasRemote), incrementally re-indexes `index.db`, closes any open GitHub PR,
// and transitions the job to `merged`. When expectedCommit is non-empty, the tip of `review/<jobID>`
// must match it or ErrInvalidReviewState is returned.
func (c *Coordinator) ApproveReviewJob(ctx context.Context, jobID, actor, expectedCommit string) (*ReviewActionResult, error) {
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
	if exp := strings.TrimSpace(expectedCommit); exp != "" && !strings.EqualFold(revSHA, exp) {
		return nil, fmt.Errorf("%w: review branch moved from %s to %s; reload the diff before approving", ErrInvalidReviewState, exp, revSHA)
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
	var rawItems []ReviseCommentItem
	if strings.TrimSpace(req.Comment) != "" || strings.TrimSpace(req.Path) != "" || req.Line != 0 {
		rawItems = append(rawItems, ReviseCommentItem{
			Path:    req.Path,
			Line:    req.Line,
			Comment: req.Comment,
		})
	}
	rawItems = append(rawItems, req.Comments...)
	if len(rawItems) == 0 {
		return nil, fmt.Errorf("%w: comment is required", ErrInvalidReviewInput)
	}
	if len(rawItems) > MaxReviewCommentsPerBatch {
		return nil, fmt.Errorf("%w: too many comments (max %d)", ErrInvalidReviewInput, MaxReviewCommentsPerBatch)
	}

	pol := c.loadPolicy()
	totalBytes := 0
	validated := make([]ReviseCommentItem, 0, len(rawItems))
	hasTargetPath := false
	for idx, item := range rawItems {
		comment := strings.TrimSpace(item.Comment)
		if comment == "" {
			return nil, fmt.Errorf("%w: comment is required", ErrInvalidReviewInput)
		}
		if !utf8.ValidString(comment) {
			return nil, fmt.Errorf("%w: comment must be valid UTF-8", ErrInvalidReviewInput)
		}
		totalBytes += len(comment)
		if totalBytes > MaxReviewCommentBytes {
			return nil, fmt.Errorf("%w: comment exceeds %d byte limit", ErrInvalidReviewInput, MaxReviewCommentBytes)
		}
		if secDiags := checkPreflightSecrets("review_revise", actor, "owner", "local_review", id,
			preflightField{fmt.Sprintf("review_comment_%d", idx+1), comment},
		); len(secDiags) > 0 {
			return nil, fmt.Errorf("%w: T1-SECRET preflight failed: %s", ErrInvalidReviewInput, formatTier1Errors(secDiags))
		}
		if item.Line < 0 {
			return nil, fmt.Errorf("%w: line must be >= 0", ErrInvalidReviewInput)
		}
		rawPath := strings.TrimSpace(item.Path)
		cleanPath := ""
		if rawPath != "" {
			if strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, `\`) || strings.Contains(rawPath, "..") {
				return nil, fmt.Errorf("%w: path must be a relative wiki/ path without '..'", ErrInvalidReviewInput)
			}
			cleanPath = markdown.CleanCanonicalPath(rawPath)
			if msg := markdown.CheckWorkerWritePath(cleanPath, pol); msg != "" {
				return nil, fmt.Errorf("%w: %s", ErrInvalidReviewInput, msg)
			}
			baseName := cleanPath
			if slash := strings.LastIndexByte(cleanPath, '/'); slash >= 0 {
				baseName = cleanPath[slash+1:]
			}
			if !strings.HasSuffix(baseName, ".md") {
				return nil, fmt.Errorf("%w: filename %q must end in .md", ErrInvalidReviewInput, baseName)
			}
			if item.Line > 0 && !markdown.IsValidSlug(baseName) {
				return nil, fmt.Errorf("%w: filename %q must be lowercase ASCII kebab-case ending in .md", ErrInvalidReviewInput, baseName)
			}
			hasTargetPath = true
		}
		if item.Line > 0 && cleanPath == "" {
			return nil, fmt.Errorf("%w: line requires a non-empty path", ErrInvalidReviewInput)
		}
		validated = append(validated, ReviseCommentItem{
			Path:    cleanPath,
			Line:    item.Line,
			Comment: comment,
		})
	}

	job, _, err := c.StateDB.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.Status != state.StatusAwaitingHuman && job.Status != state.StatusRevisionNeeded {
		return nil, fmt.Errorf("%w: current status is %q", ErrInvalidReviewState, job.Status)
	}
	_, revSHA, err := c.ensureLocalReviewBranch(ctx, job)
	if err != nil {
		return nil, err
	}
	if exp := strings.TrimSpace(req.ExpectedReviewCommit); exp != "" && !strings.EqualFold(revSHA, exp) {
		return nil, fmt.Errorf("%w: review branch moved from %s to %s; reload the diff before requesting revision", ErrInvalidReviewState, exp, revSHA)
	}

	var payload StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &payload)
	baseID := int64(job.PRRevisionCount * 100)
	payload.PRComments = make([]github.FeedbackItem, 0, len(validated))
	for i, it := range validated {
		payload.PRComments = append(payload.PRComments, github.FeedbackItem{
			Kind:  "owner_review",
			ID:    baseID + int64(i+1),
			State: "CHANGES_REQUESTED",
			Path:  it.Path,
			Line:  it.Line,
			Body:  it.Comment,
		})
	}
	payload.T1Diagnostics = nil
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := c.StateDB.ScheduleOwnerReviewRevision(ctx, job.ID, actor, string(payloadBytes), hasTargetPath); err != nil {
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
		if errors.Is(err, ErrInvalidReviewState) || errors.Is(err, state.ErrInvalidTransition) {
			writeControlJSON(w, http.StatusConflict, map[string]string{"error": c.redactHostPaths(err.Error())})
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
		var req ApproveReviewRequest
		if r.Body != nil {
			if err := decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
				var maxBytesErr *http.MaxBytesError
				if errors.As(err, &maxBytesErr) {
					writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
					return
				}
				writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
				return
			}
		}
		res, err := c.ApproveReviewJob(r.Context(), r.PathValue("id"), actor, req.ExpectedReviewCommit)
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
