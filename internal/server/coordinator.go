package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// DefaultMaxInlineSourceBytes caps inline Markdown/text submissions over JSON-RPC (2 MiB).
const DefaultMaxInlineSourceBytes = 2 << 20

// DefaultMaxPRRevisions bounds automated owner-requested PR revision turns per Tier C PR.
const DefaultMaxPRRevisions = 3

var nonSlugCharsRe = regexp.MustCompile(`[^a-z0-9]+`)

var commitTrailerOrder = []string{
	"Submitted-By",
	"Provider",
	"Auth-Method",
	"Trust-Level",
	"Change-Id",
	"Worker-Model",
	"Approved-By",
	"Review-Tier",
}

// StoredJobPayload is serialized into jobs.payload_json for server-side raw/ & 3-way merge staging.
// Worker MCP tools never expose RawMarkdown or UpdatedMarkdown directly in worktree_get_job.
type StoredJobPayload struct {
	Title            string                      `json:"title,omitempty"`
	Summary          string                      `json:"summary,omitempty"`
	Reason           string                      `json:"reason,omitempty"`
	Path             string                      `json:"path,omitempty"`
	RawPath          string                      `json:"raw_path,omitempty"`
	RawMarkdown      string                      `json:"raw_markdown,omitempty"`
	RawSHA256        string                      `json:"raw_sha256,omitempty"`
	SourceURI        string                      `json:"source_uri,omitempty"`
	BlobSHA256       string                      `json:"blob_sha256,omitempty"`
	BlobMime         string                      `json:"blob_mime,omitempty"`
	SourceRefs       []string                    `json:"source_refs,omitempty"`
	HintedPaths      []string                    `json:"hinted_paths,omitempty"`
	OrigBaseCommit   string                      `json:"orig_base_commit,omitempty"`
	UpdatedMarkdown  string                      `json:"updated_markdown,omitempty"`
	BaseFileSHA256   string                      `json:"base_file_sha256,omitempty"`
	Notes            string                      `json:"notes,omitempty"`
	PRComments       []github.FeedbackItem       `json:"pr_comments,omitempty"`
	ReviewerSummary  string                      `json:"reviewer_summary,omitempty"`
	ReviewerFindings []workerapi.ReviewerFinding `json:"reviewer_findings,omitempty"`
	T1Diagnostics    []markdown.Diagnostic       `json:"t1_diagnostics,omitempty"`
}

// Coordinator manages repository mutations, server-side raw/ materialization,
// in-process owner_trusted fast-path patches, and worktree commit/retry lifecycles.
type Coordinator struct {
	RepoRoot             string
	WorktreesRoot        string
	HasRemote            bool
	MaxInlineSourceBytes int
	MaxT1Retries         int
	MaxPRRevisions       int
	LeaseDuration        time.Duration
	JobHardTimeout       time.Duration
	MaxToolCalls         int
	MaxMutators          int
	MaxReviewers         int
	Now                  func() time.Time

	Repo      *gitops.Repo
	RepoMu    sync.Mutex
	IndexDB   *index.DB
	StateDB   *state.DB
	BlobStore *blobs.Store
	Sessions  *auth.JobSessionStore
	Deletions *worker.DeletionTracker
	GitHub    *github.Client

	notifyMu sync.Mutex
	notifyCh chan struct{}

	idemMu       sync.Mutex
	idemInFlight map[string]chan struct{}

	beforeRepoScanHook func() // test hook invoked between active-job and raw/ scans in SweepBlobs
}

// CoordinatorOpts configures a Coordinator instance.
type CoordinatorOpts struct {
	RepoRoot             string
	WorktreesRoot        string
	HasRemote            bool
	MaxInlineSourceBytes int
	MaxT1Retries         int
	MaxPRRevisions       int
	LeaseDuration        time.Duration
	JobHardTimeout       time.Duration
	MaxToolCalls         int
	MaxMutators          int
	MaxReviewers         int
	Now                  func() time.Time

	Repo      *gitops.Repo
	IndexDB   *index.DB
	StateDB   *state.DB
	BlobStore *blobs.Store
	Sessions  *auth.JobSessionStore
	Deletions *worker.DeletionTracker
	GitHub    *github.Client
}

// NewCoordinator constructs a Coordinator with production-safe defaults.
func NewCoordinator(opts CoordinatorOpts) *Coordinator {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	c := &Coordinator{
		RepoRoot:             opts.RepoRoot,
		WorktreesRoot:        opts.WorktreesRoot,
		HasRemote:            opts.HasRemote,
		MaxInlineSourceBytes: opts.MaxInlineSourceBytes,
		MaxT1Retries:         opts.MaxT1Retries,
		MaxPRRevisions:       opts.MaxPRRevisions,
		LeaseDuration:        opts.LeaseDuration,
		JobHardTimeout:       opts.JobHardTimeout,
		MaxToolCalls:         opts.MaxToolCalls,
		MaxMutators:          opts.MaxMutators,
		MaxReviewers:         opts.MaxReviewers,
		Now:                  nowFn,
		Repo:                 opts.Repo,
		IndexDB:              opts.IndexDB,
		StateDB:              opts.StateDB,
		BlobStore:            opts.BlobStore,
		Sessions:             opts.Sessions,
		Deletions:            opts.Deletions,
		GitHub:               opts.GitHub,
		notifyCh:             make(chan struct{}),
		idemInFlight:         make(map[string]chan struct{}),
	}
	if c.Repo == nil {
		c.Repo = gitops.NewRepo(c.RepoRoot)
	}
	if c.MaxInlineSourceBytes <= 0 {
		c.MaxInlineSourceBytes = DefaultMaxInlineSourceBytes
	}
	if c.MaxT1Retries <= 0 {
		c.MaxT1Retries = 2
	}
	if c.MaxPRRevisions <= 0 {
		c.MaxPRRevisions = DefaultMaxPRRevisions
	}
	if c.LeaseDuration <= 0 {
		c.LeaseDuration = 90 * time.Second
	}
	if c.JobHardTimeout <= 0 {
		c.JobHardTimeout = 10 * time.Minute
	}
	if c.MaxToolCalls <= 0 {
		c.MaxToolCalls = auth.DefaultMaxToolCalls
	}
	if c.MaxMutators <= 0 {
		c.MaxMutators = 1
	}
	if c.MaxReviewers <= 0 {
		c.MaxReviewers = 2
	}
	if c.Sessions == nil {
		c.Sessions = auth.NewJobSessionStore()
	}
	c.Sessions.Now = nowFn
	if c.Deletions == nil {
		c.Deletions = worker.NewDeletionTracker()
	}
	return c
}

func (c *Coordinator) nowUTC() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Coordinator) notifyJobAvailable() {
	c.notifyMu.Lock()
	close(c.notifyCh)
	c.notifyCh = make(chan struct{})
	c.notifyMu.Unlock()
}

func (c *Coordinator) waitJobSignal() <-chan struct{} {
	c.notifyMu.Lock()
	ch := c.notifyCh
	c.notifyMu.Unlock()
	return ch
}

// acquireIdempotencySlot serializes concurrent in-flight requests sharing (actorID, provider, idemKey)
// so a duplicate request waits for the leader to commit or fail rather than observing intermediate state.
func (c *Coordinator) acquireIdempotencySlot(ctx context.Context, actorID, provider, idemKey string) (release func(), err error) {
	idem := strings.TrimSpace(idemKey)
	if idem == "" {
		return func() {}, nil
	}
	key := actorID + "\x00" + provider + "\x00" + idem
	for {
		c.idemMu.Lock()
		waitCh, busy := c.idemInFlight[key]
		if !busy {
			doneCh := make(chan struct{})
			c.idemInFlight[key] = doneCh
			c.idemMu.Unlock()
			return func() {
				c.idemMu.Lock()
				delete(c.idemInFlight, key)
				close(doneCh)
				c.idemMu.Unlock()
			}, nil
		}
		c.idemMu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-waitCh:
		}
	}
}

func (c *Coordinator) loadPolicy() *schema.Policy {
	return schema.LoadRepoPolicyOrDefault(c.RepoRoot)
}

func roleForJob(job *state.JobRecord) string {
	if job.Phase == state.PhaseReview || job.Status == state.StatusReviewLeased {
		return auth.RoleReviewer
	}
	if strings.HasPrefix(job.JobType, "consolidate_") {
		return auth.RoleConsolidator
	}
	return auth.RoleCompiler
}

func formatJobCommitMessage(prefix, summary, submittedBy, provider, authMethod, trustLevel, changeID, reviewTier, workerModel string) string {
	trailers := map[string]string{
		"Submitted-By": submittedBy,
		"Provider":     provider,
		"Auth-Method":  authMethod,
		"Trust-Level":  trustLevel,
		"Change-Id":    changeID,
		"Review-Tier":  reviewTier,
	}
	if workerModel != "" {
		trailers["Worker-Model"] = workerModel
	}
	return gitops.FormatCommitMessage(prefix+summary, trailers, commitTrailerOrder)
}

func (c *Coordinator) targetBranch() string {
	if c != nil && c.Repo != nil {
		if b := strings.TrimSpace(c.Repo.Branch); b != "" {
			return b
		}
	}
	return "main"
}

func (c *Coordinator) blobsRootPath() string {
	if c.BlobStore == nil {
		return ""
	}
	return c.BlobStore.Root
}

func (c *Coordinator) commitWorktree(ctx context.Context, wtPath, branchName, commitMsg, changeID, submittedBy, reviewTier, summary string, paths []string) (string, error) {
	blobsRoot := c.blobsRootPath()
	newSHA, err := c.Repo.CommitWorktreeToMain(ctx, gitops.CommitWorktreeOpts{
		Mutex:        &c.RepoMu,
		WorktreePath: wtPath,
		BranchName:   branchName,
		Message:      commitMsg,
		HasRemote:    c.HasRemote,
		ValidateFn: func(vctx context.Context, wt string) error {
			pol, perr := schema.LoadRepoPolicy(wt)
			if perr != nil {
				return perr
			}
			var diags []markdown.Diagnostic
			var err error
			if diffs, derr := c.Repo.DiffNameStatusIn(vctx, wt, "HEAD~1", "HEAD"); derr == nil && len(diffs) > 0 {
				var modified []string
				var deleted []markdown.DeleteCheck
				for _, d := range diffs {
					if d.Status == "D" {
						deleted = append(deleted, markdown.DeleteCheck{Path: d.Path})
					} else {
						modified = append(modified, d.Path)
					}
				}
				diags, err = markdown.ValidateWorktreeChanges(markdown.ValidateChangesOpts{
					RepoRoot:     wt,
					BlobsRoot:    blobsRoot,
					Policy:       pol,
					Modified:     modified,
					Deleted:      deleted,
					EnforceRoles: false,
				})
			} else {
				diags, err = markdown.ValidateRepo(wt, blobsRoot, pol)
			}
			if err != nil {
				return err
			}
			if markdown.HasErrors(diags) {
				return fmt.Errorf("tier 1 errors after rebase: %s", formatTier1Errors(diags))
			}
			return nil
		},
		GenerateFn: func(_ context.Context, wt string) error {
			if _, err := index.GenerateIndices(wt); err != nil {
				return err
			}
			_, err := index.AppendMonthlyLog(wt, index.LogEntry{
				Timestamp:   c.nowUTC(),
				ChangeID:    changeID,
				SubmittedBy: submittedBy,
				ReviewTier:  reviewTier,
				Summary:     summary,
				Paths:       paths,
			})
			return err
		},
		ReindexFn: func(rctx context.Context, newSHA string, changes []gitops.DiffEntry) error {
			fcs := make([]index.FileChange, len(changes))
			for i, ch := range changes {
				fcs[i] = index.FileChange{Status: ch.Status, Path: ch.Path}
			}
			return c.IndexDB.ApplyIncremental(rctx, c.RepoRoot, newSHA, fcs)
		},
	})
	if err == nil && c.HasRemote && c.StateDB != nil && newSHA != "" {
		_ = c.StateDB.SetSyncState(ctx, state.SyncKeyLastOriginSHA, newSHA)
	}
	return newSHA, err
}

func formatTier1Errors(diags []markdown.Diagnostic) string {
	var parts []string
	for _, d := range diags {
		if d.Severity == markdown.SeverityError {
			parts = append(parts, fmt.Sprintf("[%s] %s: %s", d.RuleID, d.Path, d.Message))
		}
	}
	if len(parts) == 0 {
		return "validation failed"
	}
	return strings.Join(parts, "; ")
}

func slugify(s, fallback string) string {
	norm := markdown.NormAlias(s)
	norm = nonSlugCharsRe.ReplaceAllString(strings.ToLower(norm), "-")
	norm = strings.Trim(norm, "-")
	if len(norm) > 48 {
		norm = strings.Trim(norm[:48], "-")
	}
	if norm == "" {
		return fallback
	}
	return norm
}

func extractRawPathFromJob(payloadJSON string) string {
	var p StoredJobPayload
	_ = json.Unmarshal([]byte(payloadJSON), &p)
	return p.RawPath
}

func summarizeJob(job *state.JobRecord) string {
	if strings.TrimSpace(job.Summary) != "" {
		return strings.TrimSpace(job.Summary)
	}
	var p StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &p)
	for _, s := range []string{p.Summary, p.Title, p.Reason, p.Path, job.JobType} {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return "update wiki"
}
