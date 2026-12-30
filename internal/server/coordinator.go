package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

// DefaultMaxInlineSourceBytes caps inline Markdown/text submissions over JSON-RPC (2 MiB).
const DefaultMaxInlineSourceBytes = 2 << 20

var nonSlugCharsRe = regexp.MustCompile(`[^a-z0-9]+`)

var commitTrailerOrder = []string{
	"Submitted-By",
	"Provider",
	"Auth-Method",
	"Trust-Level",
	"Change-Id",
	"Worker-Model",
	"Review-Tier",
}

// StoredJobPayload is serialized into jobs.payload_json for worker compilation and server raw/ checks.
type StoredJobPayload struct {
	Title           string   `json:"title,omitempty"`
	Summary         string   `json:"summary,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	Path            string   `json:"path,omitempty"`
	RawPath         string   `json:"raw_path,omitempty"`
	RawMarkdown     string   `json:"raw_markdown,omitempty"`
	RawSHA256       string   `json:"raw_sha256,omitempty"`
	SourceURI       string   `json:"source_uri,omitempty"`
	BlobSHA256      string   `json:"blob_sha256,omitempty"`
	BlobMime        string   `json:"blob_mime,omitempty"`
	SourceRefs      []string `json:"source_refs,omitempty"`
	HintedPaths     []string `json:"hinted_paths,omitempty"`
	UpdatedMarkdown string   `json:"updated_markdown,omitempty"`
	BaseFileSHA256  string   `json:"base_file_sha256,omitempty"`
	Notes           string   `json:"notes,omitempty"`
}

// Coordinator manages repository mutations, server-side raw/ materialization,
// in-process owner_trusted fast-path patches, and worktree commit/retry lifecycles.
type Coordinator struct {
	RepoRoot             string
	WorktreesRoot        string
	HasRemote            bool
	MaxInlineSourceBytes int
	MaxT1Retries         int
	LeaseDuration        time.Duration
	JobHardTimeout       time.Duration
	MaxToolCalls         int
	MaxMutators          int
	MaxReviewers         int

	Repo      *gitops.Repo
	RepoMu    sync.Mutex
	IndexDB   *index.DB
	StateDB   *state.DB
	BlobStore *blobs.Store
	Sessions  *auth.JobSessionStore
	Deletions *worker.DeletionTracker

	notifyMu sync.Mutex
	notifyCh chan struct{}
}

// CoordinatorOpts configures a Coordinator instance.
type CoordinatorOpts struct {
	RepoRoot             string
	WorktreesRoot        string
	HasRemote            bool
	MaxInlineSourceBytes int
	MaxT1Retries         int
	LeaseDuration        time.Duration
	JobHardTimeout       time.Duration
	MaxToolCalls         int
	MaxMutators          int
	MaxReviewers         int

	Repo      *gitops.Repo
	IndexDB   *index.DB
	StateDB   *state.DB
	BlobStore *blobs.Store
	Sessions  *auth.JobSessionStore
	Deletions *worker.DeletionTracker
}

// NewCoordinator constructs a Coordinator with production-safe defaults.
func NewCoordinator(opts CoordinatorOpts) *Coordinator {
	c := &Coordinator{
		RepoRoot:             opts.RepoRoot,
		WorktreesRoot:        opts.WorktreesRoot,
		HasRemote:            opts.HasRemote,
		MaxInlineSourceBytes: opts.MaxInlineSourceBytes,
		MaxT1Retries:         opts.MaxT1Retries,
		LeaseDuration:        opts.LeaseDuration,
		JobHardTimeout:       opts.JobHardTimeout,
		MaxToolCalls:         opts.MaxToolCalls,
		MaxMutators:          opts.MaxMutators,
		MaxReviewers:         opts.MaxReviewers,
		Repo:                 opts.Repo,
		IndexDB:              opts.IndexDB,
		StateDB:              opts.StateDB,
		BlobStore:            opts.BlobStore,
		Sessions:             opts.Sessions,
		Deletions:            opts.Deletions,
		notifyCh:             make(chan struct{}),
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
	if c.Deletions == nil {
		c.Deletions = worker.NewDeletionTracker()
	}
	return c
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

func (c *Coordinator) loadPolicy() *schema.Policy {
	p, err := schema.LoadPolicy(filepath.Join(c.RepoRoot, "schema", "policy.yaml"))
	if err != nil {
		return schema.DefaultPolicy()
	}
	return p
}

// SubmitSource validates source inputs, prepares deterministic server-materialized raw/ bytes,
// computes effective_trust = min(Principal.TrustLevel, SourceTrust), and enqueues ingest_source.
func (c *Coordinator) SubmitSource(ctx context.Context, p *auth.Principal, in public.SubmitSourceInput) (*public.EnqueueOutput, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return nil, errors.New("title is required")
	}
	content := strings.TrimSpace(in.ContentMarkdown)
	if content == "" {
		return nil, errors.New("content_markdown is required and must be non-empty")
	}
	if !utf8.ValidString(in.ContentMarkdown) || !utf8.ValidString(title) {
		return nil, errors.New("content_markdown and title must be valid UTF-8")
	}
	if len(in.ContentMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("content_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}

	blobSHA := strings.ToLower(strings.TrimSpace(in.BlobSHA256))
	blobMime := strings.TrimSpace(in.BlobMime)
	if blobSHA != "" {
		if c.BlobStore == nil || !c.BlobStore.Has(blobSHA) {
			return nil, fmt.Errorf("referenced blob_sha256 %q does not exist; upload via POST /api/v1/blobs first", blobSHA)
		}
		if blobMime == "" {
			blobMime = "application/octet-stream"
		}
	} else if blobMime != "" {
		return nil, errors.New("blob_mime cannot be set without blob_sha256")
	}

	effectiveTrust := auth.ComputeEffectiveSourceTrust(p.TrustLevel, in.SourceURI, in.SelfAuthored)
	now := time.Now().UTC()
	hash8 := markdown.SHA256Hex([]byte(title + "\n" + strings.TrimSpace(in.SourceURI) + "\n" + in.ContentMarkdown))[:8]
	slug := slugify(title, "source")
	rawPath := fmt.Sprintf("raw/%s/%s--%s.md", now.Format("2006/01"), slug, hash8)

	rawHdr, err := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		BlobMime:    blobMime,
		BlobSHA256:  blobSHA,
		IngestedAt:  now.Format(time.RFC3339),
		SourceURI:   strings.TrimSpace(in.SourceURI),
		SubmittedBy: p.ActorID,
		Title:       title,
		TrustLevel:  effectiveTrust,
	})
	if err != nil {
		return nil, err
	}
	rawBody := strings.TrimRight(in.ContentMarkdown, "\n") + "\n"
	rawFull := string(rawHdr) + rawBody
	rawSHA := markdown.SHA256Hex([]byte(rawFull))

	payload := StoredJobPayload{
		Title:       title,
		RawPath:     rawPath,
		RawMarkdown: rawFull,
		RawSHA256:   rawSHA,
		SourceURI:   strings.TrimSpace(in.SourceURI),
		BlobSHA256:  blobSHA,
		BlobMime:    blobMime,
		Notes:       strings.TrimSpace(in.Notes),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	headSHA, _ := c.Repo.HeadSHA(ctx)
	targetSourcePage := "wiki/sources/" + slug + ".md"
	job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: in.IdempotencyKey,
		JobType:        state.JobTypeIngestSource,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     effectiveTrust,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    []string{rawPath, targetSourcePage},
		BaseCommit:     headSHA,
		EscalateTierB:  effectiveTrust != auth.TrustOwnerTrusted,
	})
	if err != nil {
		return nil, err
	}
	if !dedup {
		c.notifyJobAvailable()
	}
	outRaw := rawPath
	if dedup {
		if prev := extractRawPathFromJob(job.PayloadJSON); prev != "" {
			outRaw = prev
		}
	}
	return &public.EnqueueOutput{
		ChangeID:       job.ID,
		Status:         job.Status,
		EffectiveTrust: job.TrustLevel,
		RawPath:        outRaw,
		Deduplicated:   dedup,
	}, nil
}

// ProposeKnowledge validates claims and source_refs, clamps effective_trust across all referenced
// raw/ sources, prepares deterministic raw/YYYY/MM/proposal-<slug>--<hash8>.md bytes, and enqueues propose_knowledge.
func (c *Coordinator) ProposeKnowledge(ctx context.Context, p *auth.Principal, in public.ProposeKnowledgeInput) (*public.EnqueueOutput, error) {
	summary := strings.TrimSpace(in.Summary)
	if summary == "" {
		return nil, errors.New("summary is required")
	}
	if strings.TrimSpace(in.ClaimsMarkdown) == "" {
		return nil, errors.New("claims_markdown is required and must be non-empty")
	}
	if !utf8.ValidString(in.ClaimsMarkdown) || !utf8.ValidString(summary) {
		return nil, errors.New("claims_markdown and summary must be valid UTF-8")
	}
	if len(in.ClaimsMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("claims_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}

	var refTrusts []string
	var cleanRefs []string
	for _, ref := range in.SourceRefs {
		clean := markdown.CleanCanonicalPath(ref)
		if !strings.HasPrefix(clean, "raw/") {
			return nil, fmt.Errorf("source_refs entry %q must resolve under raw/", ref)
		}
		abs := filepath.Join(c.RepoRoot, filepath.FromSlash(clean))
		data, err := markdown.ReadRegularFile(abs, clean)
		if err != nil {
			return nil, fmt.Errorf("source_refs entry %q not found: %w", clean, err)
		}
		refTrust := auth.TrustExternalUntrusted
		if fmRaw, _, _, serr := markdown.SplitFrontmatter(data); serr == nil {
			if rfm, derr := markdown.DecodeRawFrontmatter(fmRaw); derr == nil && auth.IsValidTrustLevel(rfm.TrustLevel) {
				refTrust = rfm.TrustLevel
			}
		}
		refTrusts = append(refTrusts, refTrust)
		cleanRefs = append(cleanRefs, clean)
	}

	effectiveTrust := auth.ComputeEffectiveSourceTrust(p.TrustLevel, "", in.SelfAuthored, refTrusts...)
	now := time.Now().UTC()
	hash8 := markdown.SHA256Hex([]byte(summary + "\n" + in.ClaimsMarkdown))[:8]
	slug := slugify(summary, "proposal")
	rawPath := fmt.Sprintf("raw/%s/proposal-%s--%s.md", now.Format("2006/01"), slug, hash8)

	rawHdr, err := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		IngestedAt:  now.Format(time.RFC3339),
		SubmittedBy: p.ActorID,
		Title:       summary,
		TrustLevel:  effectiveTrust,
	})
	if err != nil {
		return nil, err
	}
	rawFull := string(rawHdr) + strings.TrimRight(in.ClaimsMarkdown, "\n") + "\n"
	rawSHA := markdown.SHA256Hex([]byte(rawFull))

	var targets []string
	targets = append(targets, rawPath)
	var cleanHints []string
	for _, hp := range in.HintedPaths {
		ch := markdown.CleanCanonicalPath(hp)
		if strings.HasPrefix(ch, "wiki/") {
			cleanHints = append(cleanHints, ch)
			targets = append(targets, ch)
		}
	}

	payload := StoredJobPayload{
		Summary:     summary,
		RawPath:     rawPath,
		RawMarkdown: rawFull,
		RawSHA256:   rawSHA,
		SourceRefs:  cleanRefs,
		HintedPaths: cleanHints,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	headSHA, _ := c.Repo.HeadSHA(ctx)
	job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: in.IdempotencyKey,
		JobType:        state.JobTypeProposeKnowledge,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     effectiveTrust,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    targets,
		BaseCommit:     headSHA,
		EscalateTierB:  effectiveTrust != auth.TrustOwnerTrusted,
	})
	if err != nil {
		return nil, err
	}
	if !dedup {
		c.notifyJobAvailable()
	}
	outRaw := rawPath
	if dedup {
		if prev := extractRawPathFromJob(job.PayloadJSON); prev != "" {
			outRaw = prev
		}
	}
	return &public.EnqueueOutput{
		ChangeID:       job.ID,
		Status:         job.Status,
		EffectiveTrust: job.TrustLevel,
		RawPath:        outRaw,
		Deduplicated:   dedup,
	}, nil
}

// ProposePatch validates optimistic concurrency against base_commit:path and executes
// the synchronous deterministic Tier A fast path for clean owner_trusted patches, falling back
// to queued worker execution (with escalate_tier_b=1) on merge conflicts, Tier 1 errors, or untrusted callers.
func (c *Coordinator) ProposePatch(ctx context.Context, p *auth.Principal, in public.ProposePatchInput) (*public.PatchOutput, error) {
	cleanPath := markdown.CleanCanonicalPath(in.Path)
	pol := c.loadPolicy()
	if msg := markdown.CheckWorkerWritePath(cleanPath, pol); msg != "" {
		return nil, fmt.Errorf("T1-PATH: %s", msg)
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return nil, errors.New("reason is required")
	}
	baseCommit := strings.TrimSpace(in.BaseCommit)
	if baseCommit == "" {
		return nil, errors.New("base_commit is required")
	}
	if !utf8.ValidString(in.UpdatedMarkdown) || strings.TrimSpace(in.UpdatedMarkdown) == "" {
		return nil, errors.New("updated_markdown must be non-empty valid UTF-8")
	}
	if len(in.UpdatedMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("updated_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}

	// Pre-flight scoped idempotency check.
	if existing, err := c.StateDB.LookupIdempotentJob(ctx, p.ActorID, p.Provider, in.IdempotencyKey); err != nil {
		return nil, err
	} else if existing != nil {
		return &public.PatchOutput{
			ChangeID:     existing.ID,
			Status:       existing.Status,
			ReviewTier:   existing.ReviewTier,
			ResultCommit: existing.ResultCommit,
			Deduplicated: true,
		}, nil
	}

	// Verify optimistic concurrency against base_commit:cleanPath.
	wantBaseSHA := strings.ToLower(strings.TrimSpace(in.BaseFileSHA256))
	var baseBytes []byte
	if blob, err := c.Repo.ReadBlobAtCommit(ctx, baseCommit, cleanPath); err == nil {
		baseBytes = blob
		gotSHA := markdown.SHA256Hex(baseBytes)
		if wantBaseSHA == "" || gotSHA != wantBaseSHA {
			return nil, fmt.Errorf("base_file_sha256 mismatch for %s at %s (got %q, expected %q)", cleanPath, baseCommit, wantBaseSHA, gotSHA)
		}
	} else if wantBaseSHA != "" {
		return nil, fmt.Errorf("file %s does not exist at base_commit %s", cleanPath, baseCommit)
	}

	payload := StoredJobPayload{
		Path:            cleanPath,
		Reason:          reason,
		UpdatedMarkdown: in.UpdatedMarkdown,
		BaseFileSHA256:  wantBaseSHA,
	}
	payloadBytes, _ := json.Marshal(payload)

	enqueueFallback := func(targetBase string) (*public.PatchOutput, error) {
		job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
			IdempotencyKey: in.IdempotencyKey,
			JobType:        state.JobTypePatchPage,
			SubmittedBy:    p.ActorID,
			Provider:       p.Provider,
			AuthMethod:     p.AuthMethod,
			TrustLevel:     p.TrustLevel,
			PayloadJSON:    string(payloadBytes),
			TargetPaths:    []string{cleanPath},
			BaseCommit:     targetBase,
			EscalateTierB:  true,
		})
		if err != nil {
			return nil, err
		}
		if !dedup {
			c.notifyJobAvailable()
		}
		return &public.PatchOutput{
			ChangeID:     job.ID,
			Status:       job.Status,
			Deduplicated: dedup,
		}, nil
	}

	// External / untrusted callers never bypass Tier B review via fast-path auto-commit.
	if p.TrustLevel != auth.TrustOwnerTrusted {
		return enqueueFallback(baseCommit)
	}

	headSHA, err := c.Repo.HeadSHA(ctx)
	if err != nil {
		return nil, err
	}

	candidateBytes := []byte(in.UpdatedMarkdown)
	var oursBytes []byte
	if curBlob, berr := c.Repo.ReadBlobAtCommit(ctx, headSHA, cleanPath); berr == nil {
		oursBytes = curBlob
	}

	if headSHA != baseCommit {
		switch {
		case len(baseBytes) == 0 && len(oursBytes) > 0:
			// Concurrent creation of the same path -> conflict fallback to worker + Tier B.
			return enqueueFallback(headSHA)
		case len(baseBytes) > 0 && len(oursBytes) == 0:
			// Concurrent deletion -> conflict fallback.
			return enqueueFallback(headSHA)
		case len(baseBytes) > 0 && string(oursBytes) != string(baseBytes):
			merged, conflict, merr := gitops.MergeFile3Way(ctx, baseBytes, oursBytes, candidateBytes)
			if merr != nil || conflict {
				return enqueueFallback(headSHA)
			}
			candidateBytes = merged
		}
	}

	// Check Tier A deletion ratio guard (< policy.TierAMaxDeletionRatio).
	if len(oursBytes) > 0 {
		if delRatio := estimateDeletionRatio(oursBytes, candidateBytes); delRatio >= pol.TierAMaxDeletionRatio {
			return enqueueFallback(headSHA)
		}
	}

	// Validate candidate inside an isolated temporary worktree before committing.
	jobID := state.NewUUIDv7()
	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	branchName := "job/" + jobID
	if err := c.Repo.CreateWorktree(ctx, wtPath, branchName, headSHA); err != nil {
		return nil, err
	}
	cleanupWT := true
	defer func() {
		if cleanupWT {
			_ = c.Repo.RemoveWorktree(ctx, wtPath, branchName)
		}
	}()

	if err := markdown.WriteFileAtomic(filepath.Join(wtPath, filepath.FromSlash(cleanPath)), candidateBytes); err != nil {
		return nil, err
	}
	diags, err := markdown.ValidateWorktreeChanges(markdown.ValidateChangesOpts{
		RepoRoot:     wtPath,
		BlobsRoot:    c.blobsRootPath(),
		Policy:       pol,
		Modified:     []string{cleanPath},
		EnforceRoles: true,
	})
	if err != nil {
		return nil, err
	}
	if markdown.HasErrors(diags) {
		return enqueueFallback(headSHA)
	}

	commitMsg := gitops.FormatCommitMessage(
		"wiki: "+reason,
		map[string]string{
			"Submitted-By": p.ActorID,
			"Provider":     p.Provider,
			"Auth-Method":  p.AuthMethod,
			"Trust-Level":  p.TrustLevel,
			"Change-Id":    jobID,
			"Worker-Model": "fast-path/deterministic",
			"Review-Tier":  "A",
		},
		commitTrailerOrder,
	)

	newSHA, cerr := c.commitWorktree(ctx, wtPath, branchName, commitMsg, jobID, p.ActorID, "A", reason, []string{cleanPath})
	if cerr != nil {
		var tpe *gitops.TransientPushError
		if errors.As(cerr, &tpe) {
			cleanupWT = false // preserve commit_ready worktree for retry without LLM
			rec, rerr := c.StateDB.RecordCommitReadyFastPathJob(ctx, state.FastPathCommitOpts{
				ID:             jobID,
				IdempotencyKey: in.IdempotencyKey,
				SubmittedBy:    p.ActorID,
				Provider:       p.Provider,
				AuthMethod:     p.AuthMethod,
				TrustLevel:     p.TrustLevel,
				PayloadJSON:    string(payloadBytes),
				TargetPaths:    []string{cleanPath},
				BaseCommit:     headSHA,
			}, tpe.Error())
			if rerr != nil {
				return nil, rerr
			}
			return &public.PatchOutput{
				ChangeID:   rec.ID,
				Status:     rec.Status,
				ReviewTier: "A",
			}, nil
		}
		var rce *gitops.RebaseConflictError
		if errors.As(cerr, &rce) {
			nextBase := rce.NewOriginSHA
			if nextBase == "" {
				nextBase = headSHA
			}
			return enqueueFallback(nextBase)
		}
		if errors.Is(cerr, gitops.ErrNoChanges) {
			rec, rerr := c.StateDB.RecordFastPathCommittedJob(ctx, state.FastPathCommitOpts{
				ID:             jobID,
				IdempotencyKey: in.IdempotencyKey,
				SubmittedBy:    p.ActorID,
				Provider:       p.Provider,
				AuthMethod:     p.AuthMethod,
				TrustLevel:     p.TrustLevel,
				PayloadJSON:    string(payloadBytes),
				TargetPaths:    []string{cleanPath},
				BaseCommit:     headSHA,
				ResultCommit:   headSHA,
			})
			if rerr != nil {
				return nil, rerr
			}
			return &public.PatchOutput{
				ChangeID:     rec.ID,
				Status:       rec.Status,
				ReviewTier:   "A",
				ResultCommit: headSHA,
			}, nil
		}
		return nil, cerr
	}
	cleanupWT = false // CommitWorktreeToMain already removed worktree cleanly

	rec, err := c.StateDB.RecordFastPathCommittedJob(ctx, state.FastPathCommitOpts{
		ID:             jobID,
		IdempotencyKey: in.IdempotencyKey,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     p.TrustLevel,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    []string{cleanPath},
		BaseCommit:     headSHA,
		ResultCommit:   newSHA,
	})
	if err != nil {
		return nil, err
	}
	return &public.PatchOutput{
		ChangeID:     rec.ID,
		Status:       rec.Status,
		ReviewTier:   "A",
		ResultCommit: newSHA,
	}, nil
}

func (c *Coordinator) commitWorktree(ctx context.Context, wtPath, branchName, commitMsg, changeID, submittedBy, reviewTier, summary string, paths []string) (string, error) {
	pol := c.loadPolicy()
	blobsRoot := c.blobsRootPath()
	return c.Repo.CommitWorktreeToMain(ctx, gitops.CommitWorktreeOpts{
		Mutex:        &c.RepoMu,
		WorktreePath: wtPath,
		BranchName:   branchName,
		Message:      commitMsg,
		HasRemote:    c.HasRemote,
		ValidateFn: func(_ context.Context, wt string) error {
			diags, err := markdown.ValidateRepo(wt, blobsRoot, pol)
			if err != nil {
				return err
			}
			if markdown.HasErrors(diags) {
				return fmt.Errorf("tier 1 errors after rebase: %+v", diags)
			}
			return nil
		},
		GenerateFn: func(_ context.Context, wt string) error {
			if _, err := index.GenerateIndices(wt); err != nil {
				return err
			}
			_, err := index.AppendMonthlyLog(wt, index.LogEntry{
				Timestamp:   time.Now().UTC(),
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
}

// RetryCommitReadyJobs attempts to push and fast-forward any jobs preserved in commit_ready state
// after a TransientPushError, without re-invoking any LLM worker.
func (c *Coordinator) RetryCommitReadyJobs(ctx context.Context) (int, error) {
	ready, err := c.StateDB.ListCommitReadyJobs(ctx)
	if err != nil {
		return 0, err
	}
	completed := 0
	for _, job := range ready {
		wtPath := filepath.Join(c.WorktreesRoot, job.ID)
		if _, serr := os.Stat(wtPath); serr != nil {
			continue
		}
		tier := job.ReviewTier
		if tier == "" {
			tier = "A"
		}
		summary := summarizeJob(&job)
		msg := gitops.FormatCommitMessage(
			"wiki: "+summary,
			map[string]string{
				"Submitted-By": job.SubmittedBy,
				"Provider":     job.Provider,
				"Auth-Method":  job.AuthMethod,
				"Trust-Level":  job.TrustLevel,
				"Change-Id":    job.ID,
				"Review-Tier":  tier,
			},
			commitTrailerOrder,
		)
		newSHA, cerr := c.commitWorktree(ctx, wtPath, "job/"+job.ID, msg, job.ID, job.SubmittedBy, tier, summary, job.TargetPaths)
		if cerr == nil {
			_ = c.StateDB.MarkJobCommitted(ctx, job.ID, "server", tier, newSHA, job.TargetPaths)
			c.Deletions.Clear(job.ID)
			completed++
			continue
		}
		var rce *gitops.RebaseConflictError
		if errors.As(cerr, &rce) {
			_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+job.ID)
			c.Deletions.Clear(job.ID)
			_ = c.StateDB.RequeueJobAfterRebaseConflict(ctx, job.ID, rce.NewOriginSHA, rce.Error())
			c.notifyJobAvailable()
		}
	}
	return completed, nil
}

// ReapExpiredLeases recovers expired 'leased' (resetting compile worktree) and 'review_leased'
// (preserving compiled worktree untouched) jobs.
func (c *Coordinator) ReapExpiredLeases(ctx context.Context, now time.Time) (int, error) {
	expired, err := c.StateDB.ListExpiredLeases(ctx, now)
	if err != nil {
		return 0, err
	}
	for _, job := range expired {
		c.Sessions.RevokeForJob(job.ID)
		newStatus, phase, ferr := c.StateDB.FailOrRequeueLease(ctx, job.ID, "lease-reaper", "worker lease expired", true)
		if ferr != nil {
			continue
		}
		if phase == state.PhaseCompile {
			c.Deletions.Clear(job.ID)
			_ = c.Repo.RemoveWorktree(ctx, filepath.Join(c.WorktreesRoot, job.ID), "job/"+job.ID)
		}
		if newStatus == state.StatusQueued || newStatus == state.StatusReviewQueued {
			c.notifyJobAvailable()
		}
	}
	return len(expired), nil
}

func (c *Coordinator) blobsRootPath() string {
	if c.BlobStore == nil {
		return ""
	}
	return c.BlobStore.Root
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
	var p StoredJobPayload
	_ = json.Unmarshal([]byte(job.PayloadJSON), &p)
	for _, s := range []string{p.Summary, p.Title, p.Reason, p.Path, job.JobType} {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return "update wiki"
}

func estimateDeletionRatio(oldBytes, newBytes []byte) float64 {
	oldLines := strings.Split(string(oldBytes), "\n")
	newSet := make(map[string]int, len(oldLines))
	for _, l := range strings.Split(string(newBytes), "\n") {
		t := strings.TrimSpace(l)
		if t != "" {
			newSet[t]++
		}
	}
	total := 0
	removed := 0
	for _, l := range oldLines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		total++
		if newSet[t] > 0 {
			newSet[t]--
		} else {
			removed++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(removed) / float64(total)
}
