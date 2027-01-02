package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
)

// ProposePatch strictly validates base_commit as an existing hexadecimal commit SHA, checks optimistic
// concurrency against base_commit:path, reserves scoped idempotency in state.db before touching Git,
// executes the synchronous deterministic Tier A fast path for clean owner_trusted patches, returns
// synchronous Tier 1 diagnostics on unmerged syntax errors, and queues conflict/untrusted patches
// with OrigBaseCommit preserved for 3-way merge worker staging.
func (c *Coordinator) ProposePatch(ctx context.Context, p *auth.Principal, in public.ProposePatchInput) (*public.PatchOutput, error) {
	cleanPath := markdown.CleanCanonicalPath(in.Path)
	pol := c.loadPolicy()
	if msg := markdown.CheckWorkerWritePath(cleanPath, pol); msg != "" {
		return nil, fmt.Errorf("T1-PATH: %s", msg)
	}
	if !utf8.ValidString(in.Reason) {
		return nil, errors.New("reason must be valid UTF-8")
	}
	reason := gitops.SanitizeCommitLine(in.Reason)
	if reason == "" {
		return nil, errors.New("reason is required")
	}
	if len(reason) > MaxPatchReasonBytes {
		return nil, fmt.Errorf("reason exceeds %d byte limit", MaxPatchReasonBytes)
	}
	rawBase := strings.TrimSpace(in.BaseCommit)
	if rawBase == "" {
		return nil, errors.New("base_commit is required")
	}
	baseCommit, err := c.Repo.ResolveCommitSHA(ctx, rawBase)
	if err != nil {
		return nil, fmt.Errorf("invalid base_commit: %w", err)
	}
	if !utf8.ValidString(in.UpdatedMarkdown) || strings.TrimSpace(in.UpdatedMarkdown) == "" {
		return nil, errors.New("updated_markdown must be non-empty valid UTF-8")
	}
	if len(in.UpdatedMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("updated_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}
	preflight := []preflightField{{"reason", reason}}
	if !pol.IsSecretIgnored(cleanPath) {
		preflight = append(preflight, preflightField{"updated_markdown", in.UpdatedMarkdown})
	}
	if secDiags := checkPreflightSecrets("wiki_propose_patch", p.ActorID, p.Provider, p.AuthMethod, cleanPath, preflight...); len(secDiags) > 0 {
		return nil, fmt.Errorf("T1-SECRET preflight failed: %s", formatTier1Errors(secDiags))
	}

	// Serialize concurrent in-flight requests sharing (ActorID, Provider, IdempotencyKey).
	releaseSlot, err := c.acquireIdempotencySlot(ctx, p.ActorID, p.Provider, in.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	defer releaseSlot()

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

	// Verify optimistic concurrency against baseCommit:cleanPath.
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
		OrigBaseCommit:  baseCommit,
		UpdatedMarkdown: in.UpdatedMarkdown,
		BaseFileSHA256:  wantBaseSHA,
	}
	payloadBytes, _ := json.Marshal(payload)

	jobID := state.NewUUIDv7()
	var reserved bool

	enqueueFallback := func(targetBase string) (*public.PatchOutput, error) {
		enqOpts := state.EnqueueJobOpts{
			ID:             jobID,
			IdempotencyKey: in.IdempotencyKey,
			JobType:        state.JobTypePatchPage,
			SubmittedBy:    p.ActorID,
			Provider:       p.Provider,
			AuthMethod:     p.AuthMethod,
			TrustLevel:     p.TrustLevel,
			Summary:        reason,
			PayloadJSON:    string(payloadBytes),
			TargetPaths:    []string{cleanPath},
			BaseCommit:     targetBase,
			EscalateTierB:  true,
		}
		if reserved {
			job, perr := c.StateDB.PromoteReservedJobToQueued(ctx, jobID, enqOpts)
			if perr != nil {
				return nil, perr
			}
			reserved = false
			c.notifyJobAvailable()
			return &public.PatchOutput{
				ChangeID: job.ID,
				Status:   job.Status,
			}, nil
		}
		job, dedup, err := c.StateDB.EnqueueJob(ctx, enqOpts)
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

	// Reserve scoped idempotency in state.db BEFORE creating any Git worktree or pushing commits.
	if strings.TrimSpace(in.IdempotencyKey) != "" {
		resRec, dedup, rerr := c.StateDB.ReserveFastPathJob(ctx, state.FastPathCommitOpts{
			ID:             jobID,
			IdempotencyKey: in.IdempotencyKey,
			SubmittedBy:    p.ActorID,
			Provider:       p.Provider,
			AuthMethod:     p.AuthMethod,
			TrustLevel:     p.TrustLevel,
			Summary:        reason,
			PayloadJSON:    string(payloadBytes),
			TargetPaths:    []string{cleanPath},
			BaseCommit:     headSHA,
		})
		if rerr != nil {
			return nil, rerr
		}
		if dedup {
			return &public.PatchOutput{
				ChangeID:     resRec.ID,
				Status:       resRec.Status,
				ReviewTier:   resRec.ReviewTier,
				ResultCommit: resRec.ResultCommit,
				Deduplicated: true,
			}, nil
		}
		reserved = true
		defer func() {
			if reserved {
				_ = c.StateDB.DeleteReservedJob(context.Background(), jobID)
			}
		}()
	}

	candidateBytes := []byte(in.UpdatedMarkdown)
	var oursBytes []byte
	if curBlob, berr := c.Repo.ReadBlobAtCommit(ctx, headSHA, cleanPath); berr == nil {
		oursBytes = curBlob
	}

	did3WayMerge := false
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
			did3WayMerge = true
		}
	}

	// Validate candidate inside an isolated temporary worktree before Tier A/B classification or commit.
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
		if !did3WayMerge {
			// Unmerged caller syntax/Tier 1 error: reject synchronously rather than spending LLM worker turns.
			return nil, fmt.Errorf("tier 1 validation failed: %s", formatTier1Errors(diags))
		}
		return enqueueFallback(headSHA)
	}

	// Check Tier A deletion ratio guard (< policy.TierAMaxDeletionRatio) after confirming Tier 1 validity.
	if len(oursBytes) > 0 {
		if delRatio := markdown.ComputeLineDeletionRatio(oursBytes, candidateBytes); delRatio >= pol.TierAMaxDeletionRatio {
			return enqueueFallback(headSHA)
		}
	}

	commitMsg := formatJobCommitMessage("wiki: ", reason, p.ActorID, p.Provider, p.AuthMethod, p.TrustLevel, jobID, "A", "fast-path/deterministic")

	fastOpts := state.FastPathCommitOpts{
		ID:             jobID,
		IdempotencyKey: in.IdempotencyKey,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     p.TrustLevel,
		Summary:        reason,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    []string{cleanPath},
		BaseCommit:     headSHA,
	}

	newSHA, cerr := c.commitWorktree(ctx, wtPath, branchName, commitMsg, jobID, p.ActorID, "A", reason, []string{cleanPath})
	if cerr != nil {
		var tpe *gitops.TransientPushError
		if errors.As(cerr, &tpe) {
			cleanupWT = false // preserve commit_ready worktree for retry without LLM
			rec, rerr := c.StateDB.RecordCommitReadyFastPathJob(ctx, fastOpts, tpe.Error())
			if rerr != nil {
				return nil, rerr
			}
			reserved = false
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
			fastOpts.ResultCommit = headSHA
			rec, rerr := c.StateDB.RecordFastPathCommittedJob(ctx, fastOpts)
			if rerr != nil {
				return nil, rerr
			}
			reserved = false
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

	fastOpts.ResultCommit = newSHA
	rec, err := c.StateDB.RecordFastPathCommittedJob(ctx, fastOpts)
	if err != nil {
		return nil, err
	}
	reserved = false
	return &public.PatchOutput{
		ChangeID:     rec.ID,
		Status:       rec.Status,
		ReviewTier:   "A",
		ResultCommit: newSHA,
	}, nil
}
