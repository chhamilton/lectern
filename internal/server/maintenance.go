package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// RetryCommitReadyJobs attempts to push and fast-forward any jobs preserved in commit_ready state
// after a TransientPushError, without re-invoking any LLM worker.
func (c *Coordinator) RetryCommitReadyJobs(ctx context.Context) (int, error) {
	ready, err := c.StateDB.ListCommitReadyJobs(ctx)
	if err != nil {
		return 0, err
	}
	completed := 0
	for i := range ready {
		job := &ready[i]
		wtPath := filepath.Join(c.WorktreesRoot, job.ID)
		if _, serr := os.Stat(wtPath); serr != nil {
			continue
		}
		tier := job.ReviewTier
		if tier == "" {
			tier = "A"
		}
		summary := summarizeJob(job)
		msg := formatJobCommitMessage("wiki: ", summary, job.SubmittedBy, job.Provider, job.AuthMethod, job.TrustLevel, job.ID, tier, "")
		resp, cerr := c.commitJobWorktree(ctx, job, wtPath, tier, job.ReviewNotes, msg, summary, job.TargetPaths)
		if cerr == nil && (resp.Outcome == workerapi.OutcomeCommitted || resp.Outcome == workerapi.OutcomeNoop) {
			completed++
		}
	}
	return completed, nil
}

// ReapExpiredLeases recovers expired 'leased' (resetting compile worktree) and 'review_leased'
// (preserving compiled worktree untouched, or committing review/<id> on exhaustion) jobs.
func (c *Coordinator) ReapExpiredLeases(ctx context.Context, now time.Time) (int, error) {
	expired, err := c.StateDB.ListExpiredLeases(ctx, now)
	if err != nil {
		return 0, err
	}
	return c.recoverLeasedJobs(ctx, expired, "lease-reaper", "worker lease expired"), nil
}

func (c *Coordinator) recoverLeasedJobs(ctx context.Context, jobs []state.JobRecord, actor, reason string) int {
	recovered := 0
	for i := range jobs {
		job := &jobs[i]
		c.Sessions.RevokeForJob(job.ID)
		newStatus, phase, ferr := c.StateDB.FailOrRequeueLease(ctx, job.ID, actor, reason, true)
		if ferr != nil {
			continue
		}
		recovered++
		c.cleanupFailedOrRequeuedLease(ctx, job.ID, newStatus, phase, job)
	}
	return recovered
}

func (c *Coordinator) cleanupFailedOrRequeuedLease(ctx context.Context, jobID, newStatus, phase string, job *state.JobRecord) {
	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	if phase == state.PhaseCompile {
		c.Deletions.Clear(jobID)
		_ = c.Repo.RemoveWorktree(ctx, wtPath, "job/"+jobID)
	} else if newStatus == state.StatusAwaitingHuman {
		if job == nil {
			job, _, _ = c.StateDB.GetJob(ctx, jobID)
		}
		if job != nil {
			_ = c.commitReviewWorktreeIfPresent(ctx, job, wtPath)
		}
		c.Deletions.Clear(jobID)
	}
	if newStatus == state.StatusQueued || newStatus == state.StatusReviewQueued {
		c.notifyJobAvailable()
	}
}

// RecoverStartupState executes deterministic startup reconciliation on server boot:
//  1. Removes stale pre-commit fast-path reservations ('reserving').
//  2. Immediately recovers all in-flight 'leased' and 'review_leased' jobs (since ephemeral tokens are in-memory).
//  3. Retries any 'commit_ready' jobs without re-invoking LLM workers.
//  4. Prunes orphaned directories in worktrees/ and orphaned temporary job/* branches.
func (c *Coordinator) RecoverStartupState(ctx context.Context) error {
	if err := c.StateDB.DeleteStaleReservations(ctx); err != nil {
		return err
	}

	inFlight, err := c.StateDB.ListInFlightLeases(ctx)
	if err != nil {
		return err
	}
	c.recoverLeasedJobs(ctx, inFlight, "startup-recovery", "server restarted during active lease")

	_, _ = c.RetryCommitReadyJobs(ctx)

	holders, err := c.StateDB.ListWorktreeHoldingJobIDs(ctx)
	if err != nil {
		return err
	}

	if entries, rerr := os.ReadDir(c.WorktreesRoot); rerr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if _, keep := holders[name]; !keep {
				_ = c.Repo.RemoveWorktree(ctx, filepath.Join(c.WorktreesRoot, name), "job/"+name)
			}
		}
	}
	_ = c.Repo.PruneWorktrees(ctx)

	if branches, berr := c.Repo.ListBranches(ctx, "job/*"); berr == nil {
		for _, br := range branches {
			jobID := strings.TrimPrefix(br, "job/")
			if _, keep := holders[jobID]; !keep {
				_ = c.Repo.DeleteBranch(ctx, br)
			}
		}
	}
	return nil
}

// SweepBlobs collects all blob SHA-256 hashes referenced by committed raw/** frontmatter and
// active non-terminal jobs, then sweeps unreferenced blobs older than grace.
func (c *Coordinator) SweepBlobs(ctx context.Context, grace time.Duration, forceZeroGrace, dryRun bool) (*blobs.GCResult, error) {
	if c.BlobStore == nil {
		return nil, errors.New("blob store is not configured")
	}
	if c.StateDB == nil {
		return nil, errors.New("state DB is not configured")
	}
	// Query active jobs BEFORE scanning committed raw/** so any concurrently completing job
	// (which always commits raw/ to main before transitioning status) appears in jobRefs, refs, or both.
	jobRefs, err := c.StateDB.ListActiveJobBlobHashes(ctx)
	if err != nil {
		return nil, err
	}
	if c.beforeRepoScanHook != nil {
		c.beforeRepoScanHook()
	}
	refs, err := blobs.CollectRepoRawBlobHashes(c.RepoRoot)
	if err != nil {
		return nil, err
	}
	for h := range jobRefs {
		refs[h] = struct{}{}
	}
	return c.BlobStore.Sweep(ctx, blobs.GCOpts{
		Referenced:     refs,
		GracePeriod:    grace,
		ForceZeroGrace: forceZeroGrace,
		DryRun:         dryRun,
		Now:            c.nowUTC,
	})
}

func buildAdminMaintenanceHandler(cfg Config, stateDB *state.DB, coord *Coordinator, planner *consolidate.Planner) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/consolidate", func(w http.ResponseWriter, r *http.Request) {
		if planner == nil {
			writeControlJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "consolidation planner unavailable"})
			return
		}
		var req struct {
			Force bool `json:"force"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
				return
			}
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
			return
		}
		res, err := planner.Run(r.Context(), req.Force)
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": coord.redactHostPaths(err.Error())})
			return
		}
		_ = stateDB.SetSyncState(r.Context(), state.SyncKeyLastConsolidationRunAt, state.FormatTimestamp(coord.nowUTC()))
		writeControlJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /api/v1/consolidate/batches", func(w http.ResponseWriter, r *http.Request) {
		if planner != nil {
			_, _, _, _ = planner.EvaluateRunningBatches(r.Context())
		}
		batches, err := stateDB.ListConsolidationBatches(r.Context(), 20)
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": coord.redactHostPaths(err.Error())})
			return
		}
		if batches == nil {
			batches = []state.ConsolidationBatch{}
		}
		quarantined, err := stateDB.ListQuarantinedTargets(r.Context())
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": coord.redactHostPaths(err.Error())})
			return
		}
		if quarantined == nil {
			quarantined = []state.ConsolidationTargetFailure{}
		}
		writeControlJSON(w, http.StatusOK, map[string]any{"batches": batches, "quarantined": quarantined})
	})

	mux.HandleFunc("POST /api/v1/consolidate/unquarantine", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			TargetKey string `json:"target_key"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
				return
			}
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
			return
		}
		cleared, err := stateDB.ClearConsolidationQuarantine(r.Context(), req.TargetKey)
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": coord.redactHostPaths(err.Error())})
			return
		}
		writeControlJSON(w, http.StatusOK, map[string]any{"cleared": cleared})
	})

	mux.HandleFunc("POST /api/v1/admin/gc-blobs", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Grace  string `json:"grace"`
			DryRun bool   `json:"dry_run"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeControlJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds size limit"})
				return
			}
			writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
			return
		}
		grace := cfg.BlobGCGracePeriod
		forceZero := false
		if rawGrace := strings.TrimSpace(req.Grace); rawGrace != "" {
			parsed, err := time.ParseDuration(rawGrace)
			if err != nil || parsed < 0 {
				writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid grace duration"})
				return
			}
			grace = parsed
			if parsed == 0 {
				forceZero = true
			}
		}
		res, err := coord.SweepBlobs(r.Context(), grace, forceZero, req.DryRun)
		if err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": coord.redactHostPaths(err.Error())})
			return
		}
		if !req.DryRun {
			_ = stateDB.SetSyncState(r.Context(), state.SyncKeyLastBlobGCAt, state.FormatTimestamp(coord.nowUTC()))
		}
		writeControlJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/v1/admin/jobs/{id}/requeue", func(w http.ResponseWriter, r *http.Request) {
		jobID := strings.TrimSpace(r.PathValue("id"))
		actor := "api:admin"
		if p := auth.PrincipalFromContext(r.Context()); p != nil && strings.TrimSpace(p.ActorID) != "" {
			actor = p.ActorID
		}
		rec, err := coord.RequeueFailedJob(r.Context(), jobID, actor)
		if err != nil {
			msg := coord.redactHostPaths(err.Error())
			switch {
			case errors.Is(err, state.ErrNotFound):
				writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
			case errors.Is(err, state.ErrLeaseConflict):
				writeControlJSON(w, http.StatusConflict, map[string]string{"error": msg})
			default:
				writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": msg})
			}
			return
		}
		writeControlJSON(w, http.StatusOK, map[string]string{
			"job_id": rec.ID,
			"status": rec.Status,
			"phase":  rec.Phase,
		})
	})

	return mux
}

// runDueDailyMaintenance executes overdue daily consolidation and blob GC tasks using persisted
// sync_state timestamps so container restarts within 24h do not indefinitely defer daily runs (M5-P2-3).
func (inst *Instance) runDueDailyMaintenance(ctx context.Context) {
	now := inst.Coordinator.nowUTC()
	nowStr := state.FormatTimestamp(now)

	if inst.Planner != nil && inst.Config.ConsolidationInterval > 0 {
		rawLast, err := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastConsolidationRunAt)
		if err == nil {
			if rawLast == "" {
				_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationRunAt, nowStr)
			} else if prev, perr := time.Parse(time.RFC3339Nano, rawLast); perr != nil || now.Sub(prev) >= inst.Config.ConsolidationInterval {
				if _, rerr := inst.Planner.Run(ctx, false); rerr == nil {
					_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationRunAt, nowStr)
				}
			}
		}
	}

	if inst.Config.BlobGCInterval > 0 {
		rawLast, err := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastBlobGCAt)
		if err == nil {
			if rawLast == "" {
				_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastBlobGCAt, nowStr)
			} else if prev, perr := time.Parse(time.RFC3339Nano, rawLast); perr != nil || now.Sub(prev) >= inst.Config.BlobGCInterval {
				if _, rerr := inst.Coordinator.SweepBlobs(ctx, inst.Config.BlobGCGracePeriod, false, false); rerr == nil {
					_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastBlobGCAt, nowStr)
				}
			}
		}
	}
}
