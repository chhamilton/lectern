package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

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

// MaxControlBodyBytes bounds incoming JSON request bodies on /internal/jobs/* and /api/v1/reviews/* (4 MiB).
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
		expStr = state.FormatTimestamp(nextExp)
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

	// Capture untrusted raw-source session taint and read_raw_source paths BEFORE revoking the ephemeral token.
	sessionTainted := c.Sessions.IsJobTainted(jobID)
	rawReads := c.Sessions.JobRawReads(jobID)

	// Revoke current ephemeral token immediately upon /complete.
	c.Sessions.RevokeForJob(jobID)

	wtPath := filepath.Join(c.WorktreesRoot, jobID)
	if job.Phase == state.PhaseReview || job.Status == state.StatusReviewLeased {
		c.completeReviewPhase(w, r, job, wtPath, req, rawReads)
		return
	}
	c.completeCompilePhase(w, r, job, wtPath, req, sessionTainted)
}

func (c *Coordinator) handleFail(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("id")
	var req FailRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	newStatus, phase, err := c.StateDB.FailOrRequeueWorkerLease(r.Context(), jobID, strings.TrimSpace(req.WorkerID), req.Error, req.Retryable)
	if errors.Is(err, state.ErrNotFound) {
		writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	if errors.Is(err, state.ErrLeaseConflict) {
		writeControlJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	c.Sessions.RevokeForJob(jobID)
	c.cleanupFailedOrRequeuedLease(r.Context(), jobID, newStatus, phase, nil)
	writeControlJSON(w, http.StatusOK, map[string]string{
		"status": newStatus,
		"phase":  phase,
	})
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
