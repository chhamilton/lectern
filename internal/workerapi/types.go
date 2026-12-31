package workerapi

import (
	"encoding/json"

	"github.com/chhamilton/lectern/internal/markdown"
)

// CompleteOutcome enumerates the deterministic state-machine outcomes returned by POST /internal/jobs/{id}/complete.
type CompleteOutcome = string

const (
	OutcomeRetryT1          CompleteOutcome = "retry_t1"
	OutcomeCommitted        CompleteOutcome = "committed"
	OutcomeCommitReady      CompleteOutcome = "commit_ready"
	OutcomeReviewQueued     CompleteOutcome = "review_queued"
	OutcomeAwaitingHuman    CompleteOutcome = "awaiting_human"
	OutcomeRequeuedConflict CompleteOutcome = "requeued_conflict"
	OutcomeNoop             CompleteOutcome = "noop"
	OutcomeFailed           CompleteOutcome = "failed"
)

// PRCommentView represents one verified owner review or comment surfaced to pr_revision compiler turns and review views.
type PRCommentView struct {
	Kind  string `json:"kind"`
	ID    int64  `json:"id"`
	State string `json:"state,omitempty"`
	Path  string `json:"path,omitempty"`
	Line  int    `json:"line,omitempty"`
	Body  string `json:"body"`
}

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
	Outcome        CompleteOutcome       `json:"outcome"`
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

// ReviewerFinding represents one structured finding emitted by a Tier B read-only reviewer.
type ReviewerFinding struct {
	Severity string `json:"severity"` // "blocker" | "warn"
	Path     string `json:"path,omitempty"`
	Issue    string `json:"issue"`
}

// ReviewerVerdict represents the strict JSON output of a Tier B read-only reviewer.
type ReviewerVerdict struct {
	Verdict  string            `json:"verdict"` // "approve" | "escalate_human"
	Findings []ReviewerFinding `json:"findings,omitempty"`
	Summary  string            `json:"summary"`
}
