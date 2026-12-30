package state

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
)

func TestStateDBPoolsPATsAndJobsLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sub", "state.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	// Reader pool must reject writes (mode=ro, query_only=1).
	if _, err := db.Reader.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('x', 'y')`); err == nil {
		t.Fatal("expected reader pool to reject writes")
	}
	// Verify synchronous=FULL (2) on writer pool.
	var syncMode int
	if err := db.Writer.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil || syncMode != 2 {
		t.Fatalf("expected PRAGMA synchronous=2 (FULL), got %d (%v)", syncMode, err)
	}

	// UUIDv7 monotonicity/format check.
	u1, u2 := NewUUIDv7(), NewUUIDv7()
	if len(u1) != 36 || u1[14] != '7' || len(u2) != 36 {
		t.Fatalf("invalid UUIDv7 format: %q %q", u1, u2)
	}

	// PAT validation error branches.
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{}); err == nil {
		t.Fatal("expected empty label error")
	}
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{Label: "a", TrustLevel: "bad", Scopes: []string{auth.ScopeRead}}); err == nil {
		t.Fatal("expected invalid trust error")
	}
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{Label: "a", TrustLevel: auth.TrustOwnerTrusted}); err == nil {
		t.Fatal("expected empty scopes error")
	}
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{Label: "a", TrustLevel: auth.TrustOwnerTrusted, Scopes: []string{"bogus"}}); err == nil {
		t.Fatal("expected invalid scope error")
	}

	// Mint owner PAT + expiring PAT, verify, list, revoke.
	rawPAT, patRec, err := db.CreatePAT(ctx, CreatePATOpts{
		Label:      "laptop-cli",
		Scopes:     []string{auth.ScopeIngest, auth.ScopeRead, auth.ScopeIngest},
		TrustLevel: auth.TrustOwnerTrusted,
		TTL:        time.Hour,
	})
	if err != nil || !strings.HasPrefix(rawPAT, PATPrefix) || len(patRec.Scopes) != 2 {
		t.Fatalf("CreatePAT failed: %v %+v", err, patRec)
	}
	// Duplicate label fails.
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{Label: "laptop-cli", TrustLevel: auth.TrustOwnerTrusted, Scopes: []string{auth.ScopeRead}}); err == nil {
		t.Fatal("expected duplicate label error")
	}

	p, exp, err := db.VerifyBearer(ctx, rawPAT)
	if err != nil || p.TrustLevel != auth.TrustOwnerTrusted || exp.IsZero() || !p.HasScope(auth.ScopeIngest) {
		t.Fatalf("VerifyBearer = %+v, exp=%v, err=%v", p, exp, err)
	}
	if _, _, err := db.VerifyBearer(ctx, "bad_prefix"); err == nil {
		t.Fatal("expected bad prefix error")
	}
	if _, _, err := db.VerifyBearer(ctx, PATPrefix+"nonexistent"); err == nil {
		t.Fatal("expected nonexistent token error")
	}

	pats, err := db.ListPATs(ctx)
	if err != nil || len(pats) != 1 || pats[0].LastUsedAt == "" {
		t.Fatalf("ListPATs = %+v, %v", pats, err)
	}
	if err := db.RevokePAT(ctx, "laptop-cli"); err != nil {
		t.Fatalf("RevokePAT failed: %v", err)
	}
	if err := db.RevokePAT(ctx, "does-not-exist"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, _, err := db.VerifyBearer(ctx, rawPAT); err == nil {
		t.Fatal("revoked PAT should fail verification")
	}

	// Scoped idempotency: same (submitted_by, provider, idempotency_key) deduplicates; different actor creates distinct job.
	j1, dedup1, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "idem-1",
		JobType:        JobTypeIngestSource,
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		PayloadJSON:    `{"title":"One"}`,
		TargetPaths:    []string{"raw/2026/12/one--11111111.md"},
	})
	if err != nil || dedup1 {
		t.Fatalf("EnqueueJob 1 = %+v, dedup=%v, err=%v", j1, dedup1, err)
	}
	j1Dup, dedup2, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "idem-1",
		JobType:        JobTypeIngestSource,
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		PayloadJSON:    `{"title":"Ignored"}`,
	})
	if err != nil || !dedup2 || j1Dup.ID != j1.ID {
		t.Fatalf("expected deduplicated job %s, got %+v dedup=%v err=%v", j1.ID, j1Dup, dedup2, err)
	}
	if look, err := db.LookupIdempotentJob(ctx, "pat:a", "pat:a", "idem-1"); err != nil || look == nil || look.ID != j1.ID {
		t.Fatalf("LookupIdempotentJob = %+v, %v", look, err)
	}
	j2, dedup3, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "idem-1",
		JobType:        JobTypeProposeKnowledge,
		SubmittedBy:    "pat:b",
		Provider:       "pat:b",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustExternalUntrusted,
		PayloadJSON:    `{"summary":"Two"}`,
		MaxAttempts:    2,
	})
	if err != nil || dedup3 || j2.ID == j1.ID {
		t.Fatalf("different actor should not collide on idempotency_key: %+v dedup=%v err=%v", j2, dedup3, err)
	}

	// Fast-path committed job is excluded from ListActivePendingJobs (idx_jobs_status).
	fastJob, err := db.RecordFastPathCommittedJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-1",
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		PayloadJSON:    `{}`,
		TargetPaths:    []string{"wiki/entities/pg.md"},
		BaseCommit:     "sha-0",
		ResultCommit:   "sha-1",
	})
	if err != nil || fastJob.Status != StatusCommitted {
		t.Fatalf("RecordFastPathCommittedJob = %+v, %v", fastJob, err)
	}
	pending, err := db.ListActivePendingJobs(ctx)
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 active pending jobs (excluding committed fastJob), got %d (%v)", len(pending), err)
	}

	// Claim enforces max_concurrent_mutators = 1!
	claimed1, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute, MaxConcurrentMutators: 1})
	if err != nil || claimed1 == nil || claimed1.ID != j1.ID {
		t.Fatalf("ClaimNextJob 1 = %+v, %v", claimed1, err)
	}
	blocked, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w2", Roles: []string{"compile"}, LeaseDuration: time.Minute, MaxConcurrentMutators: 1})
	if err != nil || blocked != nil {
		t.Fatalf("expected nil claim while mutator slot busy, got %+v, %v", blocked, err)
	}

	// Heartbeat, T1 retry, UpdateJobBaseAndPayload, CommitReady, Committed.
	if err := db.UpdateJobBaseAndPayload(ctx, j1.ID, "base-sha", `{"title":"OneUpdated"}`, []string{"wiki/sources/one.md"}); err != nil {
		t.Fatal(err)
	}
	nextExp, cancel, err := db.HeartbeatJob(ctx, j1.ID, "w1", 30*time.Second, time.Now().Add(5*time.Minute))
	if err != nil || cancel || nextExp.IsZero() {
		t.Fatalf("HeartbeatJob = %v, cancel=%v, err=%v", nextExp, cancel, err)
	}
	if _, cancelWrong, err := db.HeartbeatJob(ctx, j1.ID, "wrong-worker", 30*time.Second, time.Time{}); err != nil || !cancelWrong {
		t.Fatalf("expected cancel=true for wrong worker, got %v %v", cancelWrong, err)
	}
	retries, err := db.RecordT1Retry(ctx, j1.ID, "w1", `{"diags":1}`, time.Now().Add(time.Minute))
	if err != nil || retries != 1 {
		t.Fatalf("RecordT1Retry = %d, %v", retries, err)
	}
	if err := db.MarkJobCommitReady(ctx, j1.ID, "w1", "A", "", "temp push err"); err != nil {
		t.Fatal(err)
	}
	crList, err := db.ListCommitReadyJobs(ctx)
	if err != nil || len(crList) != 1 || crList[0].ID != j1.ID {
		t.Fatalf("ListCommitReadyJobs = %+v, %v", crList, err)
	}
	if err := db.MarkJobCommitted(ctx, j1.ID, "server", "A", "commit-sha-99", []string{"wiki/sources/one.md"}); err != nil {
		t.Fatal(err)
	}

	// Now mutator slot is free -> claim j2, transition through rebase conflict -> review_queued -> review_leased -> expiry preserving review_queued!
	claimed2, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: 10 * time.Millisecond})
	if err != nil || claimed2 == nil || claimed2.ID != j2.ID {
		t.Fatalf("ClaimNextJob j2 = %+v, %v", claimed2, err)
	}
	if err := db.RequeueJobAfterRebaseConflict(ctx, j2.ID, "origin-sha-2", "rebase conflict"); err != nil {
		t.Fatal(err)
	}
	claimed2b, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	if err != nil || claimed2b == nil || !claimed2b.EscalateTierB || claimed2b.BaseCommit != "origin-sha-2" {
		t.Fatalf("expected rebase-requeued j2 with EscalateTierB=true, got %+v (%v)", claimed2b, err)
	}
	if err := db.MarkJobReviewQueued(ctx, j2.ID, "w1", "external_untrusted requires Tier B"); err != nil {
		t.Fatal(err)
	}
	revClaim, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w-rev", Roles: []string{"review"}, LeaseDuration: 1 * time.Millisecond})
	if err != nil || revClaim == nil || revClaim.Status != StatusReviewLeased {
		t.Fatalf("expected review_leased claim, got %+v (%v)", revClaim, err)
	}
	time.Sleep(5 * time.Millisecond)
	expired, err := db.ListExpiredLeases(ctx, time.Now().UTC())
	if err != nil || len(expired) != 1 || expired[0].ID != j2.ID {
		t.Fatalf("ListExpiredLeases = %+v, %v", expired, err)
	}
	// Phase-aware expiry on review_leased requeues to review_queued (preserving worktree!).
	newSt, ph, err := db.FailOrRequeueLease(ctx, j2.ID, "reaper", "lease expired", true)
	if err != nil || newSt != StatusReviewQueued || ph != PhaseReview {
		t.Fatalf("FailOrRequeueLease review = %s, %s, %v", newSt, ph, err)
	}
	if err := db.MarkJobAwaitingHuman(ctx, j2.ID, "w-rev", "review/"+j2.ID, "https://github.com/example/pr/1", 1, "escalated"); err != nil {
		t.Fatal(err)
	}
	gotJ2, events, err := db.GetJob(ctx, j2.ID)
	if err != nil || gotJ2.Status != StatusAwaitingHuman || gotJ2.PRNumber != 1 || len(events) < 4 {
		t.Fatalf("GetJob(j2) = %+v, events=%d, err=%v", gotJ2, len(events), err)
	}

	// RecordCommitReadyFastPathJob + FailOrRequeueLease compile retry & exhaustion + review exhaustion.
	crFast, err := db.RecordCommitReadyFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "cr-fast-1",
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		PayloadJSON:    `{}`,
		TargetPaths:    []string{"wiki/concepts/x.md"},
		BaseCommit:     "b0",
	}, "push timeout")
	if err != nil || crFast.Status != StatusCommitReady {
		t.Fatalf("RecordCommitReadyFastPathJob = %+v, %v", crFast, err)
	}

	j3, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:a", Provider: "pat:a",
		AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`, MaxAttempts: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}}); err != nil {
		t.Fatal(err)
	}
	// Attempt 1 < MaxAttempts(2) -> requeues to 'queued'.
	if st, ph, err := db.FailOrRequeueLease(ctx, j3.ID, "w1", "crash 1", true); err != nil || st != StatusQueued || ph != PhaseCompile {
		t.Fatalf("compile fail 1 = %s, %s, %v", st, ph, err)
	}
	if _, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}}); err != nil {
		t.Fatal(err)
	}
	// Attempt 2 == MaxAttempts(2) -> transitions to 'failed'.
	if st, _, err := db.FailOrRequeueLease(ctx, j3.ID, "w1", "crash 2", true); err != nil || st != StatusFailed {
		t.Fatalf("compile fail 2 = %s, %v", st, err)
	}
	if _, _, err := db.FailOrRequeueLease(ctx, "missing-job", "w1", "err", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := Open(ctx, t.TempDir()); err == nil {
		t.Fatal("expected Open error when path is a directory")
	}
}
