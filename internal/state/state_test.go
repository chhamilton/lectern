package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
)

func TestStateDBPoolsPATsThrottlingExpiryAndJobsLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sub", "state.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	// Injectable deterministic clock (zero wall-clock time.Sleep!).
	curTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	db.Now = func() time.Time { return curTime }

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

	// Mint owner PAT with 1h TTL, verify 5-minute last_used_at write throttling, expiry, and revocation.
	rawPAT, patRec, err := db.CreatePAT(ctx, CreatePATOpts{
		Label:      "laptop-cli",
		Scopes:     []string{auth.ScopeIngest, auth.ScopeRead, auth.ScopeIngest},
		TrustLevel: auth.TrustOwnerTrusted,
		TTL:        time.Hour,
	})
	if err != nil || !strings.HasPrefix(rawPAT, PATPrefix) || len(patRec.Scopes) != 2 {
		t.Fatalf("CreatePAT failed: %v %+v", err, patRec)
	}
	if _, _, err := db.CreatePAT(ctx, CreatePATOpts{Label: "laptop-cli", TrustLevel: auth.TrustOwnerTrusted, Scopes: []string{auth.ScopeRead}}); err == nil {
		t.Fatal("expected duplicate label error")
	}

	p, exp, err := db.VerifyBearer(ctx, rawPAT)
	if err != nil || p.TrustLevel != auth.TrustOwnerTrusted || exp.IsZero() || !p.HasScope(auth.ScopeIngest) {
		t.Fatalf("VerifyBearer = %+v, exp=%v, err=%v", p, exp, err)
	}
	pats0, _ := db.ListPATs(ctx)
	firstUsed := pats0[0].LastUsedAt
	if firstUsed == "" {
		t.Fatal("expected initial last_used_at populated on first VerifyBearer")
	}

	// Advance clock by +2 minutes (< 5m PATLastUsedThrottle) -> VerifyBearer MUST NOT write to pat_tokens!
	curTime = curTime.Add(2 * time.Minute)
	if _, _, err := db.VerifyBearer(ctx, rawPAT); err != nil {
		t.Fatalf("VerifyBearer +2m failed: %v", err)
	}
	pats2m, _ := db.ListPATs(ctx)
	if pats2m[0].LastUsedAt != firstUsed {
		t.Fatalf("expected last_used_at throttled (<5m), got %q != %q", pats2m[0].LastUsedAt, firstUsed)
	}

	// Advance clock by another +4 minutes (total +6m >= 5m) -> VerifyBearer updates last_used_at!
	curTime = curTime.Add(4 * time.Minute)
	if _, _, err := db.VerifyBearer(ctx, rawPAT); err != nil {
		t.Fatalf("VerifyBearer +6m failed: %v", err)
	}
	pats6m, _ := db.ListPATs(ctx)
	if pats6m[0].LastUsedAt == firstUsed {
		t.Fatalf("expected last_used_at refreshed after >=5m, still %q", pats6m[0].LastUsedAt)
	}

	// Advance clock past 1h TTL (+60m) -> VerifyBearer MUST reject expired PAT with auth.ErrUnauthorized!
	curTime = curTime.Add(60 * time.Minute)
	if _, _, err := db.VerifyBearer(ctx, rawPAT); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on expired PAT, got %v", err)
	}
	// Rewind clock back into valid window to test explicit revocation as well.
	curTime = curTime.Add(-55 * time.Minute)
	if _, _, err := db.VerifyBearer(ctx, rawPAT); err != nil {
		t.Fatalf("VerifyBearer after clock rewind failed: %v", err)
	}

	if _, _, err := db.VerifyBearer(ctx, "bad_prefix"); err == nil {
		t.Fatal("expected bad prefix error")
	}
	if _, _, err := db.VerifyBearer(ctx, PATPrefix+"nonexistent"); err == nil {
		t.Fatal("expected nonexistent token error")
	}
	if err := db.RevokePAT(ctx, "laptop-cli"); err != nil {
		t.Fatalf("RevokePAT failed: %v", err)
	}
	if err := db.RevokePAT(ctx, "does-not-exist"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, _, err := db.VerifyBearer(ctx, rawPAT); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("revoked PAT should fail verification, got %v", err)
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
	if err != nil || dedup1 || j1.Summary != "One" {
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
	if err != nil || dedup3 || j2.ID == j1.ID || j2.Summary != "Two" {
		t.Fatalf("different actor should not collide on idempotency_key: %+v dedup=%v err=%v", j2, dedup3, err)
	}

	// Fast-path reservation, promotion, deletion, and committed job exclusion from ListActivePendingSummaries.
	resFast, resDedup, err := db.ReserveFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-1",
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		Summary:        "Fast patch",
		PayloadJSON:    `{"reason":"Fast patch"}`,
		TargetPaths:    []string{"wiki/entities/pg.md"},
		BaseCommit:     "sha-0",
	})
	if err != nil || resDedup || resFast.Status != StatusReserving {
		t.Fatalf("ReserveFastPathJob = %+v, dedup=%v, err=%v", resFast, resDedup, err)
	}
	// Duplicate ReserveFastPathJob returns existing reservation.
	if dupRes, isDup, err := db.ReserveFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-1", SubmittedBy: "pat:a", Provider: "pat:a",
	}); err != nil || !isDup || dupRes.ID != resFast.ID {
		t.Fatalf("expected duplicate ReserveFastPathJob, got %+v %v %v", dupRes, isDup, err)
	}
	// Finalize reserved row as committed.
	fastJob, err := db.RecordFastPathCommittedJob(ctx, FastPathCommitOpts{
		ID:             resFast.ID,
		IdempotencyKey: "fast-1",
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		Summary:        "Fast patch",
		PayloadJSON:    `{"reason":"Fast patch"}`,
		TargetPaths:    []string{"wiki/entities/pg.md"},
		BaseCommit:     "sha-0",
		ResultCommit:   "sha-1",
	})
	if err != nil || fastJob.Status != StatusCommitted || fastJob.ID != resFast.ID {
		t.Fatalf("RecordFastPathCommittedJob = %+v, %v", fastJob, err)
	}

	// Also test ReserveFastPathJob -> DeleteReservedJob and ReserveFastPathJob -> PromoteReservedJobToQueued + DeleteStaleReservations.
	resDel, _, _ := db.ReserveFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-del", SubmittedBy: "pat:a", Provider: "pat:a", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`,
	})
	if err := db.DeleteReservedJob(ctx, resDel.ID); err != nil {
		t.Fatal(err)
	}
	resProm, _, _ := db.ReserveFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-prom", SubmittedBy: "pat:a", Provider: "pat:a", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{"reason":"promoted"}`,
	})
	promJob, err := db.PromoteReservedJobToQueued(ctx, resProm.ID, EnqueueJobOpts{
		JobType: JobTypePatchPage, SubmittedBy: "pat:a", PayloadJSON: `{"reason":"promoted"}`, TargetPaths: []string{"wiki/entities/pg.md"}, BaseCommit: "sha-1", EscalateTierB: true,
	})
	if err != nil || promJob.Status != StatusQueued || !promJob.EscalateTierB {
		t.Fatalf("PromoteReservedJobToQueued = %+v, %v", promJob, err)
	}
	_, _ = db.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE id = ?`, promJob.ID)

	resStale, _, _ := db.ReserveFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "fast-stale", SubmittedBy: "pat:a", Provider: "pat:a", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`,
	})
	if err := db.DeleteStaleReservations(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.GetJob(ctx, resStale.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected stale reservation deleted, got %v", err)
	}

	summaries, err := db.ListActivePendingSummaries(ctx)
	if err != nil || len(summaries) != 2 {
		t.Fatalf("expected 2 active pending job summaries (excluding committed fastJob), got %+v (%v)", summaries, err)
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

	// Heartbeat, T1 retry (including non-JSON detail fallback), UpdateJobBaseAndPayload, CommitReady, Committed.
	if err := db.UpdateJobBaseAndPayload(ctx, j1.ID, "base-sha", `{"title":"OneUpdated"}`, []string{"wiki/sources/one.md"}); err != nil {
		t.Fatal(err)
	}
	nextExp, cancel, err := db.HeartbeatJob(ctx, j1.ID, "w1", 30*time.Second, curTime.Add(5*time.Minute))
	if err != nil || cancel || nextExp.IsZero() {
		t.Fatalf("HeartbeatJob = %v, cancel=%v, err=%v", nextExp, cancel, err)
	}
	if _, cancelWrong, err := db.HeartbeatJob(ctx, j1.ID, "wrong-worker", 30*time.Second, time.Time{}); err != nil || !cancelWrong {
		t.Fatalf("expected cancel=true for wrong worker, got %v %v", cancelWrong, err)
	}
	retries, err := db.RecordT1Retry(ctx, j1.ID, "w1", "non-json control \x07\x0b string", curTime.Add(time.Minute))
	if err != nil || retries != 1 {
		t.Fatalf("RecordT1Retry = %d, %v", retries, err)
	}
	if err := db.MarkJobCommitReady(ctx, j1.ID, "w1", "A", "notes", "temp push err \x07\x0b\"quote\""); err != nil {
		t.Fatal(err)
	}
	holders, err := db.ListWorktreeHoldingJobIDs(ctx)
	if err != nil || len(holders) == 0 {
		t.Fatalf("ListWorktreeHoldingJobIDs = %+v, %v", holders, err)
	}
	crList, err := db.ListCommitReadyJobs(ctx)
	if err != nil || len(crList) != 1 || crList[0].ID != j1.ID {
		t.Fatalf("ListCommitReadyJobs = %+v, %v", crList, err)
	}
	if err := db.MarkJobCommitted(ctx, j1.ID, "server", "A", "commit-sha-99", nil); err != nil {
		t.Fatal(err)
	}
	// Verify every recorded job_event detail for j1 is strictly valid RFC 8259 JSON even with control characters!
	_, j1Events, err := db.GetJob(ctx, j1.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range j1Events {
		if !json.Valid([]byte(ev.Detail)) {
			t.Fatalf("invalid RFC 8259 JSON in job_events.detail for %s: %q", ev.EventType, ev.Detail)
		}
	}

	// Claim j2 (MaxAttempts=2), exercise rebase conflict -> review_queued -> review_leased expiry (1/2) -> review_queued -> review_leased failure (2/2) -> awaiting_human (Tier C)!
	claimed2, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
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

	// Review attempt 1 of 2: lease for 10s, advance injected clock by 15s (zero time.Sleep!), reap -> returns to review_queued.
	revClaim1, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w-rev", Roles: []string{"review"}, LeaseDuration: 10 * time.Second})
	if err != nil || revClaim1 == nil || revClaim1.Status != StatusReviewLeased || revClaim1.ReviewAttempts != 1 {
		t.Fatalf("expected review_leased attempt 1, got %+v (%v)", revClaim1, err)
	}
	curTime = curTime.Add(15 * time.Second)
	expired, err := db.ListExpiredLeases(ctx, curTime)
	if err != nil || len(expired) != 1 || expired[0].ID != j2.ID {
		t.Fatalf("ListExpiredLeases = %+v, %v", expired, err)
	}
	newSt, ph, err := db.FailOrRequeueLease(ctx, j2.ID, "reaper", "lease expired", true)
	if err != nil || newSt != StatusReviewQueued || ph != PhaseReview {
		t.Fatalf("FailOrRequeueLease review attempt 1 = %s, %s, %v", newSt, ph, err)
	}

	// Review attempt 2 of 2 (== MaxAttempts): failure exhausts review_attempts and escalates to awaiting_human (Tier C)!
	revClaim2, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w-rev", Roles: []string{"review"}, LeaseDuration: 10 * time.Second})
	if err != nil || revClaim2 == nil || revClaim2.ReviewAttempts != 2 {
		t.Fatalf("expected review_leased attempt 2, got %+v (%v)", revClaim2, err)
	}
	newSt2, ph2, err := db.FailOrRequeueLease(ctx, j2.ID, "w-rev", "reviewer timeout\x07\x0b", true)
	if err != nil || newSt2 != StatusAwaitingHuman || ph2 != PhaseReview {
		t.Fatalf("expected review exhaustion -> awaiting_human, got %s, %s, %v", newSt2, ph2, err)
	}
	gotJ2, events2, err := db.GetJob(ctx, j2.ID)
	if err != nil || gotJ2.Status != StatusAwaitingHuman || gotJ2.ReviewTier != "C" || gotJ2.PRBranch != "review/"+j2.ID {
		t.Fatalf("GetJob(j2) after review exhaustion = %+v, err=%v", gotJ2, err)
	}
	for _, ev := range events2 {
		if !json.Valid([]byte(ev.Detail)) {
			t.Fatalf("invalid JSON in j2 event detail: %q", ev.Detail)
		}
	}
	if err := db.MarkJobAwaitingHuman(ctx, j2.ID, "w-rev", "review/"+j2.ID, "https://github.com/example/pr/1", 1, "escalated"); err != nil {
		t.Fatal(err)
	}

	// RecordCommitReadyFastPathJob + FailOrRequeueLease compile retry & exhaustion.
	crFast, err := db.RecordCommitReadyFastPathJob(ctx, FastPathCommitOpts{
		IdempotencyKey: "cr-fast-1",
		SubmittedBy:    "pat:a",
		Provider:       "pat:a",
		AuthMethod:     "pat",
		TrustLevel:     auth.TrustOwnerTrusted,
		PayloadJSON:    `{"reason":"push deferred"}`,
		TargetPaths:    []string{"wiki/concepts/x.md"},
		BaseCommit:     "b0",
	}, "push timeout\x0b")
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
	if st, ph, err := db.FailOrRequeueLease(ctx, j3.ID, "w1", "crash 1", true); err != nil || st != StatusQueued || ph != PhaseCompile {
		t.Fatalf("compile fail 1 = %s, %s, %v", st, ph, err)
	}
	if _, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}}); err != nil {
		t.Fatal(err)
	}
	if st, _, err := db.FailOrRequeueLease(ctx, j3.ID, "w1", "crash 2", true); err != nil || st != StatusFailed {
		t.Fatalf("compile fail 2 = %s, %v", st, err)
	}
	if _, _, err := db.FailOrRequeueLease(ctx, "missing-job", "w1", "err", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Additional edge branches: unreserved fast-path INSERT, MarkJobCommitted with targetPaths,
	// empty LookupIdempotentJob/ReserveFastPathJob/DeleteReservedJob, HeartbeatJob past capDeadline,
	// nil clock fallback, marshalDetail(nil), and RFC3339 (no-nano) parseTimestamp.
	db.Now = nil
	directFast, err := db.RecordFastPathCommittedJob(ctx, FastPathCommitOpts{
		SubmittedBy: "pat:a", Provider: "pat:a", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		PayloadJSON: `{"reason":"direct"}`, TargetPaths: []string{"wiki/concepts/d.md"}, BaseCommit: "b0", ResultCommit: "b1",
	})
	if err != nil || directFast.Status != StatusCommitted {
		t.Fatalf("direct RecordFastPathCommittedJob = %+v, %v", directFast, err)
	}
	if err := db.MarkJobCommitted(ctx, directFast.ID, "server", "A", "b2", []string{"wiki/concepts/d.md"}); err != nil {
		t.Fatal(err)
	}
	if look, err := db.LookupIdempotentJob(ctx, "pat:a", "pat:a", "   "); err != nil || look != nil {
		t.Fatalf("expected nil on empty idempotency key, got %+v %v", look, err)
	}
	if res, dup, err := db.ReserveFastPathJob(ctx, FastPathCommitOpts{}); err != nil || dup || res != nil {
		t.Fatalf("expected nil on empty ReserveFastPathJob key, got %+v %v %v", res, dup, err)
	}
	if err := db.DeleteReservedJob(ctx, ""); err != nil {
		t.Fatal(err)
	}
	jHB, _, _ := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:a", Provider: "pat:a", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`,
	})
	_, _ = db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w-hb", Roles: []string{"compile"}})
	if _, cancelCap, err := db.HeartbeatJob(ctx, jHB.ID, "w-hb", time.Minute, time.Now().UTC().Add(-time.Second)); err != nil || !cancelCap {
		t.Fatalf("expected cancel=true when capDeadline is in the past, got %v %v", cancelCap, err)
	}
	if _, _, err := db.HeartbeatJob(ctx, "missing-hb", "w-hb", time.Minute, time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing HeartbeatJob, got %v", err)
	}
	if marshalDetail(nil) != "{}" {
		t.Fatal("expected {} for empty detail map")
	}
	if ts, err := parseTimestamp("2026-12-30T12:00:00Z"); err != nil || ts.IsZero() {
		t.Fatalf("parseTimestamp RFC3339 = %v, %v", ts, err)
	}

	if _, err := Open(ctx, t.TempDir()); err == nil {
		t.Fatal("expected Open error when path is a directory")
	}
}

func TestStateDBSummaryColumnMigrationAndParallelClaimConcurrency(t *testing.T) {
	ctx := context.Background()

	// 1. Pre-create a legacy jobs table WITHOUT the `summary` column, then call state.Open to verify PostMigrate adds it!
	migPath := filepath.Join(t.TempDir(), "legacy.db")
	db0, err := Open(ctx, migPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db0.Writer.ExecContext(ctx, `DROP TABLE jobs; CREATE TABLE jobs (
		id TEXT PRIMARY KEY, idempotency_key TEXT, batch_id TEXT, job_type TEXT NOT NULL,
		phase TEXT NOT NULL DEFAULT 'compile', status TEXT NOT NULL,
		submitted_by TEXT NOT NULL, provider TEXT NOT NULL, auth_method TEXT NOT NULL, trust_level TEXT NOT NULL,
		payload_json TEXT NOT NULL, target_paths TEXT NOT NULL DEFAULT '[]',
		base_commit TEXT, result_commit TEXT, review_tier TEXT, escalate_tier_b INTEGER NOT NULL DEFAULT 0,
		review_notes TEXT, pr_number INTEGER, pr_branch TEXT, pr_url TEXT,
		pr_revision_count INTEGER NOT NULL DEFAULT 0, last_pr_review_id INTEGER NOT NULL DEFAULT 0, last_pr_comment_id INTEGER NOT NULL DEFAULT 0,
		t1_retries INTEGER NOT NULL DEFAULT 0, review_attempts INTEGER NOT NULL DEFAULT 0,
		attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
		lease_owner TEXT, lease_expires TEXT, last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
	);`)
	_ = db0.Close()

	db, err := Open(ctx, migPath)
	if err != nil {
		t.Fatalf("Open with legacy jobs schema migration failed: %v", err)
	}
	defer db.Close()

	// Enqueue 5 compile jobs concurrently, then race 12 goroutines calling ClaimNextJob with MaxConcurrentMutators=1!
	for i := 0; i < 5; i++ {
		if _, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
			JobType:     JobTypeIngestSource,
			SubmittedBy: "pat:race",
			Provider:    "pat:race",
			AuthMethod:  "pat",
			TrustLevel:  auth.TrustOwnerTrusted,
			Summary:     fmt.Sprintf("Race Job %d", i),
			PayloadJSON: `{}`,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	var winners atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec, cerr := db.ClaimNextJob(ctx, ClaimOpts{
				WorkerID:              fmt.Sprintf("w-%d", idx),
				Roles:                 []string{"compile"},
				MaxConcurrentMutators: 1,
			})
			if cerr != nil {
				t.Errorf("ClaimNextJob goroutine %d err: %v", idx, cerr)
				return
			}
			if rec != nil {
				winners.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := winners.Load(); got != 1 {
		t.Fatalf("expected strictly 1 mutator claim winner under parallel race, got %d", got)
	}
}

func TestTierCReviewPRCursorTransitionsAndSyncState(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// sync_state empty vs upsert.
	if val, err := db.GetSyncState(ctx, "last_origin_sha"); err != nil || val != "" {
		t.Fatalf("expected empty sync_state, got %q %v", val, err)
	}
	if err := db.SetSyncState(ctx, "last_origin_sha", "sha-1"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSyncState(ctx, "last_origin_sha", "sha-2"); err != nil {
		t.Fatal(err)
	}
	if val, err := db.GetSyncState(ctx, "last_origin_sha"); err != nil || val != "sha-2" {
		t.Fatalf("GetSyncState = %q, %v", val, err)
	}

	jA, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "PR Job A", PayloadJSON: `{"title":"A"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	jB, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "PR Job B", PayloadJSON: `{"title":"B"}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := db.MarkJobAwaitingHuman(ctx, jA.ID, "server", "review/"+jA.ID, "", 0, "escalated"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateJobPRMetadata(ctx, jA.ID, "review/"+jA.ID, "https://github.com/acme/wiki/pull/7", 7, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.AdvanceJobPRCursors(ctx, jA.ID, 10, 20, 30); err != nil {
		t.Fatal(err)
	}
	if err := db.SchedulePRRevision(ctx, jA.ID, `{"title":"A","pr_comments":[{"id":11}]}`, 11, 20, 30); err != nil {
		t.Fatal(err)
	}
	revA, _, err := db.GetJob(ctx, jA.ID)
	if err != nil || revA.JobType != JobTypePRRevision || revA.Status != StatusQueued || revA.PRRevisionCount != 1 || revA.LastPRReviewID != 11 {
		t.Fatalf("SchedulePRRevision = %+v (%v)", revA, err)
	}
	// Return jA to awaiting_human with empty reason (preserving original review_notes="escalated"), then hit cap -> StatusRevisionNeeded!
	if err := db.MarkJobAwaitingHuman(ctx, jA.ID, "server", "", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	revA2, _, _ := db.GetJob(ctx, jA.ID)
	if revA2.ReviewNotes != "escalated" {
		t.Fatalf("expected empty reason on MarkJobAwaitingHuman to preserve review_notes='escalated', got %q", revA2.ReviewNotes)
	}
	if err := db.MarkJobRevisionCapReached(ctx, jA.ID, 15, 25, 35, 3); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkJobAwaitingHuman(ctx, jB.ID, "server", "review/"+jB.ID, "https://github.com/acme/wiki/pull/8", 8, "escalated"); err != nil {
		t.Fatal(err)
	}

	reviews, err := db.ListHumanReviewJobs(ctx)
	if err != nil || len(reviews) != 2 {
		t.Fatalf("expected 2 human review jobs (revision_needed + awaiting_human), got %+v (%v)", reviews, err)
	}

	if err := db.MarkJobMerged(ctx, jA.ID, "owner", "sha-merged"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkJobRejected(ctx, jB.ID, "owner", "out of scope"); err != nil {
		t.Fatal(err)
	}
	afterReviews, err := db.ListHumanReviewJobs(ctx)
	if err != nil || len(afterReviews) != 0 {
		t.Fatalf("expected 0 open human review jobs after merge/reject, got %+v (%v)", afterReviews, err)
	}
}

func TestM3P01_M3P14_M3P23_StateGuardsAndFixedWidthTimestamps(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// M3-P2-3: Exact zero-nanosecond timestamp MUST sort before +100ns timestamp in the same second!
	t0 := time.Date(2026, 12, 31, 1, 0, 1, 0, time.UTC)
	db.Now = func() time.Time { return t0 }
	jFirst, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "First at .000000000Z", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	db.Now = func() time.Time { return t0.Add(100 * time.Nanosecond) }
	_, _, err = db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Second at .000000100Z", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	claimedW1, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	if err != nil || claimedW1 == nil || claimedW1.ID != jFirst.ID {
		gotID := ""
		if claimedW1 != nil {
			gotID = claimedW1.ID
		}
		t.Fatalf("M3-P2-3 timestamp ordering inversion: expected jFirst (%s) claimed first, got %s (err=%v)", jFirst.ID, gotID, err)
	}

	// M3-P0-1: Reap w1's lease and re-claim as w2; delayed FailOrRequeueLease from w1 MUST fail without overwriting w2!
	// (Note: server reaper passes actor="lease-reaper", whereas handleFail passes workerID="w1").
	_, _, err = db.FailOrRequeueLease(ctx, jFirst.ID, "lease-reaper", "expired", true)
	if err != nil {
		t.Fatal(err)
	}
	claimedW2, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w2", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	if err != nil || claimedW2 == nil || claimedW2.ID != jFirst.ID {
		t.Fatalf("expected w2 to re-claim jFirst, got %+v (%v)", claimedW2, err)
	}
	if _, _, err := db.FailOrRequeueWorkerLease(ctx, jFirst.ID, "w1", "stale cancel", true); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("M3-P0-1: expected stale w1 FailOrRequeueWorkerLease ErrLeaseConflict, got %v", err)
	}
	if _, _, err := db.FailOrRequeueWorkerLease(ctx, jFirst.ID, "lease-reaper", "spoofed reaper actor", true); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("M3-P0-1: expected spoofed workerID='lease-reaper' ErrLeaseConflict, got %v", err)
	}
	if _, _, err := db.FailOrRequeueWorkerLease(ctx, jFirst.ID, "", "empty worker", true); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("M3-P0-1: expected empty workerID ErrLeaseConflict, got %v", err)
	}
	if _, _, err := db.FailOrRequeueLease(ctx, jFirst.ID, "w1", "stale cancel", true); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("M3-P0-1: expected stale w1 FailOrRequeueLease ErrLeaseConflict, got %v", err)
	}
	stillW2, _, _ := db.GetJob(ctx, jFirst.ID)
	if stillW2.Status != StatusLeased || stillW2.LeaseOwner != "w2" {
		t.Fatalf("M3-P0-1: w2 lease was corrupted by w1: %+v", stillW2)
	}

	// M3-P1-4: Once a Tier C job is terminal ('merged'), MarkJobRejected and SchedulePRRevision MUST reject status overwrite!
	_ = db.MarkJobAwaitingHuman(ctx, jFirst.ID, "server", "review/"+jFirst.ID, "", 1, "escalated")
	if err := db.MarkJobMerged(ctx, jFirst.ID, "owner", "sha-merged"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkJobRejected(ctx, jFirst.ID, "late", "stale reject"); err == nil {
		t.Fatal("M3-P1-4: expected MarkJobRejected on already-merged job to return error")
	}
	if err := db.SchedulePRRevision(ctx, jFirst.ID, `{}`, 99, 0, 0); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("M3-P1-4: expected SchedulePRRevision on already-merged job ErrInvalidTransition, got %v", err)
	}
	if err := db.MarkJobMerged(ctx, "nonexistent-job", "owner", "sha"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing MarkJobMerged, got %v", err)
	}
	if _, _, err := db.FailOrRequeueLease(ctx, jFirst.ID, "lease-reaper", "stale", true); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("M3-P0-1: expected FailOrRequeueLease on terminal merged job ErrLeaseConflict, got %v", err)
	}
	mergedRec, _, _ := db.GetJob(ctx, jFirst.ID)
	if mergedRec.Status != StatusMerged {
		t.Fatalf("M3-P1-4: terminal merged job status was overwritten to %q", mergedRec.Status)
	}
}

func TestScheduleOwnerReviewRevisionAndSecretQuarantine(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.ScheduleOwnerReviewRevision(ctx, "missing", "owner", `{}`, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	j1, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: "owner_trusted", Summary: "Revise A", PayloadJSON: `{}`, BaseCommit: "sha1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ScheduleOwnerReviewRevision(ctx, j1.ID, "", `{}`, false); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition on queued job, got %v", err)
	}
	if err := db.MarkJobAwaitingHuman(ctx, j1.ID, "server", "review/"+j1.ID, "", 0, "tier c"); err != nil {
		t.Fatal(err)
	}
	if err := db.ScheduleOwnerReviewRevision(ctx, j1.ID, "", `{"comment":"private body"}`, true); err != nil {
		t.Fatalf("ScheduleOwnerReviewRevision from awaiting_human failed: %v", err)
	}
	got, events, err := db.GetJob(ctx, j1.ID)
	if err != nil || got.Status != StatusQueued || got.JobType != JobTypePRRevision || got.PRRevisionCount != 1 {
		t.Fatalf("unexpected revised job state: %+v err=%v", got, err)
	}
	lastEv := events[len(events)-1]
	if lastEv.EventType != "pr_revision_queued" || lastEv.Actor != "cli:owner" || strings.Contains(lastEv.Detail, "private body") {
		t.Fatalf("unexpected pr_revision_queued event: %+v", lastEv)
	}

	if err := db.MarkJobAwaitingHuman(ctx, j1.ID, "server", "review/"+j1.ID, "", 0, "tier c again"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkJobRevisionCapReached(ctx, j1.ID, 1, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.ScheduleOwnerReviewRevision(ctx, j1.ID, "oidc:owner@example.com", `{}`, false); err != nil {
		t.Fatalf("ScheduleOwnerReviewRevision from revision_needed failed: %v", err)
	}
	got2, _, _ := db.GetJob(ctx, j1.ID)
	if got2.Status != StatusQueued || got2.PRRevisionCount != 2 {
		t.Fatalf("expected queued rev count 2, got %+v", got2)
	}

	claimed, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	if err != nil || claimed == nil || claimed.ID != j1.ID {
		t.Fatalf("ClaimNextJob failed: %+v %v", claimed, err)
	}
	if err := db.MarkJobSecretQuarantined(ctx, j1.ID, "server", StatusQueued, "bad", nil); err == nil {
		t.Fatal("expected error for invalid quarantine target status")
	}
	if err := db.MarkJobSecretQuarantined(ctx, j1.ID, "server", StatusRevisionNeeded, "T1-SECRET quarantine: rev preserved", map[string]any{"worktree_wiped": true, "review_branch_preserved": true}); err != nil {
		t.Fatalf("MarkJobSecretQuarantined(revision_needed) failed: %v", err)
	}
	gotR, evR, _ := db.GetJob(ctx, j1.ID)
	if gotR.Status != StatusRevisionNeeded || !strings.Contains(gotR.LastError, "T1-SECRET") {
		t.Fatalf("unexpected revision_needed quarantined job: %+v", gotR)
	}
	if evR[len(evR)-1].EventType != "t1_secret_quarantined" {
		t.Fatalf("expected t1_secret_quarantined event, got %+v", evR[len(evR)-1])
	}

	// Re-claim and verify terminal StatusFailed quarantine transition.
	if err := db.ScheduleOwnerReviewRevision(ctx, j1.ID, "oidc:owner@example.com", `{}`, false); err != nil {
		t.Fatalf("ScheduleOwnerReviewRevision after quarantine failed: %v", err)
	}
	if claimed2, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w2", Roles: []string{"compile"}, LeaseDuration: time.Minute}); err != nil || claimed2 == nil || claimed2.ID != j1.ID {
		t.Fatalf("re-claim after quarantine failed: %+v %v", claimed2, err)
	}
	if err := db.MarkJobSecretQuarantined(ctx, j1.ID, "server", StatusFailed, "T1-SECRET quarantine: redacted", map[string]any{"worktree_wiped": true}); err != nil {
		t.Fatalf("MarkJobSecretQuarantined(failed) failed: %v", err)
	}
	gotQ, evQ, _ := db.GetJob(ctx, j1.ID)
	if gotQ.Status != StatusFailed || !strings.Contains(gotQ.LastError, "T1-SECRET") {
		t.Fatalf("unexpected quarantined job: %+v", gotQ)
	}
	if evQ[len(evQ)-1].EventType != "t1_secret_quarantined" {
		t.Fatalf("expected t1_secret_quarantined event, got %+v", evQ[len(evQ)-1])
	}

	// RequeueFailedJob: missing -> ErrNotFound; failed -> queued/compile with cleared metadata + requeued event; non-failed -> ErrLeaseConflict.
	if _, err := db.RequeueFailedJob(ctx, "nonexistent-job", "owner"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing RequeueFailedJob, got %v", err)
	}
	_, _ = db.Writer.ExecContext(ctx, `UPDATE jobs SET review_tier='C', review_notes='esc', pr_branch='review/x', pr_number=9, pr_url='https://example.com/9', result_commit='abc', attempts=3, t1_retries=2, review_attempts=1 WHERE id=?`, j1.ID)
	rq, err := db.RequeueFailedJob(ctx, j1.ID, "oidc:owner@example.com")
	if err != nil {
		t.Fatalf("RequeueFailedJob failed: %v", err)
	}
	if rq.Status != StatusQueued || rq.Phase != PhaseCompile || rq.LastError != "" || rq.ReviewTier != "C" || rq.ReviewNotes != "esc" || rq.PRBranch != "review/x" || rq.PRNumber != 9 || rq.PRURL != "https://example.com/9" || rq.ResultCommit != "" || rq.Attempts != 0 || rq.T1Retries != 0 || rq.ReviewAttempts != 0 {
		t.Fatalf("expected queued/compile pr_revision job preserving PR metadata after RequeueFailedJob, got %+v", rq)
	}
	// Non-pr_revision failed job still clears review/PR metadata and records requeued event.
	jPlain, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: "owner_trusted", Summary: "Plain fail", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Writer.ExecContext(ctx, `UPDATE jobs SET status='failed', review_tier='B', review_notes='n', pr_branch='review/p', pr_number=3, pr_url='https://example.com/3', result_commit='abc', attempts=2, t1_retries=1, review_attempts=1, last_error='err' WHERE id=?`, jPlain.ID)
	rqPlain, err := db.RequeueFailedJob(ctx, jPlain.ID, "oidc:owner@example.com")
	if err != nil {
		t.Fatalf("plain RequeueFailedJob failed: %v", err)
	}
	if rqPlain.Status != StatusQueued || rqPlain.Phase != PhaseCompile || rqPlain.LastError != "" || rqPlain.ReviewTier != "" || rqPlain.ReviewNotes != "" || rqPlain.PRBranch != "" || rqPlain.PRNumber != 0 || rqPlain.PRURL != "" || rqPlain.ResultCommit != "" || rqPlain.Attempts != 0 || rqPlain.T1Retries != 0 || rqPlain.ReviewAttempts != 0 {
		t.Fatalf("expected clean queued/compile plain job after RequeueFailedJob, got %+v", rqPlain)
	}
	_, evAfter, _ := db.GetJob(ctx, j1.ID)
	if last := evAfter[len(evAfter)-1]; last.EventType != "requeued" || last.Actor != "oidc:owner@example.com" || !strings.Contains(last.Detail, "T1-SECRET") {
		t.Fatalf("unexpected requeued audit event: %+v", last)
	}
	if _, err := db.RequeueFailedJob(ctx, j1.ID, "owner"); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict on non-failed RequeueFailedJob, got %v", err)
	}
	reClaimed, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w-rq", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	if err != nil || reClaimed == nil || reClaimed.ID != j1.ID {
		t.Fatalf("expected requeued job claimable, got %+v (%v)", reClaimed, err)
	}
	closedDB, err := Open(ctx, filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closedDB.Close()
	if _, err := closedDB.RequeueFailedJob(ctx, j1.ID, "owner"); err == nil {
		t.Fatal("expected error from RequeueFailedJob on closed DB")
	}
	// RecordJobEvent + consolidate_* RequeueFailedJob detaches batch_id and clears target failures on commit.
	batch, err := db.CreateConsolidationBatch(ctx, "sha-a", "sha-b")
	if err != nil {
		t.Fatal(err)
	}
	jCons, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "cons-unit-k1", BatchID: batch.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "planner", Provider: "server", AuthMethod: "internal", TrustLevel: "owner_trusted",
		Summary: "Unit consolidate", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Writer.ExecContext(ctx, `UPDATE jobs SET status='failed', last_error='boom' WHERE id=?`, jCons.ID)
	rqCons, err := db.RequeueFailedJob(ctx, jCons.ID, "owner")
	if err != nil || rqCons.BatchID != "" {
		t.Fatalf("expected consolidate requeue to detach batch_id, got %+v (%v)", rqCons, err)
	}
	_, evCons, _ := db.GetJob(ctx, jCons.ID)
	if !strings.Contains(evCons[len(evCons)-1].Detail, "previous_batch_id") {
		t.Fatalf("expected previous_batch_id in requeued event detail, got %+v", evCons[len(evCons)-1])
	}
	if err := db.RecordJobEvent(ctx, jCons.ID, "review_warnings", "w-rev", map[string]any{"note": "minor"}); err != nil {
		t.Fatalf("RecordJobEvent failed: %v", err)
	}
	if err := closedDB.RecordJobEvent(ctx, jCons.ID, "review_warnings", "w-rev", nil); err == nil {
		t.Fatal("expected RecordJobEvent error on closed DB")
	}
}
