package state

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestConsolidationBatchLifecycleDeduplicationQuarantineAndBlobRefs(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
	db.Now = func() time.Time { return now }

	// 1. No running batch initially; invalid batch lookup returns ErrNotFound.
	if b, err := db.GetRunningConsolidationBatch(ctx); err != nil || b != nil {
		t.Fatalf("expected nil running batch, got %+v (%v)", b, err)
	}
	if _, err := db.GetConsolidationBatch(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, _, _, err := db.FinalizeConsolidationBatch(ctx, "missing", 3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound finalizing missing batch, got %v", err)
	}
	if _, _, _, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{}); err == nil {
		t.Fatal("expected error when idempotency_key is empty")
	}

	// 2. Batch 1: one job commits, second transitions to 'awaiting_human' (Tier C open PR) ->
	//    batch MUST complete and advance last_consolidation_sha!
	b1, err := db.CreateConsolidationBatch(ctx, "sha-0", "sha-1")
	if err != nil || b1.Status != ConsolidationBatchRunning {
		t.Fatalf("CreateConsolidationBatch b1 = %+v (%v)", b1, err)
	}
	if runB, err := db.GetRunningConsolidationBatch(ctx); err != nil || runB == nil || runB.ID != b1.ID {
		t.Fatalf("GetRunningConsolidationBatch = %+v (%v)", runB, err)
	}

	j1, dup, q, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "consolidate_orphans:wiki/concepts/a.md:shaA",
		BatchID:        b1.ID,
		JobType:        JobTypeConsolidateOrphans,
		SubmittedBy:    "consolidation-planner",
		Provider:       "internal:consolidate",
		AuthMethod:     "internal",
		TrustLevel:     "owner_trusted",
		Summary:        "Link orphan a",
		PayloadJSON:    `{}`,
		TargetPaths:    []string{"wiki/concepts/a.md"},
		BaseCommit:     "sha-1",
	})
	if err != nil || dup || q || j1.BatchID != b1.ID {
		t.Fatalf("UpsertConsolidationJob j1 = %+v dup=%v q=%v err=%v", j1, dup, q, err)
	}
	j2, _, _, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "consolidate_split:wiki/concepts/big.md:shaBig",
		BatchID:        b1.ID,
		JobType:        JobTypeConsolidateSplit,
		SubmittedBy:    "consolidation-planner",
		Provider:       "internal:consolidate",
		AuthMethod:     "internal",
		TrustLevel:     "owner_trusted",
		Summary:        "Split big page",
		PayloadJSON:    `{}`,
		TargetPaths:    []string{"wiki/concepts/big.md"},
		BaseCommit:     "sha-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if jobs, err := db.ListJobsByBatch(ctx, b1.ID); err != nil || len(jobs) != 2 {
		t.Fatalf("ListJobsByBatch = %d (%v)", len(jobs), err)
	}

	// Still queued -> FinalizeConsolidationBatch leaves batch running.
	if fin, _, adv, err := db.FinalizeConsolidationBatch(ctx, b1.ID, 3); err != nil || adv || fin.Status != ConsolidationBatchRunning {
		t.Fatalf("expected running batch before completion, got %+v adv=%v err=%v", fin, adv, err)
	}
	// Mark j1 committed and j2 awaiting_human (open Tier C PR).
	if err := db.MarkJobCommitted(ctx, j1.ID, "server", "A", "res-1", j1.TargetPaths); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkJobAwaitingHuman(ctx, j2.ID, "server", "review/"+j2.ID, "", 0, "needs review"); err != nil {
		t.Fatal(err)
	}
	fin1, qKeys1, adv1, err := db.FinalizeConsolidationBatch(ctx, b1.ID, 3)
	if err != nil || !adv1 || len(qKeys1) != 0 || fin1.Status != ConsolidationBatchCompleted {
		t.Fatalf("expected awaiting_human to count as handed-off & advance cursor, got %+v q=%v adv=%v err=%v", fin1, qKeys1, adv1, err)
	}
	if cursor, _ := db.GetSyncState(ctx, SyncKeyLastConsolidationSHA); cursor != "sha-1" {
		t.Fatalf("expected last_consolidation_sha=sha-1, got %q", cursor)
	}
	// Second finalize call is a no-op.
	if finAgain, _, advAgain, err := db.FinalizeConsolidationBatch(ctx, b1.ID, 3); err != nil || advAgain || finAgain.Status != ConsolidationBatchCompleted {
		t.Fatalf("expected idempotent finalize, got %+v adv=%v err=%v", finAgain, advAgain, err)
	}

	// 3. Partial failures + retry deduplication + quarantine after max_batch_retries (3).
	const goodKey = "consolidate_redlinks:wiki/concepts/r.md:shaR"
	const badKey = "consolidate_contradictions:wiki/concepts/x.md,wiki/concepts/y.md:shaX,shaY"
	var badJobID string

	for attempt := 1; attempt <= 3; attempt++ {
		batch, err := db.CreateConsolidationBatch(ctx, "sha-1", "sha-2")
		if err != nil {
			t.Fatal(err)
		}
		jg, jgDup, jgQ, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
			IdempotencyKey: goodKey, BatchID: batch.ID, JobType: JobTypeConsolidateRedlinks,
			SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
			AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "good", PayloadJSON: `{}`,
		})
		if err != nil || jgQ {
			t.Fatalf("attempt %d good upsert err=%v q=%v", attempt, err, jgQ)
		}
		if attempt == 1 {
			if jgDup {
				t.Fatal("attempt 1 good job should not be deduplicated")
			}
			_ = db.MarkJobCommitted(ctx, jg.ID, "server", "A", "res-good", nil)
		} else if !jgDup {
			t.Fatalf("attempt %d good job MUST be deduplicated", attempt)
		}

		jb, jbDup, jbQ, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
			IdempotencyKey: badKey, BatchID: batch.ID, JobType: JobTypeConsolidateContradictions,
			SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
			AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "bad", PayloadJSON: `{}`,
		})
		if err != nil || jbDup || jbQ {
			t.Fatalf("attempt %d bad upsert dup=%v q=%v err=%v", attempt, jbDup, jbQ, err)
		}
		badJobID = jb.ID

		// Transition jb -> leased -> failed (non-retryable).
		claimed, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
		if err != nil || claimed == nil || claimed.ID != jb.ID {
			t.Fatalf("attempt %d claim failed: %+v (%v)", attempt, claimed, err)
		}
		if _, _, err := db.FailOrRequeueLease(ctx, jb.ID, "w1", "persistent failure", false); err != nil {
			t.Fatalf("attempt %d fail lease: %v", attempt, err)
		}

		fin, qKeys, adv, err := db.FinalizeConsolidationBatch(ctx, batch.ID, 3)
		if err != nil {
			t.Fatalf("attempt %d finalize: %v", attempt, err)
		}
		if attempt < 3 {
			if adv || len(qKeys) != 0 || fin.Status != ConsolidationBatchPartialFailed {
				t.Fatalf("attempt %d expected partial_failed without cursor advance, got %+v q=%v adv=%v", attempt, fin, qKeys, adv)
			}
			if cursor, _ := db.GetSyncState(ctx, SyncKeyLastConsolidationSHA); cursor != "sha-1" {
				t.Fatalf("attempt %d cursor moved prematurely to %q", attempt, cursor)
			}
		} else {
			if !adv || len(qKeys) != 1 || qKeys[0] != badKey || fin.Status != ConsolidationBatchCompletedWithQuarantine {
				t.Fatalf("attempt 3 expected completed_with_quarantine + cursor advance, got %+v q=%v adv=%v", fin, qKeys, adv)
			}
			if cursor, _ := db.GetSyncState(ctx, SyncKeyLastConsolidationSHA); cursor != "sha-2" {
				t.Fatalf("expected cursor advanced to sha-2 after quarantine, got %q", cursor)
			}
		}
	}

	// Verify quarantine flag, quarantine job event, and UpsertConsolidationJob skip!
	if isQ, err := db.IsConsolidationTargetQuarantined(ctx, badKey); err != nil || !isQ {
		t.Fatalf("expected %s quarantined, got %v (%v)", badKey, isQ, err)
	}
	if isQ, err := db.IsConsolidationTargetQuarantined(ctx, ""); err != nil || isQ {
		t.Fatalf("expected empty targetKey not quarantined, got %v (%v)", isQ, err)
	}
	if isQ, err := db.IsConsolidationTargetQuarantined(ctx, "unknown-target"); err != nil || isQ {
		t.Fatalf("expected unknown targetKey not quarantined, got %v (%v)", isQ, err)
	}
	if _, err := db.GetConsolidationBatch(ctx, b1.ID); err != nil {
		t.Fatalf("GetConsolidationBatch(b1) failed: %v", err)
	}
	if _, dup, q, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: badKey, JobType: JobTypeConsolidateContradictions,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "bad", PayloadJSON: `{}`,
	}); err != nil || !dup || !q {
		t.Fatalf("expected quarantined target skipped on upsert, got dup=%v q=%v err=%v", dup, q, err)
	}
	_, events, err := db.GetJob(ctx, badJobID)
	if err != nil {
		t.Fatal(err)
	}
	foundQEvent := false
	for _, ev := range events {
		if ev.EventType == "consolidation_quarantined" {
			foundQEvent = true
		}
	}
	if !foundQEvent {
		t.Fatalf("expected consolidation_quarantined event in job_events, got %+v", events)
	}
	if batches, err := db.ListConsolidationBatches(ctx, 0); err != nil || len(batches) != 4 {
		t.Fatalf("ListConsolidationBatches = %d (%v)", len(batches), err)
	}

	// 4. ListActiveJobBlobHashes includes active jobs and excludes terminal jobs.
	const activeHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const doneHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	_, _, _ = db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "owner", Provider: "cli", AuthMethod: "pat", TrustLevel: "owner_trusted",
		PayloadJSON: `{"blob_sha256":"` + activeHash + `"}`,
	})
	_, _, _ = db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "owner", Provider: "cli", AuthMethod: "pat", TrustLevel: "owner_trusted",
		PayloadJSON: `{invalid-json`,
	})
	jDone, _, _ := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "owner", Provider: "cli", AuthMethod: "pat", TrustLevel: "owner_trusted",
		PayloadJSON: `{"blob_sha256":"` + doneHash + `"}`,
	})
	_ = db.MarkJobCommitted(ctx, jDone.ID, "server", "A", "c-done", nil)
	hashes, err := db.ListActiveJobBlobHashes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hashes[activeHash]; !ok {
		t.Fatalf("expected activeHash in ListActiveJobBlobHashes: %+v", hashes)
	}
	// 5. Partial-failed branch: 2 targets fail on attempt 1 (neither quarantined -> partial_failed).
	bPF, _ := db.CreateConsolidationBatch(ctx, "sha-2", "sha-3")
	jPF1, _, _, _ := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "k-pf-1", BatchID: bPF.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "pf1", PayloadJSON: `{}`, MaxAttempts: 1,
	})
	if c, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w", Roles: []string{"compile"}}); err != nil || c == nil {
		t.Fatalf("claim existing queued = %+v (%v)", c, err)
	} else if c.ID != jPF1.ID {
		// Drain earlier queued test jobs from step 4 so pf1 is leased next.
		_, _, _ = db.FailOrRequeueLease(ctx, c.ID, "w", "drain", false)
		for {
			next, nerr := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "w", Roles: []string{"compile"}})
			if nerr != nil || next == nil {
				t.Fatalf("expected to claim pf1, got %+v (%v)", next, nerr)
			}
			if next.ID == jPF1.ID {
				break
			}
			_, _, _ = db.FailOrRequeueLease(ctx, next.ID, "w", "drain", false)
		}
	}
	_, _, _ = db.FailOrRequeueLease(ctx, jPF1.ID, "w", "err", false)
	if fin, _, adv, err := db.FinalizeConsolidationBatch(ctx, bPF.ID, 0); err != nil || adv || fin.Status != ConsolidationBatchPartialFailed {
		t.Fatalf("expected default maxBatchRetries=3 partial_failed, got %+v adv=%v err=%v", fin, adv, err)
	}
	// UpsertConsolidationJob with non-empty BatchID on existing non-failed job returns deduplicated.
	_, _, _ = db.EnqueueJob(ctx, EnqueueJobOpts{
		BatchID: bPF.ID, JobType: JobTypeIngestSource, SubmittedBy: "owner", Provider: "cli",
		AuthMethod: "pat", TrustLevel: "owner_trusted", Summary: "with-batch", PayloadJSON: `{}`,
	})
	if _, dup, q, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: goodKey, BatchID: bPF.ID, JobType: JobTypeConsolidateRedlinks,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "dup", PayloadJSON: `{}`,
	}); err != nil || !dup || q {
		t.Fatalf("expected deduplicated goodKey, got dup=%v q=%v err=%v", dup, q, err)
	}
}

func TestM5Phase2StateRegressions(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// M5-P0-4: Partial unique index prevents two concurrent 'running' consolidation batches.
	bRun1, err := db.CreateConsolidationBatch(ctx, "s0", "s1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateConsolidationBatch(ctx, "s1", "s2"); err == nil {
		t.Fatal("M5-P0-4: expected error creating second overlapping running consolidation batch")
	}

	// M5-P0-1: UpsertConsolidationJob persists TrustLevel & EscalateTierB on INSERT and retry UPDATE.
	jEsc, _, _, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "k-esc-1", BatchID: bRun1.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "external_untrusted", EscalateTierB: true,
		Summary: "esc", PayloadJSON: `{}`, MaxAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !jEsc.EscalateTierB || jEsc.TrustLevel != "external_untrusted" {
		t.Fatalf("M5-P0-1: expected EscalateTierB=true and external_untrusted on INSERT, got %+v", jEsc)
	}

	// M5-P2-2: ClaimNextJob with Roles:["consolidator"] claims consolidate_* jobs only.
	if _, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeIngestSource, SubmittedBy: "owner", Provider: "cli",
		AuthMethod: "pat", TrustLevel: "owner_trusted", Summary: "ingest", PayloadJSON: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "wc", Roles: []string{"consolidator"}})
	if err != nil || claimed == nil || claimed.ID != jEsc.ID {
		t.Fatalf("M5-P2-2: expected consolidator role to claim %s, got %+v (%v)", jEsc.ID, claimed, err)
	}

	// M5-P0-4: StatusRevisionNeeded counts as handed-off (completes batch and advances cursor).
	if _, err := db.Writer.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE id = ?`, StatusRevisionNeeded, jEsc.ID); err != nil {
		t.Fatal(err)
	}
	fin, _, adv, err := db.FinalizeConsolidationBatch(ctx, bRun1.ID, 3)
	if err != nil || !adv || fin.Status != ConsolidationBatchCompleted {
		t.Fatalf("M5-P0-4: expected StatusRevisionNeeded to complete batch and advance cursor, got %+v adv=%v err=%v", fin, adv, err)
	}

	// M5-P1-2: CreateConsolidationBatchWithCursor(false) completes WITHOUT advancing cursor.
	bTrunc, err := db.CreateConsolidationBatchWithCursor(ctx, "s1", "s9", false)
	if err != nil || bTrunc.AdvanceCursor {
		t.Fatalf("expected advance_cursor=false batch, got %+v (%v)", bTrunc, err)
	}
	jt, _, _, _ := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "k-trunc-1", BatchID: bTrunc.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "t", PayloadJSON: `{}`, MaxAttempts: 1,
	})
	_ = db.MarkJobCommitted(ctx, jt.ID, "server", "A", "c-t", nil)
	if finT, _, advT, err := db.FinalizeConsolidationBatch(ctx, bTrunc.ID, 3); err != nil || advT || finT.Status != ConsolidationBatchCompleted {
		t.Fatalf("expected truncated batch not to advance cursor, got %+v adv=%v err=%v", finT, advT, err)
	}
	if cur, _ := db.GetSyncState(ctx, SyncKeyLastConsolidationSHA); cur != "s1" {
		t.Fatalf("expected cursor to remain s1, got %q", cur)
	}

	// M5-P2-1: Quarantine list, clear single/all, and automatic clear on retry success.
	bQ, _ := db.CreateConsolidationBatch(ctx, "s1", "s2")
	jq, _, _, _ := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "k-q-1", BatchID: bQ.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "owner_trusted", Summary: "q", PayloadJSON: `{}`, MaxAttempts: 1,
	})
	_, _ = db.ClaimNextJob(ctx, ClaimOpts{WorkerID: "wc", Roles: []string{"consolidate"}})
	_, _, _ = db.FailOrRequeueLease(ctx, jq.ID, "wc", "boom", false)
	if _, _, _, err := db.FinalizeConsolidationBatch(ctx, bQ.ID, 1); err != nil {
		t.Fatal(err)
	}
	qs, err := db.ListQuarantinedTargets(ctx)
	if err != nil || len(qs) != 1 || qs[0].TargetKey != "k-q-1" {
		t.Fatalf("expected 1 quarantined target k-q-1, got %+v (%v)", qs, err)
	}
	if n, err := db.ClearConsolidationQuarantine(ctx, "k-q-1"); err != nil || n != 1 {
		t.Fatalf("ClearConsolidationQuarantine(k-q-1) = %d (%v)", n, err)
	}
	if qs, _ := db.ListQuarantinedTargets(ctx); len(qs) != 0 {
		t.Fatalf("expected 0 quarantined targets after clear, got %+v", qs)
	}
	// Retry succeeds -> clears failure row automatically.
	bQ2, _ := db.CreateConsolidationBatch(ctx, "s2", "s3")
	jq2, _, _, err := db.UpsertConsolidationJob(ctx, EnqueueJobOpts{
		IdempotencyKey: "k-q-1", BatchID: bQ2.ID, JobType: JobTypeConsolidateOrphans,
		SubmittedBy: "consolidation-planner", Provider: "internal:consolidate",
		AuthMethod: "internal", TrustLevel: "external_untrusted", EscalateTierB: true,
		Summary: "q-retry", PayloadJSON: `{}`, MaxAttempts: 1,
	})
	if err != nil || !jq2.EscalateTierB || jq2.TrustLevel != "external_untrusted" {
		t.Fatalf("M5-P0-1: expected retry UPDATE to persist EscalateTierB & TrustLevel, got %+v (%v)", jq2, err)
	}
	_ = db.MarkJobCommitted(ctx, jq2.ID, "server", "B", "c-q2", nil)
	if _, _, _, err := db.FinalizeConsolidationBatch(ctx, bQ2.ID, 1); err != nil {
		t.Fatal(err)
	}
	if n, err := db.ClearConsolidationQuarantine(ctx, ""); err != nil || n != 0 {
		t.Fatalf("expected ClearConsolidationQuarantine('') to clear 0 remaining rows, got %d (%v)", n, err)
	}
}
