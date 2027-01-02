package state

import (
	"context"
	"path/filepath"
	"testing"
)

func TestR12P14_CountAndTargetPendingHelpers(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if n, err := db.CountJobs(ctx); err != nil || n != 0 {
		t.Fatalf("CountJobs empty = %d, %v", n, err)
	}
	if n, err := db.CountHumanReviewJobs(ctx); err != nil || n != 0 {
		t.Fatalf("CountHumanReviewJobs empty = %d, %v", n, err)
	}
	if n, err := db.CountActivePendingJobs(ctx); err != nil || n != 0 {
		t.Fatalf("CountActivePendingJobs empty = %d, %v", n, err)
	}
	if n, err := db.CountConsolidationBatches(ctx); err != nil || n != 0 {
		t.Fatalf("CountConsolidationBatches empty = %d, %v", n, err)
	}
	if n, err := db.CountQuarantinedTargets(ctx); err != nil || n != 0 {
		t.Fatalf("CountQuarantinedTargets empty = %d, %v", n, err)
	}
	if list, err := db.ListActivePendingForTarget(ctx, "   "); err != nil || len(list) != 0 {
		t.Fatalf("ListActivePendingForTarget blank = %+v, %v", list, err)
	}

	j1, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: "owner_trusted", Summary: "pg", PayloadJSON: `{}`, TargetPaths: []string{"wiki/entities/pg.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	j2, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
		JobType: JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: "owner_trusted", Summary: "pg-wal", PayloadJSON: `{}`, TargetPaths: []string{"wiki/entities/pg-wal.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Writer.ExecContext(ctx, `UPDATE jobs SET status = 'awaiting_human' WHERE id = ?`, j2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateConsolidationBatch(ctx, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Writer.ExecContext(ctx,
		`INSERT INTO consolidation_target_failures(target_key, failure_count, quarantined_at, last_error, updated_at) VALUES('q1', 3, '2026-12-31T00:00:00Z', 'err', '2026-12-31T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	if n, err := db.CountJobs(ctx); err != nil || n != 2 {
		t.Fatalf("CountJobs = %d, %v", n, err)
	}
	if n, err := db.CountHumanReviewJobs(ctx); err != nil || n != 1 {
		t.Fatalf("CountHumanReviewJobs = %d, %v", n, err)
	}
	if n, err := db.CountActivePendingJobs(ctx); err != nil || n != 2 {
		t.Fatalf("CountActivePendingJobs = %d, %v", n, err)
	}
	if n, err := db.CountConsolidationBatches(ctx); err != nil || n != 1 {
		t.Fatalf("CountConsolidationBatches = %d, %v", n, err)
	}
	if n, err := db.CountQuarantinedTargets(ctx); err != nil || n != 1 {
		t.Fatalf("CountQuarantinedTargets = %d, %v", n, err)
	}
	got, err := db.ListActivePendingForTarget(ctx, "wiki/entities/pg.md")
	if err != nil || len(got) != 1 || got[0].ID != j1.ID {
		t.Fatalf("ListActivePendingForTarget(pg.md) = %+v, %v", got, err)
	}
	if miss, err := db.ListActivePendingForTarget(ctx, "wiki/entities/none.md"); err != nil || len(miss) != 0 {
		t.Fatalf("ListActivePendingForTarget(none.md) = %+v, %v", miss, err)
	}
}
