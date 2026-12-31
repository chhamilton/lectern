package consolidate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
)

func writeWikiPage(t *testing.T, repoRoot, rel string, fm markdown.WikiFrontmatter, body string) {
	t.Helper()
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(repoRoot, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, append(hdr, []byte(body)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlannerValidationErrors(t *testing.T) {
	ctx := context.Background()
	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	if _, err := NewPlanner(Config{}); err == nil {
		t.Fatal("expected error for missing RepoRoot")
	}
	if _, err := NewPlanner(Config{RepoRoot: t.TempDir()}); err == nil {
		t.Fatal("expected error for nil IndexDB")
	}
	if _, err := NewPlanner(Config{RepoRoot: t.TempDir(), IndexDB: idxDB}); err == nil {
		t.Fatal("expected error for nil StateDB")
	}
}

func TestPlannerGeneratesBoundedMicroJobsDeduplicatesQuarantinesAndAdvancesCursor(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	repo, err := index.BootstrapRepo(ctx, repoRoot, true)
	if err != nil {
		t.Fatal(err)
	}

	rawRel := "raw/2026/12/src--11111111.md"
	rawAbs := filepath.Join(repoRoot, filepath.FromSlash(rawRel))
	_ = os.MkdirAll(filepath.Dir(rawAbs), 0o755)
	_ = os.WriteFile(rawAbs, []byte("---\ningested_at: 2026-12-31T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: owner_trusted\n---\nSource text.\n"), 0o644)

	// 1. Oversized page (>350 lines) triggering consolidate_split.
	var bigBody strings.Builder
	bigBody.WriteString("# Oversized Topic\n\nLinks to [N1](../concepts/n1.md), [N2](../concepts/n2.md), [N3](../concepts/n3.md), [N4](../concepts/n4.md).\n")
	bigBody.WriteString("Red links: [R1](../concepts/r1.md) [R2](../concepts/r2.md) [R3](../concepts/r3.md) [R4](../concepts/r4.md) [R5](../concepts/r5.md) [R6](../concepts/r6.md).\n")
	for i := 0; i < 360; i++ {
		fmt.Fprintf(&bigBody, "Line %d detailing distributed consensus trade-offs.\n", i)
	}
	writeWikiPage(t, repoRoot, "wiki/concepts/oversized.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "Large concept page.", Tags: []string{"systems"}, Title: "Oversized Topic", Type: "concept", Updated: "2026-12-31",
	}, bigBody.String())

	// 2. Four 1-hop neighbors linked from oversized.md -> produces 2 contradiction clusters (max 4 pages each).
	for i := 1; i <= 4; i++ {
		writeWikiPage(t, repoRoot, fmt.Sprintf("wiki/concepts/n%d.md", i), markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
			Status: "stub", Summary: fmt.Sprintf("Neighbor %d.", i), Tags: []string{"systems"}, Title: fmt.Sprintf("Neighbor %d", i), Type: "concept", Updated: "2026-12-31",
		}, fmt.Sprintf("# Neighbor %d\n\nLinked concept.\n", i))
	}

	// 3. Five orphan concepts (0 inbound links) -> batched into 4 + 1 = 2 jobs; hub orphan is excluded!
	for i := 1; i <= 5; i++ {
		writeWikiPage(t, repoRoot, fmt.Sprintf("wiki/concepts/orphan-%d.md", i), markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
			Status: "stub", Summary: fmt.Sprintf("Orphan %d.", i), Tags: []string{"misc"}, Title: fmt.Sprintf("Orphan %d", i), Type: "concept", Updated: "2026-12-31",
		}, fmt.Sprintf("# Orphan %d\n\nUnlinked page.\n", i))
	}
	writeWikiPage(t, repoRoot, "wiki/hubs/top-hub.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "Hub page.", Tags: []string{"misc"}, Title: "Top Hub", Type: "hub", Updated: "2026-12-31",
	}, "# Top Hub\n\nTop-level hub.\n")

	if _, err := index.GenerateIndices(repoRoot); err != nil {
		t.Fatal(err)
	}
	sha1, err := repo.CommitAll(ctx, repoRoot, "seed consolidation corpus")
	if err != nil {
		t.Fatal(err)
	}

	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if err := idxDB.RebuildFull(ctx, repoRoot, sha1); err != nil {
		t.Fatal(err)
	}

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	stDB.Now = func() time.Time { return now }

	notified := 0
	planner, err := NewPlanner(Config{
		RepoRoot:        repoRoot,
		Repo:            repo,
		IndexDB:         idxDB,
		StateDB:         stDB,
		MaxBatchRetries: 3,
		OnJobsEnqueued:  func() { notified++ },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Run 1: spawns split (1) + contradictions (2) + redlinks (2: 5 + 1) + orphans (2: 4 + 1) = 7 bounded micro-jobs.
	res1, err := planner.Run(ctx, false)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if res1.Status != "enqueued" || res1.Batch == nil || notified != 1 {
		t.Fatalf("unexpected Run 1 result: %+v notified=%d", res1, notified)
	}
	jobs, err := stDB.ListJobsByBatch(ctx, res1.Batch.ID)
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for _, j := range jobs {
		counts[j.JobType]++
		if !strings.HasPrefix(j.IdempotencyKey, j.JobType+":") {
			t.Fatalf("expected content-addressed idempotency key prefix %s:, got %q", j.JobType, j.IdempotencyKey)
		}
		if j.JobType == state.JobTypeConsolidateContradictions && len(j.TargetPaths) > MaxContradictionClusterSize {
			t.Fatalf("contradiction cluster exceeded cap %d: %v", MaxContradictionClusterSize, j.TargetPaths)
		}
		if j.JobType == state.JobTypeConsolidateRedlinks && len(j.TargetPaths) > MaxRedlinksPerJob {
			t.Fatalf("redlink batch exceeded cap %d: %v", MaxRedlinksPerJob, j.TargetPaths)
		}
		if j.JobType == state.JobTypeConsolidateOrphans {
			if len(j.TargetPaths) > MaxOrphansPerJob {
				t.Fatalf("orphan batch exceeded cap %d: %v", MaxOrphansPerJob, j.TargetPaths)
			}
			for _, tp := range j.TargetPaths {
				if tp == "wiki/hubs/top-hub.md" {
					t.Fatal("hub page must not be queued as orphan")
				}
			}
		}
	}
	if counts[state.JobTypeConsolidateSplit] != 1 ||
		counts[state.JobTypeConsolidateContradictions] != 2 ||
		counts[state.JobTypeConsolidateRedlinks] != 2 ||
		counts[state.JobTypeConsolidateOrphans] != 2 {
		t.Fatalf("unexpected micro-job counts: %+v", counts)
	}

	// Calling Run while batch 1 is still active returns status="running" without duplicating batches.
	resRunning, err := planner.Run(ctx, true)
	if err != nil || resRunning.Status != "running" {
		t.Fatalf("expected running guard, got %+v (%v)", resRunning, err)
	}

	// Simulate partial success: mark all jobs committed EXCEPT the split job (fails 3x -> quarantined).
	var splitJobID string
	for _, j := range jobs {
		if j.JobType == state.JobTypeConsolidateSplit {
			splitJobID = j.ID
			claimed, _ := stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w", Roles: []string{"compile"}})
			// Claim until we hit splitJobID (mark others committed via direct transition or claim loop).
			for claimed != nil && claimed.ID != splitJobID {
				_ = stDB.MarkJobCommitted(ctx, claimed.ID, "server", "A", "c-ok", claimed.TargetPaths)
				claimed, _ = stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w", Roles: []string{"compile"}})
			}
			if claimed == nil || claimed.ID != splitJobID {
				t.Fatalf("failed to claim split job %s", splitJobID)
			}
			_, _, _ = stDB.FailOrRequeueLease(ctx, splitJobID, "w", "split failed 1", false)
			break
		}
	}
	// Mark any remaining queued jobs committed.
	for {
		c, _ := stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w", Roles: []string{"compile"}})
		if c == nil {
			break
		}
		_ = stDB.MarkJobCommitted(ctx, c.ID, "server", "A", "c-ok", c.TargetPaths)
	}

	// First finalize: partial_failed, cursor does NOT advance!
	fin1, _, adv1, err := planner.EvaluateRunningBatches(ctx)
	if err != nil || adv1 || fin1.Status != state.ConsolidationBatchPartialFailed {
		t.Fatalf("expected partial_failed, got %+v adv=%v err=%v", fin1, adv1, err)
	}

	// Retry 2 and Retry 3: only the failed split job is retried (6 succeeded jobs deduplicated!).
	for attempt := 2; attempt <= 3; attempt++ {
		resRetry, err := planner.Run(ctx, false)
		if err != nil {
			t.Fatalf("attempt %d Run failed: %v", attempt, err)
		}
		if resRetry.Status != "enqueued" || len(resRetry.SpawnedJobIDs) != 1 || resRetry.DeduplicatedCount != 6 {
			t.Fatalf("attempt %d expected 1 retry & 6 deduplicated, got %+v", attempt, resRetry)
		}
		c, _ := stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w", Roles: []string{"compile"}})
		if c == nil || c.ID != splitJobID {
			t.Fatalf("attempt %d expected split job %s reclaimed, got %+v", attempt, splitJobID, c)
		}
		_, _, _ = stDB.FailOrRequeueLease(ctx, splitJobID, "w", fmt.Sprintf("split failed %d", attempt), false)
		fin, qKeys, adv, err := planner.EvaluateRunningBatches(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if attempt == 2 && (adv || fin.Status != state.ConsolidationBatchPartialFailed) {
			t.Fatalf("attempt 2 expected partial_failed, got %+v adv=%v", fin, adv)
		}
		if attempt == 3 && (!adv || len(qKeys) != 1 || fin.Status != state.ConsolidationBatchCompletedWithQuarantine) {
			t.Fatalf("attempt 3 expected completed_with_quarantine + cursor advance, got %+v q=%v adv=%v", fin, qKeys, adv)
		}
	}

	// Subsequent non-forced Run sees last_consolidation_sha == HEAD -> noop!
	resNoop, err := planner.Run(ctx, false)
	if err != nil || resNoop.Status != "noop" {
		t.Fatalf("expected noop when cursor == HEAD, got %+v (%v)", resNoop, err)
	}

	// Subsequent forced Run sees 1 quarantined + 6 deduplicated -> noop (zero new batches/jobs).
	resForceNoop, err := planner.Run(ctx, true)
	if err != nil || resForceNoop.Status != "noop" || len(resForceNoop.QuarantinedKeys) != 1 || resForceNoop.DeduplicatedCount != 6 {
		t.Fatalf("expected forced noop with 1 quarantined & 6 dedup, got %+v (%v)", resForceNoop, err)
	}

	// Incremental diff commit touching ONLY a single new standalone concept page -> advances cursor cleanly with 1 orphan job,
	// and when that job transitions to awaiting_human (open Tier C PR), cursor advances immediately!
	writeWikiPage(t, repoRoot, "wiki/concepts/incremental-new.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Incremental page.", Tags: []string{"new"}, Title: "Incremental New", Type: "concept", Updated: "2026-12-31",
	}, "# Incremental New\n\nAdded after sha1.\n")
	sha2, err := repo.CommitAll(ctx, repoRoot, "add incremental concept")
	if err != nil {
		t.Fatal(err)
	}
	if err := idxDB.ApplyIncremental(ctx, repoRoot, sha2, []index.FileChange{{Status: "A", Path: "wiki/concepts/incremental-new.md"}}); err != nil {
		t.Fatal(err)
	}
	resInc, err := planner.Run(ctx, false)
	if err != nil || resInc.Status != "enqueued" || len(resInc.ChangedPages) != 1 || len(resInc.SpawnedJobIDs) != 1 {
		t.Fatalf("unexpected incremental Run result: %+v (%v)", resInc, err)
	}
	if err := stDB.MarkJobAwaitingHuman(ctx, resInc.SpawnedJobIDs[0], "server", "review/"+resInc.SpawnedJobIDs[0], "", 0, "tier c pr"); err != nil {
		t.Fatal(err)
	}
	finInc, _, advInc, err := planner.EvaluateRunningBatches(ctx)
	if err != nil || !advInc || finInc.Status != state.ConsolidationBatchCompleted {
		t.Fatalf("expected awaiting_human to advance incremental cursor, got %+v adv=%v err=%v", finInc, advInc, err)
	}
	if cur, _ := stDB.GetSyncState(ctx, state.SyncKeyLastConsolidationSHA); cur != sha2 {
		t.Fatalf("expected cursor=%s, got %s", sha2, cur)
	}

	// Non-wiki commit advances cursor cleanly via noop with AdvancedCursorTo.
	_ = os.WriteFile(filepath.Join(repoRoot, "NOTES.txt"), []byte("docs\n"), 0o644)
	sha3, err := gitops.NewRepo(repoRoot).CommitAll(ctx, repoRoot, "non-wiki note")
	if err != nil {
		t.Fatal(err)
	}
	resDocOnly, err := planner.Run(ctx, false)
	if err != nil || resDocOnly.Status != "noop" || resDocOnly.AdvancedCursorTo != sha3 {
		t.Fatalf("expected non-wiki commit to advance cursor to %s, got %+v (%v)", sha3, resDocOnly, err)
	}

	// Consolidation-authored commit (with Submitted-By: consolidation-planner) must not self-trigger a new batch.
	writeWikiPage(t, repoRoot, "wiki/concepts/incremental-new.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "Incremental page linked.", Tags: []string{"new"}, Title: "Incremental New", Type: "concept", Updated: "2026-12-31",
	}, "# Incremental New\n\nUpdated by consolidation linking [Top Hub](../hubs/top-hub.md).\n")
	sha4, err := repo.CommitAll(ctx, repoRoot, "wiki: link orphan page\n\nSubmitted-By: "+PlannerActor+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := idxDB.ApplyIncremental(ctx, repoRoot, sha4, []index.FileChange{{Status: "M", Path: "wiki/concepts/incremental-new.md"}}); err != nil {
		t.Fatal(err)
	}
	resSelf, err := planner.Run(ctx, false)
	if err != nil || resSelf.Status != "noop" || resSelf.AdvancedCursorTo != sha4 {
		t.Fatalf("expected consolidation-authored commit not to self-trigger and to advance cursor to %s, got %+v (%v)", sha4, resSelf, err)
	}

	// M5-P0-4: Planner.Run reconciles a lagging IndexDB before planning (commit not applied to idxDB yet).
	writeWikiPage(t, repoRoot, "wiki/concepts/unindexed-new.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Unindexed page.", Tags: []string{"new"}, Title: "Unindexed New", Type: "concept", Updated: "2026-12-31",
	}, "# Unindexed New\n\nCommitted without pre-reconciling index.db.\n")
	sha5, err := repo.CommitAll(ctx, repoRoot, "add unindexed concept")
	if err != nil {
		t.Fatal(err)
	}
	resLag, err := planner.Run(ctx, false)
	if err != nil || resLag.Status != "enqueued" || len(resLag.SpawnedJobIDs) != 1 || resLag.TargetSHA != sha5 {
		t.Fatalf("M5-P0-4: expected lagging index.db reconciled automatically before planning, got %+v (%v)", resLag, err)
	}
	_ = stDB.MarkJobCommitted(ctx, resLag.SpawnedJobIDs[0], "server", "A", "c-lag", nil)
	_, _, _, _ = planner.EvaluateRunningBatches(ctx)

	// M5-P1-1: (a) Deleting target wiki page triggers consolidate_redlinks for unmodified caller;
	//          (b) Removing link from A to B (leaving B orphaned) triggers consolidate_orphans for B.
	writeWikiPage(t, repoRoot, "wiki/concepts/link-holder.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Holder.", Tags: []string{"x"}, Title: "Link Holder", Type: "concept", Updated: "2026-12-31",
	}, "# Link Holder\n\nLinks to [Target](../concepts/del-target.md) and [Lonely](../concepts/lonely-b.md).\n")
	writeWikiPage(t, repoRoot, "wiki/concepts/del-target.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Target.", Tags: []string{"x"}, Title: "Del Target", Type: "concept", Updated: "2026-12-31",
	}, "# Del Target\n\nTo be deleted.\n")
	writeWikiPage(t, repoRoot, "wiki/concepts/lonely-b.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Lonely B.", Tags: []string{"x"}, Title: "Lonely B", Type: "concept", Updated: "2026-12-31",
	}, "# Lonely B\n\nWill lose its sole inbound link.\n")
	_, _ = repo.CommitAll(ctx, repoRoot, "seed link-holder graph")
	rSeed, err := planner.Run(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, jid := range rSeed.SpawnedJobIDs {
		_ = stDB.MarkJobCommitted(ctx, jid, "server", "A", "c-seed", nil)
	}
	_, _, _, _ = planner.EvaluateRunningBatches(ctx)

	_ = os.Remove(filepath.Join(repoRoot, "wiki/concepts/del-target.md"))
	writeWikiPage(t, repoRoot, "wiki/concepts/link-holder.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "stub", Summary: "Holder.", Tags: []string{"x"}, Title: "Link Holder", Type: "concept", Updated: "2026-12-31",
	}, "# Link Holder\n\nStill links to [Target](../concepts/del-target.md) but removed lonely link.\n")
	_, _ = repo.CommitAll(ctx, repoRoot, "delete target and unlink lonely-b")
	rDel, err := planner.Run(ctx, false)
	if err != nil || rDel.Status != "enqueued" || rDel.Batch == nil {
		t.Fatalf("M5-P1-1: expected enqueued batch after delete+unlink, got %+v (%v)", rDel, err)
	}
	delJobs, _ := stDB.ListJobsByBatch(ctx, rDel.Batch.ID)
	var sawRed, sawOrphanB bool
	for _, j := range delJobs {
		if j.JobType == state.JobTypeConsolidateRedlinks {
			for _, tp := range j.TargetPaths {
				if tp == "wiki/concepts/del-target.md" {
					sawRed = true
				}
			}
		}
		if j.JobType == state.JobTypeConsolidateOrphans {
			for _, tp := range j.TargetPaths {
				if tp == "wiki/concepts/lonely-b.md" {
					sawOrphanB = true
				}
			}
		}
		_ = stDB.MarkJobCommitted(ctx, j.ID, "server", "A", "c-del", nil)
	}
	_, _, _, _ = planner.EvaluateRunningBatches(ctx)
	if !sawRed || !sawOrphanB {
		t.Fatalf("M5-P1-1: expected sawRed=%v sawOrphanB=%v, jobs=%+v", sawRed, sawOrphanB, delJobs)
	}
}

func TestPlannerTrustClampingHubExclusionAndMaxJobsPerBatch(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	repo, err := index.BootstrapRepo(ctx, repoRoot, true)
	if err != nil {
		t.Fatal(err)
	}
	extRaw := "raw/2026/12/ext--deadbeef.md"
	extAbs := filepath.Join(repoRoot, filepath.FromSlash(extRaw))
	_ = os.MkdirAll(filepath.Dir(extAbs), 0o755)
	_ = os.WriteFile(extAbs, []byte("---\ningested_at: 2026-12-31T00:00:00Z\nsubmitted_by: owner\ntitle: Ext\ntrust_level: external_untrusted\n---\nUntrusted data.\n"), 0o644)

	ownRaw := "raw/2026/12/own--cafebabe.md"
	ownAbs := filepath.Join(repoRoot, filepath.FromSlash(ownRaw))
	_ = os.WriteFile(ownAbs, []byte("---\ningested_at: 2026-12-31T00:00:00Z\nsubmitted_by: owner\ntitle: Own\ntrust_level: owner_trusted\n---\nTrusted notes.\n"), 0o644)

	// Hub links to A and B (hub must NOT generate contradiction clusters with A/B!).
	writeWikiPage(t, repoRoot, "wiki/hubs/main-hub.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + ownRaw},
		Status: "active", Summary: "Hub.", Tags: []string{"h"}, Title: "Main Hub", Type: "hub", Updated: "2026-12-31",
	}, "# Main Hub\n\nSee [A](../concepts/a.md) and [B](../concepts/b.md).\n")
	writeWikiPage(t, repoRoot, "wiki/concepts/a.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + ownRaw},
		Status: "active", Summary: "Trusted A.", Tags: []string{"h"}, Title: "A", Type: "concept", Updated: "2026-12-31",
	}, "# A\n\nTrusted concept A.\n")
	writeWikiPage(t, repoRoot, "wiki/concepts/b.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + extRaw},
		Status: "active", Summary: "Untrusted B.", Tags: []string{"h"}, Title: "B", Type: "concept", Updated: "2026-12-31",
	}, "# B\n\nCites untrusted source.\n")
	// Add 2 extra orphans + missing red link so total jobs > MaxJobsPerBatch (1).
	writeWikiPage(t, repoRoot, "wiki/concepts/ext-orphan.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + extRaw},
		Status: "active", Summary: "Untrusted orphan.", Tags: []string{"h"}, Title: "Ext Orphan", Type: "concept", Updated: "2026-12-31",
	}, "# Ext Orphan\n\nSee [Missing](../concepts/nope.md).\n")
	writeWikiPage(t, repoRoot, "wiki/concepts/own-orphan.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + ownRaw},
		Status: "active", Summary: "Trusted orphan.", Tags: []string{"h"}, Title: "Own Orphan", Type: "concept", Updated: "2026-12-31",
	}, "# Own Orphan\n\nTrusted orphan.\n")
	sha, err := repo.CommitAll(ctx, repoRoot, "seed trust and hub test")
	if err != nil {
		t.Fatal(err)
	}
	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	planner, err := NewPlanner(Config{
		RepoRoot: repoRoot, Repo: repo, IndexDB: idxDB, StateDB: stDB, MaxJobsPerBatch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pass 1: capped to 1 job, Truncated=true, advance_cursor=false (cursor stays empty).
	r1, err := planner.Run(ctx, false)
	if err != nil || !r1.Truncated || len(r1.SpawnedJobIDs) != 1 || r1.Batch.AdvanceCursor {
		t.Fatalf("M5-P1-2: expected truncated 1-job batch without cursor advance, got %+v (%v)", r1, err)
	}
	j1, _, _ := stDB.GetJob(ctx, r1.SpawnedJobIDs[0])
	if j1.JobType == state.JobTypeConsolidateContradictions {
		t.Fatalf("M5-P1-2: hub-only links must not create contradiction cluster: %+v", j1)
	}
	if j1.JobType != state.JobTypeConsolidateRedlinks || j1.TrustLevel != "external_untrusted" || !j1.EscalateTierB {
		t.Fatalf("M5-P0-1: expected redlink job citing extRaw clamped to external_untrusted + EscalateTierB, got %+v", j1)
	}
	_ = stDB.MarkJobCommitted(ctx, j1.ID, "server", "B", "c1", nil)
	if _, _, adv, _ := planner.EvaluateRunningBatches(ctx); adv {
		t.Fatal("M5-P1-2: truncated batch 1 must not advance cursor")
	}
	// Pass 2: drains remaining orphan job and advances cursor to sha.
	r2, err := planner.Run(ctx, false)
	if err != nil || r2.Truncated || len(r2.SpawnedJobIDs) != 1 || !r2.Batch.AdvanceCursor {
		t.Fatalf("M5-P1-2: expected final draining batch, got %+v (%v)", r2, err)
	}
	j2, _, _ := stDB.GetJob(ctx, r2.SpawnedJobIDs[0])
	if j2.JobType != state.JobTypeConsolidateOrphans || j2.TrustLevel != "external_untrusted" || !j2.EscalateTierB {
		t.Fatalf("M5-P0-1: expected orphan batch containing ext-orphan clamped to external_untrusted + EscalateTierB, got %+v", j2)
	}
	_ = stDB.MarkJobCommitted(ctx, j2.ID, "server", "B", "c2", nil)
	if _, _, adv2, _ := planner.EvaluateRunningBatches(ctx); !adv2 {
		t.Fatal("M5-P1-2: expected final batch to advance cursor")
	}
	if cur, _ := stDB.GetSyncState(ctx, state.SyncKeyLastConsolidationSHA); cur != sha {
		t.Fatalf("expected cursor=%s, got %q", sha, cur)
	}
}
