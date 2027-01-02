package state

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStateBrowsePaginationAndFilters(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	baseTime := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	db.Now = func() time.Time { return baseTime }

	// Seed jobs across statuses/types.
	for i := 0; i < 12; i++ {
		baseTime = baseTime.Add(time.Minute)
		jt := JobTypeProposeKnowledge
		trust := "owner_trusted"
		if i%2 == 1 {
			jt = JobTypeIngestSource
			trust = "external_untrusted"
		}
		summary := "alpha_item"
		if i == 11 {
			summary = "100%_special"
		}
		j, _, err := db.EnqueueJob(ctx, EnqueueJobOpts{
			JobType: jt, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
			TrustLevel: trust, Summary: summary, PayloadJSON: `{}`, TargetPaths: []string{"wiki/entities/a.md"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 || i == 1 {
			if err := db.MarkJobAwaitingHuman(ctx, j.ID, "server", "review/"+j.ID, "", 0, "needs check"); err != nil {
				t.Fatal(err)
			}
		} else if i == 2 {
			_, err := db.Writer.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE id = ?`, StatusRevisionNeeded, j.ID)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	jPage1, err := db.ListJobsPage(ctx, JobListFilter{Page: 1, PerPage: 10})
	if err != nil {
		t.Fatal(err)
	}
	if jPage1.Total != 12 || jPage1.TotalPages != 2 || len(jPage1.Items) != 10 || jPage1.StatusCounts[StatusAwaitingHuman] != 2 {
		t.Fatalf("unexpected ListJobsPage p1: %+v", jPage1)
	}
	jPageClamped, err := db.ListJobsPage(ctx, JobListFilter{Status: StatusQueued, JobType: JobTypeIngestSource, Phase: PhaseCompile, Query: "100%", Page: 9, PerPage: 200})
	if err != nil || jPageClamped.Total != 1 || jPageClamped.Page != 1 || jPageClamped.PerPage != 100 {
		t.Fatalf("unexpected ListJobsPage escaped LIKE: %+v, %v", jPageClamped, err)
	}

	revRes, err := db.ListHumanReviewJobsPage(ctx, ReviewListFilter{Status: StatusAwaitingHuman, TrustLevel: "external_untrusted", JobType: JobTypeIngestSource, Query: "alpha_item", Page: 5})
	if err != nil || revRes.Total != 1 || revRes.Page != 1 {
		t.Fatalf("unexpected ListHumanReviewJobsPage: %+v, %v", revRes, err)
	}

	// Batches & quarantined targets.
	if _, err := db.CreateConsolidationBatch(ctx, "aaa", "bbb"); err != nil {
		t.Fatal(err)
	}
	batches, err := db.ListConsolidationBatchesPage(ctx, ConsolidationBatchRunning, 5, 5)
	if err != nil || batches.Total != 1 || batches.Page != 1 || batches.PerPage != 10 {
		t.Fatalf("unexpected ListConsolidationBatchesPage: %+v, %v", batches, err)
	}
	if _, err := db.Writer.ExecContext(ctx, `INSERT INTO consolidation_target_failures(target_key, failure_count, quarantined_at, last_error, updated_at) VALUES('k1', 3, '2027-01-01T00:00:00Z', 'boom_err', '2027-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	qRes, err := db.ListQuarantinedTargetsPage(ctx, "boom_err", 5, 10)
	if err != nil || qRes.Total != 1 || qRes.Page != 1 {
		t.Fatalf("unexpected ListQuarantinedTargetsPage: %+v, %v", qRes, err)
	}

	// PATs active / revoked / all.
	_, p1, err := db.CreatePAT(ctx, CreatePATOpts{Label: "active-one", Scopes: []string{"wiki:read"}, TrustLevel: "owner_trusted"})
	if err != nil {
		t.Fatal(err)
	}
	_, p2, err := db.CreatePAT(ctx, CreatePATOpts{Label: "revoked-one", Scopes: []string{"wiki:read"}, TrustLevel: "external_untrusted"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RevokePAT(ctx, p2.ID); err != nil {
		t.Fatal(err)
	}
	pActive, err := db.ListPATsPage(ctx, PATListFilter{TrustLevel: "owner_trusted", Query: p1.Label, Page: 5})
	if err != nil || pActive.Total != 1 || pActive.Page != 1 {
		t.Fatalf("unexpected ListPATsPage active: %+v, %v", pActive, err)
	}
	pRev, err := db.ListPATsPage(ctx, PATListFilter{Status: "revoked"})
	if err != nil || pRev.Total != 1 || pRev.Items[0].Label != "revoked-one" {
		t.Fatalf("unexpected ListPATsPage revoked: %+v, %v", pRev, err)
	}
	pAll, err := db.ListPATsPage(ctx, PATListFilter{Status: "all"})
	if err != nil || pAll.Total != 2 {
		t.Fatalf("unexpected ListPATsPage all: %+v, %v", pAll, err)
	}

	// OAuth clients active / revoked / all.
	if _, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "c-act", ClientName: "Active Client", ClientKind: ClientKindStatic,
		RedirectURIs: []string{"https://a.example/cb"}, AllowedScopes: []string{"wiki:read"}, TrustLevel: "owner_trusted",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.UpsertOAuthClient(ctx, UpsertOAuthClientOpts{
		ClientID: "c-rev", ClientName: "Revoked Client", ClientKind: ClientKindCIMD,
		RedirectURIs: []string{"https://b.example/cb"}, AllowedScopes: []string{"wiki:read"}, TrustLevel: "external_untrusted",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RevokeOAuthClient(ctx, "c-rev"); err != nil {
		t.Fatal(err)
	}
	cAct, err := db.ListOAuthClientsPage(ctx, OAuthClientListFilter{TrustLevel: "owner_trusted", Kind: ClientKindStatic, Query: "Active", Page: 5})
	if err != nil || cAct.Total != 1 || cAct.Page != 1 {
		t.Fatalf("unexpected ListOAuthClientsPage active: %+v, %v", cAct, err)
	}
	cRev, err := db.ListOAuthClientsPage(ctx, OAuthClientListFilter{Status: "revoked"})
	if err != nil || cRev.Total != 1 || cRev.Items[0].ClientID != "c-rev" {
		t.Fatalf("unexpected ListOAuthClientsPage revoked: %+v, %v", cRev, err)
	}
	cAll, err := db.ListOAuthClientsPage(ctx, OAuthClientListFilter{Status: "all"})
	if err != nil || cAll.Total != 2 {
		t.Fatalf("unexpected ListOAuthClientsPage all: %+v, %v", cAll, err)
	}
}
