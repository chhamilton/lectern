package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/web"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func setupR12AwaitingHumanReview(t *testing.T, relPath string, content []byte) (*Instance, *auth.Principal, string, string) {
	t.Helper()
	ctx := context.Background()
	inst, owner := newR11TestInstance(t)
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Seed", ContentMarkdown: "Seed source.",
	}); err != nil {
		t.Fatal(err)
	}
	ctrl := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, body string) (int, string) {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		ctrl.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	var cr workerapi.ClaimResponse
	code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`)
	if code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &cr)
	wtPath := filepath.Join(inst.Config.WorktreesRoot, cr.JobID)
	target := filepath.Join(wtPath, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/"+cr.JobID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+cr.JobID+"/complete", `{"worker_id":"r1","agent_output_json":{"verdict":"escalate_human","summary":"needs review","findings":[]}}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}
	revSHA, err := inst.Coordinator.Repo.RefSHA(ctx, "review/"+cr.JobID)
	if err != nil || revSHA == "" {
		t.Fatalf("resolve review branch SHA: sha=%q err=%v", revSHA, err)
	}
	return inst, owner, cr.JobID, revSHA
}

func TestR12P01_ReviewDiffStatusGateAndExpectedCommit(t *testing.T) {
	ctx := context.Background()
	pageBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Initial.", Tags: []string{"test"}, Title: "Gate Page", Type: "concept", Updated: "2026-12-31",
	}, "# Gate Page\n\nInitial body.\n")
	inst, owner, jobID, revSHA := setupR12AwaitingHumanReview(t, "wiki/concepts/gate-page.md", pageBytes)

	adminH := inst.Coordinator.NewAdminReviewHandler()
	callAdmin := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), owner))
		adminH.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Mismatched expected_review_commit on revise and approve must return 409 Conflict.
	staleSHA := strings.Repeat("0", len(revSHA))
	if code, out := callAdmin(http.MethodPost, "/api/v1/reviews/"+jobID+"/revise",
		fmt.Sprintf(`{"comment":"Fix typo","expected_review_commit":"%s"}`, staleSHA)); code != http.StatusConflict {
		t.Fatalf("R12-P0-1: expected 409 on stale expected_review_commit for revise, got %d (%s)", code, out)
	}
	if code, out := callAdmin(http.MethodPost, "/api/v1/reviews/"+jobID+"/approve",
		fmt.Sprintf(`{"expected_review_commit":"%s"}`, staleSHA)); code != http.StatusConflict {
		t.Fatalf("R12-P0-1: expected 409 on stale expected_review_commit for approve, got %d (%s)", code, out)
	}

	// Transition job to queued (e.g. during in-flight pr_revision); GetReviewDiff must fail with ErrInvalidReviewState (409).
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, jobID, "pat:owner", ReviseReviewRequest{Comment: "Trigger revision"}); err != nil {
		t.Fatalf("ReviseReviewJob: %v", err)
	}
	if _, err := inst.Coordinator.GetReviewDiff(ctx, jobID); !errors.Is(err, ErrInvalidReviewState) {
		t.Fatalf("R12-P0-1: expected ErrInvalidReviewState from GetReviewDiff on queued job, got %v", err)
	}
	if code, out := callAdmin(http.MethodGet, "/api/v1/reviews/"+jobID+"/diff", ""); code != http.StatusConflict {
		t.Fatalf("R12-P0-1: expected HTTP 409 from GET /api/v1/reviews/{id}/diff on queued job, got %d (%s)", code, out)
	}
}

func TestR12P02_GetReviewDiffBinaryAndAggregateCap(t *testing.T) {
	ctx := context.Background()
	bin := append([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe}, bytes.Repeat([]byte("A"), 32)...)
	inst, _, jobID, revSHA := setupR12AwaitingHumanReview(t, "wiki/concepts/binary-blob.bin", bin)

	// Add 3 large markdown files (~1.7 MiB each -> > 4 MiB aggregate budget) on a temp worktree on review/<id>.
	tmpWT := filepath.Join(inst.Config.WorktreesRoot, "seed-large-"+jobID)
	if err := inst.Coordinator.Repo.CreateWorktree(ctx, tmpWT, "review/"+jobID, revSHA); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Coordinator.Repo.RemoveWorktree(ctx, tmpWT, "") }()
	bigPayload := strings.Repeat("x", (17*1024*1024)/10) // ~1.7 MiB
	for i := 0; i < 3; i++ {
		p := filepath.Join(tmpWT, fmt.Sprintf("wiki/concepts/large-%d.md", i))
		if err := os.WriteFile(p, []byte(bigPayload), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := inst.Coordinator.Repo.CommitAll(ctx, tmpWT, "add large files"); err != nil {
		t.Fatal(err)
	}

	diff, err := inst.Coordinator.GetReviewDiff(ctx, jobID)
	if err != nil {
		t.Fatalf("GetReviewDiff: %v", err)
	}
	foundBin := false
	totalBytes := 0
	oversizedCount := 0
	for _, f := range diff.Files {
		totalBytes += len(f.BaseRaw) + len(f.ProposedRaw)
		if f.Oversized {
			oversizedCount++
		}
		if f.Path == "wiki/concepts/binary-blob.bin" {
			foundBin = true
			if f.ProposedRaw != "" || f.BaseRaw != "" {
				t.Fatalf("R12-P0-2: expected binary file raw contents omitted, got len=%d", len(f.ProposedRaw))
			}
		}
	}
	if !foundBin {
		t.Fatalf("expected binary-blob.bin in diff.Files, got %+v", diff.Files)
	}
	if oversizedCount == 0 || totalBytes > 4<<20 {
		t.Fatalf("R12-P0-2: expected aggregate snapshot cap <= 4 MiB with oversized files, got totalBytes=%d oversized=%d", totalBytes, oversizedCount)
	}
}

func TestR12P13_ReviseAllowsFileLevelCommentOnBadSlug(t *testing.T) {
	ctx := context.Background()
	inst, _ := newR11TestInstance(t)
	j, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat",
		AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, Summary: "bad slug",
		PayloadJSON: `{}`, TargetPaths: []string{"wiki/concepts/Bad_Name.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	headSHA, err := inst.Coordinator.Repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tmpWT := filepath.Join(inst.Config.WorktreesRoot, "bad-slug-"+j.ID)
	if err := inst.Coordinator.Repo.CreateWorktree(ctx, tmpWT, "review/"+j.ID, headSHA); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Coordinator.Repo.RemoveWorktree(ctx, tmpWT, "") }()
	pageBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Bad slug.", Tags: []string{"test"}, Title: "Bad Name", Type: "concept", Updated: "2026-12-31",
	}, "# Bad Name\n\nBody.\n")
	abs := filepath.Join(tmpWT, "wiki/concepts/Bad_Name.md")
	_ = os.MkdirAll(filepath.Dir(abs), 0o755)
	if err := os.WriteFile(abs, pageBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Coordinator.Repo.CommitAll(ctx, tmpWT, "add bad slug"); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.MarkJobAwaitingHuman(ctx, j.ID, "server", "review/"+j.ID, "", 0, "T1-SLUG"); err != nil {
		t.Fatal(err)
	}
	jobID := j.ID

	// File-level comment (line == 0) on a T1-SLUG-invalid path under wiki/concepts/* should be allowed.
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, jobID, "pat:owner", ReviseReviewRequest{
		Path:    "wiki/concepts/Bad_Name.md",
		Line:    0,
		Comment: "Rename this file to lowercase kebab-case.",
	}); err != nil {
		t.Fatalf("R12-P1-3: expected file-level comment (line=0) on bad-slug wiki file to succeed, got %v", err)
	}
	// Line-level comment (line > 0) on a T1-SLUG-invalid path must still be rejected.
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, jobID, "pat:owner", ReviseReviewRequest{
		Path:    "wiki/concepts/Bad_Name.md",
		Line:    2,
		Comment: "Line comment on bad slug.",
	}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("R12-P1-3: expected line>0 on bad-slug file rejected, got %v", err)
	}
}

func TestR12P14_WebConsolidationAdapterAndBatchFinalization(t *testing.T) {
	ctx := context.Background()
	inst, _ := newR11TestInstance(t)
	planner, err := consolidate.NewPlanner(consolidate.Config{
		Repo:     inst.Coordinator.Repo,
		RepoRoot: inst.Coordinator.RepoRoot,
		StateDB:  inst.StateDB,
		IndexDB:  inst.IndexDB,
	})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := inst.StateDB.CreateConsolidationBatch(ctx, "aaa111", "bbb222")
	if err != nil {
		t.Fatal(err)
	}
	j, _, _, err := inst.StateDB.UpsertConsolidationJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: "r12-orphan-1", BatchID: batch.ID,
		JobType: state.JobTypeConsolidateOrphans, SubmittedBy: "system", Provider: "system",
		AuthMethod: "system", TrustLevel: auth.TrustOwnerTrusted, Summary: "orphan batch",
		PayloadJSON: `{}`, TargetPaths: []string{"wiki/concepts/a.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = 'merged', result_commit = 'ccc333' WHERE id = ?`, j.ID); err != nil {
		t.Fatal(err)
	}

	// Verify quarantine clearing via adapter.
	if _, err := inst.StateDB.Writer.ExecContext(ctx,
		`INSERT INTO consolidation_target_failures(target_key, failure_count, quarantined_at, last_error, updated_at) VALUES('qt-r12', 3, '2026-12-20T00:00:00Z', 'boom', '2026-12-20T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	adapter := &webConsolidationAdapter{planner: planner, db: inst.StateDB}
	list, err := adapter.ListConsolidationBatches(ctx, 10)
	if err != nil || len(list) != 1 || list[0].Status != "completed" {
		t.Fatalf("expected ListConsolidationBatches to finalize batch to completed, got %+v err=%v", list, err)
	}
	if err := adapter.UnquarantineTarget(ctx, "qt-r12"); err != nil {
		t.Fatalf("UnquarantineTarget: %v", err)
	}
	if qts, err := adapter.ListQuarantinedTargets(ctx); err != nil || len(qts) != 0 {
		t.Fatalf("expected qt-r12 cleared, got %+v err=%v", qts, err)
	}

	// Seed a second running batch with a completed child job and hit GET /admin/jobs?tab=batches.
	batch2, err := inst.StateDB.CreateConsolidationBatch(ctx, "ddd444", "eee555")
	if err != nil {
		t.Fatal(err)
	}
	j2, _, _, err := inst.StateDB.UpsertConsolidationJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: "r12-orphan-2", BatchID: batch2.ID,
		JobType: state.JobTypeConsolidateOrphans, SubmittedBy: "system", Provider: "system",
		AuthMethod: "system", TrustLevel: auth.TrustOwnerTrusted, Summary: "orphan batch 2",
		PayloadJSON: `{}`, TargetPaths: []string{"wiki/concepts/b.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = 'merged', result_commit = 'fff666' WHERE id = ?`, j2.ID); err != nil {
		t.Fatal(err)
	}

	rawSess, _, err := inst.StateDB.CreateSession(ctx, "sub-1", "owner@example.com", 3600e9)
	if err != nil {
		t.Fatal(err)
	}
	sessName, _, _ := auth.CookieNames("https://wiki.example.com")
	webH := web.NewHandler(web.Config{
		RepoRoot:      inst.Config.RepoRoot,
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       inst.StateDB,
		IndexDB:       inst.IndexDB,
		Consolidation: adapter,
		Sessions:      &r12SessionAuth{cookieName: sessName, store: &stateOIDCStoreAdapter{db: inst.StateDB}},
	})
	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs?tab=batches", nil)
	req.AddCookie(&http.Cookie{Name: sessName, Value: rawSess})
	webH.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/jobs?tab=batches = %d %s", rec.Code, rec.Body.String())
	}
	gotB2, err := inst.StateDB.ListConsolidationBatches(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range gotB2 {
		if b.ID == batch2.ID && b.Status == "running" {
			t.Fatalf("R12-P1-4: expected GET /admin/jobs?tab=batches to finalize batch %s, still %q", batch2.ID, b.Status)
		}
	}
}

type r12SessionAuth struct {
	cookieName string
	store      *stateOIDCStoreAdapter
}

func (s *r12SessionAuth) Configured() bool { return true }
func (s *r12SessionAuth) AuthenticateRequest(r *http.Request) (*auth.SessionView, *auth.Principal) {
	c, err := r.Cookie(s.cookieName)
	if err != nil {
		return nil, nil
	}
	sv, err := s.store.VerifySession(r.Context(), c.Value)
	if err != nil {
		return nil, nil
	}
	return sv, &auth.Principal{
		ActorID: "oidc:" + sv.Subject, Provider: "oidc", AuthMethod: "session",
		TrustLevel: auth.TrustOwnerTrusted, Scopes: []string{auth.ScopeRead, auth.ScopeAdmin}, GrantID: "session:" + sv.Subject,
	}
}
