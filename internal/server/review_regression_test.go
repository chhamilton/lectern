package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
)

func TestM3CritiqueRegressions_StaleFailSquashApproveBadRejectTargetPathsReconcileAndSyncSkip(t *testing.T) {
	ctx := context.Background()

	var ghMu sync.Mutex
	var prBodies []string
	prState := "open"

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghMu.Lock()
		defer ghMu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/wiki/pulls":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			prBodies = append(prBodies, req["body"])
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 1, "state": prState, "merged": false,
				"html_url": "https://github.com/acme/wiki/pull/1", "title": req["title"],
				"head": map[string]string{"ref": req["head"], "sha": "s1"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/pulls/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 1, "state": prState, "merged": false,
				"html_url": "https://github.com/acme/wiki/pull/1", "title": "PR 1",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/wiki/pulls/1":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["body"] != "" {
				prBodies = append(prBodies, req["body"])
			}
			if req["state"] != "" {
				prState = req["state"]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 1, "state": prState, "merged": false,
				"html_url": "https://github.com/acme/wiki/pull/1",
			})
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer ghSrv.Close()

	bareRemote := filepath.Join(t.TempDir(), "crit-origin.git")
	runGitCmd(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "main", bareRemote)

	inst, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		WorkerSecret:        "crit-sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           true,
		GitHubRepo:          "acme/wiki",
		GitHubToken:         "gh-tok",
		GitHubAPIURL:        ghSrv.URL,
		GitHubOwnerID:       777,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	runGitCmd(t, inst.Config.RepoRoot, "remote", "add", "origin", bareRemote)
	runGitCmd(t, inst.Config.RepoRoot, "push", "-u", "origin", "main")

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}

	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// 1. M3-P0-1: Stale worker w1 /fail after w2 re-leased job MUST return 409 Conflict and preserve w2's worktree!
	enq1, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Stale Fail Guard", ClaimsMarkdown: "Facts.", SelfAuthored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("w1 claim = %d", code)
	}
	// Simulate lease expiry reaping w1, then w2 claims and writes work in worktree.
	_, _ = inst.Coordinator.ReapExpiredLeases(ctx, inst.Coordinator.nowUTC().Add(10*inst.Coordinator.LeaseDuration))
	if code, _ := callCtrl("/internal/jobs/claim", `{"worker_id":"w2","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("w2 claim = %d", code)
	}
	w2File := filepath.Join(inst.Config.WorktreesRoot, enq1.ChangeID, "wiki/concepts/w2-active.md")
	_ = markdown.WriteFileAtomic(w2File, []byte("# Active W2 File\n"))

	code, failBody := callCtrl("/internal/jobs/"+enq1.ChangeID+"/fail", `{"worker_id":"w1","error":"delayed cancel","retryable":true}`)
	if code != http.StatusConflict {
		t.Fatalf("M3-P0-1: expected 409 Conflict on stale w1 /fail, got %d %s", code, failBody)
	}
	if _, serr := os.Stat(w2File); serr != nil {
		t.Fatalf("M3-P0-1: stale w1 /fail deleted w2's active worktree file: %v", serr)
	}
	// Cleanly finish w2 as noop so mutator slot is free.
	_ = os.Remove(w2File)
	if code, body := callCtrl("/internal/jobs/"+enq1.ChangeID+"/complete", `{"worker_id":"w2"}`); code != http.StatusOK {
		t.Fatalf("w2 complete = %d %s", code, body)
	}

	// 2. M3-P1-5: Normal Tier A commit updates sync_state.last_origin_sha so SyncGitHubPRs does zero redundant work.
	headBeforePatch, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	seedBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Sync cursor check.", Tags: []string{"sync"}, Title: "Sync Cursor", Type: "concept", Updated: "2026-12-31",
	}, "# Sync Cursor\n\nBody.\n")
	patchOut, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/sync-cursor.md", BaseCommit: headBeforePatch, UpdatedMarkdown: string(seedBytes), Reason: "seed sync cursor",
	})
	if err != nil {
		t.Fatal(err)
	}
	if lastSyncSHA, _ := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastOriginSHA); lastSyncSHA != patchOut.ResultCommit {
		t.Fatalf("M3-P1-5: expected last_origin_sha updated to %s after Tier A commit, got %q", patchOut.ResultCommit, lastSyncSHA)
	}

	// 3. M3-P1-3, M3-P1-4, M3-P2-2, M3-P0-2:
	//    - Escalate a job to Tier C: verify jobs.target_paths includes compiled wiki/ page (M3-P1-3),
	//      idle worktrees/<id> directory is removed after committing review/<id> (M3-P2-2),
	//      and fallback PR body diff metrics from main...review/<id> are non-zero (M3-P2-2).
	//    - Run a pr_revision turn (creating a 2nd commit on review/<id>): verify original EscalationReason
	//      is preserved (M3-P1-4).
	//    - Approve via ApproveReviewJob: verify multi-commit review/<id> is SQUASHED into strictly 1 commit on main (M3-P0-2)!
	enq2, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Multi Revision Squash", ClaimsMarkdown: "External claim.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = callCtrl("/internal/jobs/claim", `{"worker_id":"w-c","roles":["compile"]}`)
	wt2 := filepath.Join(inst.Config.WorktreesRoot, enq2.ChangeID)
	_ = markdown.WriteFileAtomic(filepath.Join(wt2, "wiki/concepts/multi-rev.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + enq2.RawPath},
		Status: "active", Summary: "Draft 1.", Tags: []string{"rev"}, Title: "Multi Rev", Type: "concept", Updated: "2026-12-31",
	}, "# Multi Rev\n\nDraft one.\n"))
	_, _ = callCtrl("/internal/jobs/"+enq2.ChangeID+"/complete", `{"worker_id":"w-c"}`)
	_, _ = callCtrl("/internal/jobs/claim", `{"worker_id":"w-r","roles":["review"]}`)
	_, _ = callCtrl("/internal/jobs/"+enq2.ChangeID+"/complete", `{"worker_id":"w-r","agent_output_json":{"verdict":"escalate_human","summary":"Original Tier B Escalation Reason"}}`)

	tierCJob, _, _ := inst.StateDB.GetJob(ctx, enq2.ChangeID)
	hasCompiledTarget := false
	for _, tp := range tierCJob.TargetPaths {
		if tp == "wiki/concepts/multi-rev.md" {
			hasCompiledTarget = true
		}
	}
	if !hasCompiledTarget {
		t.Fatalf("M3-P1-3: expected compiled wiki/concepts/multi-rev.md in Tier C job.TargetPaths, got %v", tierCJob.TargetPaths)
	}
	if _, serr := os.Stat(wt2); !os.IsNotExist(serr) {
		t.Fatalf("M3-P2-2: expected idle Tier C worktree directory %s removed after committing review/%s", wt2, enq2.ChangeID)
	}
	ghMu.Lock()
	firstPRBody := ""
	if len(prBodies) > 0 {
		firstPRBody = prBodies[len(prBodies)-1]
	}
	ghMu.Unlock()
	if strings.Contains(firstPRBody, "+0 / -0") {
		t.Fatalf("M3-P2-2: expected non-zero fallback diff metrics in PR body:\n%s", firstPRBody)
	}

	// Schedule & complete a pr_revision (appending a 2nd commit onto review/<id>).
	_ = inst.StateDB.SchedulePRRevision(ctx, enq2.ChangeID, tierCJob.PayloadJSON, 1, 0, 0)
	_, _ = callCtrl("/internal/jobs/claim", `{"worker_id":"w-pr","roles":["compile"]}`)
	_ = markdown.WriteFileAtomic(filepath.Join(wt2, "wiki/concepts/multi-rev.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + enq2.RawPath},
		Status: "active", Summary: "Draft 2.", Tags: []string{"rev"}, Title: "Multi Rev", Type: "concept", Updated: "2026-12-31",
	}, "# Multi Rev\n\nDraft two revised.\n"))
	_, _ = callCtrl("/internal/jobs/"+enq2.ChangeID+"/complete", `{"worker_id":"w-pr"}`)

	afterRevJob, _, _ := inst.StateDB.GetJob(ctx, enq2.ChangeID)
	if !strings.Contains(afterRevJob.ReviewNotes, "Original Tier B Escalation Reason") {
		t.Fatalf("M3-P1-4: pr_revision overwrote original ReviewNotes: got %q", afterRevJob.ReviewNotes)
	}

	// Test M3-P1-2 before approving: POST /api/v1/reviews/{id}/reject with malformed JSON MUST return 400 and NOT reject the job!
	adminPAT, _, _ := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "crit-admin", Scopes: []string{auth.ScopeAdmin}, TrustLevel: auth.TrustOwnerTrusted,
	})
	apiSrv := httptest.NewServer(inst.PublicHandler)
	defer apiSrv.Close()

	badRejReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/reviews/"+enq2.ChangeID+"/reject", strings.NewReader("{malformed-json"))
	badRejReq.Header.Set("Authorization", "Bearer "+adminPAT)
	badRejReq.Header.Set("Content-Type", "application/json")
	badRejResp, err := http.DefaultClient.Do(badRejReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badRejResp.Body.Close()
	if badRejResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("M3-P1-2: expected 400 Bad Request on malformed JSON to /reject, got %d", badRejResp.StatusCode)
	}

	// Now approve the 2-commit review/<id> branch and assert strictly 1 commit added to main (M3-P0-2)!
	preApproveMain, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	if _, err := inst.Coordinator.ApproveReviewJob(ctx, enq2.ChangeID, "owner", ""); err != nil {
		t.Fatalf("ApproveReviewJob failed: %v", err)
	}
	commitsAdded, err := inst.Coordinator.Repo.RevListCount(ctx, inst.Config.RepoRoot, preApproveMain+"..HEAD")
	if err != nil || commitsAdded != 1 {
		t.Fatalf("M3-P0-2: expected multi-revision Tier C approval to squash into 1 commit on main, got %d (%v)", commitsAdded, err)
	}

	// 4. M3-P1-2: Rebase conflict on /api/v1/reviews/{id}/approve returns 409 Conflict with redacted host paths!
	baseForConflict, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	jConf, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Conflict Review", PayloadJSON: `{}`, BaseCommit: baseForConflict,
	})
	wtConf := filepath.Join(inst.Config.WorktreesRoot, jConf.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtConf, "review/"+jConf.ID, baseForConflict)
	_ = markdown.WriteFileAtomic(filepath.Join(wtConf, "wiki/concepts/sync-cursor.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "PR side.", Tags: []string{"sync"}, Title: "Sync Cursor", Type: "concept", Updated: "2026-12-31",
	}, "# Sync Cursor\n\nPR conflicting line.\n"))
	_, _ = inst.Coordinator.Repo.CommitAll(ctx, wtConf, "wiki(review): conflict\n")
	_ = inst.Coordinator.Repo.RemoveWorktree(ctx, wtConf, "")
	_ = inst.StateDB.MarkJobAwaitingHuman(ctx, jConf.ID, "server", "review/"+jConf.ID, "", 0, "conflict test")

	// Advance main on sync-cursor.md to create conflict.
	_, err = inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/sync-cursor.md", BaseCommit: baseForConflict, BaseFileSHA256: markdown.SHA256Hex(seedBytes),
		UpdatedMarkdown: string(makePageBytes(t, markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
			Status: "stub", Summary: "Main side.", Tags: []string{"sync"}, Title: "Sync Cursor", Type: "concept", Updated: "2026-12-31",
		}, "# Sync Cursor\n\nMain conflicting line.\n")),
		Reason: "advance main conflict",
	})
	if err != nil {
		t.Fatal(err)
	}
	confReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/reviews/"+jConf.ID+"/approve", nil)
	confReq.Header.Set("Authorization", "Bearer "+adminPAT)
	confResp, err := http.DefaultClient.Do(confReq)
	if err != nil {
		t.Fatal(err)
	}
	var confBuf bytes.Buffer
	_, _ = confBuf.ReadFrom(confResp.Body)
	_ = confResp.Body.Close()
	if confResp.StatusCode != http.StatusConflict || strings.Contains(confBuf.String(), inst.Config.DataDir) {
		t.Fatalf("M3-P1-2: expected 409 Conflict with redacted host paths, got %d %s", confResp.StatusCode, confBuf.String())
	}
	_, _ = inst.Coordinator.RejectReviewJob(ctx, jConf.ID, "owner", "cleanup conflict")

	// 5. M3-P1-3 part 2: External commit pushed to origin/main while pre-receive blocks Generated-Sync push
	// MUST still reconcile index.db immediately for the pulled commit!
	extClone := filepath.Join(t.TempDir(), "ext-push-clone")
	runGitCmd(t, filepath.Dir(extClone), "clone", bareRemote, extClone)
	_ = os.WriteFile(filepath.Join(extClone, "wiki/concepts/ext-pulled.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Pulled before push error.", Tags: []string{"ext"}, Title: "Ext Pulled", Type: "concept", Updated: "2026-12-31",
	}, "# Ext Pulled\n\nUniquePulledKeywordToken.\n"), 0o644)
	runGitCmd(t, extClone, "add", "-A")
	runGitCmd(t, extClone, "commit", "-m", "external direct commit")
	runGitCmd(t, extClone, "push", "origin", "main")

	hookPath := filepath.Join(bareRemote, "hooks", "pre-receive")
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'block generated sync push' >&2\nexit 1\n"), 0o755)
	_, _ = inst.Coordinator.SyncGitHubPRs(ctx)
	_ = os.Remove(hookPath)

	pulledHits, err := inst.IndexDB.Search(ctx, index.SearchOpts{Query: "UniquePulledKeywordToken", Limit: 5})
	if err != nil || len(pulledHits) != 1 {
		t.Fatalf("M3-P1-3: expected index.db reconciled to pulled commit even when Generated-Sync push failed, got %+v (%v)", pulledHits, err)
	}

	// 6. M3-P2-3: Negative GitHubOwnerID rejected at startup; zero GitHubOwnerID succeeds fail-closed with warning.
	if _, err := New(ctx, Config{
		DataDir: t.TempDir(), WorkerSecret: "s", GitHubRepo: "acme/wiki", GitHubToken: "tok", GitHubOwnerID: -5,
	}); err == nil {
		t.Fatal("M3-P2-3: expected negative GitHubOwnerID to be rejected by server.New")
	}
	zeroOwnerInst, err := New(ctx, Config{
		DataDir: t.TempDir(), WorkerSecret: "s", GitHubRepo: "acme/wiki", GitHubToken: "tok", GitHubAPIURL: ghSrv.URL, GitHubOwnerID: 0,
	})
	if err != nil {
		t.Fatalf("M3-P2-3: expected zero GitHubOwnerID fail-closed startup to succeed, got %v", err)
	}
	_ = zeroOwnerInst.Close()
	// 7. M3-P1-2 (413 oversized /reject + 422 Tier 1 invalid /approve), M3-P1-4 (lagging pr_revision rebase + closed-PR skip),
	//    and M3-P2-2 (deleted-path fallback diff metrics).
	jT1Bad, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Tier 1 Bad Review", PayloadJSON: `{}`,
	})
	curMain, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	wtBad := filepath.Join(inst.Config.WorktreesRoot, jT1Bad.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtBad, "review/"+jT1Bad.ID, curMain)
	_ = os.Remove(filepath.Join(wtBad, "wiki/concepts/ext-pulled.md")) // exercises D status in computeReviewBranchDiffMetrics
	_ = markdown.WriteFileAtomic(filepath.Join(wtBad, "wiki/concepts/bad-t1.md"), []byte("no frontmatter\n"))
	_, _ = inst.Coordinator.Repo.CommitAll(ctx, wtBad, "wiki(review): bad t1 + delete\n")
	_ = inst.Coordinator.Repo.RemoveWorktree(ctx, wtBad, "")
	_ = inst.StateDB.MarkJobAwaitingHuman(ctx, jT1Bad.ID, "server", "review/"+jT1Bad.ID, "", 1, "t1 exhausted")

	// Closed PR #1 (closed during ApproveReviewJob above): publishTierCPR(nil) checks GetPullRequest and skips force-push!
	t1JobRec, _, _ := inst.StateDB.GetJob(ctx, jT1Bad.ID)
	inst.Coordinator.publishTierCPR(ctx, t1JobRec, nil)
	if dm := inst.Coordinator.computeReviewBranchDiffMetrics(ctx, "review/"+jT1Bad.ID, ""); dm == nil || len(dm.DeletedPaths) != 1 {
		t.Fatalf("M3-P2-2: expected deleted path in computeReviewBranchDiffMetrics, got %+v", dm)
	}

	// 413 Request Entity Too Large on >4 MiB /reject body.
	bigRejReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/reviews/"+jT1Bad.ID+"/reject",
		strings.NewReader(`{"reason":"`+strings.Repeat("x", (4<<20)+1024)+`"}`))
	bigRejReq.Header.Set("Authorization", "Bearer "+adminPAT)
	bigRejResp, err := http.DefaultClient.Do(bigRejReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigRejResp.Body.Close()
	if bigRejResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("M3-P1-2: expected 413 on >4 MiB /reject body, got %d", bigRejResp.StatusCode)
	}

	// 422 Unprocessable Entity on Tier 1 invalid /approve.
	badAppReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/reviews/"+jT1Bad.ID+"/approve", nil)
	badAppReq.Header.Set("Authorization", "Bearer "+adminPAT)
	badAppResp, err := http.DefaultClient.Do(badAppReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badAppResp.Body.Close()
	if badAppResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("M3-P1-2: expected 422 Unprocessable Entity on Tier 1 invalid /approve, got %d", badAppResp.StatusCode)
	}

	// Advance main on an unrelated file, schedule pr_revision on jT1Bad, and verify prepareClaimedJob cleanly rebases onto new main HEAD!
	_, err = inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/unrelated-advance.md", BaseCommit: curMain,
		UpdatedMarkdown: string(makePageBytes(t, markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
			Status: "stub", Summary: "Advance main.", Tags: []string{"sync"}, Title: "Unrelated Advance", Type: "concept", Updated: "2026-12-31",
		}, "# Unrelated Advance\n\nNew main page.\n")),
		Reason: "advance main before pr_revision",
	})
	if err != nil {
		t.Fatal(err)
	}
	newMainHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	_ = inst.StateDB.SchedulePRRevision(ctx, jT1Bad.ID, `{}`, 2, 0, 0)
	if code, _ := callCtrl("/internal/jobs/claim", `{"worker_id":"w-rebase-pr","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("expected w-rebase-pr claim 200, got %d", code)
	}
	rebasedJob, _, _ := inst.StateDB.GetJob(ctx, jT1Bad.ID)
	if rebasedJob.BaseCommit != newMainHead {
		t.Fatalf("M3-P1-4: expected lagging pr_revision worktree rebased onto new main HEAD %s, got %s", newMainHead, rebasedJob.BaseCommit)
	}
	_, _ = callCtrl("/internal/jobs/"+jT1Bad.ID+"/fail", `{"worker_id":"w-rebase-pr","error":"abort test","retryable":false}`)
	_ = fmt.Sprint()
}

func TestV9Audit_P02_NonMainBranchReviewDiffSquashApproveAndPRBase(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var capturedBase string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			var req struct {
				Base string `json:"base"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			capturedBase = req.Base
			mu.Unlock()
			_, _ = w.Write([]byte(`{"number":9,"state":"open","html_url":"https://github.com/acme/wiki/pull/9"}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer ghSrv.Close()

	bareRemote := filepath.Join(t.TempDir(), "trunk-origin.git")
	runGitCmd(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "trunk", bareRemote)

	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")
	if _, err := index.BootstrapRepoWithBranch(ctx, repoDir, "trunk", true); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "remote", "add", "origin", bareRemote)
	runGitCmd(t, repoDir, "push", "-u", "origin", "trunk")

	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           true,
		GitBranch:           "trunk",
		GitHubRepo:          "acme/wiki",
		GitHubToken:         "tok",
		GitHubAPIURL:        ghSrv.URL,
		GitHubOwnerID:       777,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	enq, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Trunk Review Squash", ClaimsMarkdown: "External claim.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	baseHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// Commit 1 on review branch via Tier C escalation (no main branch exists!).
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	p1 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Draft 1.", Tags: []string{"t"}, Title: "Trunk Page", Type: "concept", Updated: "2026-12-31",
	}, "# Trunk Page\n\nDraft 1.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/trunk-page.md"), p1)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"r1","verdict":"escalate_human","summary":"needs human","findings":[]}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}

	// Check GitHub PR base branch was "trunk".
	mu.Lock()
	gotBase := capturedBase
	mu.Unlock()
	if gotBase != "trunk" {
		t.Fatalf("ADOPT-P0-2: expected GitHub PR base=\"trunk\", got %q", gotBase)
	}

	// Add a 2nd commit on review/<id> to test squash onto trunk.
	revBranch := "review/" + enq.ChangeID
	tmpWT := filepath.Join(t.TempDir(), "rev2")
	runGitCmd(t, repoDir, "worktree", "add", tmpWT, revBranch)
	p2 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Draft 2.", Tags: []string{"t"}, Title: "Trunk Page", Type: "concept", Updated: "2026-12-31",
	}, "# Trunk Page\n\nDraft 2 final.\n")
	_ = os.WriteFile(filepath.Join(tmpWT, "wiki/concepts/trunk-page.md"), p2, 0o644)
	runGitCmd(t, tmpWT, "add", "-A")
	runGitCmd(t, tmpWT, "commit", "-m", "second revision")
	runGitCmd(t, tmpWT, "push", "--force", "origin", revBranch)
	runGitCmd(t, repoDir, "worktree", "remove", "--force", tmpWT)

	// GetReviewDiff must succeed without refs/heads/main!
	diff, err := inst.Coordinator.GetReviewDiff(ctx, enq.ChangeID)
	if err != nil || !strings.Contains(diff.UnifiedDiff, "Draft 2 final.") {
		t.Fatalf("ADOPT-P0-2: GetReviewDiff on trunk failed: diff=%+v err=%v", diff, err)
	}

	// ApproveReviewJob must squash both commits into strictly 1 commit on trunk.
	res, err := inst.Coordinator.ApproveReviewJob(ctx, enq.ChangeID, "cli:owner", "")
	if err != nil {
		t.Fatalf("ADOPT-P0-2: ApproveReviewJob on trunk failed: %v", err)
	}
	cntStr := strings.TrimSpace(runGitCmd(t, repoDir, "rev-list", "--count", baseHead+".."+res.ResultCommit))
	if cntStr != "1" {
		t.Fatalf("ADOPT-P0-2: expected exactly 1 squashed commit on trunk, got %s", cntStr)
	}
}
