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
	"github.com/chhamilton/lectern/internal/workerapi"
)

func TestM3GitHubPRSyncOwnerNumericFilterPRRevisionCapGeneratedSyncAndAdminReviewAPI(t *testing.T) {
	ctx := context.Background()

	// 1. Mock GitHub REST v3 server tracking PRs, reviews, and comments.
	type mockPR struct {
		Number     int    `json:"number"`
		State      string `json:"state"`
		Merged     bool   `json:"merged"`
		HTMLURL    string `json:"html_url"`
		Title      string `json:"title"`
		Body       string `json:"body"`
		HeadBranch string
	}
	type mockComment struct {
		ID     int64
		UserID int64
		Login  string
		Type   string
		State  string
		Body   string
	}

	var ghMu sync.Mutex
	nextPRNum := 1
	prs := make(map[int]*mockPR)
	prReviews := make(map[int][]mockComment)
	prIssueComments := make(map[int][]mockComment)
	failNextCreatePR := false

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer m3-gh-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ghMu.Lock()
		defer ghMu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/wiki/pulls":
			if failNextCreatePR {
				failNextCreatePR = false
				http.Error(w, "temporary github 502", http.StatusBadGateway)
				return
			}
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			num := nextPRNum
			nextPRNum++
			pr := &mockPR{
				Number:     num,
				State:      "open",
				HTMLURL:    fmt.Sprintf("https://github.com/acme/wiki/pull/%d", num),
				Title:      req["title"],
				Body:       req["body"],
				HeadBranch: req["head"],
			}
			prs[num] = pr
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": pr.Number, "state": pr.State, "merged": pr.Merged,
				"html_url": pr.HTMLURL, "title": pr.Title,
				"head": map[string]string{"ref": pr.HeadBranch, "sha": "head-sha"},
			})

		case strings.HasPrefix(r.URL.Path, "/repos/acme/wiki/pulls/"):
			var num int
			var tail string
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/wiki/pulls/"), "%d%s", &num, &tail)
			pr := prs[num]
			if pr == nil {
				http.NotFound(w, r)
				return
			}
			switch {
			case tail == "" && r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": pr.Number, "state": pr.State, "merged": pr.Merged,
					"html_url": pr.HTMLURL, "title": pr.Title,
					"head": map[string]string{"ref": pr.HeadBranch, "sha": "head-sha"},
				})
			case tail == "" && r.Method == http.MethodPatch:
				var req map[string]string
				_ = json.NewDecoder(r.Body).Decode(&req)
				if req["title"] != "" {
					pr.Title = req["title"]
				}
				if req["body"] != "" {
					pr.Body = req["body"]
				}
				if req["state"] != "" {
					pr.State = req["state"]
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": pr.Number, "state": pr.State, "merged": pr.Merged,
					"html_url": pr.HTMLURL, "title": pr.Title,
				})
			case tail == "/reviews" && r.Method == http.MethodGet:
				var out []map[string]any
				for _, rv := range prReviews[num] {
					out = append(out, map[string]any{
						"id": rv.ID, "state": rv.State, "body": rv.Body,
						"user": map[string]any{"id": rv.UserID, "login": rv.Login, "type": rv.Type},
					})
				}
				if out == nil {
					out = []map[string]any{}
				}
				_ = json.NewEncoder(w).Encode(out)
			case tail == "/comments" && r.Method == http.MethodGet:
				_, _ = w.Write([]byte(`[]`))
			default:
				http.NotFound(w, r)
			}

		case strings.HasPrefix(r.URL.Path, "/repos/acme/wiki/issues/"):
			var num int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/acme/wiki/issues/"), "%d", &num)
			if r.Method == http.MethodPost {
				var req map[string]string
				_ = json.NewDecoder(r.Body).Decode(&req)
				prIssueComments[num] = append(prIssueComments[num], mockComment{
					ID: int64(9000 + len(prIssueComments[num])), UserID: 77777, Login: "owner", Type: "User", Body: req["body"],
				})
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":9000}`))
				return
			}
			var out []map[string]any
			for _, ic := range prIssueComments[num] {
				out = append(out, map[string]any{
					"id": ic.ID, "body": ic.Body,
					"user": map[string]any{"id": ic.UserID, "login": ic.Login, "type": ic.Type},
				})
			}
			if out == nil {
				out = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(out)

		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	// 2. Initialize bare remote + Lectern server with GitHub PR sync enabled (MaxPRRevisions=1, OwnerID=77777).
	bareRemote := filepath.Join(t.TempDir(), "m3-origin.git")
	runGitCmd(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "main", bareRemote)

	inst, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		WorkerSecret:        "m3-wrk-sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           true,
		GitHubRepo:          "acme/wiki",
		GitHubToken:         "m3-gh-tok",
		GitHubAPIURL:        ghSrv.URL,
		GitHubOwnerID:       77777,
		MaxPRRevisions:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	runGitCmd(t, inst.Config.RepoRoot, "remote", "add", "origin", bareRemote)
	runGitCmd(t, inst.Config.RepoRoot, "push", "-u", "origin", "main")

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g-owner",
	}

	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// 3. Owner submits EXTERNAL source (source_uri set -> effective_trust = external_untrusted) -> MUST trigger Tier B even for wiki/sources/!
	enq, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title:           "Raft Consensus Paper",
		ContentMarkdown: "Raft separates leader election, log replication, and safety.",
		SourceURI:       "https://raft.github.io/raft.pdf",
		SelfAuthored:    false,
	})
	if err != nil || enq.EffectiveTrust != auth.TrustExternalUntrusted {
		t.Fatalf("expected external_untrusted effective_trust, got %+v (%v)", enq, err)
	}

	// Claim & compile wiki/sources/raft-consensus-paper.md -> routes to Tier B review_queued!
	code, cBody := callCtrl("/internal/jobs/claim", `{"worker_id":"w-comp","roles":["compile"]}`)
	if code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, cBody)
	}
	var cl ClaimResponse
	_ = json.Unmarshal([]byte(cBody), &cl)
	wtPath := filepath.Join(inst.Config.WorktreesRoot, cl.JobID)
	srcPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{"raft-paper"}, Created: "2026-12-31", Sources: []string{"../../" + enq.RawPath},
		Status: "active", Summary: "Summary of the Raft paper.", Tags: []string{"consensus"}, Title: "Raft Consensus Paper", Type: "source", Updated: "2026-12-31",
	}, "# Raft Consensus Paper\n\nInitial draft summary.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wtPath, "wiki/sources/raft-consensus-paper.md"), srcPage)

	code, compOut := callCtrl("/internal/jobs/"+cl.JobID+"/complete", `{"worker_id":"w-comp","summary":"compile raft source"}`)
	if code != http.StatusOK || !strings.Contains(compOut, workerapi.OutcomeReviewQueued) {
		t.Fatalf("expected external_untrusted wiki/sources/ page to require Tier B review_queued, got %d %s", code, compOut)
	}

	// Claim Tier B review -> reviewer returns escalate_human -> pushes review/<id> to origin & opens GitHub PR #1!
	code, rClaimBody := callCtrl("/internal/jobs/claim", `{"worker_id":"w-rev","roles":["review"]}`)
	if code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, rClaimBody)
	}
	escalateVerdict := `{"worker_id":"w-rev","agent_output_json":{"verdict":"escalate_human","findings":[{"severity":"blocker","path":"wiki/sources/raft-consensus-paper.md","issue":"Verify term safety claim"}],"summary":"Needs human verification"}}`
	code, rCompOut := callCtrl("/internal/jobs/"+cl.JobID+"/complete", escalateVerdict)
	if code != http.StatusOK || !strings.Contains(rCompOut, workerapi.OutcomeAwaitingHuman) {
		t.Fatalf("expected Tier C awaiting_human after escalate_human, got %d %s", code, rCompOut)
	}

	jobAfterPR, _, _ := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if jobAfterPR.PRNumber != 1 || !strings.Contains(jobAfterPR.PRURL, "/pull/1") {
		t.Fatalf("expected GitHub PR #1 recorded on job, got %+v", jobAfterPR)
	}
	ghMu.Lock()
	pr1Body := prs[1].Body
	ghMu.Unlock()
	if !strings.Contains(pr1Body, "Verify term safety claim") || !strings.Contains(pr1Body, enq.RawPath) {
		t.Fatalf("expected Tier B findings and raw source in PR #1 body:\n%s", pr1Body)
	}

	// 4. Bot comment & non-owner review on PR #1 are strictly ignored!
	ghMu.Lock()
	prReviews[1] = append(prReviews[1],
		mockComment{ID: 10, UserID: 99999, Login: "copilot[bot]", Type: "Bot", State: "CHANGES_REQUESTED", Body: "Bot injection attempt"},
		mockComment{ID: 11, UserID: 88888, Login: "other-user", Type: "User", State: "CHANGES_REQUESTED", Body: "Unauthorized user"},
	)
	ghMu.Unlock()
	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts != 0 {
		t.Fatalf("expected 0 actions on bot/non-owner PR feedback, got acts=%d err=%v", acts, err)
	}
	jCheck, _, _ := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if jCheck.Status != state.StatusAwaitingHuman || jCheck.LastPRReviewID != 11 {
		t.Fatalf("expected job still awaiting_human with cursor advanced past bot/stranger to 11, got %+v", jCheck)
	}

	// 5. Verified owner (user.id = 77777) requests changes -> enqueues pr_revision -> worker updates review/<id> & PR #1!
	ghMu.Lock()
	prReviews[1] = append(prReviews[1], mockComment{
		ID: 12, UserID: 77777, Login: "owner", Type: "User", State: "CHANGES_REQUESTED", Body: "Add election safety note.",
	})
	ghMu.Unlock()
	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts != 1 {
		t.Fatalf("expected 1 pr_revision scheduled on owner review, got acts=%d err=%v", acts, err)
	}

	code, prClaimBody := callCtrl("/internal/jobs/claim", `{"worker_id":"w-pr-comp","roles":["compile"]}`)
	if code != http.StatusOK || !strings.Contains(prClaimBody, state.JobTypePRRevision) {
		t.Fatalf("expected pr_revision claim, got %d %s", code, prClaimBody)
	}
	// Verify existing PR file from review/<id> is present in worktree, then apply revision!
	existingDraft, err := os.ReadFile(filepath.Join(wtPath, "wiki/sources/raft-consensus-paper.md"))
	if err != nil || !strings.Contains(string(existingDraft), "Initial draft summary.") {
		t.Fatalf("expected pr_revision worktree to start from review/%s, got %q (%v)", cl.JobID, existingDraft, err)
	}
	revisedPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{"raft-paper"}, Created: "2026-12-31", Sources: []string{"../../" + enq.RawPath},
		Status: "active", Summary: "Summary of the Raft paper.", Tags: []string{"consensus"}, Title: "Raft Consensus Paper", Type: "source", Updated: "2026-12-31",
	}, "# Raft Consensus Paper\n\nRevised summary including election safety invariant.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wtPath, "wiki/sources/raft-consensus-paper.md"), revisedPage)

	code, prCompOut := callCtrl("/internal/jobs/"+cl.JobID+"/complete", `{"worker_id":"w-pr-comp","summary":"address owner PR feedback"}`)
	if code != http.StatusOK || !strings.Contains(prCompOut, workerapi.OutcomeAwaitingHuman) {
		t.Fatalf("expected pr_revision completion to update PR and return awaiting_human, got %d %s", code, prCompOut)
	}

	// Second owner review exceeds MaxPRRevisions=1 -> transitions to StatusRevisionNeeded without re-queueing!
	ghMu.Lock()
	prReviews[1] = append(prReviews[1], mockComment{
		ID: 13, UserID: 77777, Login: "owner", Type: "User", State: "CHANGES_REQUESTED", Body: "Second revision over cap.",
	})
	ghMu.Unlock()
	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts != 1 {
		t.Fatalf("expected cap transition action, got acts=%d err=%v", acts, err)
	}
	cappedJob, _, _ := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if cappedJob.Status != state.StatusRevisionNeeded || cappedJob.PRRevisionCount != 1 {
		t.Fatalf("expected status=revision_needed at cap=1, got %+v", cappedJob)
	}

	// 6. Simulate GitHub merging PR #1 onto origin/main (WITHOUT generated indices/logs!) ->
	// SyncGitHubPRs pulls origin/main, commits & pushes `Generated-Sync: true`, reconciles index.db, and marks job `merged`!
	ghClone := filepath.Join(t.TempDir(), "gh-merge-sim")
	runGitCmd(t, filepath.Dir(ghClone), "clone", bareRemote, ghClone)
	runGitCmd(t, ghClone, "fetch", "origin", "review/"+enq.ChangeID)
	runGitCmd(t, ghClone, "merge", "--no-ff", "-m", "Merge pull request #1", "FETCH_HEAD")
	runGitCmd(t, ghClone, "push", "origin", "main")
	ghMu.Lock()
	prs[1].State = "closed"
	prs[1].Merged = true
	ghMu.Unlock()

	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts < 1 {
		t.Fatalf("expected SyncGitHubPRs to process merged PR #1, got acts=%d err=%v", acts, err)
	}
	mergedJob, _, _ := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if mergedJob.Status != state.StatusMerged || mergedJob.ResultCommit == "" {
		t.Fatalf("expected status=merged with ResultCommit, got %+v", mergedJob)
	}
	tipMsg, err := inst.Coordinator.Repo.CommitMessage(ctx, "HEAD")
	if err != nil || !strings.Contains(tipMsg, "Generated-Sync: true") {
		t.Fatalf("expected post-PR merge commit to carry Generated-Sync: true trailer, got:\n%s (%v)", tipMsg, err)
	}
	// Search index.db to confirm merged page was incrementally indexed, and re-poll to prove Generated-Sync never self-triggers!
	hits, err := inst.IndexDB.Search(ctx, index.SearchOpts{Query: "election safety invariant", Limit: 5})
	if err != nil || len(hits) != 1 || hits[0].Path != "wiki/sources/raft-consensus-paper.md" {
		t.Fatalf("expected merged PR page indexed in FTS5, got %+v (%v)", hits, err)
	}
	headBeforeSecondPoll, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts != 0 {
		t.Fatalf("expected Generated-Sync: true commit to never self-trigger on re-poll, got acts=%d err=%v", acts, err)
	}
	if headAfterSecondPoll, _ := inst.Coordinator.Repo.HeadSHA(ctx); headAfterSecondPoll != headBeforeSecondPoll {
		t.Fatalf("Generated-Sync self-triggered new commit %s != %s", headAfterSecondPoll, headBeforeSecondPoll)
	}

	// 7. Unmerged closed PR on GitHub transitions job to `rejected`.
	jClosed, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "Unmerged Close", PayloadJSON: `{"summary":"Unmerged Close"}`,
	})
	curHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	wtClosed := filepath.Join(inst.Config.WorktreesRoot, jClosed.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtClosed, "job/"+jClosed.ID, curHead)
	_ = markdown.WriteFileAtomic(filepath.Join(wtClosed, "wiki/concepts/closed-pr.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Closed PR stub.", Tags: []string{"test"}, Title: "Closed PR", Type: "concept", Updated: "2026-12-31",
	}, "# Closed PR\n\nWill be closed unmerged.\n"))
	if err := inst.Coordinator.transitionToAwaitingHuman(ctx, jClosed, wtClosed, "server", tierCTransitionOpts{Reason: "test close"}); err != nil {
		t.Fatal(err)
	}
	ghMu.Lock()
	prs[2].State = "closed"
	prs[2].Merged = false
	ghMu.Unlock()
	if acts, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil || acts < 1 {
		t.Fatalf("expected closed PR sync action, got acts=%d err=%v", acts, err)
	}
	closedRec, _, _ := inst.StateDB.GetJob(ctx, jClosed.ID)
	if closedRec.Status != state.StatusRejected {
		t.Fatalf("expected status=rejected on closed unmerged PR, got %+v", closedRec)
	}

	// 8. Admin Review HTTP API (/api/v1/reviews*): test 403 for non-admin PAT, list, diff, approve (incl. schema/ edit!), reject, 404 & 409!
	adminPAT, _, _ := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "admin-pat", Scopes: []string{auth.ScopeAdmin}, TrustLevel: auth.TrustOwnerTrusted,
	})
	readPAT, _, _ := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "read-pat", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	apiSrv := httptest.NewServer(inst.PublicHandler)
	defer apiSrv.Close()

	doAdminReq := func(tok, method, path, body string) (int, string) {
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		} else {
			rdr = strings.NewReader("")
		}
		req, _ := http.NewRequest(method, apiSrv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String()
	}

	if code, _ := doAdminReq(readPAT, http.MethodGet, "/api/v1/reviews", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin PAT on /api/v1/reviews, got %d", code)
	}

	// Create two Tier C jobs: one modifying schema/SCHEMA.md (human-approved Tier C!) to approve, and one to reject.
	curHead, _ = inst.Coordinator.Repo.HeadSHA(ctx)
	jApprove, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Schema Update Tier C", TargetPaths: []string{"schema/SCHEMA.md"},
		PayloadJSON: `{"summary":"Schema Update Tier C"}`, BaseCommit: curHead,
	})
	wtApp := filepath.Join(inst.Config.WorktreesRoot, jApprove.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtApp, "job/"+jApprove.ID, curHead)
	origSchema, _ := os.ReadFile(filepath.Join(wtApp, "schema/SCHEMA.md"))
	_ = markdown.WriteFileAtomic(filepath.Join(wtApp, "schema/SCHEMA.md"), append(origSchema, []byte("\n<!-- Approved Tier C Schema Note -->\n")...))
	_ = inst.Coordinator.transitionToAwaitingHuman(ctx, jApprove, wtApp, "server", tierCTransitionOpts{Reason: "schema edit"})

	jReject, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "Reject Me", PayloadJSON: `{"summary":"Reject Me"}`, BaseCommit: curHead,
	})
	wtRej := filepath.Join(inst.Config.WorktreesRoot, jReject.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtRej, "job/"+jReject.ID, curHead)
	_ = markdown.WriteFileAtomic(filepath.Join(wtRej, "wiki/concepts/rej.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Reject stub.", Tags: []string{"test"}, Title: "Reject Stub", Type: "concept", Updated: "2026-12-31",
	}, "# Reject Stub\n\nBody.\n"))
	_ = inst.Coordinator.transitionToAwaitingHuman(ctx, jReject, wtRej, "server", tierCTransitionOpts{Reason: "reject test"})

	if code, listBody := doAdminReq(adminPAT, http.MethodGet, "/api/v1/reviews", ""); code != http.StatusOK || !strings.Contains(listBody, jApprove.ID) {
		t.Fatalf("GET /api/v1/reviews = %d %s", code, listBody)
	}
	if code, diffBody := doAdminReq(adminPAT, http.MethodGet, "/api/v1/reviews/"+jApprove.ID+"/diff", ""); code != http.StatusOK || !strings.Contains(diffBody, "Approved Tier C Schema Note") {
		t.Fatalf("GET /api/v1/reviews/{id}/diff = %d %s", code, diffBody)
	}
	if code, appBody := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/"+jApprove.ID+"/approve", ""); code != http.StatusOK || !strings.Contains(appBody, state.StatusMerged) {
		t.Fatalf("POST /api/v1/reviews/{id}/approve = %d %s", code, appBody)
	}
	if code, rejBody := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/"+jReject.ID+"/reject", `{"reason":"unwanted"}`); code != http.StatusOK || !strings.Contains(rejBody, state.StatusRejected) {
		t.Fatalf("POST /api/v1/reviews/{id}/reject = %d %s", code, rejBody)
	}
	// Approving/rejecting an already-terminal job returns 409 Conflict; unknown ID returns 404.
	if code, _ := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/"+jApprove.ID+"/approve", ""); code != http.StatusConflict {
		t.Fatalf("expected 409 on already-merged review job, got %d", code)
	}
	if code, _ := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/"+jReject.ID+"/reject", ""); code != http.StatusConflict {
		t.Fatalf("expected 409 on already-rejected review job, got %d", code)
	}
	if code, _ := doAdminReq(adminPAT, http.MethodGet, "/api/v1/reviews/nonexistent/diff", ""); code != http.StatusNotFound {
		t.Fatalf("expected 404 on nonexistent review diff, got %d", code)
	}
	if code, _ := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/nonexistent/approve", ""); code != http.StatusNotFound {
		t.Fatalf("expected 404 on nonexistent review approve, got %d", code)
	}
	if code, _ := doAdminReq(adminPAT, http.MethodPost, "/api/v1/reviews/nonexistent/reject", ""); code != http.StatusNotFound {
		t.Fatalf("expected 404 on nonexistent review reject, got %d", code)
	}

	// 9. Transient GitHub 502 during initial Tier C PR creation preserves awaiting_human with PRNumber=0,
	// recovers on next SyncGitHubPRs, and ensureLocalReviewBranch fetches remote review/<id> if local ref is missing!
	if _, err := New(ctx, Config{DataDir: t.TempDir(), WorkerSecret: "s", GitHubRepo: "bad-slug", GitHubToken: "t"}); err == nil {
		t.Fatal("expected server.New error on invalid GitHubRepo")
	}

	ghMu.Lock()
	failNextCreatePR = true
	ghMu.Unlock()
	curHead, _ = inst.Coordinator.Repo.HeadSHA(ctx)
	jRetryPR, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "Retry PR Open",
		PayloadJSON: `{"summary":"Retry PR Open","source_refs":["` + enq.RawPath + `"]}`, BaseCommit: curHead,
	})
	wtRetry := filepath.Join(inst.Config.WorktreesRoot, jRetryPR.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtRetry, "job/"+jRetryPR.ID, curHead)
	_ = markdown.WriteFileAtomic(filepath.Join(wtRetry, "wiki/concepts/retry-pr.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + enq.RawPath},
		Status: "active", Summary: "Retry PR page.", Tags: []string{"test"}, Title: "Retry PR", Type: "concept", Updated: "2026-12-31",
	}, "# Retry PR\n\nBody.\n"))
	if err := inst.Coordinator.transitionToAwaitingHuman(ctx, jRetryPR, wtRetry, "server", tierCTransitionOpts{Reason: "transient 502"}); err != nil {
		t.Fatal(err)
	}
	beforeRetry, _, _ := inst.StateDB.GetJob(ctx, jRetryPR.ID)
	if beforeRetry.Status != state.StatusAwaitingHuman || beforeRetry.PRNumber != 0 || beforeRetry.LastError == "" {
		t.Fatalf("expected awaiting_human with PRNumber=0 and transient LastError, got %+v", beforeRetry)
	}
	if _, err := inst.Coordinator.SyncGitHubPRs(ctx); err != nil {
		t.Fatal(err)
	}
	afterRetry, _, _ := inst.StateDB.GetJob(ctx, jRetryPR.ID)
	if afterRetry.PRNumber == 0 || afterRetry.LastError != "" {
		t.Fatalf("expected SyncGitHubPRs to publish missing PR and clear LastError, got %+v", afterRetry)
	}

	// Remove local worktree & local review/<id> branch, then verify GetReviewDiff fetches review/<id> from origin on demand!
	_ = inst.Coordinator.Repo.RemoveWorktree(ctx, wtRetry, "review/"+jRetryPR.ID)
	if code, diffOut := doAdminReq(adminPAT, http.MethodGet, "/api/v1/reviews/"+jRetryPR.ID+"/diff", ""); code != http.StatusOK || !strings.Contains(diffOut, "+# Retry PR") {
		t.Fatalf("expected GetReviewDiff to fetch remote review branch on demand, got %d %s", code, diffOut)
	}
	// Missing branch both locally and remotely returns 400 on /diff.
	_ = inst.Coordinator.Repo.DeleteBranch(ctx, "review/"+jRetryPR.ID)
	_ = inst.Coordinator.Repo.DeleteRemoteBranch(ctx, "review/"+jRetryPR.ID)
	if code, _ := doAdminReq(adminPAT, http.MethodGet, "/api/v1/reviews/"+jRetryPR.ID+"/diff", ""); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when review branch missing everywhere, got %d", code)
	}
}
