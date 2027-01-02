package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/web"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func TestLocalTierCReviseFlowAndAdminAPI(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "local-sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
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
		Summary: "Local Revise Demo", ClaimsMarkdown: "External claim for local review.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	adminMux := inst.Coordinator.NewAdminReviewHandler()
	callAdmin := func(method, path, rawBody string) (int, string) {
		req, _ := http.NewRequest(method, path, strings.NewReader(rawBody))
		req = req.WithContext(auth.WithPrincipal(req.Context(), owner))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		adminMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// Claim & compile -> review_queued -> reviewer escalates to Tier C awaiting_human.
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	p1 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Initial draft.", Tags: []string{"local"}, Title: "Local Page", Type: "concept", Updated: "2026-12-31",
	}, "# Local Page\n\nInitial draft.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/local-page.md"), p1)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"r1","agent_output_json":{"verdict":"escalate_human","summary":"needs tightening","findings":[]}}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}

	// Admin revise API validation errors (400, 404, 413).
	dynSecret := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	for _, tc := range []struct {
		name string
		id   string
		body string
		want int
	}{
		{"invalid json", enq.ChangeID, `{`, http.StatusBadRequest},
		{"empty body", enq.ChangeID, ``, http.StatusBadRequest},
		{"empty comment", enq.ChangeID, `{"comment":"   "}`, http.StatusBadRequest},
		{"secret comment", enq.ChangeID, `{"comment":"use ` + dynSecret + `"}`, http.StatusBadRequest},
		{"traversal path", enq.ChangeID, `{"comment":"fix","path":"wiki/../x.md"}`, http.StatusBadRequest},
		{"outside wiki path", enq.ChangeID, `{"comment":"fix","path":"raw/2026/12/a.md"}`, http.StatusBadRequest},
		{"line without path", enq.ChangeID, `{"comment":"fix","line":5}`, http.StatusBadRequest},
		{"negative line", enq.ChangeID, `{"comment":"fix","path":"wiki/concepts/local-page.md","line":-1}`, http.StatusBadRequest},
		{"comment too long", enq.ChangeID, `{"comment":"` + strings.Repeat("a", MaxReviewCommentBytes+1) + `"}`, http.StatusBadRequest},
		{"missing job", "no-such-job", `{"comment":"fix"}`, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := callAdmin(http.MethodPost, "/api/v1/reviews/"+tc.id+"/revise", tc.body)
			if code != tc.want {
				t.Fatalf("%s: got %d (%s), want %d", tc.name, code, out, tc.want)
			}
			if strings.Contains(out, dynSecret) {
				t.Fatalf("admin API leaked secret in response: %s", out)
			}
		})
	}
	// Oversized JSON body (> 4 MiB MaxControlBodyBytes) -> 413.
	if code, _ := callAdmin(http.MethodPost, "/api/v1/reviews/"+enq.ChangeID+"/revise", `{"comment":"`+strings.Repeat("a", int(MaxControlBodyBytes)+1024)+`"}`); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized revise body, got %d", code)
	}

	// Valid revise from awaiting_human -> 200 queued!
	code, revOut := callAdmin(http.MethodPost, "/api/v1/reviews/"+enq.ChangeID+"/revise", `{"comment":"Please expand the summary.","path":"wiki/concepts/local-page.md","line":3}`)
	if code != http.StatusOK || !strings.Contains(revOut, state.StatusQueued) {
		t.Fatalf("POST revise failed: %d %s", code, revOut)
	}

	// Worker claims pr_revision, applies revision on review/<id>, and completes -> awaiting_human again.
	var claimResp ClaimResponse
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w2","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim pr_revision = %d %s", code, body)
	} else {
		_ = json.Unmarshal([]byte(body), &claimResp)
	}
	if claimResp.JobType != state.JobTypePRRevision {
		t.Fatalf("expected pr_revision job type, got %+v", claimResp)
	}
	// Revising while leased must fail with 409 Conflict.
	if code, _ := callAdmin(http.MethodPost, "/api/v1/reviews/"+enq.ChangeID+"/revise", `{"comment":"too soon"}`); code != http.StatusConflict {
		t.Fatalf("expected 409 while job is leased, got %d", code)
	}
	p2 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Expanded draft.", Tags: []string{"local"}, Title: "Local Page", Type: "concept", Updated: "2026-12-31",
	}, "# Local Page\n\nExpanded draft after owner review.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/local-page.md"), p2)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w2"}`); code != http.StatusOK {
		t.Fatalf("complete pr_revision = %d %s", code, body)
	}

	// Diff exposes PRComments populated from the local review turn.
	diff, err := inst.Coordinator.GetReviewDiff(ctx, enq.ChangeID)
	if err != nil || len(diff.PRComments) != 1 || diff.PRComments[0].Kind != "owner_review" || !strings.Contains(diff.UnifiedDiff, "Expanded draft after owner review.") {
		t.Fatalf("unexpected ReviewDiff after local revise: diff=%+v err=%v", diff, err)
	}

	// Also verify revise works from revision_needed (unattended GitHub cap bypass for explicit owner action).
	if err := inst.StateDB.MarkJobRevisionCapReached(ctx, enq.ChangeID, 0, 0, 0, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner@example.com", ReviseReviewRequest{Comment: "Override cap"}); err != nil {
		t.Fatalf("expected owner revise override from revision_needed, got %v", err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w3","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim pr_revision 2 = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w3"}`); code != http.StatusOK {
		t.Fatalf("complete pr_revision 2 = %d %s", code, body)
	}

	// Approve squashes onto local main cleanly with HasRemote=false and GitHub=nil.
	res, err := inst.Coordinator.ApproveReviewJob(ctx, enq.ChangeID, "cli:owner", "")
	if err != nil || res.Status != state.StatusMerged || res.ResultCommit == "" {
		t.Fatalf("ApproveReviewJob failed: res=%+v err=%v", res, err)
	}
	mainContent, err := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/concepts/local-page.md"))
	if err != nil || !strings.Contains(string(mainContent), "Expanded draft after owner review.") {
		t.Fatalf("expected merged content on main, got %q err=%v", string(mainContent), err)
	}
	// Web adapter error wrapping check.
	wa := &webReviewAdapter{coord: inst.Coordinator}
	if err := wa.ReviseReview(ctx, enq.ChangeID, "oidc:owner", " ", "", 0, ""); err == nil {
		t.Fatal("expected web adapter invalid input error")
	}
	if err := wa.ReviseReview(ctx, enq.ChangeID, "oidc:owner", "already merged", "", 0, ""); err == nil {
		t.Fatal("expected web adapter conflict error")
	}
}

func TestSecretGates2And4PreflightAndFailClosedQuarantine(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
		MaxT1Retries:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	secretVal := "sk-ant-" + "api03-Ab3dEf7hIj9kLm2nOp4qRs6t"
	headSHA, _ := inst.Coordinator.Repo.HeadSHA(ctx)

	// Gate 2: Zero state.db rows inserted on SubmitSource, ProposeKnowledge, or ProposePatch with secrets.
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Bad", ContentMarkdown: "tok=" + secretVal, SelfAuthored: true,
	}); err == nil || !strings.Contains(err.Error(), "T1-SECRET") || strings.Contains(err.Error(), secretVal) {
		t.Fatalf("SubmitSource Gate 2 failed: %v", err)
	}
	if _, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Bad", ClaimsMarkdown: "tok=" + secretVal, SelfAuthored: true,
	}); err == nil || !strings.Contains(err.Error(), "T1-SECRET") || strings.Contains(err.Error(), secretVal) {
		t.Fatalf("ProposeKnowledge Gate 2 failed: %v", err)
	}
	if _, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/p.md", Reason: "update", BaseCommit: headSHA, UpdatedMarkdown: "tok=" + secretVal,
	}); err == nil || !strings.Contains(err.Error(), "T1-SECRET") || strings.Contains(err.Error(), secretVal) {
		t.Fatalf("ProposePatch Gate 2 failed: %v", err)
	}
	jobs, err := inst.StateDB.ListRecentJobSummaries(ctx, 10)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("expected 0 jobs in state.db after Gate 2 rejections, got %d (err=%v)", len(jobs), err)
	}

	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// Gate 4a: Worker writes secret into wiki/ -> retry_t1 -> exhausted -> fail-closed quarantine (no review/<id> branch!).
	enqA, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Clean Proposal", ClaimsMarkdown: "Totally clean claims.", SelfAuthored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim A = %d %s", code, body)
	}
	wtA := filepath.Join(inst.Config.WorktreesRoot, enqA.ChangeID)
	badWiki := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Bad.", Tags: []string{"s"}, Title: "Leak Page", Type: "concept", Updated: "2026-12-31",
	}, "# Leak Page\n\n"+secretVal+"\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wtA, "wiki/concepts/leak-page.md"), badWiki)

	var r1 CompleteResponse
	if code, body := callCtrl("/internal/jobs/"+enqA.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete A1 = %d %s", code, body)
	} else {
		_ = json.Unmarshal([]byte(body), &r1)
	}
	if r1.Outcome != workerapi.OutcomeRetryT1 {
		t.Fatalf("expected retry_t1 on first worker wiki secret hit, got %+v", r1)
	}
	var r2 CompleteResponse
	if code, body := callCtrl("/internal/jobs/"+enqA.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete A2 = %d %s", code, body)
	} else {
		_ = json.Unmarshal([]byte(body), &r2)
	}
	if r2.Outcome != workerapi.OutcomeFailed {
		t.Fatalf("expected OutcomeFailed quarantine after retries exhausted, got %+v", r2)
	}
	jobA, evA, _ := inst.StateDB.GetJob(ctx, enqA.ChangeID)
	if jobA.Status != state.StatusFailed || strings.Contains(jobA.LastError, secretVal) || !strings.Contains(jobA.LastError, "T1-SECRET") {
		t.Fatalf("unexpected quarantined job A: %+v", jobA)
	}
	if evA[len(evA)-1].EventType != "t1_secret_quarantined" {
		t.Fatalf("expected t1_secret_quarantined event, got %+v", evA[len(evA)-1])
	}
	if sha, _ := inst.Coordinator.Repo.RefSHA(ctx, "review/"+enqA.ChangeID); sha != "" {
		t.Fatalf("expected zero review branch after Gate 4 quarantine, got %s", sha)
	}
	if _, serr := os.Stat(wtA); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected worktree %s deleted after Gate 4 quarantine", wtA)
	}

	// Gate 4b: Pre-staged raw/ secret -> immediate quarantine on first /complete without retry_t1.
	rawRel := "raw/2026/12/bad-raw.md"
	rawBody := "---\ntitle: \"Bad\"\nsubmitted_by: \"owner\"\ningested_at: \"2026-12-31T00:00:00Z\"\ntrust_level: \"owner_trusted\"\n---\n\n" + secretVal + "\n"
	payloadB, _ := json.Marshal(StoredJobPayload{
		RawPath:     rawRel,
		RawMarkdown: rawBody,
		RawSHA256:   markdown.SHA256Hex([]byte(rawBody)),
	})
	jobB, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Raw Secret", PayloadJSON: string(payloadB), BaseCommit: headSHA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w2","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim B = %d %s", code, body)
	}
	var rB CompleteResponse
	if code, body := callCtrl("/internal/jobs/"+jobB.ID+"/complete", `{"worker_id":"w2"}`); code != http.StatusOK {
		t.Fatalf("complete B = %d %s", code, body)
	} else {
		_ = json.Unmarshal([]byte(body), &rB)
	}
	if rB.Outcome != workerapi.OutcomeFailed {
		t.Fatalf("expected immediate Gate 4 quarantine on raw/ secret, got %+v", rB)
	}
	gotB, _, _ := inst.StateDB.GetJob(ctx, jobB.ID)
	if gotB.Status != state.StatusFailed || gotB.T1Retries != 0 {
		t.Fatalf("expected immediate failed status with 0 retries, got %+v", gotB)
	}
}

func TestR10_P0_2_Gate4IgnoresUntouchedLegacySecretOnMain(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
		MaxT1Retries:        0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	// Simulate an adopted repo (--allow-t1-errors) carrying an untouched legacy T1-SECRET on main.
	secretTok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	legacyRawRel := "raw/2025/01/legacy.md"
	legacyRawAbs := filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(legacyRawRel))
	_ = os.MkdirAll(filepath.Dir(legacyRawAbs), 0o755)
	_ = os.WriteFile(legacyRawAbs, []byte("---\ntitle: \"Legacy\"\nsubmitted_by: \"owner\"\ningested_at: \"2025-01-01T00:00:00Z\"\ntrust_level: \"owner_trusted\"\n---\n\n"+secretTok+"\n"), 0o644)
	headSHA, err := inst.Coordinator.Repo.CommitAll(ctx, inst.Config.RepoRoot, "seed legacy raw secret")
	if err != nil {
		t.Fatal(err)
	}

	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// (a) Clean unrelated compile job modifying wiki/concepts/clean-page.md must NOT quarantine.
	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	enq, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Clean Work", ClaimsMarkdown: "Safe unrelated knowledge.", SelfAuthored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim clean = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	cleanPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Clean.", Tags: []string{"clean"}, Title: "Clean Page", Type: "concept", Updated: "2026-12-31",
	}, "# Clean Page\n\nNo secrets here.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/clean-page.md"), cleanPage)
	code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`)
	if code != http.StatusOK {
		t.Fatalf("complete clean = %d %s", code, body)
	}
	var respA CompleteResponse
	_ = json.Unmarshal([]byte(body), &respA)
	if respA.Outcome == workerapi.OutcomeFailed {
		t.Fatalf("R10-P0-2: clean compile job was quarantined by untouched legacy secret: %+v", respA)
	}
	gotA, _, _ := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if gotA.Status == state.StatusFailed {
		t.Fatalf("R10-P0-2: clean compile job marked failed by untouched legacy secret: %+v", gotA)
	}

	// (b) Clean no-op consolidate job modifying 0 wiki files must NOT quarantine on legacy raw/ secret.
	jobNoop, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeConsolidateOrphans, SubmittedBy: "server", Provider: "system", AuthMethod: "system",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Noop consolidate", PayloadJSON: `{}`, BaseCommit: headSHA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w2","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim noop = %d %s", code, body)
	}
	code, body = callCtrl("/internal/jobs/"+jobNoop.ID+"/complete", `{"worker_id":"w2"}`)
	if code != http.StatusOK {
		t.Fatalf("complete noop = %d %s", code, body)
	}
	var respB CompleteResponse
	_ = json.Unmarshal([]byte(body), &respB)
	if respB.Outcome == workerapi.OutcomeFailed {
		t.Fatalf("R10-P0-2: clean no-op consolidate job quarantined by untouched legacy secret: %+v", respB)
	}
}

func TestR10_P0_2_Gate4PRRevisionPreservesCleanReviewBranch(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
		MaxT1Retries:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	// Build a clean Tier C review/<id> branch.
	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	enq, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Tier C PR Rev", ClaimsMarkdown: "External claim.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}

	// Build a clean Tier C review/<id> branch.
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	cleanPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Clean draft.", Tags: []string{"rev"}, Title: "Rev Page", Type: "concept", Updated: "2026-12-31",
	}, "# Rev Page\n\nClean initial draft.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/rev-page.md"), cleanPage)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"r1","agent_output_json":{"verdict":"escalate_human","summary":"review me","findings":[]}}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}
	origReviewSHA, err := inst.Coordinator.Repo.RefSHA(ctx, "review/"+enq.ChangeID)
	if err != nil || origReviewSHA == "" {
		t.Fatalf("expected clean review/%s branch before revise, got %q (%v)", enq.ChangeID, origReviewSHA, err)
	}

	// Trigger owner pr_revision, then simulate worker writing a T1-SECRET into wiki/.
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{Comment: "Expand section"}); err != nil {
		t.Fatal(err)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w2","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim pr_revision = %d %s", code, body)
	}
	secretTok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	taintedPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Tainted draft.", Tags: []string{"rev"}, Title: "Rev Page", Type: "concept", Updated: "2026-12-31",
	}, "# Rev Page\n\n"+secretTok+"\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/rev-page.md"), taintedPage)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w2"}`); code != http.StatusOK {
		t.Fatalf("complete tainted pr_revision 1 = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w2"}`); code != http.StatusOK {
		t.Fatalf("complete tainted pr_revision 2 = %d %s", code, body)
	}

	got, evs, err := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != state.StatusRevisionNeeded {
		t.Fatalf("R10-P0-2: expected tainted pr_revision to revert to revision_needed, got %q (last_error=%q)", got.Status, got.LastError)
	}
	if !strings.Contains(got.LastError, "T1-SECRET quarantine:") || strings.Contains(got.LastError, secretTok) {
		t.Fatalf("unexpected last_error: %q", got.LastError)
	}
	if evs[len(evs)-1].EventType != "t1_secret_quarantined" {
		t.Fatalf("expected t1_secret_quarantined event, got %+v", evs[len(evs)-1])
	}
	if _, serr := os.Stat(wt); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected tainted worktree %s wiped", wt)
	}
	afterSHA, _ := inst.Coordinator.Repo.RefSHA(ctx, "review/"+enq.ChangeID)
	if afterSHA != origReviewSHA {
		t.Fatalf("expected clean review/%s preserved at %s, got %s", enq.ChangeID, origReviewSHA, afterSHA)
	}
	list, err := inst.Coordinator.ListReviews(ctx)
	if err != nil || len(list) != 1 || list[0].ChangeID != enq.ChangeID {
		t.Fatalf("expected preserved review visible in ListReviews, got %+v (err=%v)", list, err)
	}
	if _, err := inst.Coordinator.GetReviewDiff(ctx, enq.ChangeID); err != nil {
		t.Fatalf("expected GetReviewDiff to succeed on preserved review branch: %v", err)
	}
}

func TestR10_P0_3_ProposePatchHonorsSecretIgnorePaths(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	polPath := filepath.Join(inst.Config.RepoRoot, "schema", "policy.yaml")
	polBytes, err := os.ReadFile(polPath)
	if err != nil {
		t.Fatal(err)
	}
	polBytes = append(polBytes, []byte("\nsecret_ignore_paths:\n  - wiki/concepts/exempt-page.md\n")...)
	if err := os.WriteFile(polPath, polBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	exemptAbs := filepath.Join(inst.Config.RepoRoot, "wiki/concepts/exempt-page.md")
	_ = os.MkdirAll(filepath.Dir(exemptAbs), 0o755)
	initBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Exempt test page.", Tags: []string{"test"}, Title: "Exempt Page", Type: "concept", Updated: "2026-12-31",
	}, "# Exempt Page\n\nInitial content.\n")
	if err := os.WriteFile(exemptAbs, initBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	headSHA, err := inst.Coordinator.Repo.CommitAll(ctx, inst.Config.RepoRoot, "add exempt page and policy")
	if err != nil {
		t.Fatal(err)
	}

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	secretTok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	updatedBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Exempt test page.", Tags: []string{"test"}, Title: "Exempt Page", Type: "concept", Updated: "2026-12-31",
	}, "# Exempt Page\n\nExample pattern: "+secretTok+"\n")

	// Clean reason + exempted path must succeed.
	out, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path:            "wiki/concepts/exempt-page.md",
		BaseCommit:      headSHA,
		BaseFileSHA256:  markdown.SHA256Hex(initBytes),
		UpdatedMarkdown: string(updatedBytes),
		Reason:          "Document synthetic test fixture",
	})
	if err != nil || out.Status != state.StatusCommitted {
		t.Fatalf("R10-P0-3: expected exempted ProposePatch to commit, got out=%+v err=%v", out, err)
	}

	// Secret in commit reason MUST still be rejected by Gate 2.
	newHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	if _, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path:            "wiki/concepts/exempt-page.md",
		BaseCommit:      newHead,
		BaseFileSHA256:  markdown.SHA256Hex(updatedBytes),
		UpdatedMarkdown: string(updatedBytes),
		Reason:          "oops leaked " + secretTok,
	}); err == nil || !strings.Contains(err.Error(), "T1-SECRET") {
		t.Fatalf("expected Gate 2 T1-SECRET rejection for secret in reason, got %v", err)
	}
}

func TestR10_P1_2_ReviseStrictPathAndWebAdapterRedaction(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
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
		Summary: "Path Check", ClaimsMarkdown: "External claim.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	p1 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Draft.", Tags: []string{"p"}, Title: "Path Page", Type: "concept", Updated: "2026-12-31",
	}, "# Path Page\n\nBody.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/path-page.md"), p1)
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"r1","agent_output_json":{"verdict":"escalate_human","summary":"needs review","findings":[]}}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}

	adminMux := inst.Coordinator.NewAdminReviewHandler()
	for _, badPath := range []string{
		"wiki/index.md",
		"wiki/indices/concepts.md",
		"wiki/logs/2026-12.md",
		"wiki/unapproved/foo.md",
		"wiki/concepts/Bad_Name.txt",
		"wiki/concepts/a/b.md",
	} {
		req, _ := http.NewRequest(http.MethodPost, "/api/v1/reviews/"+enq.ChangeID+"/revise", strings.NewReader(`{"comment":"fix","path":"`+badPath+`"}`))
		req = req.WithContext(auth.WithPrincipal(req.Context(), owner))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		adminMux.ServeHTTP(rw, req)
		if rw.code != http.StatusBadRequest {
			t.Fatalf("R10-P1-2: expected 400 for invalid revise path %q, got %d (%s)", badPath, rw.code, buf.String())
		}
	}

	// Verify webReviewAdapter.ReviseReview redacts host paths on unexpected backend errors
	// and does not misclassify them as web.ErrReviewConflict.
	wa := &webReviewAdapter{coord: inst.Coordinator}
	if err := wa.ReviseReview(ctx, "missing-job-id", "oidc:owner", "fix", "", 0, ""); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("expected state.ErrNotFound wrapped for missing job, got %v", err)
	}
	// Replace repo path with an invalid non-existent path inside a temp coordinator copy so git fails with a host-path error.
	brokenCoord := &Coordinator{RepoRoot: filepath.Join(dataDir, "unopened-host-path-dir"), WorktreesRoot: inst.Config.WorktreesRoot}
	// Delete review branch so ensureLocalReviewBranch fails, and close StateDB to trigger an unexpected error.
	_ = inst.Coordinator.Repo.DeleteBranch(ctx, "review/"+enq.ChangeID)
	_ = inst.StateDB.Close()
	brokenWa := &webReviewAdapter{coord: inst.Coordinator}
	errUnexpected := brokenWa.ReviseReview(ctx, enq.ChangeID, "oidc:owner", "fix", "", 0, "")
	if errUnexpected == nil {
		t.Fatal("expected error from closed StateDB")
	}
	if errors.Is(errUnexpected, web.ErrReviewConflict) || errors.Is(errUnexpected, web.ErrReviewInvalidInput) {
		t.Fatalf("R10-P1-2: unexpected error must not be wrapped as conflict/invalid input, got %v", errUnexpected)
	}
	// Confirm host-path redaction helper is exercised when Coordinator returns a path-bearing error.
	if redacted := brokenCoord.redactHostPaths("open " + dataDir + "/state.db: permission denied"); strings.Contains(redacted, dataDir) {
		t.Fatalf("expected redactHostPaths to strip %s, got %q", dataDir, redacted)
	}
}

func TestBatchReviseAndReviewFileSnapshots(t *testing.T) {
	ctx := context.Background()
	inst, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	// Seed main with one modified page, one page to delete, and a backing raw source.
	rawSeed := "---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: pat:owner\ntitle: Seed Src\ntrust_level: owner_trusted\n---\nSeed raw body.\n"
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, "raw/2026/12/seed-src.md"), []byte(rawSeed))
	modBase := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/seed-src.md"},
		Status: "active", Summary: "Base.", Tags: []string{"db"}, Title: "Mod Page", Type: "concept", Updated: "2026-12-30",
	}, "# Mod Page\n\nOriginal line.\n")
	delBase := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/seed-src.md"},
		Status: "active", Summary: "Old.", Tags: []string{"db"}, Title: "Del Page", Type: "concept", Updated: "2026-12-30",
	}, "# Del Page\n\nRemove me.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, "wiki/concepts/mod-page.md"), modBase)
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, "wiki/concepts/del-page.md"), delBase)
	if _, err := inst.Coordinator.Repo.CommitAll(ctx, inst.Config.RepoRoot, "seed sxs base pages"); err != nil {
		t.Fatal(err)
	}

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g1",
	}
	enq, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "Multi-file batch", ClaimsMarkdown: "External claim.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		buf := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: buf}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, buf.String()
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`); code != http.StatusOK {
		t.Fatalf("claim compile = %d %s", code, body)
	}
	wt := filepath.Join(inst.Config.WorktreesRoot, enq.ChangeID)
	modProp := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../raw/2026/12/seed-src.md"},
		Status: "active", Summary: "Updated.", Tags: []string{"db"}, Title: "Mod Page", Type: "concept", Updated: "2026-12-31",
	}, "# Mod Page\n\nUpdated line.\n")
	addProp := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "New.", Tags: []string{"db"}, Title: "Add Page", Type: "concept", Updated: "2026-12-31",
	}, "# Add Page\n\nAdded body.\n")
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/mod-page.md"), modProp)
	_ = markdown.WriteFileAtomic(filepath.Join(wt, "wiki/concepts/add-page.md"), addProp)
	inst.Coordinator.Deletions.Record(enq.ChangeID, markdown.DeleteCheck{
		Path:            "wiki/concepts/del-page.md",
		ReplacedByPaths: []string{"wiki/concepts/mod-page.md"},
		OriginalSources: []string{"raw/2026/12/seed-src.md"},
	})
	_ = os.Remove(filepath.Join(wt, "wiki/concepts/del-page.md"))
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"w1"}`); code != http.StatusOK {
		t.Fatalf("complete compile = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/claim", `{"worker_id":"r1","roles":["review"]}`); code != http.StatusOK {
		t.Fatalf("claim review = %d %s", code, body)
	}
	if code, body := callCtrl("/internal/jobs/"+enq.ChangeID+"/complete", `{"worker_id":"r1","agent_output_json":{"verdict":"escalate_human","summary":"needs review","findings":[]}}`); code != http.StatusOK {
		t.Fatalf("complete review = %d %s", code, body)
	}

	// Verify GetReviewDiff populates Files snapshots for added, modified, and deleted entries.
	wa := &webReviewAdapter{coord: inst.Coordinator}
	diff, err := wa.GetReviewDiff(ctx, enq.ChangeID)
	if err != nil {
		t.Fatalf("GetReviewDiff: %v", err)
	}
	byPath := make(map[string]web.ReviewFileSnapshot)
	for _, f := range diff.Files {
		byPath[f.Path] = f
	}
	if byPath["wiki/concepts/add-page.md"].ChangeType != "added" || !strings.Contains(byPath["wiki/concepts/add-page.md"].ProposedRaw, "Added body.") {
		t.Fatalf("unexpected added snapshot: %+v", byPath["wiki/concepts/add-page.md"])
	}
	if byPath["wiki/concepts/mod-page.md"].ChangeType != "modified" ||
		!strings.Contains(byPath["wiki/concepts/mod-page.md"].BaseRaw, "Original line.") ||
		!strings.Contains(byPath["wiki/concepts/mod-page.md"].ProposedRaw, "Updated line.") {
		t.Fatalf("unexpected modified snapshot: %+v", byPath["wiki/concepts/mod-page.md"])
	}
	if byPath["wiki/concepts/del-page.md"].ChangeType != "deleted" || !strings.Contains(byPath["wiki/concepts/del-page.md"].BaseRaw, "Remove me.") {
		t.Fatalf("unexpected deleted snapshot: %+v", byPath["wiki/concepts/del-page.md"])
	}

	// Reject batch validation errors before mutating job state.
	tooMany := make([]ReviseCommentItem, MaxReviewCommentsPerBatch+1)
	for i := range tooMany {
		tooMany[i] = ReviseCommentItem{Comment: "ok"}
	}
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{Comments: tooMany}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("expected ErrInvalidReviewInput for >50 comments, got %v", err)
	}
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{
		Comments: []ReviseCommentItem{
			{Comment: strings.Repeat("a", MaxReviewCommentBytes)},
			{Comment: "overflow"},
		},
	}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("expected ErrInvalidReviewInput for total bytes cap, got %v", err)
	}
	fakeTok := "gh" + "p_" + strings.Repeat("A1b2C3", 6)
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{
		Comments: []ReviseCommentItem{
			{Path: "wiki/concepts/mod-page.md", Line: 10, Comment: "Clean comment"},
			{Path: "wiki/concepts/add-page.md", Line: 10, Comment: "Secret " + fakeTok},
		},
	}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("expected ErrInvalidReviewInput for secret in item #2, got %v", err)
	}
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{
		Comments: []ReviseCommentItem{
			{Path: "wiki/concepts/mod-page.md", Line: 10, Comment: "Clean comment"},
			{Path: "raw/2026/12/x.md", Line: 2, Comment: "Invalid target"},
		},
	}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("expected ErrInvalidReviewInput for raw/ path in item #2, got %v", err)
	}
	if _, err := inst.Coordinator.ReviseReviewJob(ctx, enq.ChangeID, "oidc:owner", ReviseReviewRequest{
		Comments: []ReviseCommentItem{{Line: 3, Comment: "Line without path"}},
	}); !errors.Is(err, ErrInvalidReviewInput) {
		t.Fatalf("expected ErrInvalidReviewInput for line>0 without path, got %v", err)
	}

	// Submit valid batch via webReviewAdapter.ReviseReviewBatch and confirm all comments are stored with sequential IDs.
	if err := wa.ReviseReviewBatch(ctx, enq.ChangeID, "oidc:owner", "Overall summary", "", 0, []web.ReviewCommentInput{
		{Path: "wiki/concepts/mod-page.md", Line: 12, Comment: "Tighten phrasing"},
		{Path: "wiki/concepts/add-page.md", Line: 0, Comment: "Add cross-link"},
	}, ""); err != nil {
		t.Fatalf("ReviseReviewBatch failed: %v", err)
	}
	job, _, err := inst.StateDB.GetJob(ctx, enq.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	var payload StoredJobPayload
	if err := json.Unmarshal([]byte(job.PayloadJSON), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.PRComments) != 3 {
		t.Fatalf("expected 3 stored PRComments, got %+v", payload.PRComments)
	}
	if payload.PRComments[0].ID != 1 || payload.PRComments[1].ID != 2 || payload.PRComments[2].ID != 3 {
		t.Fatalf("expected sequential IDs 1,2,3, got %+v", payload.PRComments)
	}
	if payload.PRComments[1].Path != "wiki/concepts/mod-page.md" || payload.PRComments[1].Line != 12 {
		t.Fatalf("unexpected item #2 anchor: %+v", payload.PRComments[1])
	}
}
