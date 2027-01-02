package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newR11TestInstance(t *testing.T) (*Instance, *auth.Principal) {
	t.Helper()
	inst, err := New(context.Background(), Config{
		DataDir:             t.TempDir(),
		WorkerSecret:        "r11-sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, GrantID: "g-r11",
	}
	return inst, owner
}

func TestR11P01_IngestAndPatchMetadataValidation(t *testing.T) {
	ctx := context.Background()
	inst, owner := newR11TestInstance(t)

	// SubmitSource: reject invalid UTF-8 / oversized Notes and SourceURI; strip CR/LF/control chars from SourceURI.
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Bad Notes UTF8", ContentMarkdown: "Clean body.", Notes: string([]byte{0xff, 0xfe}),
	}); err == nil {
		t.Fatal("R11-P0-1: expected SubmitSource to reject invalid UTF-8 notes")
	}
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Huge Notes", ContentMarkdown: "Clean body.", Notes: strings.Repeat("n", 4097),
	}); err == nil {
		t.Fatal("R11-P0-1: expected SubmitSource to reject notes > 4096 bytes")
	}
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Bad URI UTF8", ContentMarkdown: "Clean body.", SourceURI: "https://example.com/" + string([]byte{0xff}),
	}); err == nil {
		t.Fatal("R11-P0-1: expected SubmitSource to reject invalid UTF-8 source_uri")
	}
	if _, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Huge URI", ContentMarkdown: "Clean body.", SourceURI: "https://example.com/" + strings.Repeat("a", 2048),
	}); err == nil {
		t.Fatal("R11-P0-1: expected SubmitSource to reject source_uri > 2048 bytes")
	}
	subClean, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "CRLF URI", ContentMarkdown: "Clean body.", SourceURI: "https://example.com/a\r\nInjected: yes\x00",
	})
	if err != nil {
		t.Fatalf("unexpected SubmitSource error for CRLF source_uri: %v", err)
	}
	jSub, _, err := inst.StateDB.GetJob(ctx, subClean.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	var subPayload StoredJobPayload
	_ = json.Unmarshal([]byte(jSub.PayloadJSON), &subPayload)
	if strings.ContainsAny(subPayload.SourceURI, "\r\n\x00") {
		t.Fatalf("R11-P0-1: expected control chars stripped from stored source_uri, got %q", subPayload.SourceURI)
	}

	// ProposePatch: reject invalid UTF-8 / oversized Reason; sanitize CR/LF/control chars.
	headSHA, err := inst.Coordinator.Repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pageBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "active", Summary: "S.", Tags: []string{"t"}, Title: "P", Type: "concept", Updated: "2026-12-31",
	}, "# P\n\nBody.\n")
	if _, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/p.md", BaseCommit: headSHA, Reason: "bad\xffreason", UpdatedMarkdown: string(pageBytes),
	}); err == nil {
		t.Fatal("R11-P0-1: expected ProposePatch to reject invalid UTF-8 reason")
	}
	if _, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/p.md", BaseCommit: headSHA, Reason: strings.Repeat("r", 513), UpdatedMarkdown: string(pageBytes),
	}); err == nil {
		t.Fatal("R11-P0-1: expected ProposePatch to reject reason > 512 bytes")
	}
	ext := &auth.Principal{
		ActorID: "pat:ext", Provider: "pat:ext", AuthMethod: "pat", TrustLevel: auth.TrustExternalUntrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest}, GrantID: "g-ext",
	}
	patchOut, err := inst.Coordinator.ProposePatch(ctx, ext, public.ProposePatchInput{
		Path: "wiki/concepts/p.md", BaseCommit: headSHA, Reason: "line1\r\nline2\x07", UpdatedMarkdown: string(pageBytes),
	})
	if err != nil {
		t.Fatalf("unexpected ProposePatch error for CRLF reason: %v", err)
	}
	jPatch, _, err := inst.StateDB.GetJob(ctx, patchOut.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	var pPayload StoredJobPayload
	_ = json.Unmarshal([]byte(jPatch.PayloadJSON), &pPayload)
	if strings.ContainsAny(pPayload.Reason, "\r\n\x07") {
		t.Fatalf("R11-P0-1: expected control chars stripped from stored reason, got %q", pPayload.Reason)
	}
}

func TestR11P02_TierBReviewerGroundingAndBlockerEnforcement(t *testing.T) {
	ctx := context.Background()
	inst, owner := newR11TestInstance(t)
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path string, req any, dst any) int {
		b, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		w := httptest.NewRecorder()
		ctrlMux.ServeHTTP(w, r)
		if dst != nil && w.Body.Len() > 0 {
			_ = json.Unmarshal(w.Body.Bytes(), dst)
		}
		return w.Code
	}
	callReadRaw := func(jobToken, rawPath string) {
		t.Helper()
		srv := httptest.NewServer(inst.WorkerHandler)
		defer srv.Close()
		cl := mcp.NewClient(&mcp.Implementation{Name: "r11-rev", Version: "0.1"}, nil)
		sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint:             srv.URL + "/worker/mcp",
			HTTPClient:           &http.Client{Transport: auth.NewBearerTransport(nil, jobToken)},
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil)
		if err != nil {
			t.Fatalf("connect worker mcp: %v", err)
		}
		defer func() { _ = sess.Close() }()
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "read_raw_source",
			Arguments: map[string]any{"path": rawPath},
		})
		if err != nil || res.IsError {
			t.Fatalf("read_raw_source(%s) failed: err=%v res=%+v", rawPath, err, res)
		}
	}

	compileToTierB := func(jobID, rawPath, slug, title string) {
		t.Helper()
		var cc ClaimResponse
		if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-c", Roles: []string{"compile"}}, &cc); code != http.StatusOK || cc.JobID != jobID {
			t.Fatalf("claim compile %s = %d %+v", jobID, code, cc)
		}
		wt := filepath.Join(inst.Config.WorktreesRoot, jobID)
		srcRef := "../../" + rawPath
		page := makePageBytes(t, markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{srcRef},
			Status: "active", Summary: title + ".", Tags: []string{"test"}, Title: title, Type: "source", Updated: "2026-12-31",
		}, "# "+title+"\n\nCompiled content.\n")
		if err := markdown.WriteFileAtomic(filepath.Join(wt, "wiki/sources/"+slug+".md"), page); err != nil {
			t.Fatal(err)
		}
		var comp CompleteResponse
		if code := callCtrl("/internal/jobs/"+jobID+"/complete", CompleteRequest{WorkerID: "w-c", Summary: title}, &comp); code != http.StatusOK || comp.Outcome != workerapi.OutcomeReviewQueued {
			t.Fatalf("complete compile %s = %d %+v", jobID, code, comp)
		}
	}

	// (a) Reviewer approves without calling read_raw_source on payload.RawPath -> escalate Tier C.
	subA, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Unread Raw A", ContentMarkdown: "Source A body.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	compileToTierB(subA.ChangeID, subA.RawPath, "unread-raw-a", "Unread Raw A")
	var rcA ClaimResponse
	if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-r", Roles: []string{"review"}}, &rcA); code != http.StatusOK || rcA.JobID != subA.ChangeID {
		t.Fatalf("claim review A = %d %+v", code, rcA)
	}
	var compA CompleteResponse
	if code := callCtrl("/internal/jobs/"+subA.ChangeID+"/complete", CompleteRequest{
		WorkerID:        "w-r",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","summary":"looks fine"}`),
	}, &compA); code != http.StatusOK {
		t.Fatalf("complete review A = %d %+v", code, compA)
	}
	if compA.Outcome != workerapi.OutcomeAwaitingHuman || compA.ReviewTier != "C" {
		t.Fatalf("R11-P0-2(a): expected escalation to awaiting_human Tier C when raw_path unread, got %+v", compA)
	}
	jA, _, err := inst.StateDB.GetJob(ctx, subA.ChangeID)
	if err != nil || !strings.Contains(jA.ReviewNotes, "Tier B reviewer approved without reading required raw/ sources") {
		t.Fatalf("R11-P0-2(a): unexpected ReviewNotes %q (err=%v)", jA.ReviewNotes, err)
	}

	// (b) patch_page (no payload.RawPath) citing non-owner_trusted raw/ source -> escalate Tier C if unread.
	// First commit subA so subA.RawPath exists on main as a non-owner_trusted raw/ file.
	if _, err := inst.Coordinator.ApproveReviewJob(ctx, subA.ChangeID, "owner", ""); err != nil {
		t.Fatal(err)
	}
	headSHA, err := inst.Coordinator.Repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	patchBPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + subA.RawPath},
		Status: "active", Summary: "Patched page.", Tags: []string{"test"}, Title: "Patched B", Type: "concept", Updated: "2026-12-31",
	}, "# Patched B\n\nCites untrusted raw.\n")
	ext := &auth.Principal{
		ActorID: "pat:ext", Provider: "pat:ext", AuthMethod: "pat", TrustLevel: auth.TrustExternalUntrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest}, GrantID: "g-ext-b",
	}
	patchB, err := inst.Coordinator.ProposePatch(ctx, ext, public.ProposePatchInput{
		Path: "wiki/concepts/patched-b.md", BaseCommit: headSHA, Reason: "add concept", UpdatedMarkdown: string(patchBPage),
	})
	if err != nil {
		t.Fatal(err)
	}
	var ccB ClaimResponse
	if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-c", Roles: []string{"compile"}}, &ccB); code != http.StatusOK || ccB.JobID != patchB.ChangeID {
		t.Fatalf("claim compile B = %d %+v", code, ccB)
	}
	var compBCompile CompleteResponse
	if code := callCtrl("/internal/jobs/"+patchB.ChangeID+"/complete", CompleteRequest{WorkerID: "w-c", Summary: "patch B"}, &compBCompile); code != http.StatusOK || compBCompile.Outcome != workerapi.OutcomeReviewQueued {
		t.Fatalf("complete compile B = %d %+v", code, compBCompile)
	}
	var rcB ClaimResponse
	if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-r", Roles: []string{"review"}}, &rcB); code != http.StatusOK || rcB.JobID != patchB.ChangeID {
		t.Fatalf("claim review B = %d %+v", code, rcB)
	}
	var compB CompleteResponse
	if code := callCtrl("/internal/jobs/"+patchB.ChangeID+"/complete", CompleteRequest{
		WorkerID:        "w-r",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","summary":"skipping raw read"}`),
	}, &compB); code != http.StatusOK {
		t.Fatalf("complete review B = %d %+v", code, compB)
	}
	if compB.Outcome != workerapi.OutcomeAwaitingHuman || compB.ReviewTier != "C" {
		t.Fatalf("R11-P0-2(b): expected patch_page escalation when cited untrusted raw unread, got %+v", compB)
	}
	jB, _, _ := inst.StateDB.GetJob(ctx, patchB.ChangeID)
	if !strings.Contains(jB.ReviewNotes, subA.RawPath) {
		t.Fatalf("R11-P0-2(b): expected ReviewNotes to name missing cited raw path %q, got %q", subA.RawPath, jB.ReviewNotes)
	}

	// (c) Reviewer reads raw/ via /worker/mcp, submits approve WITH severity:blocker -> escalate Tier C.
	subC, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Blocker Approve C", ContentMarkdown: "Source C body.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	compileToTierB(subC.ChangeID, subC.RawPath, "blocker-c", "Blocker Approve C")
	var rcC ClaimResponse
	if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-r", Roles: []string{"review"}}, &rcC); code != http.StatusOK || rcC.JobID != subC.ChangeID {
		t.Fatalf("claim review C = %d %+v", code, rcC)
	}
	callReadRaw(rcC.EphemeralToken, subC.RawPath)
	var compC CompleteResponse
	if code := callCtrl("/internal/jobs/"+subC.ChangeID+"/complete", CompleteRequest{
		WorkerID:        "w-r",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","findings":[{"severity":"blocker","path":"wiki/sources/blocker-c.md","issue":"ungrounded claim"}],"summary":"approving anyway"}`),
	}, &compC); code != http.StatusOK {
		t.Fatalf("complete review C = %d %+v", code, compC)
	}
	if compC.Outcome != workerapi.OutcomeAwaitingHuman || compC.ReviewTier != "C" {
		t.Fatalf("R11-P0-2(c): expected blocker finding to override verdict=approve, got %+v", compC)
	}

	// (d) Reviewer reads raw/, submits approve WITH severity:warn -> commits AND records review_warnings event.
	subD, err := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Warn Approve D", ContentMarkdown: "Source D body.", SelfAuthored: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	compileToTierB(subD.ChangeID, subD.RawPath, "warn-d", "Warn Approve D")
	var rcD ClaimResponse
	if code := callCtrl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-r", Roles: []string{"review"}}, &rcD); code != http.StatusOK || rcD.JobID != subD.ChangeID {
		t.Fatalf("claim review D = %d %+v", code, rcD)
	}
	callReadRaw(rcD.EphemeralToken, subD.RawPath)
	var compD CompleteResponse
	if code := callCtrl("/internal/jobs/"+subD.ChangeID+"/complete", CompleteRequest{
		WorkerID:        "w-r",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","findings":[{"severity":"warn","path":"wiki/sources/warn-d.md","issue":"minor wording note"}],"summary":"ok"}`),
	}, &compD); code != http.StatusOK {
		t.Fatalf("complete review D = %d %+v", code, compD)
	}
	if compD.Outcome != workerapi.OutcomeCommitted || compD.ReviewTier != "B" {
		t.Fatalf("R11-P0-2(d): expected warn-only approval to commit Tier B, got %+v", compD)
	}
	_, eventsD, err := inst.StateDB.GetJob(ctx, subD.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	foundWarn := false
	for _, ev := range eventsD {
		if ev.EventType == "review_warnings" && strings.Contains(ev.Detail, "minor wording note") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("R11-P0-2(d): expected review_warnings event containing 'minor wording note', got %+v", eventsD)
	}
}

func TestR11P03_RequeueFailedJobHardeningAndAdminAPI(t *testing.T) {
	ctx := context.Background()
	inst, _ := newR11TestInstance(t)
	liveSecret := "sk-proj-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w"

	enqueueAndFail := func(jobType, idem string, payload StoredJobPayload, opts func(*state.EnqueueJobOpts)) *state.JobRecord {
		t.Helper()
		pb, _ := json.Marshal(payload)
		eo := state.EnqueueJobOpts{
			IdempotencyKey: idem,
			JobType:        jobType,
			SubmittedBy:    "pat:owner",
			Provider:       "pat",
			AuthMethod:     "pat",
			TrustLevel:     auth.TrustOwnerTrusted,
			Summary:        "r11 job " + idem,
			PayloadJSON:    string(pb),
		}
		if opts != nil {
			opts(&eo)
		}
		rec, _, err := inst.StateDB.EnqueueJob(ctx, eo)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = ?, last_error = 'prior failure' WHERE id = ?`, state.StatusFailed, rec.ID); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// (a) Secret-tainted failed jobs MUST be rejected with ErrLeaseConflict on RequeueFailedJob.
	blobRes, err := inst.BlobStore.PutStream(ctx, strings.NewReader("clean text initially"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	// Mutate blob on disk directly to simulate a pre-existing tainted textual blob referenced by a quarantined job.
	blobAbs, err := inst.BlobStore.PathFor(blobRes.BlobSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobAbs, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobAbs, []byte("TOKEN="+liveSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, pl := range map[string]StoredJobPayload{
		"raw_markdown":     {RawPath: "raw/2026/12/sec.md", RawMarkdown: "key=" + liveSecret},
		"notes":            {Notes: "leak " + liveSecret},
		"updated_markdown": {Path: "wiki/concepts/sec.md", UpdatedMarkdown: "key=" + liveSecret},
		"blob":             {BlobSHA256: blobRes.BlobSHA256, BlobMime: "text/plain"},
	} {
		rec := enqueueAndFail(state.JobTypeProposeKnowledge, "sec-"+name, pl, nil)
		if _, err := inst.Coordinator.RequeueFailedJob(ctx, rec.ID, "owner"); !errors.Is(err, state.ErrLeaseConflict) {
			t.Fatalf("R11-P0-3(a): expected ErrLeaseConflict requeuing secret-tainted %s job, got %v", name, err)
		}
		got, _, _ := inst.StateDB.GetJob(ctx, rec.ID)
		if got.Status != state.StatusFailed {
			t.Fatalf("R11-P0-3(a): tainted %s job transitioned to %s", name, got.Status)
		}
	}

	// Secret-ignored raw_path IS allowed to requeue.
	polPath := filepath.Join(inst.Config.RepoRoot, "schema", "policy.yaml")
	polBytes, err := os.ReadFile(polPath)
	if err != nil {
		t.Fatal(err)
	}
	polBytes = append(polBytes, []byte("\nsecret_ignore_paths:\n  - raw/2026/12/ignored.md\n")...)
	if err := os.WriteFile(polPath, polBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	jIgnored := enqueueAndFail(state.JobTypeIngestSource, "sec-ignored", StoredJobPayload{
		RawPath: "raw/2026/12/ignored.md", RawMarkdown: "key=" + liveSecret,
	}, nil)
	if _, err := inst.Coordinator.RequeueFailedJob(ctx, jIgnored.ID, "owner"); err != nil {
		t.Fatalf("R11-P0-3(a): expected secret_ignore_paths job to requeue, got %v", err)
	}

	// (b) pr_revision: reject if review/<id> missing; preserve PR fields and review_tier='C' if present.
	jPRMissing := enqueueAndFail(state.JobTypePRRevision, "pr-missing", StoredJobPayload{Summary: "missing branch"}, nil)
	if _, err := inst.Coordinator.RequeueFailedJob(ctx, jPRMissing.ID, "owner"); !errors.Is(err, state.ErrLeaseConflict) {
		t.Fatalf("R11-P0-3(b): expected ErrLeaseConflict when pr_revision review branch absent, got %v", err)
	}
	jPRLive := enqueueAndFail(state.JobTypePRRevision, "pr-live", StoredJobPayload{Summary: "live branch"}, nil)
	prBranch := "review/" + jPRLive.ID
	headSHA, err := inst.Coordinator.Repo.HeadSHA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tmpWT := filepath.Join(t.TempDir(), "wt-pr")
	if err := inst.Coordinator.Repo.CreateWorktree(ctx, tmpWT, prBranch, headSHA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpWT, "wiki", "pr-marker.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Coordinator.Repo.CommitAll(ctx, tmpWT, "review branch marker"); err != nil {
		t.Fatal(err)
	}
	if err := inst.Coordinator.Repo.RemoveWorktree(ctx, tmpWT, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `
		UPDATE jobs SET review_tier = 'C', pr_branch = ?, pr_number = 42, pr_url = 'https://github.com/o/r/pull/42'
		WHERE id = ?
	`, prBranch, jPRLive.ID); err != nil {
		t.Fatal(err)
	}
	updPR, err := inst.Coordinator.RequeueFailedJob(ctx, jPRLive.ID, "owner")
	if err != nil {
		t.Fatalf("R11-P0-3(b): expected pr_revision with live branch to requeue, got %v", err)
	}
	if updPR.ReviewTier != "C" || updPR.PRBranch != prBranch || updPR.PRNumber != 42 || updPR.PRURL != "https://github.com/o/r/pull/42" {
		t.Fatalf("R11-P0-3(b): pr_revision metadata wiped on requeue: %+v", updPR)
	}

	// (c) consolidate_* job detaches batch_id on requeue, and MarkJobCommitted / MarkJobMerged clear consolidation_target_failures.
	batch, err := inst.StateDB.CreateConsolidationBatch(ctx, headSHA, headSHA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `UPDATE consolidation_batches SET status = 'partial_failed' WHERE id = ?`, batch.ID); err != nil {
		t.Fatal(err)
	}
	jCons := enqueueAndFail(state.JobTypeConsolidateOrphans, "cons-orphan-key-1", StoredJobPayload{Summary: "orphan fix"}, func(eo *state.EnqueueJobOpts) {
		eo.BatchID = batch.ID
	})
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `
		INSERT INTO consolidation_target_failures (target_key, failure_count, quarantined_at, last_error, updated_at)
		VALUES ('cons-orphan-key-1', 3, '2026-12-31T00:00:00Z', 'boom', '2026-12-31T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}
	updCons, err := inst.Coordinator.RequeueFailedJob(ctx, jCons.ID, "owner")
	if err != nil {
		t.Fatalf("R11-P0-3(c): requeue consolidate job failed: %v", err)
	}
	if updCons.BatchID != "" {
		t.Fatalf("R11-P0-3(c): expected batch_id detached on manual requeue, got %q", updCons.BatchID)
	}
	if err := inst.StateDB.MarkJobCommitted(ctx, jCons.ID, "server", "A", headSHA, nil); err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := inst.StateDB.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_target_failures WHERE target_key = 'cons-orphan-key-1'`).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("R11-P0-3(c): expected consolidation_target_failures cleared on MarkJobCommitted, got count=%d err=%v", cnt, err)
	}

	jConsMerge := enqueueAndFail(state.JobTypeConsolidateOrphans, "cons-orphan-key-2", StoredJobPayload{Summary: "orphan merge"}, nil)
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = 'awaiting_human' WHERE id = ?`, jConsMerge.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.StateDB.Writer.ExecContext(ctx, `
		INSERT INTO consolidation_target_failures (target_key, failure_count, quarantined_at, last_error, updated_at)
		VALUES ('cons-orphan-key-2', 3, '2026-12-31T00:00:00Z', 'boom', '2026-12-31T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.MarkJobMerged(ctx, jConsMerge.ID, "owner", headSHA); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM consolidation_target_failures WHERE target_key = 'cons-orphan-key-2'`).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("R11-P0-3(c): expected consolidation_target_failures cleared on MarkJobMerged, got count=%d err=%v", cnt, err)
	}

	// (d) webJobAdminAdapter redacts host paths in errors (and (e) uses inst2 for admin HTTP API).
	inst2, _ := newR11TestInstance(t)
	jLeak2, _, err := inst2.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "clean failed job", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst2.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE id = ?`, state.StatusFailed, jLeak2.ID); err != nil {
		t.Fatal(err)
	}
	jTainted2, _, err := inst2.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "tainted job",
		PayloadJSON: `{"notes":"` + liveSecret + `"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst2.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = ? WHERE id = ?`, state.StatusFailed, jTainted2.ID); err != nil {
		t.Fatal(err)
	}
	jQueued2, _, err := inst2.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "queued job", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify webJobAdminAdapter redacts host paths when a pr_revision job references a branch path containing RepoRoot.
	jPathErr, _, err := inst2.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypePRRevision, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "path err job", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst2.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = ?, pr_branch = ? WHERE id = ?`, state.StatusFailed, inst2.Config.RepoRoot+"/missing", jPathErr.ID); err != nil {
		t.Fatal(err)
	}
	a2 := &webJobAdminAdapter{coord: inst2.Coordinator}
	if rerr := a2.RequeueFailedJob(ctx, jPathErr.ID, "owner"); rerr == nil || strings.Contains(rerr.Error(), inst2.Config.RepoRoot) {
		t.Fatalf("R11-P0-3(d): expected redacted host path error, got %v", rerr)
	}
	if _, err := a2.coord.RequeueFailedJob(ctx, "missing-id", "owner"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if rerr := a2.RequeueFailedJob(ctx, "missing-id", "owner"); !errors.Is(rerr, state.ErrNotFound) {
		t.Fatalf("expected wrapped ErrNotFound from webJobAdminAdapter, got %v", rerr)
	}

	// (e) POST /api/v1/admin/jobs/{id}/requeue (R11-P2-3).
	readPAT, _, err := inst2.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "reader", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	adminPAT, _, err := inst2.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "admin", Scopes: []string{auth.ScopeAdmin}, TrustLevel: auth.TrustOwnerTrusted, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	callRequeueAPI := func(tok, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/jobs/"+id+"/requeue", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		inst2.PublicHandler.ServeHTTP(rec, req)
		return rec
	}

	if r := callRequeueAPI("", jLeak2.ID); r.Code != http.StatusUnauthorized {
		t.Fatalf("R11-P2-3: expected 401 unauthenticated, got %d", r.Code)
	}
	if r := callRequeueAPI(readPAT, jLeak2.ID); r.Code != http.StatusForbidden {
		t.Fatalf("R11-P2-3: expected 403 non-admin PAT, got %d", r.Code)
	}
	if r := callRequeueAPI(adminPAT, "missing-job"); r.Code != http.StatusNotFound {
		t.Fatalf("R11-P2-3: expected 404 missing job, got %d (%s)", r.Code, r.Body.String())
	}
	if r := callRequeueAPI(adminPAT, jQueued2.ID); r.Code != http.StatusConflict {
		t.Fatalf("R11-P2-3: expected 409 non-failed job, got %d (%s)", r.Code, r.Body.String())
	}
	if r := callRequeueAPI(adminPAT, jTainted2.ID); r.Code != http.StatusConflict || strings.Contains(r.Body.String(), liveSecret) {
		t.Fatalf("R11-P2-3: expected 409 redacted on tainted job, got %d (%s)", r.Code, r.Body.String())
	}
	okRec := callRequeueAPI(adminPAT, jLeak2.ID)
	if okRec.Code != http.StatusOK {
		t.Fatalf("R11-P2-3: expected 200 on clean failed job, got %d (%s)", okRec.Code, okRec.Body.String())
	}
	var resp struct {
		JobID  string `json:"job_id"`
		Status string `json:"status"`
		Phase  string `json:"phase"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &resp); err != nil || resp.JobID != jLeak2.ID || resp.Status != state.StatusQueued || resp.Phase != state.PhaseCompile {
		t.Fatalf("R11-P2-3: unexpected requeue JSON body: %s (err=%v)", okRec.Body.String(), err)
	}
}
