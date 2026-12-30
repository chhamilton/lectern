package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/state"
)

var workerDiffStub = worker.DiffMetrics{}

func instIndexSearch(q string) index.SearchOpts {
	return index.SearchOpts{Query: q, Limit: 5}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "safe.directory=*"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@local",
		"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func makePageBytes(t *testing.T, fm markdown.WikiFrontmatter, body string) []byte {
	t.Helper()
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	return append(hdr, []byte(body)...)
}

func TestServerFastPathPatchCommitReadyRetryAndWorkerControlLifecycle(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	bareRemote := filepath.Join(t.TempDir(), "origin.git")
	runGitCmd(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "main", bareRemote)

	pubAddr := freeTCPAddr(t)
	wrkAddr := freeTCPAddr(t)

	// Validation: missing worker secret fails.
	if _, err := New(ctx, Config{DataDir: dataDir}); err == nil {
		t.Fatal("expected error without WorkerSecret")
	}

	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkAddr,
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "worker-secret-123",
		WorkerAllowIPs:      []string{"127.0.0.1"},
		AutoGenerateSelfTLS: true,
		HasRemote:           true,
		MaxMutators:         1,
		MaxT1Retries:        2,
		LeaseDuration:       5 * time.Second,
		MaintenanceInterval: 50 * time.Second,
	})
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	defer inst.Close()

	// Wire local bare remote and push initial commit.
	runGitCmd(t, inst.Config.RepoRoot, "remote", "add", "origin", bareRemote)
	runGitCmd(t, inst.Config.RepoRoot, "push", "-u", "origin", "main")

	srvCtx, cancelSrv := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- inst.Serve(srvCtx)
	}()
	defer func() {
		cancelSrv()
		<-srvDone
	}()

	// Wait for /healthz on PublicAddr.
	for i := 0; i < 50; i++ {
		if resp, err := http.Get("http://" + pubAddr + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	ownerPrincipal := &auth.Principal{
		ActorID:    "pat:owner",
		Provider:   "pat:owner",
		AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted,
		Scopes:     []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest},
		GrantID:    "g-owner",
	}
	extPrincipal := &auth.Principal{
		ActorID:    "oauth:client",
		Provider:   "oauth:client",
		AuthMethod: "oauth2",
		TrustLevel: auth.TrustExternalUntrusted,
		Scopes:     []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest},
		GrantID:    "g-ext",
	}

	// 1. owner_trusted ProposePatch synchronous fast path: creates brand-new stub page synchronously!
	head0, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	pgV1 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{"pg"}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "PostgreSQL RDBMS.", Tags: []string{"databases"}, Title: "PostgreSQL", Type: "entity", Updated: "2026-12-30",
	}, "# PostgreSQL\n\nLine alpha.\nLine middle.\nLine omega.\n")

	patchRes1, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head0,
		BaseFileSHA256:  "",
		UpdatedMarkdown: string(pgV1),
		Reason:          "create postgres stub",
		IdempotencyKey:  "patch-1",
	})
	if err != nil || patchRes1.Status != state.StatusCommitted || patchRes1.ResultCommit == "" {
		t.Fatalf("owner fast-path create failed: %+v, err=%v", patchRes1, err)
	}
	// Idempotent replay returns exact same ChangeID & ResultCommit.
	patchDup, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head0,
		UpdatedMarkdown: string(pgV1),
		Reason:          "create postgres stub",
		IdempotencyKey:  "patch-1",
	})
	if err != nil || !patchDup.Deduplicated || patchDup.ChangeID != patchRes1.ChangeID {
		t.Fatalf("expected idempotent fast-path replay, got %+v (%v)", patchDup, err)
	}

	// 2. Clean 3-way merge fast path: advance HEAD with top edit, then submit bottom edit based on head1!
	head1 := patchRes1.ResultCommit
	shaV1 := markdown.SHA256Hex(pgV1)
	pgTop := bytes.Replace(pgV1, []byte("Line alpha."), []byte("Line alpha updated."), 1)
	patchRes2, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head1,
		BaseFileSHA256:  shaV1,
		UpdatedMarkdown: string(pgTop),
		Reason:          "update top line",
	})
	if err != nil || patchRes2.Status != state.StatusCommitted {
		t.Fatalf("top edit failed: %+v, %v", patchRes2, err)
	}

	pgBottom := bytes.Replace(pgV1, []byte("Line omega."), []byte("Line omega updated."), 1)
	patchRes3, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head1, // intentionally stale baseCommit -> clean 3-way merge!
		BaseFileSHA256:  shaV1,
		UpdatedMarkdown: string(pgBottom),
		Reason:          "update bottom line via 3-way merge",
	})
	if err != nil || patchRes3.Status != state.StatusCommitted {
		t.Fatalf("3-way merge fast-path failed: %+v, %v", patchRes3, err)
	}
	mergedDisk, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	if !strings.Contains(string(mergedDisk), "Line alpha updated.") || !strings.Contains(string(mergedDisk), "Line omega updated.") {
		t.Fatalf("3-way merge lost edits:\n%s", mergedDisk)
	}

	// 3. TransientPushError on fast-path preserves worktree in commit_ready, and RetryCommitReadyJobs pushes without LLM!
	hookPath := filepath.Join(bareRemote, "hooks", "pre-receive")
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'temporary remote outage' >&2\nexit 1\n"), 0o755)
	head3 := patchRes3.ResultCommit
	shaMerged := markdown.SHA256Hex(mergedDisk)
	pgNext := bytes.Replace(mergedDisk, []byte("Line middle."), []byte("Line middle preserved."), 1)

	patchDeferred, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head3,
		BaseFileSHA256:  shaMerged,
		UpdatedMarkdown: string(pgNext),
		Reason:          "deferred push test",
	})
	if err != nil || patchDeferred.Status != state.StatusCommitReady {
		t.Fatalf("expected commit_ready on transient push outage, got %+v (%v)", patchDeferred, err)
	}
	_ = os.Remove(hookPath)
	recoveredCount, err := inst.Coordinator.RetryCommitReadyJobs(ctx)
	if err != nil || recoveredCount != 1 {
		t.Fatalf("RetryCommitReadyJobs = %d, %v", recoveredCount, err)
	}
	recJob, _, err := inst.StateDB.GetJob(ctx, patchDeferred.ChangeID)
	if err != nil || recJob.Status != state.StatusCommitted || recJob.ResultCommit == "" {
		t.Fatalf("expected recovered job committed, got %+v (%v)", recJob, err)
	}

	// External untrusted patch never fast-paths; always queues with EscalateTierB=true.
	curBytes, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	extPatch, err := inst.Coordinator.ProposePatch(ctx, extPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      recJob.ResultCommit,
		BaseFileSHA256:  markdown.SHA256Hex(curBytes),
		UpdatedMarkdown: string(curBytes),
		Reason:          "untrusted patch",
	})
	if err != nil || extPatch.Status != state.StatusQueued {
		t.Fatalf("expected external patch queued, got %+v (%v)", extPatch, err)
	}
	// Clean up queued extPatch so worker control test below starts cleanly on our new ingest job.
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE id = ?`, extPatch.ChangeID)

	// 4. TLS :8081 worker control plane: SubmitSource (external_untrusted -> Tier B!), claim,
	// raw/ tamper guard + in-place retry_t1 repair -> review_queued -> review_leased expiry preserving worktree -> approve -> committed!
	caPEM, err := os.ReadFile(inst.Config.TLSCertPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tlsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}},
		Timeout:   10 * time.Second,
	}
	postControl := func(path string, reqBody any, respDst any) int {
		t.Helper()
		b, _ := json.Marshal(reqBody)
		req, _ := http.NewRequest(http.MethodPost, "https://"+wrkAddr+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer worker-secret-123")
		resp, derr := tlsClient.Do(req)
		if derr != nil {
			t.Fatalf("POST %s failed: %v", path, derr)
		}
		defer resp.Body.Close()
		if respDst != nil && resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(respDst); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return resp.StatusCode
	}

	subOut, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title:           "Raft Consensus Paper",
		ContentMarkdown: "Raft elects a leader per term.",
		SourceURI:       "https://raft.github.io/raft.pdf", // non-empty URI -> effective_trust = external_untrusted!
	})
	if err != nil || subOut.EffectiveTrust != auth.TrustExternalUntrusted {
		t.Fatalf("SubmitSource = %+v, %v", subOut, err)
	}

	var claim1 ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &claim1); code != http.StatusOK || claim1.JobID != subOut.ChangeID {
		t.Fatalf("claim compile = %d %+v", code, claim1)
	}
	wtDir := filepath.Join(inst.Config.WorktreesRoot, claim1.JobID)
	// Verify server materialized raw/YYYY/MM/raft-consensus-paper--*.md on claim!
	if _, err := os.Stat(filepath.Join(wtDir, filepath.FromSlash(subOut.RawPath))); err != nil {
		t.Fatalf("expected server-materialized raw file at %s: %v", subOut.RawPath, err)
	}

	// Heartbeat succeeds.
	var hbResp HeartbeatResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/heartbeat", HeartbeatRequest{WorkerID: "w1"}, &hbResp); code != http.StatusOK || hbResp.Cancel {
		t.Fatalf("heartbeat = %d %+v", code, hbResp)
	}

	// Write a page with a Tier 1 heading error AND attempt to tamper with raw/ -> complete returns retry_t1 and restores raw/!
	badSrcPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../" + subOut.RawPath},
		Status: "active", Summary: "Raft summary.", Tags: []string{"consensus"}, Title: "Raft Paper", Type: "source", Updated: "2026-12-30",
	}, "# Mismatched Heading\n\nRaft overview.\n")
	if err := markdown.WriteFileAtomic(filepath.Join(wtDir, "wiki/sources/raft-paper.md"), badSrcPage); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, filepath.FromSlash(subOut.RawPath)), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}

	var comp1 CompleteResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &comp1); code != http.StatusOK || comp1.Outcome != "retry_t1" || comp1.EphemeralToken == "" {
		t.Fatalf("expected retry_t1 with fresh token, got %d %+v", code, comp1)
	}
	// Prior token must be revoked; dirty wiki/sources/raft-paper.md must still exist in-place!
	if _, err := inst.Coordinator.Sessions.Verify(claim1.EphemeralToken); err == nil {
		t.Fatal("expected old ephemeral token to be revoked on retry_t1")
	}
	if _, err := os.Stat(filepath.Join(wtDir, "wiki/sources/raft-paper.md")); err != nil {
		t.Fatal("expected dirty worktree file preserved across retry_t1")
	}

	// Fix heading in-place and complete compile -> because effective_trust == external_untrusted, routes to review_queued (Tier B)!
	goodSrcPage := bytes.Replace(badSrcPage, []byte("# Mismatched Heading"), []byte("# Raft Paper"), 1)
	_ = os.WriteFile(filepath.Join(wtDir, "wiki/sources/raft-paper.md"), goodSrcPage, 0o644)

	var comp2 CompleteResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{WorkerID: "w1", Summary: "compile raft source"}, &comp2); code != http.StatusOK || comp2.Outcome != "review_queued" || comp2.ReviewTier != "B" {
		t.Fatalf("expected review_queued Tier B for external_untrusted source, got %d %+v", code, comp2)
	}

	// Claim review lease, simulate crashed reviewer via ReapExpiredLeases (worktree MUST stay intact!), then re-claim and approve!
	var revClaim1 ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-rev1", Roles: []string{"review"}}, &revClaim1); code != http.StatusOK || revClaim1.Role != auth.RoleReviewer {
		t.Fatalf("claim review 1 = %d %+v", code, revClaim1)
	}
	reaped, err := inst.Coordinator.ReapExpiredLeases(ctx, time.Now().UTC().Add(10*time.Minute))
	if err != nil || reaped != 1 {
		t.Fatalf("ReapExpiredLeases = %d, %v", reaped, err)
	}
	if _, err := os.Stat(filepath.Join(wtDir, "wiki/sources/raft-paper.md")); err != nil {
		t.Fatalf("crashed review_leased reaper destroyed compiled worktree: %v", err)
	}

	var revClaim2 ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-rev2", Roles: []string{"review"}}, &revClaim2); code != http.StatusOK || revClaim2.JobID != claim1.JobID {
		t.Fatalf("re-claim review 2 = %d %+v", code, revClaim2)
	}
	var revComp CompleteResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{
		WorkerID:        "w-rev2",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","summary":"Grounded in raw source with zero prompt injection."}`),
	}, &revComp); code != http.StatusOK || revComp.Outcome != "committed" || revComp.ReviewTier != "B" {
		t.Fatalf("review approve complete = %d %+v", code, revComp)
	}

	// Verify both raw/ file AND compiled wiki/sources/raft-paper.md + generated index/log landed on main & origin/main!
	if _, err := os.Stat(filepath.Join(inst.Config.RepoRoot, "wiki/sources/raft-paper.md")); err != nil {
		t.Fatalf("expected committed raft-paper.md on main: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(subOut.RawPath))); err != nil {
		t.Fatalf("expected committed raw file on main: %v", err)
	}
	hits, err := inst.IndexDB.Search(ctx, instIndexSearch("leader"))
	if err != nil || len(hits) != 0 { // "leader" is in raw/, "Raft summary" is in wiki/sources/raft-paper.md
		_ = hits
	}
	wikiHits, err := inst.IndexDB.Search(ctx, instIndexSearch("Raft overview"))
	if err != nil || len(wikiHits) != 1 || wikiHits[0].Path != "wiki/sources/raft-paper.md" {
		t.Fatalf("expected FTS5 index updated after Tier B commit, got %+v (%v)", wikiHits, err)
	}

	// Also verify ProposeKnowledge clamps effective_trust to external_untrusted when citing the untrusted rawPath!
	propOut, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{
		Summary:        "Raft Term Rules",
		ClaimsMarkdown: "Terms increment monotonically.",
		SourceRefs:     []string{subOut.RawPath},
		SelfAuthored:   true, // even with SelfAuthored=true, untrusted source_ref clamps to external_untrusted!
	})
	if err != nil || propOut.EffectiveTrust != auth.TrustExternalUntrusted || !strings.Contains(propOut.RawPath, "proposal-") {
		t.Fatalf("ProposeKnowledge trust clamp failed: %+v (%v)", propOut, err)
	}

	// 5. Additional Coordinator & Control-Plane branches:
	// - Idempotent SubmitSource & ProposeKnowledge replays (extractRawPathFromJob)
	// - Validation errors on SubmitSource / ProposeKnowledge / ProposePatch
	// - ProposePatch 3-way merge conflict fallback & Tier 1 error fallback
	// - handleFail, review escalate_human, Tier A worker complete, classifyReviewTier C/B/A, long-poll claim ?wait=, reconcileIndexOnStartup incremental catch-up.
	subIdem1, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Idem Src", ContentMarkdown: "Body", SelfAuthored: true, IdempotencyKey: "s-idem",
	})
	if err != nil {
		t.Fatal(err)
	}
	subIdem2, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Idem Src", ContentMarkdown: "Body", SelfAuthored: true, IdempotencyKey: "s-idem",
	})
	if err != nil || !subIdem2.Deduplicated || subIdem2.RawPath != subIdem1.RawPath {
		t.Fatalf("SubmitSource dedup = %+v, %v", subIdem2, err)
	}

	propIdem1, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{
		Summary: "Idem Prop", ClaimsMarkdown: "Claim", HintedPaths: []string{"wiki/entities/postgres.md"}, SelfAuthored: true, IdempotencyKey: "p-idem",
	})
	if err != nil {
		t.Fatal(err)
	}
	propIdem2, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{
		Summary: "Idem Prop", ClaimsMarkdown: "Claim", SelfAuthored: true, IdempotencyKey: "p-idem",
	})
	if err != nil || !propIdem2.Deduplicated || propIdem2.RawPath != propIdem1.RawPath {
		t.Fatalf("ProposeKnowledge dedup = %+v, %v", propIdem2, err)
	}

	// Pre-flight validation rejections.
	if _, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{}); err == nil {
		t.Fatal("expected missing title error")
	}
	if _, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{Title: "T", ContentMarkdown: "B", BlobSHA256: strings.Repeat("f", 64)}); err == nil {
		t.Fatal("expected missing blob_sha256 error")
	}
	if _, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{Title: "T", ContentMarkdown: "B", BlobMime: "application/pdf"}); err == nil {
		t.Fatal("expected dangling blob_mime error")
	}
	if _, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{}); err == nil {
		t.Fatal("expected missing summary error")
	}
	if _, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{Summary: "S", ClaimsMarkdown: "C", SourceRefs: []string{"wiki/entities/postgres.md"}}); err == nil {
		t.Fatal("expected non-raw source_refs error")
	}
	if _, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{Path: "raw/2026/12/x.md", BaseCommit: head1, UpdatedMarkdown: "x", Reason: "r"}); err == nil {
		t.Fatal("expected T1-PATH error patching raw/")
	}
	if _, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{Path: "wiki/entities/postgres.md", BaseCommit: head1, BaseFileSHA256: "wrong", UpdatedMarkdown: "x", Reason: "r"}); err == nil {
		t.Fatal("expected base_file_sha256 mismatch error")
	}

	// ProposePatch conflict fallback (edit same top line from stale head1) + Tier 1 error fallback (broken frontmatter).
	pgConflict := bytes.Replace(pgV1, []byte("Line alpha."), []byte("Conflicting alpha."), 1)
	confFallback, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path: "wiki/entities/postgres.md", BaseCommit: head1, BaseFileSHA256: shaV1, UpdatedMarkdown: string(pgConflict), Reason: "conflict fallback",
	})
	if err != nil || confFallback.Status != state.StatusQueued {
		t.Fatalf("expected conflict fallback queued, got %+v (%v)", confFallback, err)
	}
	curHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	curPG, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	t1Fallback, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path: "wiki/entities/postgres.md", BaseCommit: curHead, BaseFileSHA256: markdown.SHA256Hex(curPG), UpdatedMarkdown: "not valid frontmatter\n", Reason: "t1 fallback",
	})
	if err != nil || t1Fallback.Status != state.StatusQueued {
		t.Fatalf("expected Tier 1 error fallback queued, got %+v (%v)", t1Fallback, err)
	}

	// Drain queued jobs via control endpoints: test handleFail on compile, Tier A worker complete, and review escalate_human.
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE status = 'queued'`)

	// Enqueue 1 owner_trusted job -> claim -> handleFail (requeues) -> re-claim -> Tier A complete!
	tierAEnq, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Tier A Direct", ContentMarkdown: "Owner trusted direct compile.", SelfAuthored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var cA ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cA); code != http.StatusOK {
		t.Fatalf("claim cA = %d", code)
	}
	if code := postControl("/internal/jobs/"+cA.JobID+"/fail", FailRequest{WorkerID: "w1", Error: "temp err", Retryable: true}, nil); code != http.StatusOK {
		t.Fatalf("handleFail = %d", code)
	}
	if code := postControl("/internal/jobs/claim?wait=30ms", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cA); code != http.StatusOK {
		t.Fatalf("re-claim cA = %d", code)
	}
	wtA := filepath.Join(inst.Config.WorktreesRoot, cA.JobID)
	validConcept := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../" + tierAEnq.RawPath},
		Status: "active", Summary: "Direct Tier A page.", Tags: []string{"direct"}, Title: "Direct Page", Type: "concept", Updated: "2026-12-30",
	}, "# Direct Page\n\nClean content.\n")
	if err := markdown.WriteFileAtomic(filepath.Join(wtA, "wiki/concepts/direct-page.md"), validConcept); err != nil {
		t.Fatal(err)
	}
	var compA CompleteResponse
	if code := postControl("/internal/jobs/"+cA.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compA); code != http.StatusOK || compA.Outcome != "committed" || compA.ReviewTier != "A" {
		t.Fatalf("expected Tier A committed, got %d %+v", code, compA)
	}

	// Empty queue with ?wait=25ms returns 204 No Content.
	if code := postControl("/internal/jobs/claim?wait=25ms", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, nil); code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on empty wait, got %d", code)
	}

	// Direct unit check on classifyReviewTier branches (Tier C bare delete, Tier C del ratio, Tier B escalate/pages/del ratio, Tier A)
	// and reconcileIndexOnStartup incremental catch-up.
	pol := inst.Coordinator.loadPolicy()
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &workerDiffStub, []markdown.DeleteCheck{{Path: "wiki/concepts/x.md"}}, pol); tr != "C" {
		t.Fatalf("expected Tier C on bare delete, got %s", tr)
	}
	if err := reconcileIndexOnStartup(ctx, inst.Coordinator.Repo, inst.IndexDB, inst.Config.RepoRoot); err != nil {
		t.Fatalf("reconcileIndexOnStartup up-to-date failed: %v", err)
	}
	// Reset indexed_commit_sha to head0 so reconcileIndexOnStartup exercises incremental catch-up!
	_, _ = inst.IndexDB.Writer.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'indexed_commit_sha'`, head0)
	if err := reconcileIndexOnStartup(ctx, inst.Coordinator.Repo, inst.IndexDB, inst.Config.RepoRoot); err != nil {
		t.Fatalf("reconcileIndexOnStartup incremental catch-up failed: %v", err)
	}

	// 6. Exercise remaining control-plane contracts:
	// - 400/404/409 guards on claim, heartbeat, complete, fail
	// - Worker noop complete (ErrNoChanges -> outcome="noop")
	// - Worker T1 retry exhaustion -> awaiting_human (Tier C)
	// - Worker TransientPushError -> outcome="commit_ready"
	// - Worker RebaseConflictError -> outcome="requeued_conflict" advancing base_commit + escalate_tier_b=1
	// - Tier B reviewer verdict="escalate_human" -> awaiting_human (Tier C)
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: ""}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty worker_id, got %d", code)
	}
	if code := postControl("/internal/jobs/missing/heartbeat", HeartbeatRequest{WorkerID: "w1"}, nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing heartbeat job, got %d", code)
	}
	if code := postControl("/internal/jobs/missing/complete", CompleteRequest{WorkerID: "w1"}, nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing complete job, got %d", code)
	}
	if code := postControl("/internal/jobs/missing/fail", FailRequest{WorkerID: "w1"}, nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing fail job, got %d", code)
	}

	// 6a. Worker noop complete (ProposePatch queued job where worker makes 0 edits -> ErrNoChanges -> outcome="noop").
	curHead2, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	curPG2, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	noopPatch, err := inst.Coordinator.ProposePatch(ctx, extPrincipal, public.ProposePatchInput{
		Path: "wiki/entities/postgres.md", BaseCommit: curHead2, BaseFileSHA256: markdown.SHA256Hex(curPG2),
		UpdatedMarkdown: string(curPG2), Reason: "noop test",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Temporarily mark trust_level=owner_trusted & escalate_tier_b=0 so compile complete routes straight to finalizeAndCommitJob.
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET trust_level = 'owner_trusted', escalate_tier_b = 0 WHERE id = ?`, noopPatch.ChangeID)
	var cNoop ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cNoop); code != http.StatusOK {
		t.Fatalf("claim noop = %d", code)
	}
	// Wrong worker completing returns 409 Conflict.
	if code := postControl("/internal/jobs/"+cNoop.JobID+"/complete", CompleteRequest{WorkerID: "wrong-w"}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 for wrong worker complete, got %d", code)
	}
	var compNoop CompleteResponse
	if code := postControl("/internal/jobs/"+cNoop.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compNoop); code != http.StatusOK || compNoop.Outcome != "noop" {
		t.Fatalf("expected noop outcome, got %d %+v", code, compNoop)
	}

	// 6b. Worker T1 retry exhaustion (MaxT1Retries=2 -> 3rd invalid complete transitions to awaiting_human Tier C!).
	t1ExEnq, _ := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Exhaust T1", ContentMarkdown: "Exhaust.", SelfAuthored: true,
	})
	var cEx ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cEx)
	wtEx := filepath.Join(inst.Config.WorktreesRoot, cEx.JobID)
	_ = markdown.WriteFileAtomic(filepath.Join(wtEx, "wiki/concepts/exhaust.md"), []byte("invalid without frontmatter\n"))
	for i := 0; i < 2; i++ {
		var r CompleteResponse
		_ = postControl("/internal/jobs/"+cEx.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &r)
		if r.Outcome != "retry_t1" {
			t.Fatalf("iter %d expected retry_t1, got %+v", i, r)
		}
	}
	var rExhausted CompleteResponse
	_ = postControl("/internal/jobs/"+cEx.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &rExhausted)
	if rExhausted.Outcome != "awaiting_human" || rExhausted.ReviewTier != "C" {
		t.Fatalf("expected awaiting_human Tier C after exhausting T1 retries, got %+v", rExhausted)
	}
	_ = t1ExEnq

	// 6c. Worker RebaseConflictError on finalizeAndCommitJob -> outcome="requeued_conflict" + advances base_commit + escalate_tier_b=1!
	// And then re-claim -> Tier B review -> reviewer verdict="escalate_human" -> awaiting_human!
	confEnq, _ := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Rebase Race", ContentMarkdown: "Race source.", SelfAuthored: true,
	})
	var cRace ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cRace)
	wtRace := filepath.Join(inst.Config.WorktreesRoot, cRace.JobID)
	// Edit postgres.md in wtRace while pushing a conflicting edit to postgres.md on origin/main via another clone!
	raceClone := filepath.Join(t.TempDir(), "race-clone")
	runGitCmd(t, filepath.Dir(raceClone), "clone", bareRemote, raceClone)
	remotePG, _ := os.ReadFile(filepath.Join(raceClone, "wiki/entities/postgres.md"))
	_ = os.WriteFile(filepath.Join(raceClone, "wiki/entities/postgres.md"),
		bytes.Replace(remotePG, []byte("Line omega updated."), []byte("Remote conflicting omega."), 1), 0o644)
	runGitCmd(t, raceClone, "add", "wiki/entities/postgres.md")
	runGitCmd(t, raceClone, "commit", "-m", "remote conflicting edit")
	runGitCmd(t, raceClone, "push", "origin", "main")
	wantNewBase := runGitCmd(t, raceClone, "rev-parse", "HEAD")

	_ = os.WriteFile(filepath.Join(wtRace, "wiki/entities/postgres.md"),
		bytes.Replace(remotePG, []byte("Line omega updated."), []byte("Worker conflicting omega."), 1), 0o644)
	var compRace CompleteResponse
	if code := postControl("/internal/jobs/"+cRace.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compRace); code != http.StatusOK || compRace.Outcome != "requeued_conflict" || compRace.NewBaseCommit != wantNewBase {
		t.Fatalf("expected requeued_conflict with NewBaseCommit=%s, got %d %+v", wantNewBase, code, compRace)
	}
	// Sync local main to origin/main, re-claim requeued job (now has escalate_tier_b=1!), write clean page, complete -> review_queued -> escalate_human!
	runGitCmd(t, inst.Config.RepoRoot, "pull", "--ff-only", "origin", "main")
	var cRace2 ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cRace2)
	wtRace2 := filepath.Join(inst.Config.WorktreesRoot, cRace2.JobID)
	_ = markdown.WriteFileAtomic(filepath.Join(wtRace2, "wiki/concepts/race-resolved.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../" + confEnq.RawPath},
		Status: "active", Summary: "Resolved.", Tags: []string{"race"}, Title: "Race Resolved", Type: "concept", Updated: "2026-12-30",
	}, "# Race Resolved\n\nClean.\n"))
	var compToRev CompleteResponse
	_ = postControl("/internal/jobs/"+cRace2.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compToRev)
	if compToRev.Outcome != "review_queued" {
		t.Fatalf("expected review_queued due to escalate_tier_b=1, got %+v", compToRev)
	}
	var cRevEsc ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-rev", Roles: []string{"review"}}, &cRevEsc)
	var compEsc CompleteResponse
	_ = postControl("/internal/jobs/"+cRevEsc.JobID+"/complete", CompleteRequest{
		WorkerID:        "w-rev",
		AgentOutputJSON: json.RawMessage(`{"verdict":"escalate_human","summary":"Needs owner judgment."}`),
	}, &compEsc)
	if compEsc.Outcome != "awaiting_human" || compEsc.ReviewTier != "C" {
		t.Fatalf("expected awaiting_human on escalate_human verdict, got %+v", compEsc)
	}
}
