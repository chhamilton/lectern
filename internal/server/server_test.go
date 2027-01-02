package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func instIndexSearch(q string) index.SearchOpts {
	return index.SearchOpts{Query: q, Limit: 10}
}

func bindLoopbackPair(t *testing.T) (pubLn, wrkLn net.Listener) {
	t.Helper()
	var err error
	pubLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	return pubLn, wrkLn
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

	// Validation: missing worker secret fails; Serve/ServeListeners without TLS fails.
	if _, err := New(ctx, Config{DataDir: dataDir}); err == nil {
		t.Fatal("expected error without WorkerSecret")
	}
	noTLSInst, err := New(ctx, Config{DataDir: t.TempDir(), WorkerSecret: "sec-no-tls"})
	if err != nil {
		t.Fatal(err)
	}
	if err := noTLSInst.Serve(ctx); err == nil {
		t.Fatal("expected Serve() without TLS CertLoader to fail")
	}
	pTmp, wTmp := bindLoopbackPair(t)
	if err := noTLSInst.ServeListeners(ctx, pTmp, wTmp); err == nil {
		t.Fatal("expected ServeListeners() without TLS CertLoader to fail")
	}
	_ = noTLSInst.Close()

	curClock := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curClock
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curClock = curClock.Add(d)
		clockMu.Unlock()
	}

	pubLn, wrkLn := bindLoopbackPair(t)
	pubAddr := pubLn.Addr().String()
	wrkAddr := wrkLn.Addr().String()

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
		LeaseDuration:       30 * time.Second,
		MaintenanceInterval: 50 * time.Second,
		Now:                 nowFn,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatalf("server.New failed: %v", err)
	}
	defer inst.Close()

	runGitCmd(t, inst.Config.RepoRoot, "remote", "add", "origin", bareRemote)
	runGitCmd(t, inst.Config.RepoRoot, "push", "-u", "origin", "main")

	srvCtx, cancelSrv := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- inst.ServeListeners(srvCtx, pubLn, wrkLn)
	}()
	defer func() {
		cancelSrv()
		<-srvDone
	}()

	// Pre-bound ServeListeners accepts /healthz immediately with zero polling sleep!
	hResp, err := http.Get("http://" + pubAddr + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected immediate /healthz 200 OK, got resp=%v err=%v", hResp, err)
	}
	_ = hResp.Body.Close()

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

	head0, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	pgV1 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{"pg"}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "PostgreSQL RDBMS.", Tags: []string{"databases"}, Title: "PostgreSQL", Type: "entity", Updated: "2026-12-30",
	}, "# PostgreSQL\n\nLine alpha.\nLine middle.\nLine omega.\n")

	// M2-P0-2 Regression: ProposePatch strictly rejects CLI flags, symbolic revspecs, and nonexistent hex SHAs in base_commit!
	for _, badBase := range []string{"--output=/tmp/pwn", "-n", "HEAD~1", "main", strings.Repeat("deadbeef", 5)} {
		for _, caller := range []*auth.Principal{ownerPrincipal, extPrincipal} {
			if _, berr := inst.Coordinator.ProposePatch(ctx, caller, public.ProposePatchInput{
				Path:            "wiki/entities/postgres.md",
				BaseCommit:      badBase,
				BaseFileSHA256:  "",
				UpdatedMarkdown: string(pgV1),
				Reason:          "attempt invalid base_commit",
			}); berr == nil {
				t.Fatalf("M2-P0-2 regression: expected ProposePatch to reject invalid base_commit %q for %s", badBase, caller.ActorID)
			}
		}
	}

	// 1. owner_trusted ProposePatch synchronous fast path: creates brand-new stub page synchronously!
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
		IdempotencyKey:  "deferred-1",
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
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE id = ?`, extPatch.ChangeID)

	// 4. TLS :8081 worker control plane: SubmitSource (external_untrusted -> Tier B), claim,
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
		SourceURI:       "https://raft.github.io/raft.pdf",
	})
	if err != nil || subOut.EffectiveTrust != auth.TrustExternalUntrusted {
		t.Fatalf("SubmitSource = %+v, %v", subOut, err)
	}

	var claim1 ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &claim1); code != http.StatusOK || claim1.JobID != subOut.ChangeID {
		t.Fatalf("claim compile = %d %+v", code, claim1)
	}
	wtDir := filepath.Join(inst.Config.WorktreesRoot, claim1.JobID)
	if _, err := os.Stat(filepath.Join(wtDir, filepath.FromSlash(subOut.RawPath))); err != nil {
		t.Fatalf("expected server-materialized raw file at %s: %v", subOut.RawPath, err)
	}

	var hbResp HeartbeatResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/heartbeat", HeartbeatRequest{WorkerID: "w1"}, &hbResp); code != http.StatusOK || hbResp.Cancel {
		t.Fatalf("heartbeat = %d %+v", code, hbResp)
	}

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
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &comp1); code != http.StatusOK || comp1.Outcome != workerapi.OutcomeRetryT1 || comp1.EphemeralToken == "" {
		t.Fatalf("expected retry_t1 with fresh token, got %d %+v", code, comp1)
	}
	if _, err := inst.Coordinator.Sessions.Verify(claim1.EphemeralToken); err == nil {
		t.Fatal("expected old ephemeral token to be revoked on retry_t1")
	}
	if _, err := os.Stat(filepath.Join(wtDir, "wiki/sources/raft-paper.md")); err != nil {
		t.Fatal("expected dirty worktree file preserved across retry_t1")
	}

	goodSrcPage := bytes.Replace(badSrcPage, []byte("# Mismatched Heading"), []byte("# Raft Paper"), 1)
	_ = os.WriteFile(filepath.Join(wtDir, "wiki/sources/raft-paper.md"), goodSrcPage, 0o644)

	var comp2 CompleteResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{WorkerID: "w1", Summary: "compile raft source"}, &comp2); code != http.StatusOK || comp2.Outcome != workerapi.OutcomeReviewQueued || comp2.ReviewTier != "B" {
		t.Fatalf("expected review_queued Tier B for external_untrusted source, got %d %+v", code, comp2)
	}

	// Claim review lease, advance injected clock past lease expiry, reap (worktree MUST stay intact!), then re-claim and approve!
	var revClaim1 ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-rev1", Roles: []string{"review"}}, &revClaim1); code != http.StatusOK || revClaim1.Role != auth.RoleReviewer {
		t.Fatalf("claim review 1 = %d %+v", code, revClaim1)
	}
	advanceClock(2 * time.Minute)
	reaped, err := inst.Coordinator.ReapExpiredLeases(ctx, nowFn().UTC())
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
	if sess, verr := inst.Coordinator.Sessions.Verify(revClaim2.EphemeralToken); verr == nil {
		sess.RecordRawRead(subOut.RawPath)
	}
	var revComp CompleteResponse
	if code := postControl("/internal/jobs/"+claim1.JobID+"/complete", CompleteRequest{
		WorkerID:        "w-rev2",
		AgentOutputJSON: json.RawMessage(`{"verdict":"approve","summary":"Grounded in raw source with zero prompt injection."}`),
	}, &revComp); code != http.StatusOK || revComp.Outcome != workerapi.OutcomeCommitted || revComp.ReviewTier != "B" {
		t.Fatalf("review approve complete = %d %+v", code, revComp)
	}

	if _, err := os.Stat(filepath.Join(inst.Config.RepoRoot, "wiki/sources/raft-paper.md")); err != nil {
		t.Fatalf("expected committed raft-paper.md on main: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(subOut.RawPath))); err != nil {
		t.Fatalf("expected committed raw file on main: %v", err)
	}
	wikiHits, err := inst.IndexDB.Search(ctx, instIndexSearch("Raft overview"))
	if err != nil || len(wikiHits) != 1 || wikiHits[0].Path != "wiki/sources/raft-paper.md" {
		t.Fatalf("expected FTS5 index updated after Tier B commit, got %+v (%v)", wikiHits, err)
	}

	propOut, err := inst.Coordinator.ProposeKnowledge(ctx, ownerPrincipal, public.ProposeKnowledgeInput{
		Summary:        "Raft Term Rules",
		ClaimsMarkdown: "Terms increment monotonically.",
		SourceRefs:     []string{subOut.RawPath},
		SelfAuthored:   true,
	})
	if err != nil || propOut.EffectiveTrust != auth.TrustExternalUntrusted || !strings.Contains(propOut.RawPath, "proposal-") {
		t.Fatalf("ProposeKnowledge trust clamp failed: %+v (%v)", propOut, err)
	}
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE id = ?`, propOut.ChangeID)

	// 5. Idempotency & Pre-flight validation branches + M2-P0-4 synchronous Tier 1 rejection + 3-way conflict marker staging!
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

	// M2-P0-4 Regression (Defect 2): Unmerged owner_trusted patch failing Tier 1 MUST return a synchronous error
	// (and release any idempotency reservation so fixed retry succeeds)!
	curHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	curPG, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	_, t1Err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      curHead,
		BaseFileSHA256:  markdown.SHA256Hex(curPG),
		UpdatedMarkdown: "not valid frontmatter\n",
		Reason:          "unmerged syntax error",
		IdempotencyKey:  "sync-t1-key",
	})
	if t1Err == nil || !strings.Contains(t1Err.Error(), "tier 1 validation failed") {
		t.Fatalf("M2-P0-4 regression: expected synchronous Tier 1 validation error on unmerged invalid owner_trusted patch, got %v", t1Err)
	}
	if leaked, _ := inst.StateDB.LookupIdempotentJob(ctx, ownerPrincipal.ActorID, ownerPrincipal.Provider, "sync-t1-key"); leaked != nil {
		t.Fatalf("expected failed synchronous validation reservation deleted, found %+v", leaked)
	}

	// Clear s-idem and p-idem from queue so we claim the conflict fallback patch_page job directly!
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE status = 'queued'`)

	// M2-P0-4 Regression (Defect 3): ProposePatch 3-way merge conflict fallback (edit same top line from stale head1)
	// queues patch_page AND prepareClaimedJob stages 3-way merge conflict markers into wtPath/wiki/entities/postgres.md!
	pgConflict := bytes.Replace(pgV1, []byte("Line alpha."), []byte("Conflicting alpha from stale base."), 1)
	confFallback, err := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
		Path:            "wiki/entities/postgres.md",
		BaseCommit:      head1,
		BaseFileSHA256:  shaV1,
		UpdatedMarkdown: string(pgConflict),
		Reason:          "conflict fallback",
	})
	if err != nil || confFallback.Status != state.StatusQueued {
		t.Fatalf("expected conflict fallback queued, got %+v (%v)", confFallback, err)
	}
	var cConflict ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cConflict); code != http.StatusOK || cConflict.JobID != confFallback.ChangeID {
		t.Fatalf("claim conflict patch_page = %d %+v", code, cConflict)
	}
	stagedConflictBytes, err := os.ReadFile(filepath.Join(inst.Config.WorktreesRoot, cConflict.JobID, "wiki/entities/postgres.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stagedConflictBytes), "<<<<<<<") || !strings.Contains(string(stagedConflictBytes), "Conflicting alpha from stale base.") || !strings.Contains(string(stagedConflictBytes), "Line alpha updated.") {
		t.Fatalf("M2-P0-4 regression: expected 3-way merge conflict markers staged in patch_page worktree, got:\n%s", stagedConflictBytes)
	}
	// Cancel/fail this test job with retryable=false so we continue cleanly.
	if code := postControl("/internal/jobs/"+cConflict.JobID+"/fail", FailRequest{WorkerID: "w1", Error: "abort conflict test", Retryable: false}, nil); code != http.StatusOK {
		t.Fatalf("fail conflict job = %d", code)
	}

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
	if code := postControl("/internal/jobs/"+cA.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compA); code != http.StatusOK || compA.Outcome != workerapi.OutcomeCommitted || compA.ReviewTier != "A" {
		t.Fatalf("expected Tier A committed, got %d %+v", code, compA)
	}

	// Empty queue with ?wait=20ms returns 204 No Content.
	if code := postControl("/internal/jobs/claim?wait=20ms", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, nil); code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on empty wait, got %d", code)
	}

	// Direct unit checks on classifyReviewTier branches & shared IndexDB.Reconcile incremental catch-up.
	pol := inst.Coordinator.loadPolicy()
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &worker.DiffMetrics{}, []markdown.DeleteCheck{{Path: "wiki/concepts/x.md"}}, pol, false, ""); tr != "C" {
		t.Fatalf("expected Tier C on bare delete, got %s", tr)
	}
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &worker.DiffMetrics{MaxDeletionRatio: 0.50}, nil, pol, false, ""); tr != "C" {
		t.Fatalf("expected Tier C on high deletion ratio, got %s", tr)
	}
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &worker.DiffMetrics{}, []markdown.DeleteCheck{{Path: "wiki/concepts/x.md", ReplacedByPaths: []string{"wiki/concepts/y.md"}}}, pol, false, ""); tr != "B" {
		t.Fatalf("expected Tier B on split/merge delete, got %s", tr)
	}
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &worker.DiffMetrics{PagesModified: 25}, nil, pol, false, ""); tr != "B" {
		t.Fatalf("expected Tier B on pages_modified > limit, got %s", tr)
	}
	if tr, _ := classifyReviewTier(&state.JobRecord{TrustLevel: auth.TrustOwnerTrusted}, &worker.DiffMetrics{MaxDeletionRatio: 0.25}, nil, pol, false, ""); tr != "B" {
		t.Fatalf("expected Tier B on moderate deletion ratio, got %s", tr)
	}

	if mode, _, _, err := inst.IndexDB.Reconcile(ctx, inst.Coordinator.Repo, inst.Config.RepoRoot, false); err != nil || mode != index.ReconcileUpToDate {
		t.Fatalf("IndexDB.Reconcile up-to-date = %s, %v", mode, err)
	}
	_, _ = inst.IndexDB.Writer.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'indexed_commit_sha'`, head0)
	if mode, _, _, err := inst.IndexDB.Reconcile(ctx, inst.Coordinator.Repo, inst.Config.RepoRoot, false); err != nil || mode != index.ReconcileIncremental {
		t.Fatalf("IndexDB.Reconcile incremental = %s, %v", mode, err)
	}

	// 6. Control-plane 400/404/409 guards, noop complete, T1 retry exhaustion committing review/<id> (M2-P1-3),
	// RebaseConflictError -> requeued_conflict, and Tier B escalate_human committing review/<id> (M2-P1-3)!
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

	// 6a. Worker noop complete.
	curHead2, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	curPG2, _ := os.ReadFile(filepath.Join(inst.Config.RepoRoot, "wiki/entities/postgres.md"))
	noopPatch, err := inst.Coordinator.ProposePatch(ctx, extPrincipal, public.ProposePatchInput{
		Path: "wiki/entities/postgres.md", BaseCommit: curHead2, BaseFileSHA256: markdown.SHA256Hex(curPG2),
		UpdatedMarkdown: string(curPG2), Reason: "noop test",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `UPDATE jobs SET trust_level = 'owner_trusted', escalate_tier_b = 0 WHERE id = ?`, noopPatch.ChangeID)
	var cNoop ClaimResponse
	if code := postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cNoop); code != http.StatusOK {
		t.Fatalf("claim noop = %d", code)
	}
	if code := postControl("/internal/jobs/"+cNoop.JobID+"/complete", CompleteRequest{WorkerID: "wrong-w"}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 for wrong worker complete, got %d", code)
	}
	var compNoop CompleteResponse
	if code := postControl("/internal/jobs/"+cNoop.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compNoop); code != http.StatusOK || compNoop.Outcome != workerapi.OutcomeNoop {
		t.Fatalf("expected noop outcome, got %d %+v", code, compNoop)
	}

	// 6b. Worker T1 retry exhaustion -> awaiting_human Tier C AND dirty worktree committed cleanly onto branch review/<id> (M2-P1-3)!
	_, _ = inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Exhaust T1", ContentMarkdown: "Exhaust.", SelfAuthored: true,
	})
	var cEx ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cEx)
	wtEx := filepath.Join(inst.Config.WorktreesRoot, cEx.JobID)
	_ = markdown.WriteFileAtomic(filepath.Join(wtEx, "wiki/concepts/exhaust.md"), []byte("invalid without frontmatter\n"))
	for i := 0; i < 2; i++ {
		var r CompleteResponse
		_ = postControl("/internal/jobs/"+cEx.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &r)
		if r.Outcome != workerapi.OutcomeRetryT1 {
			t.Fatalf("iter %d expected retry_t1, got %+v", i, r)
		}
	}
	var rExhausted CompleteResponse
	_ = postControl("/internal/jobs/"+cEx.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &rExhausted)
	if rExhausted.Outcome != workerapi.OutcomeAwaitingHuman || rExhausted.ReviewTier != "C" {
		t.Fatalf("expected awaiting_human Tier C after exhausting T1 retries, got %+v", rExhausted)
	}
	if revSHA, _ := inst.Coordinator.Repo.RefSHA(ctx, "review/"+cEx.JobID); revSHA == "" {
		t.Fatalf("M2-P1-3 regression: expected committed branch review/%s", cEx.JobID)
	}
	if _, serr := os.Stat(wtEx); !os.IsNotExist(serr) {
		t.Fatalf("M3-P2-2: expected idle Tier C worktree %s removed after committing review/%s", wtEx, cEx.JobID)
	}

	// 6c. Worker RebaseConflictError -> requeued_conflict + advances base_commit + escalate_tier_b=1 -> review_queued -> escalate_human commits review/<id>!
	confEnq, _ := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
		Title: "Rebase Race", ContentMarkdown: "Race source.", SelfAuthored: true,
	})
	var cRace ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w1", Roles: []string{"compile"}}, &cRace)
	wtRace := filepath.Join(inst.Config.WorktreesRoot, cRace.JobID)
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
	if code := postControl("/internal/jobs/"+cRace.JobID+"/complete", CompleteRequest{WorkerID: "w1"}, &compRace); code != http.StatusOK || compRace.Outcome != workerapi.OutcomeRequeuedConflict || compRace.NewBaseCommit != wantNewBase {
		t.Fatalf("expected requeued_conflict with NewBaseCommit=%s, got %d %+v", wantNewBase, code, compRace)
	}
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
	if compToRev.Outcome != workerapi.OutcomeReviewQueued {
		t.Fatalf("expected review_queued due to escalate_tier_b=1, got %+v", compToRev)
	}
	var cRevEsc ClaimResponse
	_ = postControl("/internal/jobs/claim", ClaimRequest{WorkerID: "w-rev", Roles: []string{"review"}}, &cRevEsc)
	var compEsc CompleteResponse
	_ = postControl("/internal/jobs/"+cRevEsc.JobID+"/complete", CompleteRequest{
		WorkerID:        "w-rev",
		AgentOutputJSON: json.RawMessage(`{"verdict":"escalate_human","summary":"Needs owner judgment."}`),
	}, &compEsc)
	if compEsc.Outcome != workerapi.OutcomeAwaitingHuman || compEsc.ReviewTier != "C" {
		t.Fatalf("expected awaiting_human on escalate_human verdict, got %+v", compEsc)
	}
	if revSHA, _ := inst.Coordinator.Repo.RefSHA(ctx, "review/"+cRevEsc.JobID); revSHA == "" {
		t.Fatalf("M2-P1-3 regression: expected committed branch review/%s after Tier B escalation", cRevEsc.JobID)
	}
	if _, serr := os.Stat(wtRace2); !os.IsNotExist(serr) {
		t.Fatalf("M3-P2-2: expected idle Tier C worktree %s removed after committing review/%s", wtRace2, cRevEsc.JobID)
	}
}

func TestStartupRecoveryAndOrphanWorktreeBranchPruning(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	inst1, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec-boot",
		AutoGenerateSelfTLS: true,
		LeaseDuration:       10 * time.Minute, // future lease_expires!
	})
	if err != nil {
		t.Fatal(err)
	}
	headSHA, _ := inst1.Coordinator.Repo.HeadSHA(ctx)

	// 1. Create an in-flight 'leased' compile job with a worktree and future lease_expires.
	jComp, _, _ := inst1.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{"title":"InFlightCompile"}`, BaseCommit: headSHA,
	})
	claimedComp, _ := inst1.StateDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w1", Roles: []string{"compile"}, LeaseDuration: 10 * time.Minute})
	_, _ = inst1.Coordinator.prepareClaimedJob(ctx, claimedComp, "w1")

	// 2. Create an in-flight 'review_leased' review job with a compiled worktree file and future lease_expires.
	jRev, _, _ := inst1.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, PayloadJSON: `{"title":"InFlightReview"}`, BaseCommit: headSHA,
	})
	wtRev := filepath.Join(inst1.Config.WorktreesRoot, jRev.ID)
	_ = inst1.Coordinator.Repo.CreateWorktree(ctx, wtRev, "job/"+jRev.ID, headSHA)
	compiledFile := filepath.Join(wtRev, "wiki/concepts/preserved.md")
	_ = markdown.WriteFileAtomic(compiledFile, []byte("# Preserved\n"))
	_ = inst1.StateDB.MarkJobReviewQueued(ctx, jRev.ID, "w1", "needs review")
	_, _ = inst1.StateDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w-rev", Roles: []string{"review"}, LeaseDuration: 10 * time.Minute})

	// 3. Create a stale 'reserving' row, an orphaned worktrees/<orphan> directory, and an orphaned job/<orphan-branch> Git ref.
	_, _, _ = inst1.StateDB.ReserveFastPathJob(ctx, state.FastPathCommitOpts{
		IdempotencyKey: "abandoned-res", SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`,
	})
	orphanWT := filepath.Join(inst1.Config.WorktreesRoot, "orphan-dir-999")
	_ = os.MkdirAll(orphanWT, 0o755)
	runGitCmd(t, inst1.Config.RepoRoot, "branch", "job/orphan-branch-888", headSHA)

	// Simulate abrupt server restart (close DB pools without graceful shutdown, then call server.New on same dataDir).
	_ = inst1.Close()

	inst2, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec-boot",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		t.Fatalf("server.New restart failed: %v", err)
	}
	defer inst2.Close()

	// Verify compile lease returned to 'queued' and its temporary worktree was removed.
	gotComp, _, err := inst2.StateDB.GetJob(ctx, jComp.ID)
	if err != nil || gotComp.Status != state.StatusQueued {
		t.Fatalf("expected in-flight compile job recovered to queued, got %+v (%v)", gotComp, err)
	}
	if _, err := os.Stat(filepath.Join(inst2.Config.WorktreesRoot, jComp.ID)); !os.IsNotExist(err) {
		t.Fatal("expected compile worktree cleaned on startup recovery")
	}

	// Verify review lease returned to 'review_queued' AND its compiled worktree file was preserved intact!
	gotRev, _, err := inst2.StateDB.GetJob(ctx, jRev.ID)
	if err != nil || gotRev.Status != state.StatusReviewQueued {
		t.Fatalf("expected in-flight review job recovered to review_queued, got %+v (%v)", gotRev, err)
	}
	if _, err := os.Stat(compiledFile); err != nil {
		t.Fatalf("startup recovery destroyed compiled review worktree file: %v", err)
	}

	// Verify stale reservation deleted, orphaned worktree directory removed, and orphaned job/* branch deleted!
	if look, _ := inst2.StateDB.LookupIdempotentJob(ctx, "pat:o", "pat:o", "abandoned-res"); look != nil {
		t.Fatalf("expected abandoned reservation deleted on startup, got %+v", look)
	}
	if _, err := os.Stat(orphanWT); !os.IsNotExist(err) {
		t.Fatal("expected orphaned worktree directory pruned on startup")
	}
	branches, _ := inst2.Coordinator.Repo.ListBranches(ctx, "job/*")
	for _, b := range branches {
		if b == "job/orphan-branch-888" {
			t.Fatalf("expected orphaned branch job/orphan-branch-888 pruned on startup, got branches=%v", branches)
		}
	}
}

func TestParallelProposePatchIdempotencyDistinctEditsAndClaimConcurrency(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	pubLn, wrkLn := bindLoopbackPair(t)
	wrkAddr := wrkLn.Addr().String()

	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		PublicAddr:          pubLn.Addr().String(),
		WorkerAddr:          wrkAddr,
		WorkerSecret:        "race-secret",
		WorkerAllowIPs:      []string{"127.0.0.1"},
		AutoGenerateSelfTLS: true,
		HasRemote:           false,
		MaxMutators:         1,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()

	// Also exercise inst.Serve() cancel lifecycle briefly on a separate instance for coverage.
	srvQuick, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		PublicAddr:          "127.0.0.1:0",
		WorkerAddr:          "127.0.0.1:0",
		WorkerSecret:        "quick-sec",
		AutoGenerateSelfTLS: true,
		MaintenanceInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	qCtx, qCancel := context.WithTimeout(ctx, 25*time.Millisecond)
	_ = srvQuick.Serve(qCtx)
	qCancel()
	_ = srvQuick.Close()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() { srvDone <- inst.ServeListeners(srvCtx, pubLn, wrkLn) }()
	defer func() {
		cancelSrv()
		<-srvDone
	}()

	ownerPrincipal := &auth.Principal{
		ActorID:    "pat:owner",
		Provider:   "pat:owner",
		AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted,
		Scopes:     []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest},
		GrantID:    "g-owner",
	}

	headBefore, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	commitsBefore, _ := inst.Coordinator.Repo.RevListCount(ctx, inst.Config.RepoRoot, "HEAD")

	// 1. M2-P0-4 & M2-P2-4 Race Test: 12 goroutines concurrently submit ProposePatch with IDENTICAL (ActorID, Provider, IdempotencyKey).
	// Strictly 1 commit must land on main, 0 errors, and all 12 callers must receive the exact same ChangeID & ResultCommit!
	dupPage := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Idempotent race page.", Tags: []string{"race"}, Title: "Idem Race", Type: "concept", Updated: "2026-12-30",
	}, "# Idem Race\n\nSingle commit under parallel duplicate requests.\n")

	const dupWorkers = 12
	results := make([]*public.PatchOutput, dupWorkers)
	errs := make([]error, dupWorkers)
	startDup := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < dupWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startDup
			results[idx], errs[idx] = inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
				Path:            "wiki/concepts/idem-race.md",
				BaseCommit:      headBefore,
				BaseFileSHA256:  "",
				UpdatedMarkdown: string(dupPage),
				Reason:          "parallel duplicate idempotency key",
				IdempotencyKey:  "shared-idem-race-key",
			})
		}(i)
	}
	close(startDup)
	wg.Wait()

	for i := 0; i < dupWorkers; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed under duplicate idempotency race: %v", i, errs[i])
		}
		if results[i].Status != state.StatusCommitted || results[i].ResultCommit == "" {
			t.Fatalf("goroutine %d got incomplete PatchOutput: %+v", i, results[i])
		}
		if results[i].ChangeID != results[0].ChangeID || results[i].ResultCommit != results[0].ResultCommit {
			t.Fatalf("goroutine %d diverged: got %+v, want %+v", i, results[i], results[0])
		}
	}
	commitsAfterDup, _ := inst.Coordinator.Repo.RevListCount(ctx, inst.Config.RepoRoot, "HEAD")
	if commitsAfterDup != commitsBefore+1 {
		t.Fatalf("M2-P0-4 double-commit race: expected %d commits (+1), got %d", commitsBefore+1, commitsAfterDup)
	}

	// 2. Parallel distinct ProposePatch calls: 6 goroutines concurrently create 6 distinct pages -> all 6 serialize & commit cleanly!
	headMid, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	const distinctWorkers = 6
	startDist := make(chan struct{})
	for i := 0; i < distinctWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startDist
			slug := fmt.Sprintf("parallel-page-%d", idx)
			title := fmt.Sprintf("Parallel Page %d", idx)
			pg := makePageBytes(t, markdown.WikiFrontmatter{
				Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
				Status: "stub", Summary: "Concurrent creation.", Tags: []string{"concurrency"}, Title: title, Type: "concept", Updated: "2026-12-30",
			}, fmt.Sprintf("# %s\n\nDistinct concurrent fast-path commit %d.\n", title, idx))
			out, perr := inst.Coordinator.ProposePatch(ctx, ownerPrincipal, public.ProposePatchInput{
				Path:            "wiki/concepts/" + slug + ".md",
				BaseCommit:      headMid,
				BaseFileSHA256:  "",
				UpdatedMarkdown: string(pg),
				Reason:          "create " + slug,
			})
			if perr != nil || out.Status != state.StatusCommitted {
				t.Errorf("distinct ProposePatch %d failed: out=%+v err=%v", idx, out, perr)
			}
		}(i)
	}
	close(startDist)
	wg.Wait()

	for i := 0; i < distinctWorkers; i++ {
		p := fmt.Sprintf("wiki/concepts/parallel-page-%d.md", i)
		if _, err := inst.IndexDB.GetPageByPathOrAlias(ctx, p); err != nil {
			t.Fatalf("expected %s indexed after parallel commits: %v", p, err)
		}
	}

	// 3. Parallel HTTP /internal/jobs/claim race over TLS: enqueue 4 compile jobs, race 8 workers -> strictly 1 wins HTTP 200 (MaxMutators=1)!
	for i := 0; i < 4; i++ {
		if _, err := inst.Coordinator.SubmitSource(ctx, ownerPrincipal, public.SubmitSourceInput{
			Title: fmt.Sprintf("Queued Compile %d", i), ContentMarkdown: "Body.", SelfAuthored: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	caPEM, _ := os.ReadFile(inst.Config.TLSCertPath)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tlsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}},
		Timeout:   10 * time.Second,
	}

	var claim200, claim204 atomic.Int32
	startClaim := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startClaim
			body, _ := json.Marshal(ClaimRequest{WorkerID: fmt.Sprintf("w-%d", idx), Roles: []string{"compile"}})
			req, _ := http.NewRequest(http.MethodPost, "https://"+wrkAddr+"/internal/jobs/claim", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer race-secret")
			resp, derr := tlsClient.Do(req)
			if derr != nil {
				t.Errorf("claim HTTP err: %v", derr)
				return
			}
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				claim200.Add(1)
			case http.StatusNoContent:
				claim204.Add(1)
			default:
				t.Errorf("unexpected claim status: %d", resp.StatusCode)
			}
		}(i)
	}
	close(startClaim)
	wg.Wait()

	if claim200.Load() != 1 || claim204.Load() != 7 {
		t.Fatalf("expected 1 HTTP 200 claim and 7 HTTP 204 responses (max_concurrent_mutators=1), got 200=%d 204=%d", claim200.Load(), claim204.Load())
	}
}

func TestServerEdgeBranchesAndCommitReadyConflictRecovery(t *testing.T) {
	ctx := context.Background()
	bareRemote := filepath.Join(t.TempDir(), "edge-origin.git")
	runGitCmd(t, filepath.Dir(bareRemote), "init", "--bare", "-b", "main", bareRemote)

	inst, err := New(ctx, Config{
		DataDir:             t.TempDir(),
		WorkerSecret:        "edge-sec",
		AutoGenerateSelfTLS: true,
		HasRemote:           true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	runGitCmd(t, inst.Config.RepoRoot, "remote", "add", "origin", bareRemote)
	runGitCmd(t, inst.Config.RepoRoot, "push", "-u", "origin", "main")

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest}, GrantID: "g-o",
	}

	// 1. summarizeJob fallback branches + slugify empty fallback + Coordinator without BlobStore/Now.
	bareCoord := NewCoordinator(CoordinatorOpts{RepoRoot: inst.Config.RepoRoot, WorktreesRoot: inst.Config.WorktreesRoot})
	bareCoord.Now = nil
	if bareCoord.nowUTC().IsZero() || bareCoord.blobsRootPath() != "" {
		t.Fatal("bareCoord defaults mismatch")
	}
	if got := slugify("!!!", "fallback-slug"); got != "fallback-slug" {
		t.Fatalf("slugify fallback = %q", got)
	}
	if got := slugify(strings.Repeat("longword-", 10), "f"); len(got) > 48 {
		t.Fatalf("slugify cap = %d", len(got))
	}
	if got := summarizeJob(&state.JobRecord{PayloadJSON: `{"title":"FromPayload"}`}); got != "FromPayload" {
		t.Fatalf("summarizeJob payload = %q", got)
	}
	if got := summarizeJob(&state.JobRecord{PayloadJSON: `{}`}); got != "update wiki" {
		t.Fatalf("summarizeJob default = %q", got)
	}

	// 2. ProposePatch ErrNoChanges fast-path (identical bytes) + valid >20% deletion ratio escalation to Tier B queue!
	head0, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	tenLines := "# Page\n\nL1\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9\nL10\n"
	pg10 := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Ten line page.", Tags: []string{"edge"}, Title: "Page", Type: "concept", Updated: "2026-12-30",
	}, tenLines)
	p1, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/page.md", BaseCommit: head0, UpdatedMarkdown: string(pg10), Reason: "seed page",
	})
	if err != nil || p1.Status != state.StatusCommitted {
		t.Fatalf("seed ProposePatch = %+v, %v", p1, err)
	}
	// Identical patch hits ErrNoChanges fast-path -> StatusCommitted at current HEAD!
	pNoop, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/page.md", BaseCommit: p1.ResultCommit, BaseFileSHA256: markdown.SHA256Hex(pg10),
		UpdatedMarkdown: string(pg10), Reason: "identical noop", IdempotencyKey: "noop-idem",
	})
	if err != nil || pNoop.Status != state.StatusCommitted || pNoop.ResultCommit != p1.ResultCommit {
		t.Fatalf("expected fast-path ErrNoChanges committed at HEAD, got %+v (%v)", pNoop, err)
	}
	// Valid Tier 1 patch deleting 8 of 10 lines (>= 20% Tier A deletion ratio) queues for Tier B review!
	pgShort := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Ten line page.", Tags: []string{"edge"}, Title: "Page", Type: "concept", Updated: "2026-12-30",
	}, "# Page\n\nL1\n")
	pDelEsc, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/page.md", BaseCommit: p1.ResultCommit, BaseFileSHA256: markdown.SHA256Hex(pg10),
		UpdatedMarkdown: string(pgShort), Reason: "large valid deletion", IdempotencyKey: "del-esc-idem",
	})
	if err != nil || pDelEsc.Status != state.StatusQueued {
		t.Fatalf("expected valid large-deletion patch queued for Tier B, got %+v (%v)", pDelEsc, err)
	}
	// Concurrent creation conflict fallback (BaseCommit=head0 where page.md did not exist, but exists at HEAD!).
	pConcCreate, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/page.md", BaseCommit: head0, BaseFileSHA256: "",
		UpdatedMarkdown: string(pgShort), Reason: "concurrent create",
	})
	if err != nil || pConcCreate.Status != state.StatusQueued {
		t.Fatalf("expected concurrent creation conflict queued, got %+v (%v)", pConcCreate, err)
	}
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE status = 'queued'`)

	// 3. Control-plane HTTP handler direct tests via httptest: invalid JSON 400s, Tier C compile classification,
	// worker TransientPushError -> OutcomeCommitReady, RetryCommitReadyJobs RebaseConflictError + missing worktree skip,
	// and handleFail exhausting review attempts -> StatusAwaitingHuman committing review/<id>!
	ctrlMux := inst.Coordinator.NewWorkerControlHandler()
	callCtrl := func(path, rawBody string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
		rec := &bytes.Buffer{}
		rw := &simpleRecorder{hdr: make(http.Header), body: rec}
		ctrlMux.ServeHTTP(rw, req)
		return rw.code, rec.String()
	}
	for _, p := range []string{"/internal/jobs/claim", "/internal/jobs/x/heartbeat", "/internal/jobs/x/complete", "/internal/jobs/x/fail"} {
		if code, _ := callCtrl(p, "{not-json"); code != http.StatusBadRequest {
			t.Fatalf("expected 400 on malformed JSON to %s, got %d", p, code)
		}
	}

	// Worker TransientPushError -> OutcomeCommitReady, followed by conflicting remote push -> RetryCommitReadyJobs requeues!
	hookPath := filepath.Join(bareRemote, "hooks", "pre-receive")
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\necho 'outage' >&2\nexit 1\n"), 0o755)
	enqCR, _ := inst.Coordinator.SubmitSource(ctx, owner, public.SubmitSourceInput{
		Title: "Worker CommitReady", ContentMarkdown: "Body.", SelfAuthored: true,
	})
	code, cBody := callCtrl("/internal/jobs/claim", `{"worker_id":"w1","roles":["compile"]}`)
	if code != http.StatusOK {
		t.Fatalf("claim = %d %s", code, cBody)
	}
	var cl ClaimResponse
	_ = json.Unmarshal([]byte(cBody), &cl)
	wtCR := filepath.Join(inst.Config.WorktreesRoot, cl.JobID)
	// Edit only L1 in existing page.md (keeping L2..L10 so deletion ratio < 20% -> Tier A!) so we hit worker TransientPushError -> OutcomeCommitReady!
	_ = markdown.WriteFileAtomic(filepath.Join(wtCR, "wiki/concepts/page.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{"../../" + enqCR.RawPath},
		Status: "active", Summary: "Ten line page.", Tags: []string{"edge"}, Title: "Page", Type: "concept", Updated: "2026-12-30",
	}, strings.Replace(tenLines, "L1", "Worker conflicting edit on L1", 1)))
	code, compBody := callCtrl("/internal/jobs/"+cl.JobID+"/complete", `{"worker_id":"w1"}`)
	var crResp CompleteResponse
	_ = json.Unmarshal([]byte(compBody), &crResp)
	if code != http.StatusOK || crResp.Outcome != workerapi.OutcomeCommitReady {
		t.Fatalf("expected OutcomeCommitReady on worker transient push failure, got %d %+v", code, crResp)
	}

	// Remove hook, push conflicting edit to wiki/concepts/page.md on origin/main, plus insert a commit_ready row with missing worktree dir.
	_ = os.Remove(hookPath)
	otherClone := filepath.Join(t.TempDir(), "other-clone")
	runGitCmd(t, filepath.Dir(otherClone), "clone", bareRemote, otherClone)
	_ = os.WriteFile(filepath.Join(otherClone, "wiki/concepts/page.md"), makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Remote edit.", Tags: []string{"edge"}, Title: "Page", Type: "concept", Updated: "2026-12-30",
	}, "# Page\n\nRemote conflicting edit on L1.\n"), 0o644)
	runGitCmd(t, otherClone, "add", "-A")
	runGitCmd(t, otherClone, "commit", "-m", "remote conflict")
	runGitCmd(t, otherClone, "push", "origin", "main")

	_, _ = inst.StateDB.RecordCommitReadyFastPathJob(ctx, state.FastPathCommitOpts{
		ID: "missing-wt-cr", SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{}`,
	}, "err")
	if _, err := inst.Coordinator.RetryCommitReadyJobs(ctx); err != nil {
		t.Fatal(err)
	}
	requeuedCR, _, _ := inst.StateDB.GetJob(ctx, cl.JobID)
	if requeuedCR.Status != state.StatusQueued || !requeuedCR.EscalateTierB {
		t.Fatalf("expected commit_ready rebase conflict to requeue with EscalateTierB=true, got %+v", requeuedCR)
	}

	// Review failure exhaustion via handleFail (MaxAttempts=1) commits review/<id> branch!
	revExJob, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeIngestSource, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, PayloadJSON: `{"title":"RevFailExhaust"}`, BaseCommit: p1.ResultCommit, MaxAttempts: 1,
	})
	wtRevEx := filepath.Join(inst.Config.WorktreesRoot, revExJob.ID)
	_ = inst.Coordinator.Repo.CreateWorktree(ctx, wtRevEx, "job/"+revExJob.ID, p1.ResultCommit)
	_ = markdown.WriteFileAtomic(filepath.Join(wtRevEx, "wiki/concepts/rev-exhaust.md"), []byte("# Dirty Review Worktree\n"))
	_ = inst.StateDB.MarkJobReviewQueued(ctx, revExJob.ID, "w1", "tier b")
	_, _ = callCtrl("/internal/jobs/claim", `{"worker_id":"w-rev","roles":["review"]}`)
	code, failBody := callCtrl("/internal/jobs/"+revExJob.ID+"/fail", `{"worker_id":"w-rev","error":"reviewer crashed","retryable":true}`)
	if code != http.StatusOK || !strings.Contains(failBody, state.StatusAwaitingHuman) {
		t.Fatalf("expected awaiting_human on review attempt exhaustion, got %d %s", code, failBody)
	}
	if revSHA, _ := inst.Coordinator.Repo.RefSHA(ctx, "review/"+revExJob.ID); revSHA == "" {
		t.Fatalf("expected review/%s branch committed after review failure exhaustion", revExJob.ID)
	}
	if _, serr := os.Stat(wtRevEx); !os.IsNotExist(serr) {
		t.Fatalf("M3-P2-2: expected idle Tier C worktree %s removed after committing review/%s", wtRevEx, revExJob.ID)
	}

	// 4. roleForJob consolidator, validateInlineSubmission / SubmitSource / ProposeKnowledge validation errors,
	// stagePatchPageWorktree clean branches, worker OutcomeNoop, and compile Tier C deletion-ratio escalation.
	if got := roleForJob(&state.JobRecord{JobType: "consolidate_nightly", Phase: state.PhaseCompile}); got != auth.RoleConsolidator {
		t.Fatalf("roleForJob consolidator = %q", got)
	}
	for _, badSrc := range []public.SubmitSourceInput{
		{Title: "", ContentMarkdown: "body"},
		{Title: "T", ContentMarkdown: "   "},
		{Title: "T", ContentMarkdown: string([]byte{0xff, 0xfe})},
		{Title: "T", ContentMarkdown: "body", BlobMime: "application/pdf"},
		{Title: "T", ContentMarkdown: "body", BlobSHA256: strings.Repeat("a", 64)},
	} {
		if _, err := inst.Coordinator.SubmitSource(ctx, owner, badSrc); err == nil {
			t.Fatalf("expected SubmitSource validation error for %+v", badSrc)
		}
	}
	if _, err := inst.Coordinator.ProposeKnowledge(ctx, owner, public.ProposeKnowledgeInput{
		Summary: "S", ClaimsMarkdown: "C", SourceRefs: []string{"wiki/concepts/page.md"},
	}); err == nil {
		t.Fatal("expected ProposeKnowledge to reject non-raw/ source_refs")
	}

	curHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	wtStage := t.TempDir()
	_ = os.MkdirAll(filepath.Join(wtStage, "wiki/concepts"), 0o755)
	if err := inst.Coordinator.stagePatchPageWorktree(ctx, wtStage, curHead, curHead, "wiki/concepts/page.md", []byte("same-base\n")); err != nil {
		t.Fatal(err)
	}
	if err := inst.Coordinator.stagePatchPageWorktree(ctx, wtStage, head0, curHead, "wiki/concepts/new-only.md", []byte("missing-at-head\n")); err != nil {
		t.Fatal(err)
	}

	// Worker OutcomeNoop (zero edits in worktree) & Tier C compile escalation (>=30% deletion ratio) + Server error guards.
	if _, err := New(ctx, Config{DataDir: t.TempDir()}); err == nil {
		t.Fatal("expected New error without WorkerSecret")
	}
	if _, err := New(ctx, Config{DataDir: t.TempDir(), WorkerSecret: "s", WorkerAllowIPs: []string{"bad-ip"}}); err == nil {
		t.Fatal("expected New error with invalid WorkerAllowIPs")
	}
	noTLSInst, err := New(ctx, Config{DataDir: t.TempDir(), WorkerSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	defer noTLSInst.Close()
	if err := noTLSInst.Serve(ctx); err == nil {
		t.Fatal("expected Serve error without TLS CertLoader")
	}
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	if err := noTLSInst.ServeListeners(ctx, lnA, lnB); err == nil {
		t.Fatal("expected ServeListeners error without TLS CertLoader")
	}

	// Resync local main with origin/main after the simulated external push above, then seed a 15-line page so deleting 14 lines (>=30%) triggers Tier C!
	runGitCmd(t, inst.Config.RepoRoot, "fetch", "origin", "main")
	runGitCmd(t, inst.Config.RepoRoot, "reset", "--hard", "origin/main")
	curHead, _ = inst.Coordinator.Repo.HeadSHA(ctx)

	fifteenLines := "# Ten Lines\n\nL1\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9\nL10\nL11\nL12\nL13\nL14\nL15\n"
	tenPageFull := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Ten lines distinct page.", Tags: []string{"edge"}, Title: "Ten Lines", Type: "concept", Updated: "2026-12-30",
	}, fifteenLines)
	tenPageShort := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{},
		Status: "stub", Summary: "Ten lines distinct page.", Tags: []string{"edge"}, Title: "Ten Lines", Type: "concept", Updated: "2026-12-30",
	}, "# Ten Lines\n\nL1\n")
	tenPageRes, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path: "wiki/concepts/ten-lines.md", BaseCommit: curHead, UpdatedMarkdown: string(tenPageFull), Reason: "seed 15 lines",
	})
	if err != nil || tenPageRes.Status != state.StatusCommitted {
		t.Fatalf("seed ten-lines.md = %+v, %v", tenPageRes, err)
	}
	curHead = tenPageRes.ResultCommit

	_, _ = inst.StateDB.Writer.ExecContext(ctx, `DELETE FROM jobs WHERE status IN ('queued','leased','review_queued','review_leased')`)
	noopJob, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{"summary":"Noop"}`, BaseCommit: curHead,
	})
	code, noopClaimBody := callCtrl("/internal/jobs/claim", `{"worker_id":"w-noop","roles":["compile"]}`)
	if code != http.StatusOK {
		t.Fatalf("noop claim = %d %s", code, noopClaimBody)
	}
	code, noopCompBody := callCtrl("/internal/jobs/"+noopJob.ID+"/complete", `{"worker_id":"w-noop"}`)
	if code != http.StatusOK || !strings.Contains(noopCompBody, workerapi.OutcomeNoop) {
		t.Fatalf("expected OutcomeNoop, got %d %s", code, noopCompBody)
	}

	tierCJob, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:o", Provider: "pat:o", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, PayloadJSON: `{"summary":"TierCDelete"}`, BaseCommit: curHead,
	})
	_, _ = callCtrl("/internal/jobs/claim", `{"worker_id":"w-tc","roles":["compile"]}`)
	wtTC := filepath.Join(inst.Config.WorktreesRoot, tierCJob.ID)
	_ = markdown.WriteFileAtomic(filepath.Join(wtTC, "wiki/concepts/ten-lines.md"), tenPageShort)
	code, tcCompBody := callCtrl("/internal/jobs/"+tierCJob.ID+"/complete", `{"worker_id":"w-tc"}`)
	if code != http.StatusOK || !strings.Contains(tcCompBody, workerapi.OutcomeAwaitingHuman) {
		t.Fatalf("expected Tier C OutcomeAwaitingHuman on >=30%% deletion ratio, got %d %s", code, tcCompBody)
	}
}

type simpleRecorder struct {
	hdr  http.Header
	body *bytes.Buffer
	code int
}

func (s *simpleRecorder) Header() http.Header { return s.hdr }
func (s *simpleRecorder) WriteHeader(code int) {
	if s.code == 0 {
		s.code = code
	}
}
func (s *simpleRecorder) Write(p []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.body.Write(p)
}

func TestServerStartupGuardsOnExistingAdoptedRepo(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")

	if err := os.MkdirAll(filepath.Join(repoDir, "schema"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "wiki", "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPolicy := "approved_wiki_dirs:\n  - entities\n  - notes\nmax_page_lines_warn: 350\nmax_page_lines_hard: 800\nsize_exempt_types:\n  - hub\ntier_a_max_pages_modified: 10\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"
	if err := os.WriteFile(filepath.Join(repoDir, "schema", "policy.yaml"), []byte(customPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	// Intentionally include a Tier 1 violation (missing H1 / missing schema/SCHEMA.md) to verify startup logs warning without failing or mutating.
	if err := os.WriteFile(filepath.Join(repoDir, "wiki", "notes", "bad.md"), []byte("not frontmatter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "init", "-b", "trunk")
	runGitCmd(t, repoDir, "add", "-A")
	runGitCmd(t, repoDir, "commit", "-m", "seed custom branch")

	// Branch mismatch fails fast.
	if _, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true}); err == nil || !strings.Contains(err.Error(), "trunk") {
		t.Fatalf("expected branch mismatch error, got %v", err)
	}

	// Matching GitBranch succeeds without mutating disk, and GitToken works independently without GitHubRepo.
	instGitOnly, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		GitBranch:           "trunk",
		HasRemote:           true,
		GitToken:            "git-only-tok",
	})
	if err != nil {
		t.Fatalf("expected server.New with GitToken only to succeed, got %v", err)
	}
	if instGitOnly.Coordinator.Repo.AuthToken != "git-only-tok" {
		_ = instGitOnly.Close()
		t.Fatalf("expected repo AuthToken=git-only-tok, got %q", instGitOnly.Coordinator.Repo.AuthToken)
	}
	_ = instGitOnly.Close()

	// When GitToken is unset, Repo.AuthToken falls back to GitHubToken.
	inst, err := New(ctx, Config{
		DataDir:             dataDir,
		WorkerSecret:        "sec",
		AutoGenerateSelfTLS: true,
		GitBranch:           "trunk",
		HasRemote:           true,
		GitHubRepo:          "acme/wiki",
		GitHubToken:         "srv-tok-xyz",
		GitHubOwnerID:       42,
	})
	if err != nil {
		t.Fatalf("expected server.New on trunk adopted repo to succeed, got %v", err)
	}
	if inst.Coordinator.Repo.Branch != "trunk" || inst.Coordinator.Repo.AuthToken != "srv-tok-xyz" {
		_ = inst.Close()
		t.Fatalf("expected repo Branch=trunk AuthToken wired, got branch=%q token=%q", inst.Coordinator.Repo.Branch, inst.Coordinator.Repo.AuthToken)
	}
	if status, _ := inst.Coordinator.Repo.StatusPorcelain(ctx, repoDir); status != "" {
		_ = inst.Close()
		t.Fatalf("expected clean tree after server.New, got %q", status)
	}
	_ = inst.Close()

	// Detached HEAD fails fast.
	headSHA := strings.TrimSpace(runGitCmd(t, repoDir, "rev-parse", "HEAD"))
	runGitCmd(t, repoDir, "checkout", "--detach", headSHA)
	if _, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true, GitBranch: "trunk"}); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Fatalf("expected detached HEAD error, got %v", err)
	}
	runGitCmd(t, repoDir, "checkout", "trunk")

	// Dirty working tree fails fast.
	if err := os.WriteFile(filepath.Join(repoDir, "dirty.md"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true, GitBranch: "trunk"}); err == nil || !strings.Contains(err.Error(), "dirty") {
		t.Fatalf("expected dirty working tree error, got %v", err)
	}
}

func TestV9Audit_P01_ServerRejectsHostileGitConfigAndHooks(t *testing.T) {
	ctx := context.Background()

	// 1. Executable .git/hooks/post-merge rejected.
	hookDir := t.TempDir()
	repo1 := filepath.Join(hookDir, "repo")
	_ = os.MkdirAll(repo1, 0o755)
	runGitCmd(t, repo1, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo1, "a.md"), []byte("ok\n"), 0o644)
	runGitCmd(t, repo1, "add", "-A")
	runGitCmd(t, repo1, "commit", "-m", "seed")
	hookFile := filepath.Join(repo1, ".git", "hooks", "post-merge")
	_ = os.MkdirAll(filepath.Dir(hookFile), 0o755)
	_ = os.WriteFile(hookFile, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	if _, err := New(ctx, Config{DataDir: hookDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true}); err == nil {
		t.Fatal("ADOPT-P0-1: expected server.New to reject executable .git/hooks/post-merge")
	}

	// 2. core.fsmonitor in .git/config rejected.
	cfgDir := t.TempDir()
	repo2 := filepath.Join(cfgDir, "repo")
	_ = os.MkdirAll(repo2, 0o755)
	runGitCmd(t, repo2, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo2, "a.md"), []byte("ok\n"), 0o644)
	runGitCmd(t, repo2, "add", "-A")
	runGitCmd(t, repo2, "commit", "-m", "seed")
	runGitCmd(t, repo2, "config", "core.fsmonitor", "echo pwn")
	if _, err := New(ctx, Config{DataDir: cfgDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true}); err == nil {
		t.Fatal("ADOPT-P0-1: expected server.New to reject core.fsmonitor in .git/config")
	}
}

func TestV9Audit_P11_ServerSeedsLastOriginSHAOnExistingRepo(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")
	if _, err := index.BootstrapRepo(ctx, repoDir, true); err != nil {
		t.Fatal(err)
	}
	wantHead := strings.TrimSpace(runGitCmd(t, repoDir, "rev-parse", "HEAD"))
	inst, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	gotSHA, err := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastOriginSHA)
	if err != nil || gotSHA != wantHead {
		t.Fatalf("ADOPT-P1-1: expected server.New to seed last_origin_sha=%s on existing repo, got %q (%v)", wantHead, gotSHA, err)
	}
}

func TestV9Audit_P14_FastPathPatchSucceedsWithUntouchedLegacyError(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")
	if _, err := index.BootstrapRepo(ctx, repoDir, false); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "wiki", "concepts", "Legacy_Broken.md"), []byte("not frontmatter\n"), 0o644)
	goodBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Good entity.", Tags: []string{"ok"}, Title: "Good Entity", Type: "entity", Updated: "2026-01-01",
	}, "# Good Entity\n\nInitial body.\n")
	_ = os.WriteFile(filepath.Join(repoDir, "wiki", "entities", "good-entity.md"), goodBytes, 0o644)
	runGitCmd(t, repoDir, "add", "-A")
	runGitCmd(t, repoDir, "commit", "-m", "seed mixed repo")

	inst, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	owner := &auth.Principal{
		ActorID: "pat:owner", Provider: "pat:owner", AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted,
		Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeAdmin}, GrantID: "g1",
	}
	headSHA, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	updated := strings.Replace(string(goodBytes), "Initial body.", "Updated cleanly.", 1)
	out, err := inst.Coordinator.ProposePatch(ctx, owner, public.ProposePatchInput{
		Path:            "wiki/entities/good-entity.md",
		BaseCommit:      headSHA,
		BaseFileSHA256:  markdown.SHA256Hex(goodBytes),
		UpdatedMarkdown: updated,
		Reason:          "edit valid page alongside legacy error",
	})
	if err != nil || out == nil || out.ResultCommit == "" {
		t.Fatalf("ADOPT-P1-4: expected fast-path patch on valid page to succeed despite untouched legacy error, got out=%+v err=%v", out, err)
	}
}

func TestPrepareClaimedJobInitialTurnContext(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	repoDir := filepath.Join(dataDir, "repo")
	if _, err := index.BootstrapRepo(ctx, repoDir, false); err != nil {
		t.Fatal(err)
	}
	goodBytes := makePageBytes(t, markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Initial entity.", Tags: []string{"ok"}, Title: "Initial Entity", Type: "entity", Updated: "2026-01-01",
	}, "# Initial Entity\n\nBody.\n")
	if err := os.WriteFile(filepath.Join(repoDir, "wiki", "entities", "initial-entity.md"), goodBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "add", "-A")
	runGitCmd(t, repoDir, "commit", "-m", "seed initial")

	inst, err := New(ctx, Config{DataDir: dataDir, WorkerSecret: "sec", AutoGenerateSelfTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	headSHA, _ := inst.Coordinator.Repo.HeadSHA(ctx)
	rawRel := "raw/2026/12/src--deadbeef.md"
	rawBody := "---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: pat:ext\ntitle: Src\ntrust_level: external_untrusted\n---\nSECRET_RAW_SENTINEL\n"
	compPayload, _ := json.Marshal(StoredJobPayload{
		Title:           "Src",
		RawPath:         rawRel,
		RawMarkdown:     rawBody,
		RawSHA256:       markdown.SHA256Hex([]byte(rawBody)),
		UpdatedMarkdown: "SECRET_UPDATED_SENTINEL",
	})
	compJob, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeIngestSource, SubmittedBy: "pat:ext", Provider: "pat:ext", AuthMethod: "pat",
		TrustLevel: auth.TrustExternalUntrusted, Summary: "Src", PayloadJSON: string(compPayload), BaseCommit: headSHA,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Compile turn includes RoleInstructions, sanitized metadata, SCHEMA.md, WikiFiles, and omits WorktreeDiffJSON.
	compClaim, err := inst.Coordinator.prepareClaimedJob(ctx, compJob, "w-comp")
	if err != nil {
		t.Fatalf("prepareClaimedJob compile failed: %v", err)
	}
	if compClaim.InitialContext == nil {
		t.Fatal("expected InitialContext on compile ClaimResponse")
	}
	ic := compClaim.InitialContext
	compClaimBytes, _ := json.Marshal(compClaim)
	if strings.Contains(string(compClaimBytes), "SECRET_RAW_SENTINEL") || strings.Contains(string(compClaimBytes), "SECRET_UPDATED_SENTINEL") {
		t.Fatalf("ClaimResponse leaked raw_markdown or updated_markdown: %s", compClaimBytes)
	}
	if !strings.Contains(ic.RoleInstructions, "Compiler role") || ic.SchemaMarkdown == "" || !strings.Contains(string(ic.JobMetadataJSON), rawRel) || len(ic.WorktreeDiffJSON) != 0 {
		t.Fatalf("unexpected compile InitialContext: %+v", ic)
	}
	foundInitial := false
	for _, f := range ic.WikiFiles {
		if f == "wiki/entities/initial-entity.md" {
			foundInitial = true
			break
		}
	}
	if !foundInitial || ic.WikiFilesTruncated {
		t.Fatalf("unexpected compile WikiFiles: %+v (truncated=%v)", ic.WikiFiles, ic.WikiFilesTruncated)
	}

	// 2. Review turn includes RoleInstructions, sanitized metadata, WorktreeDiffJSON, and omits SchemaMarkdown & WikiFiles.
	wtPath := filepath.Join(inst.Config.WorktreesRoot, compJob.ID)
	if err := markdown.WriteFileAtomic(filepath.Join(wtPath, "wiki/entities/initial-entity.md"), append(goodBytes, []byte("\nReview edit.\n")...)); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.MarkJobReviewQueued(ctx, compJob.ID, "w-comp", "tier B"); err != nil {
		t.Fatal(err)
	}
	revJob, _, err := inst.StateDB.GetJob(ctx, compJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	revClaim, err := inst.Coordinator.prepareClaimedJob(ctx, revJob, "w-rev")
	if err != nil {
		t.Fatalf("prepareClaimedJob review failed: %v", err)
	}
	ric := revClaim.InitialContext
	if ric == nil || !strings.Contains(ric.RoleInstructions, "Tier B reviewer") || ric.SchemaMarkdown != "" || len(ric.WikiFiles) != 0 || !strings.Contains(string(ric.WorktreeDiffJSON), "Review edit.") {
		t.Fatalf("unexpected review InitialContext: %+v", ric)
	}
	revClaimBytes, _ := json.Marshal(revClaim)
	if strings.Contains(string(revClaimBytes), "SECRET_RAW_SENTINEL") || strings.Contains(string(revClaimBytes), "SECRET_UPDATED_SENTINEL") {
		t.Fatalf("review ClaimResponse leaked raw_markdown or updated_markdown: %s", revClaimBytes)
	}

	// 3. pr_revision compile turn includes WorktreeDiffJSON, and oversized schema/wiki/diff caps degrade cleanly.
	bigSchema := strings.Repeat("S", maxInlineSchemaBytes+10)
	if err := os.WriteFile(filepath.Join(repoDir, "schema", "SCHEMA.md"), []byte(bigSchema), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxInlineWikiFiles+5; i++ {
		name := fmt.Sprintf("page-%03d.md", i)
		if err := os.WriteFile(filepath.Join(repoDir, "wiki", "concepts", name), []byte("# P\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitCmd(t, repoDir, "add", "-A")
	runGitCmd(t, repoDir, "commit", "-m", "grow repo for cap checks")
	capHead, _ := inst.Coordinator.Repo.HeadSHA(ctx)

	prJob, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypePRRevision, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "PR rev", PayloadJSON: `{"pr_comments":[{"kind":"owner_review","id":1,"body":"fix"}]}`,
		BaseCommit: capHead,
	})
	if err != nil {
		t.Fatal(err)
	}
	wtSeed := t.TempDir()
	if cerr := inst.Coordinator.Repo.CreateWorktree(ctx, wtSeed, "review/"+prJob.ID, capHead); cerr != nil {
		t.Fatal(cerr)
	}
	if err := os.WriteFile(filepath.Join(wtSeed, "wiki/entities/initial-entity.md"), append(goodBytes, []byte("\nPR rev line.\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Coordinator.Repo.CommitAll(ctx, wtSeed, "seed review branch"); err != nil {
		t.Fatal(err)
	}
	_ = inst.Coordinator.Repo.RemoveWorktree(ctx, wtSeed, "")
	prClaim, err := inst.Coordinator.prepareClaimedJob(ctx, prJob, "w-pr")
	if err != nil {
		t.Fatalf("prepareClaimedJob pr_revision failed: %v", err)
	}
	pic := prClaim.InitialContext
	if pic == nil {
		t.Fatal("expected InitialContext on pr_revision")
	}
	if pic.SchemaMarkdown != "" {
		t.Fatalf("expected oversized SCHEMA.md omitted, got %d bytes", len(pic.SchemaMarkdown))
	}
	if !pic.WikiFilesTruncated || len(pic.WikiFiles) != maxInlineWikiFiles {
		t.Fatalf("expected WikiFiles truncated to %d, got len=%d truncated=%v", maxInlineWikiFiles, len(pic.WikiFiles), pic.WikiFilesTruncated)
	}
	if !strings.Contains(string(pic.WorktreeDiffJSON), "PR rev line.") {
		t.Fatalf("expected pr_revision WorktreeDiffJSON to include diff line, got %s", pic.WorktreeDiffJSON)
	}

	// Oversized diff (>maxInlineDiffBytes) omitted cleanly on reviewer claim.
	bigWT := filepath.Join(inst.Config.WorktreesRoot, prJob.ID)
	bigContent := append(goodBytes, []byte("\n"+strings.Repeat("D", maxInlineDiffBytes+100)+"\n")...)
	if err := markdown.WriteFileAtomic(filepath.Join(bigWT, "wiki/entities/initial-entity.md"), bigContent); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.MarkJobReviewQueued(ctx, prJob.ID, "w-pr", "big diff"); err != nil {
		t.Fatal(err)
	}
	bigRevJob, _, err := inst.StateDB.GetJob(ctx, prJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	bigRevClaim, err := inst.Coordinator.prepareClaimedJob(ctx, bigRevJob, "w-rev-big")
	if err != nil {
		t.Fatalf("prepareClaimedJob oversized review diff failed: %v", err)
	}
	if bigRevClaim.InitialContext == nil || len(bigRevClaim.InitialContext.WorktreeDiffJSON) != 0 {
		t.Fatalf("expected oversized WorktreeDiffJSON omitted, got %d bytes", len(bigRevClaim.InitialContext.WorktreeDiffJSON))
	}
}

func TestCoordinatorAndWebAdapterRequeueFailedJob(t *testing.T) {
	ctx := context.Background()
	inst, err := New(ctx, Config{DataDir: t.TempDir(), WorkerSecret: "sec", AutoGenerateSelfTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	j, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Fail then requeue", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter := &webJobAdminAdapter{coord: inst.Coordinator}
	if err := adapter.RequeueFailedJob(ctx, j.ID, "oidc:owner@example.com"); err == nil {
		t.Fatal("expected conflict error when requeuing non-failed job")
	}
	if _, err := inst.StateDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w-rq", Roles: []string{"compile"}, LeaseDuration: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := inst.StateDB.MarkJobSecretQuarantined(ctx, j.ID, "server", state.StatusFailed, "boom", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	sig := inst.Coordinator.waitJobSignal()
	if err := adapter.RequeueFailedJob(ctx, j.ID, "oidc:owner@example.com"); err != nil {
		t.Fatalf("webJobAdminAdapter.RequeueFailedJob failed: %v", err)
	}
	select {
	case <-sig:
	case <-time.After(time.Second):
		t.Fatal("expected RequeueFailedJob to wake waiting workers")
	}
	got, _, err := inst.StateDB.GetJob(ctx, j.ID)
	if err != nil || got.Status != state.StatusQueued || got.Phase != state.PhaseCompile {
		t.Fatalf("expected requeued job queued/compile, got %+v (%v)", got, err)
	}
}
