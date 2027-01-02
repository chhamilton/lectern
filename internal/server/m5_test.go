package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/sqliteutil"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestM5ConsolidationBlobGCRateLimitAndBackupRestore(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	inst, err := New(ctx, Config{
		DataDir:        dataDir,
		PublicBaseURL:  "https://wiki.example.com",
		AllowedOrigins: []string{"https://wiki.example.com"},
		WorkerSecret:   "m5-worker-secret",
		MCPGrantRateLimit: auth.GrantRateLimitConfig{
			PerGrantRPS:   0.01,
			PerGrantBurst: 3,
		},
		ConsolidationInterval: time.Hour,
		BlobGCInterval:        time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()

	pubSrv := httptest.NewServer(inst.PublicHandler)
	defer pubSrv.Close()
	wrkSrv := httptest.NewServer(inst.WorkerHandler)
	defer wrkSrv.Close()

	adminTok, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "m5-admin", Scopes: []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, auth.ScopeAdmin}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	readOnlyTokA, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "m5-rate-a", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	readOnlyTokB, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "m5-rate-b", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Upload 3 blobs: raw-referenced, active-job-referenced, and unreferenced.
	uploadBlob := func(content string) string {
		req, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/api/v1/blobs", strings.NewReader(content))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("upload blob status=%d body=%s", resp.StatusCode, b)
		}
		var doc struct {
			BlobSHA256 string `json:"blob_sha256"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc.BlobSHA256
	}

	blobRaw := uploadBlob("raw-attached-blob-bytes")
	blobActiveJob := uploadBlob("active-job-blob-bytes")
	blobUnref := uploadBlob("unreferenced-expired-blob-bytes")

	// Seed raw file referencing blobRaw + hub + orphan concept page and commit to git.
	rawRel := "raw/2026/12/seed-ref--11223344.md"
	rawHdr, _ := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		BlobSHA256:  blobRaw,
		IngestedAt:  "2026-12-31T00:00:00Z",
		SubmittedBy: "pat:m5-admin",
		Title:       "Seed Reference",
		TrustLevel:  auth.TrustOwnerTrusted,
	})
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(rawRel)), append(rawHdr, []byte("Seed raw content.\n")...))

	hubHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"overview"}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "Wiki overview hub.", Tags: []string{"hub"}, Title: "Overview", Type: "hub", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, "wiki/hubs/overview.md"),
		append(hubHdr, []byte("# Overview\n\nCentral hub page.\n")...))

	orphanHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"orphan-note"}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "Isolated orphan concept note.", Tags: []string{"notes"}, Title: "Orphan Note", Type: "concept", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, "wiki/concepts/orphan-note.md"),
		append(orphanHdr, []byte("# Orphan Note\n\nNeeds a hub backlink.\n")...))

	if _, err := inst.Coordinator.Repo.CommitAll(ctx, inst.Config.RepoRoot, "seed m5 wiki"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := inst.IndexDB.Reconcile(ctx, inst.Coordinator.Repo, inst.Config.RepoRoot, true); err != nil {
		t.Fatal(err)
	}

	// 1. Admin scope enforcement & malformed JSON on /api/v1/consolidate and /api/v1/admin/gc-blobs.
	doAdminJSON := func(method, path, tok, body string) *http.Response {
		req, _ := http.NewRequest(method, pubSrv.URL+path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := doAdminJSON(http.MethodPost, "/api/v1/consolidate", readOnlyTokA, `{}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin consolidate, got %d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	if resp := doAdminJSON(http.MethodPost, "/api/v1/consolidate", adminTok, `{bad`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed consolidate JSON, got %d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	if resp := doAdminJSON(http.MethodPost, "/api/v1/admin/gc-blobs", adminTok, `{"grace":"-1h"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative gc grace, got %d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	if resp := doAdminJSON(http.MethodPost, "/api/v1/admin/gc-blobs", adminTok, `{bad`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed gc JSON, got %d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}

	// 2. Trigger consolidation via POST /api/v1/consolidate -> claim as consolidator -> complete -> batch completed + cursor advanced.
	resp := doAdminJSON(http.MethodPost, "/api/v1/consolidate", adminTok, `{}`)
	var planRes consolidate.PlanResult
	if err := json.NewDecoder(resp.Body).Decode(&planRes); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || planRes.Status != "enqueued" || len(planRes.SpawnedJobIDs) != 1 {
		t.Fatalf("unexpected consolidate response %d: %+v", resp.StatusCode, planRes)
	}

	claimBody, _ := json.Marshal(workerapi.ClaimRequest{WorkerID: "m5-worker", Roles: []string{"compile"}})
	claimReq, _ := http.NewRequest(http.MethodPost, wrkSrv.URL+"/internal/jobs/claim", bytes.NewReader(claimBody))
	claimReq.Header.Set("Authorization", "Bearer m5-worker-secret")
	claimResp, err := http.DefaultClient.Do(claimReq)
	if err != nil {
		t.Fatal(err)
	}
	var claimed workerapi.ClaimResponse
	if err := json.NewDecoder(claimResp.Body).Decode(&claimed); err != nil {
		t.Fatal(err)
	}
	_ = claimResp.Body.Close()
	if claimResp.StatusCode != http.StatusOK || claimed.Role != auth.RoleConsolidator {
		t.Fatalf("expected role=consolidator claim, got status=%d resp=%+v", claimResp.StatusCode, claimed)
	}

	// Edit overview hub in the leased worktree to link the orphan page, then complete.
	wtHubPath := filepath.Join(inst.Config.WorktreesRoot, claimed.JobID, "wiki/hubs/overview.md")
	_ = markdown.WriteFileAtomic(wtHubPath, append(hubHdr, []byte("# Overview\n\nCentral hub linking [Orphan Note](../concepts/orphan-note.md).\n")...))
	compBody, _ := json.Marshal(workerapi.CompleteRequest{
		WorkerID:    "m5-worker",
		WorkerModel: "test-model",
		Summary:     "linked orphan note",
	})
	compReq, _ := http.NewRequest(http.MethodPost, wrkSrv.URL+"/internal/jobs/"+claimed.JobID+"/complete", bytes.NewReader(compBody))
	compReq.Header.Set("Authorization", "Bearer m5-worker-secret")
	compResp, err := http.DefaultClient.Do(compReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on consolidator /complete, got %d", compResp.StatusCode)
	}

	batchesResp := doAdminJSON(http.MethodGet, "/api/v1/consolidate/batches", adminTok, "")
	var batchesDoc struct {
		Batches []state.ConsolidationBatch `json:"batches"`
	}
	if err := json.NewDecoder(batchesResp.Body).Decode(&batchesDoc); err != nil {
		t.Fatal(err)
	}
	_ = batchesResp.Body.Close()
	if batchesResp.StatusCode != http.StatusOK || len(batchesDoc.Batches) != 1 || batchesDoc.Batches[0].Status != state.ConsolidationBatchCompleted {
		t.Fatalf("expected finalized completed batch, got %d %+v", batchesResp.StatusCode, batchesDoc)
	}
	cursor, err := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastConsolidationSHA)
	if err != nil || cursor != planRes.TargetSHA {
		t.Fatalf("expected last_consolidation_sha=%s, got %q (%v)", planRes.TargetSHA, cursor, err)
	}

	// 3. Web UI adapter wiring: session cookie POST /admin/consolidate + GET /admin/jobs.
	rawSess, sessRec, err := inst.StateDB.CreateSession(ctx, "owner-sub", "owner@example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: inst.OIDC.SessionCookieName(), Value: rawSess, Path: "/"}
	webReq, _ := http.NewRequest(http.MethodGet, pubSrv.URL+"/admin/jobs?tab=batches", nil)
	webReq.AddCookie(sessCookie)
	webResp, err := http.DefaultClient.Do(webReq)
	if err != nil {
		t.Fatal(err)
	}
	webBody, _ := io.ReadAll(webResp.Body)
	_ = webResp.Body.Close()
	if webResp.StatusCode != http.StatusOK || !strings.Contains(string(webBody), batchesDoc.Batches[0].ID) {
		t.Fatalf("GET /admin/jobs?tab=batches missing batch %s: status=%d", batchesDoc.Batches[0].ID, webResp.StatusCode)
	}
	postClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	trigReq, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/admin/consolidate", strings.NewReader(url.Values{"csrf_token": {sessRec.CSRFToken}}.Encode()))
	trigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	trigReq.Header.Set("Origin", "https://wiki.example.com")
	trigReq.AddCookie(sessCookie)
	trigResp, err := postClient.Do(trigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = trigResp.Body.Close()
	if trigResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 from POST /admin/consolidate, got %d", trigResp.StatusCode)
	}

	// 4. Blob GC via POST /api/v1/admin/gc-blobs: preserve raw-ref + active-job blob, sweep expired unreferenced blob.
	if _, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeIngestSource,
		SubmittedBy: "pat:m5-admin",
		Provider:    "pat:m5-admin",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustOwnerTrusted,
		Summary:     "Queued job holding blob",
		PayloadJSON: `{"blob_sha256":"` + blobActiveJob + `"}`,
	}); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	unrefPath, _ := inst.BlobStore.PathFor(blobUnref)
	if err := os.Chtimes(unrefPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Dry-run reports deletion without removing file.
	dryResp := doAdminJSON(http.MethodPost, "/api/v1/admin/gc-blobs", adminTok, `{"dry_run":true}`)
	var dryRes blobs.GCResult
	if err := json.NewDecoder(dryResp.Body).Decode(&dryRes); err != nil {
		t.Fatal(err)
	}
	_ = dryResp.Body.Close()
	if dryResp.StatusCode != http.StatusOK || !dryRes.DryRun || dryRes.DeletedCount != 1 || dryRes.DeletedHashes[0] != blobUnref {
		t.Fatalf("unexpected dry-run GC result: %d %+v", dryResp.StatusCode, dryRes)
	}
	if _, serr := os.Stat(unrefPath); serr != nil {
		t.Fatalf("expected unref blob preserved during dry-run: %v", serr)
	}

	// Live sweep with explicit grace="0s" still keeps raw-ref and active-job blobs, deletes unref.
	liveResp := doAdminJSON(http.MethodPost, "/api/v1/admin/gc-blobs", adminTok, `{"grace":"0s"}`)
	var liveRes blobs.GCResult
	if err := json.NewDecoder(liveResp.Body).Decode(&liveRes); err != nil {
		t.Fatal(err)
	}
	_ = liveResp.Body.Close()
	if liveResp.StatusCode != http.StatusOK || liveRes.DryRun || liveRes.DeletedCount != 1 || liveRes.DeletedHashes[0] != blobUnref {
		t.Fatalf("unexpected live GC result: %d %+v", liveResp.StatusCode, liveRes)
	}
	if _, serr := os.Stat(unrefPath); !os.IsNotExist(serr) {
		t.Fatalf("expected unref blob deleted, got err=%v", serr)
	}
	for _, kept := range []string{blobRaw, blobActiveJob} {
		kp, _ := inst.BlobStore.PathFor(kept)
		if _, serr := os.Stat(kp); serr != nil {
			t.Fatalf("expected referenced blob %s preserved, got %v", kept, serr)
		}
	}

	// 5. Per-grant /mcp rate limiting: unauth gets 401 WWW-Authenticate; PAT-A hits 429; PAT-B still gets 200 on same IP.
	unauthReq, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/mcp", strings.NewReader(`{}`))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected 401 + WWW-Authenticate, got %d %q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}

	mcpInitPayload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"rl-test","version":"1.0"}}}`
	postMCP := func(tok string) *http.Response {
		r, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/mcp", strings.NewReader(mcpInitPayload))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		rp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return rp
	}
	saw429 := false
	for range 5 {
		rp := postMCP(readOnlyTokA)
		_ = rp.Body.Close()
		if rp.StatusCode == http.StatusTooManyRequests {
			saw429 = true
			if rp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			break
		}
	}
	if !saw429 {
		t.Fatal("expected PAT-A to hit 429 rate limit")
	}
	rpB := postMCP(readOnlyTokB)
	_ = rpB.Body.Close()
	if rpB.StatusCode != http.StatusOK {
		t.Fatalf("expected PAT-B to remain unthrottled (200) on same IP, got %d", rpB.StatusCode)
	}

	// 6. Live online SQLite backup + clean-directory restore drill omitting index.db and worktrees/.
	backupPath := filepath.Join(t.TempDir(), "state-backup.db")
	if err := sqliteutil.BackupFile(ctx, inst.Config.StateDBPath, backupPath); err != nil {
		t.Fatalf("live BackupFile failed: %v", err)
	}
	restoreDir := t.TempDir()
	copyTree := func(src, dst string) {
		if err := filepath.WalkDir(src, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, _ := filepath.Rel(src, p)
			target := filepath.Join(dst, rel)
			if d.IsDir() {
				return os.MkdirAll(target, 0o755)
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			return os.WriteFile(target, data, 0o600)
		}); err != nil {
			t.Fatal(err)
		}
	}
	copyTree(inst.Config.RepoRoot, filepath.Join(restoreDir, "repo"))
	copyTree(inst.Config.BlobsRoot, filepath.Join(restoreDir, "blobs"))
	if err := os.MkdirAll(filepath.Join(restoreDir, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	bkpBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "db", "state.db"), bkpBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Rebuild index.db strictly from restored repo/.
	rIdxDB, err := index.Open(ctx, filepath.Join(restoreDir, "db", "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := rIdxDB.Reconcile(ctx, nil, filepath.Join(restoreDir, "repo"), true); err != nil {
		_ = rIdxDB.Close()
		t.Fatal(err)
	}
	_ = rIdxDB.Close()

	restoredInst, err := New(ctx, Config{
		DataDir:       restoreDir,
		PublicBaseURL: "https://wiki.example.com",
		WorkerSecret:  "m5-worker-secret",
	})
	if err != nil {
		t.Fatalf("open restored instance: %v", err)
	}
	defer func() { _ = restoredInst.Close() }()

	restoredSrv := httptest.NewServer(restoredInst.PublicHandler)
	defer restoredSrv.Close()

	cl := mcp.NewClient(&mcp.Implementation{Name: "m5-restore-check", Version: "1.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             restoredSrv.URL + "/mcp",
		HTTPClient:           &http.Client{Timeout: 5 * time.Second, Transport: auth.NewBearerTransport(nil, adminTok)},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		t.Fatalf("restored MCP auth with backed-up PAT failed: %v", err)
	}
	defer sess.Close()
	sr, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "wiki_search", Arguments: map[string]any{"query": "orphan"}})
	if err != nil || sr.IsError {
		t.Fatalf("restored wiki_search failed: err=%v res=%+v", err, sr)
	}
	srJSON, _ := json.Marshal(sr.StructuredContent)
	if !strings.Contains(string(srJSON), "wiki/concepts/orphan-note.md") {
		t.Fatalf("expected restored FTS5 search to find orphan-note.md, got %s", srJSON)
	}
}

func TestM5CritiqueP0AndP1ServerRegressions(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	inst, err := New(ctx, Config{
		DataDir:               dataDir,
		PublicBaseURL:         "https://wiki.example.com",
		AllowedOrigins:        []string{"https://wiki.example.com"},
		WorkerSecret:          "m5-crit-secret",
		ConsolidationInterval: time.Hour,
		BlobGCInterval:        time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()

	pubSrv := httptest.NewServer(inst.PublicHandler)
	defer pubSrv.Close()
	wrkSrv := httptest.NewServer(inst.WorkerHandler)
	defer wrkSrv.Close()

	// 1. M5-P0-3: SweepBlobs MUST preserve an >7d blob whose job commits & transitions to 'committed'
	//    between active-job scan and raw/ scan (reversing scan order eliminates TOCTOU unlink!).
	racePut, err := inst.BlobStore.PutStream(ctx, strings.NewReader("toctou-race-blob"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	raceBlobPath, _ := inst.BlobStore.PathFor(racePut.BlobSHA256)
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(raceBlobPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	raceJob, _, err := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeIngestSource, SubmittedBy: "pat:owner", Provider: "cli",
		AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, Summary: "race",
		PayloadJSON: `{"blob_sha256":"` + racePut.BlobSHA256 + `"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	inst.Coordinator.beforeRepoScanHook = func() {
		rawRel := "raw/2026/12/race--99999999.md"
		rawHdr, _ := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
			BlobSHA256: racePut.BlobSHA256, IngestedAt: "2026-12-31T00:00:00Z",
			SubmittedBy: "pat:owner", Title: "Race", TrustLevel: auth.TrustOwnerTrusted,
		})
		_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(rawRel)), append(rawHdr, []byte("ok\n")...))
		_ = inst.StateDB.MarkJobCommitted(ctx, raceJob.ID, "server", "A", "c-race", []string{rawRel})
	}
	gcRes, err := inst.Coordinator.SweepBlobs(ctx, 7*24*time.Hour, false, false)
	inst.Coordinator.beforeRepoScanHook = nil
	if err != nil {
		t.Fatal(err)
	}
	if gcRes.DeletedCount != 0 || !inst.BlobStore.Has(racePut.BlobSHA256) {
		t.Fatalf("M5-P0-3: TOCTOU race unlinked committed blob! gc=%+v has=%v", gcRes, inst.BlobStore.Has(racePut.BlobSHA256))
	}

	// 2. M5-P0-1: Commit-gate defense-in-depth — an owner_trusted job whose session read an
	//    external_untrusted raw/ file OR modified a wiki page citing one MUST escalate to Tier B.
	extRawRel := "raw/2026/12/ext-src--deadbeef.md"
	extHdr, _ := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		IngestedAt: "2026-12-31T00:00:00Z", SubmittedBy: "pat:owner",
		Title: "Ext Src", TrustLevel: auth.TrustExternalUntrusted,
	})
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(extRawRel)), append(extHdr, []byte("untrusted body\n")...))
	ownRawRel := "raw/2026/12/own-src--cafebabe.md"
	ownHdr, _ := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		IngestedAt: "2026-12-31T00:00:00Z", SubmittedBy: "pat:owner",
		Title: "Own Src", TrustLevel: auth.TrustOwnerTrusted,
	})
	_ = markdown.WriteFileAtomic(filepath.Join(inst.Config.RepoRoot, filepath.FromSlash(ownRawRel)), append(ownHdr, []byte("trusted body\n")...))
	baseSHA, err := inst.Coordinator.Repo.CommitAll(ctx, inst.Config.RepoRoot, "seed taint raw files")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = inst.IndexDB.Reconcile(ctx, inst.Coordinator.Repo, inst.Config.RepoRoot, false)

	// (a) owner_trusted job editing a page that cites extRawRel -> forced Tier B.
	jCite, _, _ := inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeConsolidateOrphans, SubmittedBy: "consolidation-planner",
		Provider: "internal:consolidate", AuthMethod: "internal", TrustLevel: auth.TrustOwnerTrusted,
		Summary: "cite untrusted", PayloadJSON: `{}`, BaseCommit: baseSHA, MaxAttempts: 1,
	})
	claimJSON := func() workerapi.ClaimResponse {
		b, _ := json.Marshal(workerapi.ClaimRequest{WorkerID: "wc", Roles: []string{"consolidator"}})
		req, _ := http.NewRequest(http.MethodPost, wrkSrv.URL+"/internal/jobs/claim", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer m5-crit-secret")
		rp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer rp.Body.Close()
		var out workerapi.ClaimResponse
		if err := json.NewDecoder(rp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	c1 := claimJSON()
	wt1 := filepath.Join(inst.Config.WorktreesRoot, c1.JobID)
	extWikiHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + extRawRel},
		Status: "active", Summary: "Uses ext.", Tags: []string{"t"}, Title: "Uses Ext", Type: "concept", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(wt1, "wiki/concepts/uses-ext.md"), append(extWikiHdr, []byte("# Uses Ext\n\nBody.\n")...))
	comp1Body, _ := json.Marshal(workerapi.CompleteRequest{WorkerID: "wc", Summary: "edit"})
	req1, _ := http.NewRequest(http.MethodPost, wrkSrv.URL+"/internal/jobs/"+c1.JobID+"/complete", bytes.NewReader(comp1Body))
	req1.Header.Set("Authorization", "Bearer m5-crit-secret")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	var res1 workerapi.CompleteResponse
	_ = json.NewDecoder(resp1.Body).Decode(&res1)
	_ = resp1.Body.Close()
	if res1.Outcome != workerapi.OutcomeReviewQueued || res1.ReviewTier != "B" {
		t.Fatalf("M5-P0-1: expected wiki page citing external_untrusted raw/ to escalate to Tier B, got %+v (job=%s)", res1, jCite.ID)
	}

	// (b) owner_trusted job tainted via session flag (read_raw_source on external_untrusted) -> forced Tier B even when page only cites ownRawRel!
	_, _, _ = inst.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeConsolidateOrphans, SubmittedBy: "consolidation-planner",
		Provider: "internal:consolidate", AuthMethod: "internal", TrustLevel: auth.TrustOwnerTrusted,
		Summary: "tainted session", PayloadJSON: `{}`, BaseCommit: baseSHA, MaxAttempts: 1,
	})
	c2 := claimJSON()
	sess2, err := inst.Coordinator.Sessions.Verify(c2.EphemeralToken)
	if err != nil {
		t.Fatal(err)
	}
	sess2.MarkTaintedUntrusted()
	wt2 := filepath.Join(inst.Config.WorktreesRoot, c2.JobID)
	ownWikiHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{"../../" + ownRawRel},
		Status: "active", Summary: "Uses own.", Tags: []string{"t"}, Title: "Uses Own", Type: "concept", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(wt2, "wiki/concepts/uses-own.md"), append(ownWikiHdr, []byte("# Uses Own\n\nBody.\n")...))
	comp2Body, _ := json.Marshal(workerapi.CompleteRequest{WorkerID: "wc", Summary: "tainted edit"})
	req2, _ := http.NewRequest(http.MethodPost, wrkSrv.URL+"/internal/jobs/"+c2.JobID+"/complete", bytes.NewReader(comp2Body))
	req2.Header.Set("Authorization", "Bearer m5-crit-secret")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	var res2 workerapi.CompleteResponse
	_ = json.NewDecoder(resp2.Body).Decode(&res2)
	_ = resp2.Body.Close()
	if res2.Outcome != workerapi.OutcomeReviewQueued || res2.ReviewTier != "B" {
		t.Fatalf("M5-P0-1: expected tainted session to force Tier B review, got %+v", res2)
	}

	// 3. M5-P2-1 & M5-P2-3: Quarantined listing + unquarantine API + overdue daily maintenance across restart
	//    (run BEFORE section 4's per-IP bogus-bearer flood triggers 429 on 127.0.0.1).
	admTok, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "m5-crit-adm", Scopes: []string{auth.ScopeAdmin, auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = inst.StateDB.Writer.ExecContext(ctx, `
		INSERT INTO consolidation_target_failures (target_key, failure_count, quarantined_at, last_error, updated_at)
		VALUES ('crit-q-key', 3, '2026-12-30T00:00:00Z', 'transient', '2026-12-30T00:00:00Z')
	`)
	listReq, _ := http.NewRequest(http.MethodGet, pubSrv.URL+"/api/v1/consolidate/batches", nil)
	listReq.Header.Set("Authorization", "Bearer "+admTok)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	var listDoc struct {
		Quarantined []state.ConsolidationTargetFailure `json:"quarantined"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listDoc)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || len(listDoc.Quarantined) != 1 || listDoc.Quarantined[0].TargetKey != "crit-q-key" {
		t.Fatalf("M5-P2-1: expected quarantined target in GET /api/v1/consolidate/batches, got %d %+v", listResp.StatusCode, listDoc)
	}
	uqReq, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/api/v1/consolidate/unquarantine", strings.NewReader(`{"target_key":"crit-q-key"}`))
	uqReq.Header.Set("Authorization", "Bearer "+admTok)
	uqReq.Header.Set("Content-Type", "application/json")
	uqResp, err := http.DefaultClient.Do(uqReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = uqResp.Body.Close()
	if uqResp.StatusCode != http.StatusOK {
		t.Fatalf("M5-P2-1: expected 200 from unquarantine, got %d", uqResp.StatusCode)
	}
	if qs, _ := inst.StateDB.ListQuarantinedTargets(ctx); len(qs) != 0 {
		t.Fatalf("expected 0 quarantined targets after unquarantine, got %+v", qs)
	}

	// Simulate daemon restart with overdue (>24h) persisted timestamps.
	staleTS := state.FormatTimestamp(time.Now().UTC().Add(-48 * time.Hour))
	_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationRunAt, staleTS)
	_ = inst.StateDB.SetSyncState(ctx, state.SyncKeyLastBlobGCAt, staleTS)
	inst.runDueDailyMaintenance(ctx)
	consAfter, _ := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastConsolidationRunAt)
	gcAfter, _ := inst.StateDB.GetSyncState(ctx, state.SyncKeyLastBlobGCAt)
	if consAfter == staleTS || gcAfter == staleTS {
		t.Fatalf("M5-P2-3: expected overdue daily maintenance timestamps refreshed, cons=%q gc=%q", consAfter, gcAfter)
	}

	// 4. M5-P1-3: Flooding invalid Authorization: Bearer headers hits 429; empty header stays 401 WWW-Authenticate.
	sawBad429 := false
	for range 30 {
		rq, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/api/v1/consolidate", strings.NewReader(`{}`))
		rq.Header.Set("Authorization", "Bearer lectern_pat_bogus_flood_token")
		rp, err := http.DefaultClient.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		_ = rp.Body.Close()
		if rp.StatusCode == http.StatusTooManyRequests {
			sawBad429 = true
			break
		}
	}
	if !sawBad429 {
		t.Fatal("M5-P1-3: expected bogus Bearer flood to hit 429 Too Many Requests")
	}
	emptyReq, _ := http.NewRequest(http.MethodPost, pubSrv.URL+"/mcp", strings.NewReader(`{}`))
	emptyResp, err := http.DefaultClient.Do(emptyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = emptyResp.Body.Close()
	if emptyResp.StatusCode != http.StatusUnauthorized || !strings.Contains(emptyResp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("M5-P1-3: empty-header /mcp must remain unthrottled 401 RFC 9728, got %d %q", emptyResp.StatusCode, emptyResp.Header.Get("WWW-Authenticate"))
	}
}
