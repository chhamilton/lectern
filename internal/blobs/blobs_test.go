package blobs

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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBlobStoreStreamingDedupMtimeAndHTTP(t *testing.T) {
	if _, err := NewStore(Opts{}); err == nil {
		t.Fatal("expected error with empty root")
	}
	root := t.TempDir()
	store, err := NewStore(Opts{
		Root:          root,
		MaxBlobBytes:  64,
		MaxTotalBytes: 100,
	})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	h := NewUploadHandler(store)

	// 405 on GET.
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/api/v1/blobs", nil))
	if wGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", wGet.Code)
	}

	// 415 on unsupported MIME.
	rExe := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", strings.NewReader("MZ..."))
	rExe.Header.Set("Content-Type", "application/x-msdownload")
	wExe := httptest.NewRecorder()
	h.ServeHTTP(wExe, rExe)
	if wExe.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", wExe.Code)
	}

	// 400 on empty body.
	rEmpty := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", nil)
	rEmpty.Header.Set("Content-Type", "application/pdf")
	wEmpty := httptest.NewRecorder()
	h.ServeHTTP(wEmpty, rEmpty)
	if wEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", wEmpty.Code)
	}

	// 413 when payload exceeds MaxBlobBytes (64) enforced by http.MaxBytesReader.
	rBig := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", bytes.NewReader(bytes.Repeat([]byte("a"), 65)))
	rBig.Header.Set("Content-Type", "application/pdf")
	wBig := httptest.NewRecorder()
	h.ServeHTTP(wBig, rBig)
	if wBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", wBig.Code)
	}

	// 201 Created on valid streaming upload.
	payload1 := []byte("%PDF-1.7 sample archival document bytes 1234567890")
	r1 := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", bytes.NewReader(payload1))
	r1.Header.Set("Content-Type", "application/pdf; charset=binary")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w1.Code, w1.Body.String())
	}
	var res1 PutResult
	if err := json.Unmarshal(w1.Body.Bytes(), &res1); err != nil || res1.Deduplicated || res1.Mime != "application/pdf" {
		t.Fatalf("unexpected PutResult 1: %+v (%v)", res1, err)
	}
	if !store.Has(res1.BlobSHA256) || store.Has("not-a-hash") {
		t.Fatal("store.Has mismatch")
	}

	// Re-opening store on existing directory seeds atomic usedBytes accurately!
	reopened, err := NewStore(Opts{Root: root, MaxBlobBytes: 64, MaxTotalBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	if used, _ := reopened.TotalBytes(); used != int64(len(payload1)) {
		t.Fatalf("expected reopened TotalBytes=%d, got %d", len(payload1), used)
	}

	// Backdate mtime by 10 days, re-upload identical bytes, and verify deduplication refreshes mtime without double-counting bytes!
	blobPath, err := store.PathFor(res1.BlobSHA256)
	if err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(blobPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	r1Dup := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", bytes.NewReader(payload1))
	r1Dup.Header.Set("Content-Type", "application/pdf")
	w1Dup := httptest.NewRecorder()
	h.ServeHTTP(w1Dup, r1Dup)
	if w1Dup.Code != http.StatusOK {
		t.Fatalf("expected 200 on dedup upload, got %d", w1Dup.Code)
	}
	fi, err := os.Lstat(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(fi.ModTime()) > time.Minute {
		t.Fatalf("expected dedup upload to refresh blob mtime, got mtime=%v", fi.ModTime())
	}

	// 507 Insufficient Storage when second distinct blob exceeds MaxTotalBytes (100).
	payload2 := bytes.Repeat([]byte("b"), 60)
	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", bytes.NewReader(payload2))
	r2.Header.Set("Content-Type", "text/plain")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 quota exceeded, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestBlobStoreParallelDeduplicationAndQuotaEnforcement(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(Opts{
		Root:          t.TempDir(),
		MaxBlobBytes:  1024,
		MaxTotalBytes: 100, // Room for at most 2 distinct 40-byte blobs (80 <= 100 < 120)
	})
	if err != nil {
		t.Fatal(err)
	}

	// Phase 1: 10 goroutines concurrently upload the EXACT same 40-byte payload -> 1 created, 9 deduplicated, 40 bytes used.
	samePayload := bytes.Repeat([]byte("S"), 40)
	var wg sync.WaitGroup
	var createdCount, dedupCount atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, perr := store.PutStream(ctx, bytes.NewReader(samePayload), "text/plain")
			if perr != nil {
				t.Errorf("concurrent dedup PutStream failed: %v", perr)
				return
			}
			if res.Deduplicated {
				dedupCount.Add(1)
			} else {
				createdCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if createdCount.Load() != 1 || dedupCount.Load() != 9 {
		t.Fatalf("expected 1 created and 9 deduplicated, got created=%d dedup=%d", createdCount.Load(), dedupCount.Load())
	}
	if used, _ := store.TotalBytes(); used != 40 {
		t.Fatalf("expected TotalBytes=40, got %d", used)
	}

	// Phase 2: 8 goroutines concurrently upload distinct 40-byte blobs against remaining 60-byte quota -> strictly 1 succeeds, 7 fail ErrQuotaExceeded!
	var quotaWins, quotaRejects atomic.Int32
	start2 := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start2
			unique := fmt.Sprintf("%-40s", fmt.Sprintf("distinct-blob-%d", idx))
			_, perr := store.PutStream(ctx, strings.NewReader(unique), "text/plain")
			if perr == nil {
				quotaWins.Add(1)
			} else if errors.Is(perr, ErrQuotaExceeded) {
				quotaRejects.Add(1)
			} else {
				t.Errorf("unexpected error: %v", perr)
			}
		}(i)
	}
	close(start2)
	wg.Wait()

	if quotaWins.Load() != 1 || quotaRejects.Load() != 7 {
		t.Fatalf("expected 1 quota win and 7 ErrQuotaExceeded, got wins=%d rejects=%d", quotaWins.Load(), quotaRejects.Load())
	}
	if used, _ := store.TotalBytes(); used != 80 {
		t.Fatalf("expected TotalBytes=80 (<= MaxTotalBytes 100), got %d", used)
	}
}

func TestCollectRepoRawBlobHashesAndGCSweep(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(Opts{Root: t.TempDir(), MaxBlobBytes: 1024, MaxTotalBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}

	rawRef, _ := store.PutStream(ctx, strings.NewReader("%PDF-1.7 raw-referenced"), "application/pdf")
	jobRef, _ := store.PutStream(ctx, strings.NewReader("%PDF-1.7 active-job-referenced"), "application/pdf")
	reuploaded, _ := store.PutStream(ctx, strings.NewReader("%PDF-1.7 reuploaded-near-gc"), "application/pdf")
	expired, _ := store.PutStream(ctx, strings.NewReader("%PDF-1.7 expired-unreferenced"), "application/pdf")

	now := time.Now().UTC()
	tenDaysAgo := now.Add(-10 * 24 * time.Hour)
	for _, h := range []string{rawRef.BlobSHA256, jobRef.BlobSHA256, reuploaded.BlobSHA256, expired.BlobSHA256} {
		p, _ := store.PathFor(h)
		if err := os.Chtimes(p, tenDaysAgo, tenDaysAgo); err != nil {
			t.Fatal(err)
		}
	}

	// Re-upload reuploaded blob near GC cutoff -> dedup refreshes mtime to now!
	if res, err := store.PutStream(ctx, strings.NewReader("%PDF-1.7 reuploaded-near-gc"), "application/pdf"); err != nil || !res.Deduplicated {
		t.Fatalf("expected dedup re-upload, got %+v (%v)", res, err)
	}

	// Create stale temp file to verify cleanup on live sweep.
	staleTmp := filepath.Join(store.Root, ".tmp", "blob-stale")
	_ = os.WriteFile(staleTmp, []byte("partial"), 0o600)
	_ = os.Chtimes(staleTmp, tenDaysAgo, tenDaysAgo)

	// Build repo raw/ referencing rawRef.BlobSHA256 (missing raw/ & symlink raw/ cases also checked).
	emptyRepo := t.TempDir()
	if refs, err := CollectRepoRawBlobHashes(emptyRepo); err != nil || len(refs) != 0 {
		t.Fatalf("expected empty refs on repo without raw/, got %+v (%v)", refs, err)
	}
	symRepo := t.TempDir()
	if serr := os.Symlink(t.TempDir(), filepath.Join(symRepo, "raw")); serr == nil {
		if _, err := CollectRepoRawBlobHashes(symRepo); err == nil {
			t.Fatal("expected symlink raw/ rejected by CollectRepoRawBlobHashes")
		}
	}
	// Sweep on brand-new store missing sha256 subdir is a clean no-op.
	missingRoot := filepath.Join(t.TempDir(), "fresh")
	_ = os.RemoveAll(missingRoot)
	freshStore := &Store{Root: missingRoot}
	if emptyRes, err := freshStore.Sweep(ctx, GCOpts{}); err != nil || emptyRes.Scanned != 0 {
		t.Fatalf("expected clean no-op sweep on missing sha256 dir, got %+v (%v)", emptyRes, err)
	}
	repo := t.TempDir()
	rawFile := filepath.Join(repo, "raw", "2026", "12", "doc--11111111.md")
	_ = os.MkdirAll(filepath.Dir(rawFile), 0o755)
	_ = os.WriteFile(rawFile, []byte("---\nblob_sha256: "+rawRef.BlobSHA256+"\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Doc\ntrust_level: owner_trusted\n---\nStub\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "raw", "2026", "12", "nofm.md"), []byte("no frontmatter\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "raw", "2026", "12", "badfm.md"), []byte("---\nblob_sha256: [unclosed\n---\n"), 0o644)

	refs, err := CollectRepoRawBlobHashes(repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := refs[rawRef.BlobSHA256]; !ok {
		t.Fatalf("expected rawRef in collected hashes: %+v", refs)
	}
	// Union with active job reference.
	refs[jobRef.BlobSHA256] = struct{}{}

	// Dry run reports ONLY expired blob and deletes nothing.
	dry, err := store.Sweep(ctx, GCOpts{Referenced: refs, GracePeriod: 7 * 24 * time.Hour, DryRun: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if dry.Scanned != 4 || dry.KeptReferenced != 2 || dry.KeptWithinGrace != 1 || dry.DeletedCount != 1 || dry.DeletedHashes[0] != expired.BlobSHA256 {
		t.Fatalf("unexpected dry GC result: %+v", dry)
	}
	if !store.Has(expired.BlobSHA256) {
		t.Fatal("dry run must not delete blob")
	}

	// Live sweep deletes ONLY expired blob + stale temp file and updates TotalBytes().
	live, err := store.Sweep(ctx, GCOpts{Referenced: refs, DryRun: false, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if live.DeletedCount != 1 || live.DeletedHashes[0] != expired.BlobSHA256 || live.ReclaimedBytes != expired.Bytes {
		t.Fatalf("unexpected live GC result: %+v", live)
	}
	if store.Has(expired.BlobSHA256) {
		t.Fatal("expected expired blob deleted")
	}
	for _, keep := range []string{rawRef.BlobSHA256, jobRef.BlobSHA256, reuploaded.BlobSHA256} {
		if !store.Has(keep) {
			t.Fatalf("expected referenced/refreshed blob %s preserved", keep)
		}
	}
	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		t.Fatal("expected stale temp file removed during live GC sweep")
	}
	wantUsed := rawRef.Bytes + jobRef.Bytes + reuploaded.Bytes
	if used, _ := store.TotalBytes(); used != wantUsed {
		t.Fatalf("expected TotalBytes=%d after GC, got %d", wantUsed, used)
	}
	// Exercise context cancellation & ForceZeroGrace + subtractUsedBytes floor clamping.
	store.subtractUsedBytes(wantUsed + 9999)
	if used, _ := store.TotalBytes(); used != 0 {
		t.Fatalf("expected TotalBytes clamped at 0, got %d", used)
	}
	cancCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Sweep(cancCtx, GCOpts{ForceZeroGrace: true}); err == nil {
		t.Fatal("expected canceled context error from Sweep")
	}
	if res, err := store.Sweep(ctx, GCOpts{ForceZeroGrace: true, DryRun: true}); err != nil || res.DeletedCount != 3 {
		t.Fatalf("expected ForceZeroGrace dry sweep to flag remaining 3 unreferenced blobs, got %+v (%v)", res, err)
	}
	// Non-hash file under sha256/ and nested directory in .tmp/ are ignored safely.
	_ = os.WriteFile(filepath.Join(store.Root, "sha256", "ignore.txt"), []byte("x"), 0o644)
	_ = os.MkdirAll(filepath.Join(store.Root, ".tmp", "nested"), 0o755)
	if _, err := store.Sweep(ctx, GCOpts{Referenced: refs, DryRun: false}); err != nil {
		t.Fatal(err)
	}
}

func TestPutStreamQuotaSelfHealAfterOutOfProcessDelete(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(Opts{Root: t.TempDir(), MaxBlobBytes: 100, MaxTotalBytes: 20})
	if err != nil {
		t.Fatal(err)
	}
	r1, err := store.PutStream(ctx, strings.NewReader("0123456789abcdef"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate out-of-process CLI `lectern gc-blobs` removing the blob directly from disk.
	p1, err := store.PathFor(r1.BlobSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p1); err != nil {
		t.Fatal(err)
	}
	// Uploading another 16-byte blob must rescan disk usage and succeed instead of ErrQuotaExceeded.
	if _, err := store.PutStream(ctx, strings.NewReader("fedcba9876543210"), "text/plain"); err != nil {
		t.Fatalf("M5-P0-3: expected PutStream quota self-heal after external delete, got %v", err)
	}
}

func TestR10_P1_1_PutStreamAndHTTPRejectSecretInTextualBlob(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(Opts{Root: root, MaxBlobBytes: 4096, MaxTotalBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	h := NewUploadHandler(store)
	secretTok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	passPhrase := "correct horse battery staple"

	for _, tc := range []struct {
		name string
		mime string
		body string
		leak string
	}{
		{"text_plain_token", "text/plain", "export TOKEN=" + secretTok + "\n", secretTok},
		{"json_token", "application/json", `{"token":"` + secretTok + `"}`, secretTok},
		{"spoofed_pdf_plaintext", "application/pdf", `password = "` + passPhrase + `"` + "\n", passPhrase},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.mime)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: expected 400 Bad Request, got %d (%s)", tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "T1-SECRET") {
				t.Fatalf("%s: expected T1-SECRET in response, got %s", tc.name, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), tc.leak) {
				t.Fatalf("%s: response leaked secret value: %s", tc.name, rec.Body.String())
			}
		})
	}

	if used, _ := store.TotalBytes(); used != 0 {
		t.Fatalf("expected 0 stored bytes after rejected textual blobs, got %d", used)
	}
	tmpEntries, err := os.ReadDir(filepath.Join(root, ".tmp"))
	if err != nil || len(tmpEntries) != 0 {
		t.Fatalf("expected empty .tmp dir after rejections, got %v (err=%v)", tmpEntries, err)
	}

	// Clean text/plain and clean PDF still succeed with 201 Created.
	for _, tc := range []struct {
		mime string
		body string
	}{
		{"text/plain", "hello clean archival notes\n"},
		{"application/pdf", "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", tc.mime)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 for clean %s, got %d (%s)", tc.mime, rec.Code, rec.Body.String())
		}
	}
}

func encodeUTF16Blob(s string, bigEndian bool) []byte {
	var out []byte
	if bigEndian {
		out = append(out, 0xFE, 0xFF)
	} else {
		out = append(out, 0xFF, 0xFE)
	}
	for _, r := range s {
		u := uint16(r)
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

func TestR11P13_UTF16AndInvalidTextualUploads(t *testing.T) {
	store, err := NewStore(Opts{Root: t.TempDir(), MaxBlobBytes: 4096, MaxTotalBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h := NewUploadHandler(store)
	tok := "sk-proj-" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8w"

	for _, tc := range []struct {
		name string
		mime string
		body []byte
	}{
		{"utf16le_secret_text", "text/plain", encodeUTF16Blob("KEY="+tok+"\n", false)},
		{"utf16be_secret_text", "text/plain", encodeUTF16Blob("KEY="+tok+"\n", true)},
		{"utf16le_secret_pdf", "application/pdf", encodeUTF16Blob("KEY="+tok+"\n", false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.PutStream(context.Background(), bytes.NewReader(tc.body), tc.mime); !errors.Is(err, ErrSecretDetected) {
				t.Fatalf("R11-P1-3: expected ErrSecretDetected for %s, got %v", tc.name, err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		mime string
		body []byte
	}{
		{"bomless_nul_text", "text/plain", []byte{'s', 0, 'k', 0, '-', 0}},
		{"invalid_utf8_text", "text/plain", []byte{0xff, 0xfe, 'a'}},
		{"invalid_utf8_json", "application/json", []byte{'{', 0xff, '}'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.PutStream(context.Background(), bytes.NewReader(tc.body), tc.mime); err == nil {
				t.Fatalf("R11-P1-3: expected PutStream error for %s", tc.name)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/blobs", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.mime)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("R11-P1-3: expected 400 Bad Request for %s, got %d (%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	if _, err := store.PutStream(context.Background(), bytes.NewReader(encodeUTF16Blob("Clean UTF-16 note\n", false)), "text/plain"); err != nil {
		t.Fatalf("expected clean UTF-16LE text/plain upload accepted, got %v", err)
	}
}
