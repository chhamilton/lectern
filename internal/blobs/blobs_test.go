package blobs

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlobStoreStreamingDedupMtimeAndHTTP(t *testing.T) {
	if _, err := NewStore(Opts{}); err == nil {
		t.Fatal("expected error with empty root")
	}
	store, err := NewStore(Opts{
		Root:          t.TempDir(),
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

	// 413 when payload exceeds MaxBlobBytes (64).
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

	// Backdate mtime by 10 days, re-upload identical bytes, and verify deduplication refreshes mtime!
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
