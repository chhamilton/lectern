package ingest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestIngestClientStreamsBlobAndSubmitsSourceOverMCP(t *testing.T) {
	ctx := context.Background()

	// Validation error branches.
	if _, err := Run(ctx, Options{}); err == nil {
		t.Fatal("expected missing server URL error")
	}
	if _, err := Run(ctx, Options{ServerURL: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("expected missing token error")
	}
	if _, err := Run(ctx, Options{ServerURL: "http://127.0.0.1:1", BearerToken: "tok"}); err == nil {
		t.Fatal("expected missing markdown path error")
	}

	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	pubAddr := pubLn.Addr().String()
	wrkAddr := wrkLn.Addr().String()

	inst, err := server.New(ctx, server.Config{
		DataDir:             t.TempDir(),
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkAddr,
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "s1",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()

	srvCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- inst.ServeListeners(srvCtx, pubLn, wrkLn) }()
	defer func() {
		cancel()
		<-done
	}()

	pat, _, err := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label:      "ingest-cli",
		Scopes:     []string{auth.ScopeIngest, auth.ScopeRead},
		TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	mdPath := filepath.Join(tmpDir, "paper-notes.md")
	pdfPath := filepath.Join(tmpDir, "paper.pdf")
	_ = os.WriteFile(mdPath, []byte("# Paper Notes\n\nExtracted summary of MVCC paper.\n"), 0o644)
	_ = os.WriteFile(pdfPath, []byte("%PDF-1.7 archival attachment bytes"), 0o644)

	res1, err := Run(ctx, Options{
		ServerURL:      "http://" + pubAddr,
		BearerToken:    pat,
		MarkdownPath:   mdPath,
		BlobPath:       pdfPath,
		SourceURI:      "https://example.org/paper.pdf",
		IdempotencyKey: "cli-idem-1",
	})
	if err != nil {
		t.Fatalf("ingest.Run 1 failed: %v", err)
	}
	if res1.ChangeID == "" || res1.BlobSHA256 == "" || res1.BlobDeduplicated || res1.EffectiveTrust != auth.TrustExternalUntrusted {
		t.Fatalf("unexpected ingest result 1: %+v", res1)
	}
	if !inst.BlobStore.Has(res1.BlobSHA256) {
		t.Fatal("expected uploaded blob in server BlobStore")
	}

	// Second run with same blob + idempotency key deduplicates both blob and job!
	res2, err := Run(ctx, Options{
		ServerURL:      "http://" + pubAddr,
		BearerToken:    pat,
		MarkdownPath:   mdPath,
		BlobPath:       pdfPath,
		SourceURI:      "https://example.org/paper.pdf",
		IdempotencyKey: "cli-idem-1",
	})
	if err != nil {
		t.Fatalf("ingest.Run 2 failed: %v", err)
	}
	if !res2.BlobDeduplicated || !res2.Deduplicated || res2.ChangeID != res1.ChangeID {
		t.Fatalf("expected deduplicated blob & job on replay, got %+v", res2)
	}

	// Error & MIME helper branches: read-only PAT fails blob upload / wiki_submit_source; empty markdown rejected; symlink/missing blob rejected.
	roPAT, _, _ := inst.StateDB.CreatePAT(ctx, state.CreatePATOpts{
		Label: "ro", Scopes: []string{auth.ScopeRead}, TrustLevel: auth.TrustExternalUntrusted,
	})
	if _, err := Run(ctx, Options{ServerURL: "http://" + pubAddr, BearerToken: roPAT, MarkdownPath: mdPath}); err == nil {
		t.Fatal("expected wiki_submit_source scope failure")
	}
	if _, err := Run(ctx, Options{ServerURL: "http://" + pubAddr, BearerToken: roPAT, MarkdownPath: mdPath, BlobPath: pdfPath}); err == nil {
		t.Fatal("expected blob upload 403 failure")
	}
	if _, err := Run(ctx, Options{ServerURL: "http://" + pubAddr, BearerToken: pat, MarkdownPath: mdPath, BlobPath: filepath.Join(tmpDir, "missing.pdf")}); err == nil {
		t.Fatal("expected missing blob error")
	}
	symBlob := filepath.Join(tmpDir, "sym.pdf")
	_ = os.Symlink(pdfPath, symBlob)
	if _, err := Run(ctx, Options{ServerURL: "http://" + pubAddr, BearerToken: pat, MarkdownPath: mdPath, BlobPath: symBlob}); err == nil {
		t.Fatal("expected symlink blob rejection")
	}
	emptyMD := filepath.Join(tmpDir, "empty.md")
	_ = os.WriteFile(emptyMD, []byte("   \n"), 0o644)
	if _, err := Run(ctx, Options{ServerURL: "http://" + pubAddr, BearerToken: pat, MarkdownPath: emptyMD}); err == nil {
		t.Fatal("expected empty content_markdown MCP tool error")
	}

	for ext, want := range map[string]string{
		"a.pdf": "application/pdf", "a.md": "text/markdown", "a.txt": "text/plain",
		"a.html": "text/html", "a.csv": "text/csv", "a.json": "application/json",
		"a.epub": "application/epub+zip", "a.png": "image/png", "a.jpg": "image/jpeg", "a.webp": "image/webp",
		"a.unknownbinext99": "application/octet-stream",
	} {
		if got := detectMimeFromExt(ext); got != want {
			t.Fatalf("detectMimeFromExt(%s) = %q, want %q", ext, got, want)
		}
	}

	// Direct unit tests for decodeCallToolOutput & extractToolErrorText fallback branches.
	var decoded public.EnqueueOutput
	if err := decodeCallToolOutput(&mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: `{"change_id":"c1","status":"queued"}`}},
	}, &decoded); err != nil || decoded.ChangeID != "c1" {
		t.Fatalf("decodeCallToolOutput text fallback = %+v, %v", decoded, err)
	}
	if err := decodeCallToolOutput(&mcp.CallToolResult{}, &decoded); err == nil {
		t.Fatal("expected error on empty CallToolResult")
	}
	if msg := extractToolErrorText(&mcp.CallToolResult{}); msg != "tool call failed" {
		t.Fatalf("extractToolErrorText empty = %q", msg)
	}
}

func TestIngestClientGate1BlocksSecretBeforeBlobUpload(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	blobPath := filepath.Join(tmpDir, "doc.pdf")
	_ = os.WriteFile(blobPath, []byte("%PDF-1.7"), 0o644)

	secretVal := "sk-ant-" + "api03-Ab3dEf7hIj9kLm2nOp4qRs6t"
	cleanMD := filepath.Join(tmpDir, "clean.md")
	_ = os.WriteFile(cleanMD, []byte("# Clean\n\nNo secrets here.\n"), 0o644)
	secretMD := filepath.Join(tmpDir, "secret.md")
	_ = os.WriteFile(secretMD, []byte("# Leak\n\nkey="+secretVal+"\n"), 0o644)

	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"markdown", Options{MarkdownPath: secretMD, Title: "Ok"}},
		{"title", Options{MarkdownPath: cleanMD, Title: "Key " + secretVal}},
		{"source_uri", Options{MarkdownPath: cleanMD, SourceURI: "https://user:" + "SuperSecretPass99" + "@host.local/a"}},
		{"notes", Options{MarkdownPath: cleanMD, Notes: "note " + secretVal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.ServerURL = srv.URL
			tc.opts.BearerToken = "pat"
			tc.opts.BlobPath = blobPath
			_, err := Run(context.Background(), tc.opts)
			if err == nil || !strings.Contains(err.Error(), "T1-SECRET") {
				t.Fatalf("expected T1-SECRET rejection for %s, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), secretVal) {
				t.Fatalf("Gate 1 error leaked secret value: %v", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests before Gate 1 rejection, got %d", hits.Load())
	}
}

func TestR10_P1_1_IngestBlocksSecretInTextualBlob(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	cleanMD := filepath.Join(tmpDir, "clean.md")
	_ = os.WriteFile(cleanMD, []byte("# Clean\n\nClean summary text.\n"), 0o644)

	secretTok := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	jsonBlob := filepath.Join(tmpDir, "creds.json")
	_ = os.WriteFile(jsonBlob, []byte(`{"token":"`+secretTok+`"}`), 0o644)
	txtBlob := filepath.Join(tmpDir, "notes.txt")
	_ = os.WriteFile(txtBlob, []byte("password = \"correct horse battery staple\"\n"), 0o644)

	for _, tc := range []struct {
		name string
		blob string
	}{
		{"json_blob", jsonBlob},
		{"txt_blob", txtBlob},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(context.Background(), Options{
				ServerURL:    srv.URL,
				BearerToken:  "pat",
				MarkdownPath: cleanMD,
				BlobPath:     tc.blob,
			})
			if err == nil || !strings.Contains(err.Error(), "T1-SECRET") {
				t.Fatalf("expected T1-SECRET pre-upload rejection for %s, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), secretTok) {
				t.Fatalf("Gate 1 blob error leaked secret: %v", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests before Gate 1 textual blob rejection, got %d", hits.Load())
	}

	// Clean JSON and clean PDF blobs still succeed against a live server.
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = pubLn.Close()
		t.Fatal(err)
	}
	pubAddr := pubLn.Addr().String()
	inst, err := server.New(context.Background(), server.Config{
		DataDir:             t.TempDir(),
		PublicAddr:          pubAddr,
		WorkerAddr:          wrkLn.Addr().String(),
		PublicBaseURL:       "http://" + pubAddr,
		WorkerSecret:        "s1",
		AutoGenerateSelfTLS: true,
	})
	if err != nil {
		_ = pubLn.Close()
		_ = wrkLn.Close()
		t.Fatal(err)
	}
	defer inst.Close()
	srvCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inst.ServeListeners(srvCtx, pubLn, wrkLn) }()
	defer func() {
		cancel()
		<-done
	}()
	pat, _, err := inst.StateDB.CreatePAT(context.Background(), state.CreatePATOpts{
		Label: "ok-ingest", Scopes: []string{auth.ScopeIngest, auth.ScopeRead}, TrustLevel: auth.TrustOwnerTrusted,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanJSON := filepath.Join(tmpDir, "clean.json")
	_ = os.WriteFile(cleanJSON, []byte(`{"status":"ok","count":3}`), 0o644)
	if _, err := Run(context.Background(), Options{
		ServerURL: "http://" + pubAddr, BearerToken: pat, MarkdownPath: cleanMD, BlobPath: cleanJSON,
	}); err != nil {
		t.Fatalf("expected clean JSON blob to succeed, got %v", err)
	}
}
