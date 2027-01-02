package gitops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadBlobAtCommitBoundedAndDiffBranchesBounded(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	r := NewRepo(dir)
	if err := r.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
	baseFile := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(baseFile, []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseSHA, err := r.CommitAll(ctx, dir, "base")
	if err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("0123456789abcdef\n", 100) // 1700 bytes
	if err := os.WriteFile(baseFile, []byte(large), 0o644); err != nil {
		t.Fatal(err)
	}
	headSHA, err := r.CommitAll(ctx, dir, "large")
	if err != nil {
		t.Fatal(err)
	}

	// Within limit succeeds.
	b, err := r.ReadBlobAtCommitBounded(ctx, headSHA, "a.txt", 4096)
	if err != nil || len(b) != len(large) {
		t.Fatalf("expected bounded read success, len=%d err=%v", len(b), err)
	}
	// Exceeding limit returns ErrBlobTooLarge.
	if _, err := r.ReadBlobAtCommitBounded(ctx, headSHA, "a.txt", 512); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("expected ErrBlobTooLarge, got %v", err)
	}
	// Missing path returns os.ErrNotExist.
	if _, err := r.ReadBlobAtCommitBounded(ctx, headSHA, "missing.txt", 512); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
	// Bounded diff truncates cleanly.
	diff, trunc, err := r.DiffBranchesBounded(ctx, baseSHA, headSHA, 256)
	if err != nil || !trunc || !strings.Contains(diff, "truncated at size limit") {
		t.Fatalf("expected truncated diff, trunc=%v err=%v diff=%q", trunc, err, diff)
	}
}
