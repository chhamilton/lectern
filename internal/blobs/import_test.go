package blobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestImportDirLayoutsVerificationAndLimits(t *testing.T) {
	ctx := context.Background()
	st, err := NewStore(Opts{Root: filepath.Join(t.TempDir(), "blobs"), MaxBlobBytes: 64, MaxTotalBytes: 128})
	if err != nil {
		t.Fatal(err)
	}

	b1 := []byte("nested-sha256-blob")
	h1 := shaHex(b1)
	b2 := []byte("direct-two-level-blob")
	h2 := shaHex(b2)
	b3 := []byte("flat-layout-blob")
	h3 := shaHex(b3)
	bBad := []byte("tampered-content")
	hBad := shaHex([]byte("expected-different"))
	bEmpty := []byte{}
	hEmpty := shaHex(bEmpty)

	src := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("sha256/"+h1[:2]+"/"+h1[2:4]+"/"+h1, b1)
	mustWrite(h2[:2]+"/"+h2[2:4]+"/"+h2, b2)
	mustWrite(h3, b3)
	mustWrite("sha256/"+hBad[:2]+"/"+hBad[2:4]+"/"+hBad, bBad)
	mustWrite(hEmpty, bEmpty)
	mustWrite("ignore-me.txt", []byte("not a hash"))
	mustWrite(".tmp/stale", []byte("skip tmp dir"))

	// Symlink must be silently skipped by ImportDir and rejected by ImportVerifiedFile.
	target := filepath.Join(t.TempDir(), "sym-target")
	if err := os.WriteFile(target, b1, 0o644); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(src, shaHex([]byte("symlink-blob")))
	_ = os.Symlink(target, symPath)

	res, err := st.ImportDir(ctx, src)
	if err != nil {
		t.Fatalf("ImportDir failed: %v", err)
	}
	if res.Scanned != 5 || res.Imported != 3 || res.Corrupt != 2 || res.AlreadyPresent != 0 {
		t.Fatalf("unexpected ImportResult: %+v", res)
	}
	if !st.Has(h1) || !st.Has(h2) || !st.Has(h3) || st.Has(hBad) {
		t.Fatalf("unexpected store membership after import")
	}

	// Re-import is idempotent (AlreadyPresent == 3).
	res2, err := st.ImportDir(ctx, src)
	if err != nil {
		t.Fatalf("second ImportDir failed: %v", err)
	}
	if res2.AlreadyPresent != 3 || res2.Imported != 0 || res2.Corrupt != 2 {
		t.Fatalf("unexpected second ImportResult: %+v", res2)
	}

	// Direct ImportVerifiedFile error paths.
	if _, _, err := st.ImportVerifiedFile(ctx, target, "not-a-hash"); !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("expected ErrInvalidHash, got %v", err)
	}
	if _, err := os.Lstat(symPath); err == nil {
		if _, _, serr := st.ImportVerifiedFile(ctx, symPath, h1); serr == nil {
			t.Fatal("expected symlink rejected by ImportVerifiedFile")
		}
	}
	// Missing srcRoot or non-directory srcRoot.
	if _, err := st.ImportDir(ctx, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing srcRoot")
	}
	notDir := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(notDir, []byte("x"), 0o644)
	if _, err := st.ImportDir(ctx, notDir); err == nil {
		t.Fatal("expected error for non-directory srcRoot")
	}

	// MaxBlobBytes limit.
	big := make([]byte, 80)
	hBig := shaHex(big)
	bigPath := filepath.Join(t.TempDir(), hBig)
	_ = os.WriteFile(bigPath, big, 0o644)
	if _, _, err := st.ImportVerifiedFile(ctx, bigPath, hBig); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("expected ErrBlobTooLarge, got %v", err)
	}

	// MaxTotalBytes quota limit (already ~55 bytes stored; two 45-byte blobs exceed 128).
	q1 := make([]byte, 45)
	q1[0] = 1
	q2 := make([]byte, 45)
	q2[0] = 2
	hq1, hq2 := shaHex(q1), shaHex(q2)
	pq1 := filepath.Join(t.TempDir(), hq1)
	pq2 := filepath.Join(t.TempDir(), hq2)
	_ = os.WriteFile(pq1, q1, 0o644)
	_ = os.WriteFile(pq2, q2, 0o644)
	if _, _, err := st.ImportVerifiedFile(ctx, pq1, hq1); err != nil {
		t.Fatalf("q1 should fit under quota: %v", err)
	}
	if _, _, err := st.ImportVerifiedFile(ctx, pq2, hq2); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
}

func TestV9Audit_P13_ImportDirWrapsFatalErrorPathAndNoRedundantTmpCopy(t *testing.T) {
	ctx := context.Background()
	st, err := NewStore(Opts{Root: filepath.Join(t.TempDir(), "blobs"), MaxBlobBytes: 64, MaxTotalBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid blob already present -> re-import leaves .tmp/ untouched and does not copy.
	payload := []byte("existing-valid-blob")
	h := shaHex(payload)
	src := t.TempDir()
	srcFile := filepath.Join(src, h)
	if err := os.WriteFile(srcFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ImportVerifiedFile(ctx, srcFile, h); err != nil {
		t.Fatal(err)
	}
	// Make source unreadable or swap content after confirming finalPath exists; Wait: use chmod 000?
	// Even cleaner: check directory mtime of .tmp/ does not change or create a read-only .tmp/!
	tmpDir := filepath.Join(st.Root, ".tmp")
	if err := os.Chmod(tmpDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(tmpDir, 0o755) }()
	// If ImportVerifiedFile tries to create a temp file in .tmp/, this fails with EACCES!
	if imported, _, err := st.ImportVerifiedFile(ctx, srcFile, h); err != nil || imported {
		t.Fatalf("ADOPT-P1-3: expected already-present blob verified in-place without writing to .tmp/, got imported=%v err=%v", imported, err)
	}

	// 2. Oversized blob error from ImportDir includes relative candidate filename.
	overDir := t.TempDir()
	big := make([]byte, 80)
	hBig := shaHex(big)
	if err := os.WriteFile(filepath.Join(overDir, hBig), big, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(tmpDir, 0o755)
	if _, err := st.ImportDir(ctx, overDir); err == nil || !strings.Contains(err.Error(), hBig) {
		t.Fatalf("ADOPT-P1-3: expected ImportDir error to include relative path %s, got %v", hBig, err)
	}

	// 3. Direct VerifyExisting edge cases and self-import short-circuit.
	if _, err := st.VerifyExisting(ctx, "bad-hash"); !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("expected ErrInvalidHash, got %v", err)
	}
	if _, err := st.VerifyExisting(ctx, shaHex([]byte("missing"))); err == nil {
		t.Fatal("expected missing blob error from VerifyExisting")
	}
	emptyHash := shaHex([]byte("empty-existing"))
	emptyDst, _ := st.PathFor(emptyHash)
	_ = os.MkdirAll(filepath.Dir(emptyDst), 0o755)
	_ = os.WriteFile(emptyDst, nil, 0o644)
	if _, err := st.VerifyExisting(ctx, emptyHash); !errors.Is(err, ErrEmptyBlob) {
		t.Fatalf("expected ErrEmptyBlob from VerifyExisting, got %v", err)
	}
	bigHash := shaHex([]byte("big-existing"))
	bigDst, _ := st.PathFor(bigHash)
	_ = os.MkdirAll(filepath.Dir(bigDst), 0o755)
	_ = os.WriteFile(bigDst, make([]byte, 80), 0o644)
	if _, err := st.VerifyExisting(ctx, bigHash); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("expected ErrBlobTooLarge from VerifyExisting, got %v", err)
	}
	badHash := shaHex([]byte("bad-existing"))
	badDst, _ := st.PathFor(badHash)
	_ = os.MkdirAll(filepath.Dir(badDst), 0o755)
	_ = os.WriteFile(badDst, []byte("wrong"), 0o644)
	if _, err := st.VerifyExisting(ctx, badHash); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch from VerifyExisting, got %v", err)
	}
	if selfRes, err := st.ImportDir(ctx, st.Root); err != nil || selfRes.Scanned != 0 {
		t.Fatalf("expected self-import short-circuit, got %+v (%v)", selfRes, err)
	}
	if selfRes, err := st.ImportDir(ctx, filepath.Join(st.Root, "sha256")); err != nil || selfRes.Scanned != 0 {
		t.Fatalf("expected sha256 self-import short-circuit, got %+v (%v)", selfRes, err)
	}
}
