package blobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrDigestMismatch is returned when an imported blob's computed SHA-256 differs from its expected hash.
var ErrDigestMismatch = errors.New("blob SHA-256 digest mismatch")

// ImportResult summarizes a verified content-addressed directory import.
type ImportResult struct {
	Scanned        int      `json:"scanned"`
	Imported       int      `json:"imported"`
	AlreadyPresent int      `json:"already_present"`
	Corrupt        int      `json:"corrupt"`
	BytesImported  int64    `json:"bytes_imported"`
	CorruptFiles   []string `json:"corrupt_files,omitempty"`
}

// VerifyExisting checks that expectedHash exists as a regular non-symlink file in s,
// satisfies 0 < size <= MaxBlobBytes, and has a matching SHA-256 digest without creating temp files.
func (s *Store) VerifyExisting(ctx context.Context, expectedHash string) (int64, error) {
	want := strings.ToLower(strings.TrimSpace(expectedHash))
	if !validSHA256Re.MatchString(want) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidHash, expectedHash)
	}
	finalPath, err := s.PathFor(want)
	if err != nil {
		return 0, err
	}
	fi, err := os.Lstat(finalPath)
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("T1-PATH: non-regular file at blob destination %s", want)
	}
	f, err := os.Open(finalPath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	limited := io.LimitReader(f, s.MaxBlobBytes+1)
	written, copyErr := copyWithContext(ctx, hasher, limited)
	if copyErr != nil {
		return written, copyErr
	}
	if written == 0 {
		return 0, ErrEmptyBlob
	}
	if written > s.MaxBlobBytes {
		return written, ErrBlobTooLarge
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if got != want {
		return written, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, want, got)
	}
	return written, nil
}

// ImportVerifiedFile streams srcPath into the content-addressed store, verifies that its SHA-256
// equals expectedHash (lowercase 64-char hex), enforces MaxBlobBytes and MaxTotalBytes, and commits
// atomically into sha256/<aa>/<bb>/<hash>. Already-present blobs are verified in place without
// writing temporary files. Symlinks and non-regular files are rejected.
func (s *Store) ImportVerifiedFile(ctx context.Context, srcPath, expectedHash string) (bool, int64, error) {
	want := strings.ToLower(strings.TrimSpace(expectedHash))
	if !validSHA256Re.MatchString(want) {
		return false, 0, fmt.Errorf("%w: %q", ErrInvalidHash, expectedHash)
	}
	finalPath, err := s.PathFor(want)
	if err != nil {
		return false, 0, err
	}
	fi, err := os.Lstat(srcPath)
	if err != nil {
		return false, 0, err
	}
	if !fi.Mode().IsRegular() {
		return false, 0, fmt.Errorf("T1-PATH: import source must be a regular non-symlink file: %s", srcPath)
	}

	// Check destination first so idempotent re-imports avoid redundant multi-GiB .tmp copies.
	if existing, serr := os.Lstat(finalPath); serr == nil {
		if !existing.Mode().IsRegular() {
			return false, 0, fmt.Errorf("T1-PATH: non-regular file at blob destination %s", want)
		}
		written, verr := s.VerifyExisting(ctx, want)
		if verr != nil {
			return false, written, verr
		}
		s.mu.Lock()
		now := time.Now()
		cerr := os.Chtimes(finalPath, now, now)
		s.mu.Unlock()
		if cerr != nil {
			return false, written, fmt.Errorf("refresh existing blob mtime: %w", cerr)
		}
		return false, written, nil
	}

	f, err := os.Open(srcPath)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = f.Close() }()

	tmpDir := filepath.Join(s.Root, ".tmp")
	tmpFile, err := os.CreateTemp(tmpDir, "import-*")
	if err != nil {
		return false, 0, fmt.Errorf("create temp import blob: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(f, s.MaxBlobBytes+1)
	written, copyErr := copyWithContext(ctx, io.MultiWriter(tmpFile, hasher), limited)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return false, 0, copyErr
	}
	if closeErr != nil {
		return false, 0, closeErr
	}
	if written == 0 {
		return false, 0, ErrEmptyBlob
	}
	if written > s.MaxBlobBytes {
		return false, 0, ErrBlobTooLarge
	}

	got := hex.EncodeToString(hasher.Sum(nil))
	if got != want {
		return false, written, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, want, got)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, serr := os.Lstat(finalPath); serr == nil {
		if !existing.Mode().IsRegular() {
			return false, 0, fmt.Errorf("T1-PATH: non-regular file at blob destination %s", want)
		}
		now := time.Now()
		if cerr := os.Chtimes(finalPath, now, now); cerr != nil {
			return false, 0, fmt.Errorf("refresh existing blob mtime: %w", cerr)
		}
		return false, written, nil
	}

	if s.usedBytes.Load()+written > s.MaxTotalBytes {
		if rescanned, rerr := scanDirectoryBytes(filepath.Join(s.Root, "sha256")); rerr == nil {
			s.usedBytes.Store(rescanned)
		}
		if s.usedBytes.Load()+written > s.MaxTotalBytes {
			return false, 0, ErrQuotaExceeded
		}
	}

	if err := os.MkdirAll(filepath.Dir(finalPath), 0o755); err != nil {
		return false, 0, err
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return false, 0, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return false, 0, err
	}
	cleanup = false
	s.usedBytes.Add(written)
	return true, written, nil
}

// ImportDir imports and SHA-256-verifies content-addressed blobs from srcRoot into s.
// It recognizes three layouts: <srcRoot>/sha256/<aa>/<bb>/<hash>, <srcRoot>/<aa>/<bb>/<hash>,
// and flat <srcRoot>/<hash>. Corrupt or empty candidate files are counted and skipped.
func (s *Store) ImportDir(ctx context.Context, srcRoot string) (*ImportResult, error) {
	fi, err := os.Lstat(srcRoot)
	if err != nil {
		return nil, fmt.Errorf("stat blobs source %s: %w", srcRoot, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("blobs source %s must be a regular non-symlink directory", srcRoot)
	}

	res := &ImportResult{}
	if rootFI, rerr := os.Stat(s.Root); rerr == nil && os.SameFile(fi, rootFI) {
		return res, nil
	}
	if shaFI, serr := os.Stat(filepath.Join(s.Root, "sha256")); serr == nil && os.SameFile(fi, shaFI) {
		return res, nil
	}
	walkErr := filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".tmp" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(srcRoot, p)
		if rerr != nil {
			return rerr
		}
		expectedHash, ok := parseImportCandidateHash(filepath.ToSlash(rel))
		if !ok {
			return nil
		}
		res.Scanned++
		imported, written, ierr := s.ImportVerifiedFile(ctx, p, expectedHash)
		if ierr != nil {
			if errors.Is(ierr, ErrDigestMismatch) || errors.Is(ierr, ErrEmptyBlob) {
				res.Corrupt++
				res.CorruptFiles = append(res.CorruptFiles, filepath.ToSlash(rel))
				return nil
			}
			return fmt.Errorf("import blob %s: %w", filepath.ToSlash(rel), ierr)
		}
		if imported {
			res.Imported++
			res.BytesImported += written
		} else {
			res.AlreadyPresent++
		}
		return nil
	})
	if walkErr != nil {
		return res, walkErr
	}
	return res, nil
}

func parseImportCandidateHash(relSlash string) (string, bool) {
	parts := strings.Split(relSlash, "/")
	switch len(parts) {
	case 1:
		h := strings.ToLower(parts[0])
		if validSHA256Re.MatchString(h) {
			return h, true
		}
	case 3:
		h := strings.ToLower(parts[2])
		if validSHA256Re.MatchString(h) && strings.EqualFold(parts[0], h[:2]) && strings.EqualFold(parts[1], h[2:4]) {
			return h, true
		}
	case 4:
		h := strings.ToLower(parts[3])
		if parts[0] == "sha256" && validSHA256Re.MatchString(h) && strings.EqualFold(parts[1], h[:2]) && strings.EqualFold(parts[2], h[2:4]) {
			return h, true
		}
	}
	return "", false
}
