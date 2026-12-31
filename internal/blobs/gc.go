package blobs

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
)

// DefaultBlobGCGracePeriod preserves unreferenced blobs for 7 days before GC deletion.
const DefaultBlobGCGracePeriod = 7 * 24 * time.Hour

const staleTmpAge = 1 * time.Hour

// GCOpts configures a reference-counted blob garbage-collection sweep.
type GCOpts struct {
	Referenced     map[string]struct{}
	GracePeriod    time.Duration
	ForceZeroGrace bool
	DryRun         bool
	Now            func() time.Time
}

// GCResult reports counts and reclaimed bytes from Store.Sweep.
type GCResult struct {
	Scanned         int      `json:"scanned"`
	KeptReferenced  int      `json:"kept_referenced"`
	KeptWithinGrace int      `json:"kept_within_grace"`
	DeletedCount    int      `json:"deleted_count"`
	ReclaimedBytes  int64    `json:"reclaimed_bytes"`
	DeletedHashes   []string `json:"deleted_hashes,omitempty"`
	DryRun          bool     `json:"dry_run"`
}

// CollectRepoRawBlobHashes scans committed raw/** Markdown frontmatter in repoRoot and returns
// the set of referenced lowercase 64-char hex SHA-256 blob hashes.
func CollectRepoRawBlobHashes(repoRoot string) (map[string]struct{}, error) {
	refs := make(map[string]struct{})
	rawDir := filepath.Join(repoRoot, "raw")
	fi, err := os.Lstat(rawDir)
	if os.IsNotExist(err) {
		return refs, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("raw directory %s must not be a symlink", rawDir)
	}
	err = filepath.WalkDir(rawDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		data, rerr := markdown.ReadRegularFile(p, filepath.Base(p))
		if rerr != nil {
			return rerr
		}
		fmBytes, _, _, serr := markdown.SplitFrontmatter(data)
		if serr != nil || len(fmBytes) == 0 {
			return nil
		}
		fm, ferr := markdown.DecodeRawFrontmatter(fmBytes)
		if ferr != nil || fm == nil {
			return nil
		}
		h := strings.ToLower(strings.TrimSpace(fm.BlobSHA256))
		if validSHA256Re.MatchString(h) {
			refs[h] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// Sweep deletes unreferenced regular files under <s.Root>/sha256/ whose mtime is strictly older
// than opts.GracePeriod. It re-stats each candidate under s.mu before unlinking so concurrent
// PutStream deduplication mtime refreshes protect recently re-uploaded blobs from deletion.
func (s *Store) Sweep(ctx context.Context, opts GCOpts) (*GCResult, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	grace := opts.GracePeriod
	if grace <= 0 && !opts.ForceZeroGrace {
		grace = DefaultBlobGCGracePeriod
	}
	cutoff := now.Add(-grace)

	res := &GCResult{DryRun: opts.DryRun}
	shaRoot := filepath.Join(s.Root, "sha256")
	if _, err := os.Lstat(shaRoot); os.IsNotExist(err) {
		return res, nil
	}

	err := filepath.WalkDir(shaRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !validSHA256Re.MatchString(name) {
			return nil
		}
		res.Scanned++

		if _, ref := opts.Referenced[name]; ref {
			res.KeptReferenced++
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		if !fi.ModTime().UTC().Before(cutoff) {
			res.KeptWithinGrace++
			return nil
		}

		// Re-stat under Store.mu so concurrent PutStream dedup os.Chtimes wins cleanly.
		s.mu.Lock()
		fi2, err2 := os.Lstat(p)
		if err2 != nil || !fi2.Mode().IsRegular() || !fi2.ModTime().UTC().Before(cutoff) {
			s.mu.Unlock()
			if err2 == nil && fi2.Mode().IsRegular() {
				res.KeptWithinGrace++
			}
			return nil
		}
		size := fi2.Size()
		if !opts.DryRun {
			if rerr := os.Remove(p); rerr != nil && !os.IsNotExist(rerr) {
				s.mu.Unlock()
				return fmt.Errorf("remove expired blob %s: %w", name, rerr)
			}
			s.subtractUsedBytes(size)
			pruneEmptyShardDirs(filepath.Dir(p), shaRoot)
		}
		s.mu.Unlock()

		res.DeletedCount++
		res.ReclaimedBytes += size
		res.DeletedHashes = append(res.DeletedHashes, name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(res.DeletedHashes)

	if !opts.DryRun {
		s.pruneStaleTmpFiles(now.Add(-staleTmpAge))
	}
	return res, nil
}

func (s *Store) subtractUsedBytes(n int64) {
	for {
		cur := s.usedBytes.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if s.usedBytes.CompareAndSwap(cur, next) {
			return
		}
	}
}

func pruneEmptyShardDirs(dir, stopRoot string) {
	cleanRoot := filepath.Clean(stopRoot)
	for cur := filepath.Clean(dir); cur != cleanRoot && strings.HasPrefix(cur, cleanRoot+string(filepath.Separator)); cur = filepath.Dir(cur) {
		if err := os.Remove(cur); err != nil {
			return
		}
	}
}

func (s *Store) pruneStaleTmpFiles(cutoff time.Time) {
	tmpDir := filepath.Join(s.Root, ".tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		p := filepath.Join(tmpDir, ent.Name())
		if fi, serr := os.Lstat(p); serr == nil && fi.Mode().IsRegular() && fi.ModTime().UTC().Before(cutoff) {
			_ = os.Remove(p)
		}
	}
}
