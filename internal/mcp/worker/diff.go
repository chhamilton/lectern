package worker

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
)

// DeletionTracker tracks per-job worktree_delete_file calls (with pre-delete OriginalSources
// and ReplacedByPaths) so both worktree_validate and POST /internal/jobs/{id}/complete
// enforce T1-DELETE accurately.
type DeletionTracker struct {
	mu      sync.RWMutex
	byJobID map[string]map[string]markdown.DeleteCheck
}

// NewDeletionTracker creates an empty per-job deletion tracker.
func NewDeletionTracker() *DeletionTracker {
	return &DeletionTracker{
		byJobID: make(map[string]map[string]markdown.DeleteCheck),
	}
}

// Record stores or updates a DeleteCheck for jobID.
func (dt *DeletionTracker) Record(jobID string, dc markdown.DeleteCheck) {
	dt.mu.Lock()
	if dt.byJobID[jobID] == nil {
		dt.byJobID[jobID] = make(map[string]markdown.DeleteCheck)
	}
	dt.byJobID[jobID][dc.Path] = dc
	dt.mu.Unlock()
}

// List returns all recorded DeleteChecks for jobID sorted by path.
func (dt *DeletionTracker) List(jobID string) []markdown.DeleteCheck {
	dt.mu.RLock()
	m := dt.byJobID[jobID]
	out := make([]markdown.DeleteCheck, 0, len(m))
	for _, dc := range m {
		out = append(out, dc)
	}
	dt.mu.RUnlock()
	slices.SortFunc(out, func(a, b markdown.DeleteCheck) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}

// Clear removes recorded deletions for jobID (called on job completion, reset, or cleanup).
func (dt *DeletionTracker) Clear(jobID string) {
	dt.mu.Lock()
	delete(dt.byJobID, jobID)
	dt.mu.Unlock()
}

// DiffMetrics captures worktree change metrics relative to base_commit.
type DiffMetrics struct {
	UnifiedDiff          string   `json:"unified_diff"`
	ModifiedPaths        []string `json:"modified_paths"`
	DeletedPaths         []string `json:"deleted_paths"`
	PagesModified        int      `json:"pages_modified"`
	ExistingWikiModified int      `json:"existing_wiki_modified"`
	Deletions            int      `json:"deletions"`
	MaxDeletionRatio     float64  `json:"max_deletion_ratio"`
}

func runWorktreeGit(ctx context.Context, worktreePath string, args ...string) (string, error) {
	full := append([]string{"-c", "safe.directory=*"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = worktreePath
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(errBuf.String()))
	}
	return out.String(), nil
}

// inspectDirtyWorktreePaths returns all added ("A"), modified ("M"), and deleted ("D")
// repo-relative paths in worktreePath relative to baseCommit + unstaged/untracked state in O(|dirty|).
func inspectDirtyWorktreePaths(ctx context.Context, worktreePath, baseCommit string) (map[string]string, error) {
	statusOut, err := runWorktreeGit(ctx, worktreePath, "status", "--porcelain", "--untracked-files=all")
	if err != nil {
		return nil, err
	}

	seen := make(map[string]string) // path -> "A"|"M"|"D"
	trimmedBase := strings.TrimSpace(baseCommit)
	if trimmedBase != "" && gitops.IsHexCommitSHA(trimmedBase) {
		if committedDiff, derr := runWorktreeGit(ctx, worktreePath, "diff", "--name-status", "--no-renames", "--end-of-options", trimmedBase); derr == nil {
			for _, line := range strings.Split(strings.TrimSpace(committedDiff), "\n") {
				if line == "" {
					continue
				}
				parts := strings.SplitN(line, "\t", 2)
				if len(parts) == 2 {
					seen[filepath.ToSlash(strings.TrimSpace(parts[1]))] = parts[0][:1]
				}
			}
		}
	}

	for _, line := range strings.Split(statusOut, "\n") {
		if len(line) < 4 {
			continue
		}
		xy := line[:2]
		rel := strings.TrimSpace(line[3:])
		// Handle git porcelain rename arrow "old -> new" if staged.
		if arrowIdx := strings.Index(rel, " -> "); arrowIdx >= 0 {
			oldRel := filepath.ToSlash(strings.Trim(rel[:arrowIdx], `"`))
			newRel := filepath.ToSlash(strings.Trim(rel[arrowIdx+4:], `"`))
			seen[oldRel] = "D"
			seen[newRel] = "A"
			continue
		}
		rel = filepath.ToSlash(strings.Trim(rel, `"`))
		if strings.HasPrefix(xy, "?") {
			if _, ok := seen[rel]; !ok {
				seen[rel] = "A"
			}
		} else if strings.Contains(xy, "D") {
			seen[rel] = "D"
		} else if _, ok := seen[rel]; !ok {
			seen[rel] = "M"
		}
	}
	return seen, nil
}

// ComputeWorktreeDiff computes unified git diff and Tier A/B/C change metrics against baseCommit.
func ComputeWorktreeDiff(ctx context.Context, worktreePath, baseCommit, serverRawPath string) (*DiffMetrics, error) {
	trimmedBase := strings.TrimSpace(baseCommit)
	if trimmedBase != "" && !gitops.IsHexCommitSHA(trimmedBase) {
		return nil, fmt.Errorf("invalid base_commit %q", baseCommit)
	}

	var diffText string
	if trimmedBase != "" {
		diffText, _ = runWorktreeGit(ctx, worktreePath, "diff", "--no-renames", "--end-of-options", trimmedBase)
	} else {
		diffText, _ = runWorktreeGit(ctx, worktreePath, "diff", "--no-renames")
	}

	seen, err := inspectDirtyWorktreePaths(ctx, worktreePath, trimmedBase)
	if err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	var modified []string
	var deleted []string
	pagesMod := 0
	existingWikiMod := 0
	maxDelRatio := 0.0

	for _, p := range paths {
		if p == serverRawPath {
			continue
		}
		st := seen[p]
		if st == "D" {
			deleted = append(deleted, p)
			continue
		}
		modified = append(modified, p)
		if strings.HasPrefix(p, "wiki/") && !markdown.IsGeneratedPath(p) {
			pagesMod++
			if trimmedBase != "" {
				if origOut, berr := runWorktreeGit(ctx, worktreePath, "cat-file", "blob", "--end-of-options", trimmedBase+":"+p); berr == nil {
					existingWikiMod++
					curBytes, _ := os.ReadFile(filepath.Join(worktreePath, filepath.FromSlash(p)))
					ratio := markdown.ComputeLineDeletionRatio([]byte(origOut), curBytes)
					if ratio > maxDelRatio {
						maxDelRatio = ratio
					}
				}
			}
		}
	}

	return &DiffMetrics{
		UnifiedDiff:          diffText,
		ModifiedPaths:        modified,
		DeletedPaths:         deleted,
		PagesModified:        pagesMod,
		ExistingWikiModified: existingWikiMod,
		Deletions:            len(deleted),
		MaxDeletionRatio:     maxDelRatio,
	}, nil
}

// MergeDeleteChecks combines git-detected deleted paths with recorded worktree_delete_file metadata.
func MergeDeleteChecks(gitDeleted []string, recorded []markdown.DeleteCheck) []markdown.DeleteCheck {
	byPath := make(map[string]markdown.DeleteCheck, len(recorded)+len(gitDeleted))
	for _, dc := range recorded {
		byPath[dc.Path] = dc
	}
	for _, p := range gitDeleted {
		if _, ok := byPath[p]; !ok {
			byPath[p] = markdown.DeleteCheck{Path: p}
		}
	}
	out := make([]markdown.DeleteCheck, 0, len(byPath))
	for _, dc := range byPath {
		out = append(out, dc)
	}
	slices.SortFunc(out, func(a, b markdown.DeleteCheck) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}
