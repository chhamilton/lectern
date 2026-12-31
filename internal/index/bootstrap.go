package index

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/schema"
)

// Reconcile outcome modes returned by (*DB).Reconcile.
const (
	ReconcileUpToDate    = "up_to_date"
	ReconcileIncremental = "incremental"
	ReconcileFull        = "full"
)

// BootstrapRepo ensures the canonical Lectern directory skeleton, default schema files,
// and Git repository exist at repoRoot on branch "main". On an existing repository that already
// has commits, it is strictly non-mutating so custom schema/policy.yaml layouts and clean working
// trees are preserved untouched.
func BootstrapRepo(ctx context.Context, repoRoot string, commitIfEmpty bool) (*gitops.Repo, error) {
	return BootstrapRepoWithBranch(ctx, repoRoot, "main", commitIfEmpty)
}

// BootstrapRepoWithBranch is identical to BootstrapRepo using the specified initial Git branch.
func BootstrapRepoWithBranch(ctx context.Context, repoRoot, branch string, commitIfEmpty bool) (*gitops.Repo, error) {
	repo := gitops.NewRepo(repoRoot)
	if branch != "" {
		repo.Branch = branch
	}
	if _, serr := os.Stat(filepath.Join(repoRoot, ".git")); serr == nil {
		if head, herr := repo.HeadSHA(ctx); herr == nil && head != "" {
			return repo, nil
		}
	}

	pol := schema.DefaultPolicy()
	dirs := []string{
		"schema",
		"raw",
		"wiki/indices",
		"wiki/logs",
	}
	for _, d := range pol.ApprovedWikiDirs {
		dirs = append(dirs, filepath.Join("wiki", d))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(repoRoot, d), 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", d, err)
		}
	}

	writeIfAbsent := func(rel string, data []byte) error {
		abs := filepath.Join(repoRoot, rel)
		if _, err := os.Lstat(abs); err == nil {
			return nil
		}
		return os.WriteFile(abs, data, 0o644)
	}
	if err := writeIfAbsent("schema/SCHEMA.md", schema.DefaultSchemaMarkdown()); err != nil {
		return nil, err
	}
	if err := writeIfAbsent("schema/policy.yaml", schema.DefaultPolicyYAML()); err != nil {
		return nil, err
	}

	if err := repo.InitRepo(ctx); err != nil {
		return nil, err
	}
	if commitIfEmpty {
		if head, err := repo.HeadSHA(ctx); err != nil || head == "" {
			if _, err := GenerateIndices(repoRoot); err != nil {
				return nil, err
			}
			if _, err := repo.CommitAll(ctx, repoRoot, "wiki: initialize repository"); err != nil {
				return nil, err
			}
		}
	} else {
		if _, err := GenerateIndices(repoRoot); err != nil {
			return nil, err
		}
	}
	return repo, nil
}

// Reconcile catches index.db up to repoRoot's current Git HEAD incrementally when indexed_commit_sha
// is an ancestor of HEAD (and forceFull is false), falling back to a full rebuild otherwise.
func (db *DB) Reconcile(ctx context.Context, repo *gitops.Repo, repoRoot string, forceFull bool) (mode string, changedCount int, headSHA string, err error) {
	if repo == nil {
		repo = gitops.NewRepo(repoRoot)
	}
	headSHA, _ = repo.HeadSHA(ctx)
	if headSHA == "" || forceFull {
		if err := db.RebuildFull(ctx, repoRoot, headSHA); err != nil {
			return "", 0, headSHA, err
		}
		return ReconcileFull, 0, headSHA, nil
	}

	indexedSHA, err := db.GetIndexedCommitSHA(ctx)
	if err != nil {
		return "", 0, headSHA, err
	}
	if indexedSHA != "" && indexedSHA == headSHA {
		return ReconcileUpToDate, 0, headSHA, nil
	}
	if indexedSHA != "" && repo.IsAncestor(ctx, indexedSHA, headSHA) {
		diffs, derr := repo.DiffNameStatus(ctx, indexedSHA, headSHA)
		if derr == nil {
			changes := make([]FileChange, len(diffs))
			for i, d := range diffs {
				changes[i] = FileChange{Status: d.Status, Path: d.Path}
			}
			if err := db.ApplyIncremental(ctx, repoRoot, headSHA, changes); err != nil {
				return "", 0, headSHA, err
			}
			return ReconcileIncremental, len(changes), headSHA, nil
		}
	}

	if err := db.RebuildFull(ctx, repoRoot, headSHA); err != nil {
		return "", 0, headSHA, err
	}
	return ReconcileFull, 0, headSHA, nil
}
