package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// EditFileInput defines arguments for worktree_edit_file.
type EditFileInput struct {
	Path    string `json:"path" jsonschema:"Canonical wiki/<dir>/<slug>.md path to edit"`
	OldText string `json:"old_text" jsonschema:"Exact unique substring to replace (must occur exactly once)"`
	NewText string `json:"new_text" jsonschema:"Replacement substring"`
}

// MutateFileOutput is returned by worktree_edit_file, worktree_update_frontmatter, and worktree_write_file.
type MutateFileOutput struct {
	Path       string `json:"path"`
	FileSHA256 string `json:"file_sha256"`
}

// UpdateFrontmatterInput defines arguments for worktree_update_frontmatter.
type UpdateFrontmatterInput struct {
	Path          string   `json:"path" jsonschema:"Canonical wiki/<dir>/<slug>.md path"`
	Title         string   `json:"title,omitempty" jsonschema:"Optional updated title"`
	Type          string   `json:"type,omitempty" jsonschema:"Optional updated type"`
	Status        string   `json:"status,omitempty" jsonschema:"Optional updated status (active, stub, deprecated, disputed)"`
	Summary       string   `json:"summary,omitempty" jsonschema:"Optional updated one-sentence summary"`
	Updated       string   `json:"updated,omitempty" jsonschema:"Optional updated YYYY-MM-DD date"`
	AddAliases    []string `json:"add_aliases,omitempty" jsonschema:"Aliases to add"`
	RemoveAliases []string `json:"remove_aliases,omitempty" jsonschema:"Aliases to remove"`
	AddTags       []string `json:"add_tags,omitempty" jsonschema:"Lowercase kebab-case tags to add"`
	RemoveTags    []string `json:"remove_tags,omitempty" jsonschema:"Tags to remove"`
	AddSources    []string `json:"add_sources,omitempty" jsonschema:"Relative raw/ source paths to add"`
	RemoveSources []string `json:"remove_sources,omitempty" jsonschema:"Relative raw/ source paths to remove"`
}

// WriteFileInput defines arguments for worktree_write_file.
type WriteFileInput struct {
	Path    string `json:"path" jsonschema:"Canonical wiki/<dir>/<slug>.md path to create or rewrite"`
	Content string `json:"content" jsonschema:"Complete Markdown document with canonical YAML frontmatter"`
}

// DeleteFileInput defines arguments for worktree_delete_file.
type DeleteFileInput struct {
	Path            string   `json:"path" jsonschema:"Canonical wiki/<dir>/<slug>.md path to delete"`
	ReplacedByPaths []string `json:"replaced_by_paths,omitempty" jsonschema:"Replacement wiki/ pages retaining all sources: from path (for T1-DELETE split/merge)"`
}

// DeleteFileOutput is returned by worktree_delete_file.
type DeleteFileOutput struct {
	DeletedPath     string   `json:"deleted_path"`
	ReplacedByPaths []string `json:"replaced_by_paths,omitempty"`
}

// RenamePageInput defines arguments for worktree_rename_page.
type RenamePageInput struct {
	OldPath string `json:"old_path" jsonschema:"Existing canonical wiki/<dir>/<slug>.md path"`
	NewPath string `json:"new_path" jsonschema:"Destination canonical wiki/<dir>/<slug>.md path"`
}

// ValidateOutput is returned by worktree_validate.
type ValidateOutput struct {
	Passed      bool                  `json:"passed"`
	Diagnostics []markdown.Diagnostic `json:"diagnostics"`
}

func registerWriteTools(srv *mcp.Server, cfg Config, requireSession sessionGuardFn) {
	// 8. worktree_edit_file
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_edit_file",
		Description: "Replace an exact unique substring in a wiki/<dir>/<slug>.md file (rejects raw/**, schema/**, and generated paths).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in EditFileInput) (*mcp.CallToolResult, MutateFileOutput, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		clean := markdown.CleanCanonicalPath(in.Path)
		if msg := markdown.CheckWorkerWritePath(clean, pol); msg != "" {
			return nil, MutateFileOutput{}, fmt.Errorf("T1-PATH: %s", msg)
		}
		if in.OldText == "" {
			return nil, MutateFileOutput{}, errors.New("old_text must not be empty")
		}
		abs := filepath.Join(sess.WorktreePath, filepath.FromSlash(clean))
		data, err := markdown.ReadRegularFile(abs, clean)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		cur := string(data)
		count := strings.Count(cur, in.OldText)
		if count == 0 {
			return nil, MutateFileOutput{}, fmt.Errorf("old_text not found in %s", clean)
		}
		if count > 1 {
			return nil, MutateFileOutput{}, fmt.Errorf("old_text matched %d times in %s; provide more surrounding context", count, clean)
		}
		updated := []byte(strings.Replace(cur, in.OldText, in.NewText, 1))
		if err := markdown.WriteFileAtomic(abs, updated); err != nil {
			return nil, MutateFileOutput{}, err
		}
		return nil, MutateFileOutput{
			Path:       clean,
			FileSHA256: markdown.SHA256Hex(updated),
		}, nil
	})

	// 9. worktree_update_frontmatter
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_update_frontmatter",
		Description: "Patch and auto-canonicalize YAML frontmatter on a wiki/<dir>/<slug>.md file without altering body bytes.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in UpdateFrontmatterInput) (*mcp.CallToolResult, MutateFileOutput, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		clean := markdown.CleanCanonicalPath(in.Path)
		if msg := markdown.CheckWorkerWritePath(clean, pol); msg != "" {
			return nil, MutateFileOutput{}, fmt.Errorf("T1-PATH: %s", msg)
		}
		abs := filepath.Join(sess.WorktreePath, filepath.FromSlash(clean))
		data, err := markdown.ReadRegularFile(abs, clean)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		fmRaw, body, _, err := markdown.SplitFrontmatter(data)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		fm, _, err := markdown.DecodeWikiFrontmatter(fmRaw)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		if strings.TrimSpace(in.Title) != "" {
			fm.Title = strings.TrimSpace(in.Title)
		}
		if strings.TrimSpace(in.Type) != "" {
			fm.Type = strings.TrimSpace(in.Type)
		}
		if strings.TrimSpace(in.Status) != "" {
			fm.Status = strings.TrimSpace(in.Status)
		}
		if strings.TrimSpace(in.Summary) != "" {
			fm.Summary = strings.TrimSpace(in.Summary)
		}
		if strings.TrimSpace(in.Updated) != "" {
			fm.Updated = strings.TrimSpace(in.Updated)
		}
		fm.Aliases = patchStringList(fm.Aliases, in.AddAliases, in.RemoveAliases)
		fm.Tags = patchStringList(fm.Tags, in.AddTags, in.RemoveTags)
		fm.Sources = patchStringList(fm.Sources, in.AddSources, in.RemoveSources)

		hdr, err := markdown.CanonicalizeWikiFrontmatter(fm)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		out := append(hdr, body...)
		if err := markdown.WriteFileAtomic(abs, out); err != nil {
			return nil, MutateFileOutput{}, err
		}
		return nil, MutateFileOutput{
			Path:       clean,
			FileSHA256: markdown.SHA256Hex(out),
		}, nil
	})

	// 10. worktree_write_file
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_write_file",
		Description: "Create or overwrite a wiki/<dir>/<slug>.md file (hard-rejects raw/**, schema/**, and server-generated paths).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in WriteFileInput) (*mcp.CallToolResult, MutateFileOutput, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, MutateFileOutput{}, err
		}
		clean := markdown.CleanCanonicalPath(in.Path)
		if msg := markdown.CheckWorkerWritePath(clean, pol); msg != "" {
			return nil, MutateFileOutput{}, fmt.Errorf("T1-PATH: %s", msg)
		}
		abs := filepath.Join(sess.WorktreePath, filepath.FromSlash(clean))
		rawBytes := []byte(in.Content)
		if err := markdown.WriteFileAtomic(abs, rawBytes); err != nil {
			return nil, MutateFileOutput{}, err
		}
		return nil, MutateFileOutput{
			Path:       clean,
			FileSHA256: markdown.SHA256Hex(rawBytes),
		}, nil
	})

	// 11. worktree_delete_file
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_delete_file",
		Description: "Delete a wiki/<dir>/<slug>.md file in the worktree, optionally declaring replaced_by_paths for T1-DELETE split/merge verification.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in DeleteFileInput) (*mcp.CallToolResult, DeleteFileOutput, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, DeleteFileOutput{}, err
		}
		clean := markdown.CleanCanonicalPath(in.Path)
		if msg := markdown.CheckWorkerWritePath(clean, pol); msg != "" {
			return nil, DeleteFileOutput{}, fmt.Errorf("T1-PATH: %s", msg)
		}
		abs := filepath.Join(sess.WorktreePath, filepath.FromSlash(clean))
		data, err := markdown.ReadRegularFile(abs, clean)
		if err != nil {
			return nil, DeleteFileOutput{}, err
		}
		origSources := []string{}
		if pg, perr := markdown.ParseWikiPage(clean, data); perr == nil && len(pg.FM.Sources) > 0 {
			origSources = append(origSources, pg.FM.Sources...)
		}
		if err := os.Remove(abs); err != nil {
			return nil, DeleteFileOutput{}, err
		}
		cleanReplaced := make([]string, 0, len(in.ReplacedByPaths))
		for _, rp := range in.ReplacedByPaths {
			cleanReplaced = append(cleanReplaced, markdown.CleanCanonicalPath(rp))
		}
		cfg.Deletions.Record(sess.JobID, markdown.DeleteCheck{
			Path:            clean,
			ReplacedByPaths: cleanReplaced,
			OriginalSources: origSources,
		})
		return nil, DeleteFileOutput{
			DeletedPath:     clean,
			ReplacedByPaths: cleanReplaced,
		}, nil
	})

	// 12. worktree_rename_page
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_rename_page",
		Description: "Atomically move a wiki page and rewrite all inbound/outbound inline relative links and frontmatter type/sources.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in RenamePageInput) (*mcp.CallToolResult, markdown.RenameResult, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, markdown.RenameResult{}, err
		}
		res, err := markdown.RenamePage(sess.WorktreePath, in.OldPath, in.NewPath, pol)
		if err != nil {
			return nil, markdown.RenameResult{}, err
		}
		return nil, *res, nil
	})

	// 13. worktree_validate
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "worktree_validate",
		Description: "Run deterministic Tier 1 validation against the current worktree state and return structured diagnostics.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, ValidateOutput, error) {
		sess, pol, err := requireSession(ctx, req, true)
		if err != nil {
			return nil, ValidateOutput{}, err
		}
		job, _, err := cfg.StateDB.GetJob(ctx, sess.JobID)
		if err != nil {
			return nil, ValidateOutput{}, err
		}
		serverRaw := extractServerRawPath(job.PayloadJSON)
		diff, err := ComputeWorktreeDiff(ctx, sess.WorktreePath, job.BaseCommit, serverRaw)
		if err != nil {
			return nil, ValidateOutput{}, err
		}
		deletes := MergeDeleteChecks(diff.DeletedPaths, cfg.Deletions.List(sess.JobID))
		diags, err := markdown.ValidateWorktreeChanges(markdown.ValidateChangesOpts{
			RepoRoot:     sess.WorktreePath,
			BlobsRoot:    cfg.BlobsRoot,
			Policy:       pol,
			Modified:     diff.ModifiedPaths,
			Deleted:      deletes,
			EnforceRoles: true,
		})
		if err != nil {
			return nil, ValidateOutput{}, err
		}
		if diags == nil {
			diags = []markdown.Diagnostic{}
		}
		return nil, ValidateOutput{
			Passed:      !markdown.HasErrors(diags),
			Diagnostics: diags,
		}, nil
	})
}

func patchStringList(cur, add, remove []string) []string {
	rm := make(map[string]struct{}, len(remove))
	for _, r := range remove {
		rm[strings.TrimSpace(r)] = struct{}{}
	}
	var next []string
	for _, c := range cur {
		if _, drop := rm[strings.TrimSpace(c)]; !drop {
			next = append(next, c)
		}
	}
	next = append(next, add...)
	return next
}
