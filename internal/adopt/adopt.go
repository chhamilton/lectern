package adopt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

// SourceFormat identifies the layout format of an adopted wiki source.
// Additional importers (e.g. non-Lectern Markdown/Obsidian bootstrap) can extend this seam later.
type SourceFormat string

const (
	// FormatLectern denotes an existing Lectern-structured Git repository.
	FormatLectern SourceFormat = "lectern"

	// BaselineHead seeds last_consolidation_sha to HEAD so only post-adoption edits consolidate.
	BaselineHead = "head"
	// BaselineFull leaves last_consolidation_sha unset so the next consolidation scans the full corpus.
	BaselineFull = "full"

	// DefaultRemoteTimeout bounds full-history Git clone and scaffold push operations.
	DefaultRemoteTimeout = 5 * time.Minute
)

// ErrValidationFailed is returned alongside a populated Report when Tier 1 errors exist and AllowT1Errors is false.
var ErrValidationFailed = errors.New("tier 1 validation failed")

// Options configures a deterministic Lectern repository adoption run.
type Options struct {
	DataDir                       string
	From                          string
	InPlace                       bool
	Format                        SourceFormat
	Branch                        string
	RemoteURL                     string
	AuthToken                     string
	BlobsFrom                     string
	ConsolidationBaseline         string
	ConsolidationBaselineExplicit bool
	RemoteTimeout                 time.Duration
	ScaffoldMissing               bool
	Push                          bool
	AllowT1Errors                 bool
	Now                           func() time.Time
}

// BlobReport summarizes sidecar archival blob import and reference verification.
type BlobReport struct {
	Referenced     int      `json:"referenced"`
	Present        int      `json:"present"`
	Imported       int      `json:"imported"`
	AlreadyPresent int      `json:"already_present"`
	Corrupt        int      `json:"corrupt"`
	Missing        []string `json:"missing,omitempty"`
	CorruptFiles   []string `json:"corrupt_files,omitempty"`
}

// ValidationReport summarizes Tier 1 validation diagnostics.
type ValidationReport struct {
	ErrorCount  int                   `json:"error_count"`
	WarnCount   int                   `json:"warn_count"`
	ByRule      map[string]int        `json:"by_rule,omitempty"`
	Diagnostics []markdown.Diagnostic `json:"diagnostics,omitempty"`
}

// IndexReport summarizes the derived SQLite FTS5/graph index rebuild.
type IndexReport struct {
	Finalized          bool `json:"finalized"`
	IndexedPages       int  `json:"indexed_pages"`
	RawFiles           int  `json:"raw_files"`
	SkippedPages       int  `json:"skipped_pages"`
	UnresolvedRedLinks int  `json:"unresolved_red_links"`
}

// StateReport summarizes non-destructive state.db cursor initialization.
type StateReport struct {
	Finalized             bool   `json:"finalized"`
	ExistingStateDB       bool   `json:"existing_state_db"`
	LastOriginSHA         string `json:"last_origin_sha,omitempty"`
	LastConsolidationSHA  string `json:"last_consolidation_sha,omitempty"`
	ConsolidationBaseline string `json:"consolidation_baseline"`
}

// Report captures the structured outcome of an adoption run.
type Report struct {
	Format                SourceFormat     `json:"format"`
	DataDir               string           `json:"data_dir"`
	RepoRoot              string           `json:"repo_root"`
	Source                string           `json:"source,omitempty"`
	RemoteURL             string           `json:"remote_url,omitempty"`
	Branch                string           `json:"branch"`
	HeadSHA               string           `json:"head_sha,omitempty"`
	MissingSchemaFiles    []string         `json:"missing_schema_files,omitempty"`
	StaleGeneratedIndices []string         `json:"stale_generated_indices,omitempty"`
	ScaffoldCommitSHA     string           `json:"scaffold_commit_sha,omitempty"`
	Pushed                bool             `json:"pushed"`
	Blobs                 BlobReport       `json:"blobs"`
	Validation            ValidationReport `json:"validation"`
	Index                 IndexReport      `json:"index"`
	State                 StateReport      `json:"state"`
	Warnings              []string         `json:"warnings,omitempty"`
}

// Run adopts an existing Lectern Git repository into opts.DataDir without mutating existing
// content or overwriting pre-existing state.db records.
func Run(ctx context.Context, opts Options) (*Report, error) {
	norm, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}

	repoRoot := filepath.Join(norm.DataDir, "repo")
	blobsRoot := filepath.Join(norm.DataDir, "blobs")
	report := &Report{
		Format:   norm.Format,
		DataDir:  norm.DataDir,
		RepoRoot: repoRoot,
		Branch:   norm.Branch,
		State:    StateReport{ConsolidationBaseline: norm.ConsolidationBaseline},
	}
	if norm.InPlace {
		report.Source = "in-place"
	} else {
		report.Source = gitops.SanitizeRemoteURL(norm.From)
	}

	repo, err := acquireRepo(ctx, norm, repoRoot, report)
	if err != nil {
		return report, err
	}

	preScaffoldSHA := report.HeadSHA
	pol, err := prepareLayout(ctx, norm, repo, repoRoot, report)
	if err != nil {
		return report, err
	}

	corruptReferenced, err := importAndCheckBlobs(ctx, norm, repoRoot, blobsRoot, report)
	if err != nil {
		return report, err
	}

	return validateAndFinalize(ctx, norm, repo, repoRoot, blobsRoot, preScaffoldSHA, pol, corruptReferenced, report)
}

func validateOptions(opts Options) (Options, error) {
	opts.DataDir = strings.TrimSpace(opts.DataDir)
	if opts.DataDir == "" {
		return opts, errors.New("data directory (--data-dir) is required")
	}
	absData, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return opts, fmt.Errorf("resolve data dir: %w", err)
	}
	opts.DataDir = absData

	opts.From = strings.TrimSpace(opts.From)
	if (opts.From == "") == !opts.InPlace {
		return opts, errors.New("specify exactly one of --from or --in-place")
	}
	if opts.From != "" {
		if err := gitops.ValidateRemoteURL(opts.From); err != nil {
			return opts, fmt.Errorf("invalid --from: %w", err)
		}
		if !gitops.IsRemoteURLSyntax(opts.From) {
			fi, serr := os.Stat(opts.From)
			if serr != nil || !fi.IsDir() {
				return opts, fmt.Errorf("local source repository directory %q does not exist", opts.From)
			}
		}
	}

	opts.RemoteURL = strings.TrimSpace(opts.RemoteURL)
	if opts.RemoteURL != "" {
		if err := gitops.ValidateRemoteURL(opts.RemoteURL); err != nil {
			return opts, fmt.Errorf("invalid --remote-url: %w", err)
		}
	}

	opts.BlobsFrom = strings.TrimSpace(opts.BlobsFrom)
	if opts.BlobsFrom != "" {
		fi, serr := os.Lstat(opts.BlobsFrom)
		if serr != nil {
			return opts, fmt.Errorf("invalid --blobs-from: %w", serr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return opts, fmt.Errorf("invalid --blobs-from %q: must be a regular non-symlink directory", opts.BlobsFrom)
		}
	}

	if opts.Format == "" {
		opts.Format = FormatLectern
	}
	if opts.Format != FormatLectern {
		return opts, fmt.Errorf("unsupported wiki format %q (currently supported: %q)", opts.Format, FormatLectern)
	}

	opts.Branch = strings.TrimSpace(opts.Branch)
	if opts.Branch == "" {
		opts.Branch = "main"
	}
	if strings.HasPrefix(opts.Branch, "-") || strings.ContainsAny(opts.Branch, "\r\n\x00") {
		return opts, fmt.Errorf("invalid branch name %q", opts.Branch)
	}

	rawBaseline := strings.ToLower(strings.TrimSpace(opts.ConsolidationBaseline))
	if rawBaseline != "" {
		opts.ConsolidationBaselineExplicit = true
		opts.ConsolidationBaseline = rawBaseline
	} else {
		opts.ConsolidationBaseline = BaselineHead
	}
	if opts.ConsolidationBaseline != BaselineHead && opts.ConsolidationBaseline != BaselineFull {
		return opts, fmt.Errorf("invalid --consolidation-baseline %q (expected %q or %q)", opts.ConsolidationBaseline, BaselineHead, BaselineFull)
	}

	if opts.RemoteTimeout <= 0 {
		opts.RemoteTimeout = DefaultRemoteTimeout
	}
	if opts.Push && !opts.ScaffoldMissing {
		return opts, errors.New("--push requires --scaffold-missing")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.AuthToken = strings.TrimSpace(opts.AuthToken)
	return opts, nil
}

func verifyRepoHealth(ctx context.Context, repo *gitops.Repo, dir, expectedBranch string) (headSHA, remoteURL string, err error) {
	if err := gitops.AuditGitDirSafety(dir); err != nil {
		return "", "", err
	}
	if err := repo.AuditTrackedIndexEntries(ctx); err != nil {
		return "", "", err
	}
	remoteURL, _ = repo.RemoteURL(ctx)
	headSHA, err = repo.HeadSHA(ctx)
	if err != nil || headSHA == "" {
		return "", remoteURL, errors.New("repository has no commits yet (use `lectern init` for a new empty wiki)")
	}
	branch, err := repo.CurrentBranch(ctx)
	if err != nil {
		if errors.Is(err, gitops.ErrDetachedHEAD) {
			return headSHA, remoteURL, fmt.Errorf("repository HEAD is detached at %s; check out branch %q before adopting", headSHA, expectedBranch)
		}
		return headSHA, remoteURL, err
	}
	if branch != expectedBranch {
		return headSHA, remoteURL, fmt.Errorf("repository is on branch %q, expected %q (pass --branch %s to adopt it)", branch, expectedBranch, branch)
	}
	status, err := repo.StatusPorcelain(ctx, dir)
	if err != nil {
		return headSHA, remoteURL, err
	}
	if status != "" {
		return headSHA, remoteURL, fmt.Errorf("repository working tree is dirty; commit or clean changes before adopting:\n%s", status)
	}
	return headSHA, remoteURL, nil
}

func acquireRepo(ctx context.Context, opts Options, repoRoot string, report *Report) (*gitops.Repo, error) {
	if opts.InPlace {
		if _, err := os.Lstat(filepath.Join(repoRoot, ".git")); err != nil {
			return nil, fmt.Errorf("in-place adoption requires existing Git repository at %s", repoRoot)
		}
		if err := gitops.AuditGitDirSafety(repoRoot); err != nil {
			return nil, err
		}
		repo := gitops.NewRepo(repoRoot)
		repo.Branch = opts.Branch
		repo.AuthToken = opts.AuthToken
		repo.RemoteTimeout = opts.RemoteTimeout
		if opts.RemoteURL != "" {
			if err := repo.SetRemoteURL(ctx, opts.RemoteURL); err != nil {
				return nil, err
			}
		}
		headSHA, curRemote, err := verifyRepoHealth(ctx, repo, repoRoot, opts.Branch)
		if err != nil {
			return nil, err
		}
		report.HeadSHA = headSHA
		report.RemoteURL = gitops.SanitizeRemoteURL(curRemote)
		return repo, nil
	}

	if fi, err := os.Lstat(repoRoot); err == nil {
		if !fi.IsDir() {
			return nil, fmt.Errorf("destination %s already exists and is not a directory", repoRoot)
		}
		entries, rerr := os.ReadDir(repoRoot)
		if rerr != nil {
			return nil, rerr
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("destination %s already exists and is non-empty (use --in-place to adopt it)", repoRoot)
		}
	}
	if err := os.MkdirAll(opts.DataDir, 0o755); err != nil {
		return nil, err
	}

	isLocal := !gitops.IsRemoteURLSyntax(opts.From)
	var absFrom string
	if isLocal {
		var err error
		absFrom, err = filepath.Abs(opts.From)
		if err != nil {
			return nil, err
		}
		if _, serr := os.Lstat(filepath.Join(absFrom, ".git")); serr == nil {
			if err := gitops.AuditGitDirSafety(absFrom); err != nil {
				return nil, err
			}
		} else {
			if err := gitops.AuditGitConfigAndHooksDir(absFrom); err != nil {
				return nil, err
			}
		}
	}

	tmpParent, err := os.MkdirTemp(opts.DataDir, ".adopt-repo-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpParent) }()

	stagedRepo := filepath.Join(tmpParent, "repo")
	cloneRepo := gitops.NewRepo(stagedRepo)
	cloneRepo.Branch = opts.Branch
	cloneRepo.AuthToken = opts.AuthToken
	cloneRepo.RemoteTimeout = opts.RemoteTimeout
	if err := cloneRepo.Clone(ctx, opts.From, stagedRepo, isLocal); err != nil {
		return nil, err
	}

	// Verify git config, hooks, tracked symlinks/submodules, HEAD, branch, and clean tree BEFORE rename.
	headSHA, _, err := verifyRepoHealth(ctx, cloneRepo, stagedRepo, opts.Branch)
	if err != nil {
		return nil, err
	}

	if isLocal {
		srcOrigin, _ := gitops.NewRepo(absFrom).RemoteURL(ctx)
		switch {
		case opts.RemoteURL != "":
			if err := cloneRepo.SetRemoteURL(ctx, opts.RemoteURL); err != nil {
				return nil, err
			}
		case srcOrigin != "":
			if err := gitops.ValidateRemoteURL(srcOrigin); err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("stripped invalid source origin URL (%v)", err))
				if rerr := cloneRepo.RemoveRemote(ctx); rerr != nil {
					return nil, rerr
				}
			} else {
				if err := cloneRepo.SetRemoteURL(ctx, srcOrigin); err != nil {
					return nil, err
				}
			}
		default:
			if err := cloneRepo.RemoveRemote(ctx); err != nil {
				return nil, err
			}
		}
	} else if opts.RemoteURL != "" {
		if err := cloneRepo.SetRemoteURL(ctx, opts.RemoteURL); err != nil {
			return nil, err
		}
	}

	curRemote, _ := cloneRepo.RemoteURL(ctx)
	if err := os.Rename(stagedRepo, repoRoot); err != nil {
		return nil, fmt.Errorf("move adopted repository into %s: %w", repoRoot, err)
	}

	repo := gitops.NewRepo(repoRoot)
	repo.Branch = opts.Branch
	repo.AuthToken = opts.AuthToken
	repo.RemoteTimeout = opts.RemoteTimeout
	report.HeadSHA = headSHA
	report.RemoteURL = gitops.SanitizeRemoteURL(curRemote)
	return repo, nil
}

func missingSchemaFiles(repoRoot string) ([]string, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if dirInfo, derr := root.Lstat("schema"); derr == nil {
		if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
			return nil, errors.New("T1-PATH: schema must be a regular non-symlink directory")
		}
	} else if !errors.Is(derr, os.ErrNotExist) {
		return nil, derr
	}

	var missing []string
	for _, rel := range []string{"schema/SCHEMA.md", "schema/policy.yaml"} {
		if err := markdown.CheckNoSymlinkComponentsRoot(root, rel); err != nil {
			return nil, err
		}
		if _, err := root.Lstat(rel); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, rel)
		} else if err != nil {
			return nil, err
		}
	}
	return missing, nil
}

func prepareLayout(ctx context.Context, opts Options, repo *gitops.Repo, repoRoot string, report *Report) (*schema.Policy, error) {
	pol, err := schema.LoadRepoPolicy(repoRoot)
	if err != nil {
		return nil, err
	}

	missing, err := missingSchemaFiles(repoRoot)
	if err != nil {
		return nil, err
	}
	stale, err := index.CheckGeneratedIndices(repoRoot)
	if err != nil {
		return nil, err
	}
	report.MissingSchemaFiles = missing
	report.StaleGeneratedIndices = stale

	if opts.ScaffoldMissing && (len(missing) > 0 || len(stale) > 0) {
		for _, rel := range missing {
			var data []byte
			switch rel {
			case "schema/SCHEMA.md":
				data = schema.DefaultSchemaMarkdown()
			case "schema/policy.yaml":
				data = schema.DefaultPolicyYAML()
			}
			if err := markdown.WriteFileAtomicUnder(repoRoot, rel, data); err != nil {
				return nil, err
			}
		}
		if _, err := index.GenerateIndices(repoRoot); err != nil {
			return nil, err
		}
		msg := gitops.FormatCommitMessage(
			"wiki: adopt repository skeleton and generated indices",
			map[string]string{"Generated-Sync": "true"},
			[]string{"Generated-Sync"},
		)
		sha, err := repo.CommitAll(ctx, repoRoot, msg)
		if err != nil {
			return nil, err
		}
		if sha != "" {
			report.ScaffoldCommitSHA = sha
			report.HeadSHA = sha
		}
		if opts.Push {
			if !repo.HasRemoteConfigured(ctx) {
				return nil, errors.New("--push requested but repository has no configured origin remote")
			}
			if err := repo.PushBranch(ctx, opts.Branch, false); err != nil {
				return nil, err
			}
			report.Pushed = true
		}
		report.MissingSchemaFiles, err = missingSchemaFiles(repoRoot)
		if err != nil {
			return nil, err
		}
		report.StaleGeneratedIndices, err = index.CheckGeneratedIndices(repoRoot)
		if err != nil {
			return nil, err
		}
		pol, err = schema.LoadRepoPolicy(repoRoot)
		if err != nil {
			return nil, err
		}
	} else if len(missing) > 0 || len(stale) > 0 {
		report.Warnings = append(report.Warnings,
			fmt.Sprintf("repository has %d missing schema file(s) and %d stale/missing generated index file(s); re-run with --scaffold-missing to materialize them", len(missing), len(stale)))
	}
	return pol, nil
}

func isSameBlobStoreDir(srcDir, blobsRoot string) bool {
	srcFI, err := os.Stat(srcDir)
	if err != nil {
		return false
	}
	if rootFI, rerr := os.Stat(blobsRoot); rerr == nil && os.SameFile(srcFI, rootFI) {
		return true
	}
	if shaFI, serr := os.Stat(filepath.Join(blobsRoot, "sha256")); serr == nil && os.SameFile(srcFI, shaFI) {
		return true
	}
	return false
}

func importAndCheckBlobs(ctx context.Context, opts Options, repoRoot, blobsRoot string, report *Report) (map[string]string, error) {
	store, err := blobs.NewStore(blobs.Opts{Root: blobsRoot})
	if err != nil {
		return nil, err
	}
	if opts.BlobsFrom != "" && !isSameBlobStoreDir(opts.BlobsFrom, blobsRoot) {
		imp, err := store.ImportDir(ctx, opts.BlobsFrom)
		if err != nil {
			return nil, err
		}
		report.Blobs.Imported = imp.Imported
		report.Blobs.AlreadyPresent = imp.AlreadyPresent
		report.Blobs.Corrupt = imp.Corrupt
		report.Blobs.CorruptFiles = imp.CorruptFiles
		if imp.Corrupt > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipped %d corrupt or empty blob file(s) during import", imp.Corrupt))
		}
	}

	refs, err := blobs.CollectRepoRawBlobHashes(repoRoot)
	if err != nil {
		return nil, err
	}
	corruptReferenced := make(map[string]string)
	report.Blobs.Referenced = len(refs)
	for h := range refs {
		if !store.Has(h) {
			report.Blobs.Missing = append(report.Blobs.Missing, h)
			continue
		}
		if _, verr := store.VerifyExisting(ctx, h); verr != nil {
			report.Blobs.Corrupt++
			report.Blobs.CorruptFiles = append(report.Blobs.CorruptFiles, h)
			corruptReferenced[h] = verr.Error()
			continue
		}
		report.Blobs.Present++
	}
	slices.Sort(report.Blobs.Missing)
	slices.Sort(report.Blobs.CorruptFiles)
	return corruptReferenced, nil
}

func validateAndFinalize(
	ctx context.Context,
	opts Options,
	repo *gitops.Repo,
	repoRoot, blobsRoot, preScaffoldSHA string,
	pol *schema.Policy,
	corruptReferenced map[string]string,
	report *Report,
) (*Report, error) {
	diags, err := markdown.ValidateRepo(repoRoot, blobsRoot, pol)
	if err != nil {
		return report, err
	}
	for _, h := range sortedKeys(corruptReferenced) {
		diags = append(diags, markdown.Diagnostic{
			RuleID:   "T1-RAW-BLOB",
			Path:     "blobs/sha256/" + h[:2] + "/" + h[2:4] + "/" + h,
			Severity: markdown.SeverityError,
			Message:  fmt.Sprintf("referenced blob failed integrity check: %s", corruptReferenced[h]),
		})
	}

	val := ValidationReport{
		Diagnostics: diags,
	}
	if len(diags) > 0 {
		val.ByRule = make(map[string]int)
		for _, d := range diags {
			val.ByRule[d.RuleID]++
			if d.Severity == markdown.SeverityError {
				val.ErrorCount++
			} else {
				val.WarnCount++
			}
		}
	}
	report.Validation = val

	if markdown.HasErrors(diags) && !opts.AllowT1Errors {
		return report, ErrValidationFailed
	}
	if markdown.HasErrors(diags) && opts.AllowT1Errors {
		report.Warnings = append(report.Warnings,
			fmt.Sprintf("adopted with %d Tier 1 error(s) (--allow-t1-errors); future edits to affected pages will fail until resolved", val.ErrorCount))
	}

	indexDBPath := filepath.Join(opts.DataDir, "db", "index.db")
	indexDB, err := index.Open(ctx, indexDBPath)
	if err != nil {
		return report, err
	}
	defer func() { _ = indexDB.Close() }()

	stats, err := indexDB.RebuildFullWithStats(ctx, repoRoot, report.HeadSHA)
	if err != nil {
		return report, err
	}
	redLinks, err := indexDB.CountUnresolvedRedLinks(ctx)
	if err != nil {
		return report, err
	}
	report.Index = IndexReport{
		Finalized:          true,
		IndexedPages:       stats.IndexedPages,
		RawFiles:           stats.RawFiles,
		SkippedPages:       stats.SkippedPages,
		UnresolvedRedLinks: redLinks,
	}
	if stats.SkippedPages > 0 {
		report.Warnings = append(report.Warnings, fmt.Sprintf("index.db skipped %d unparseable wiki page(s)", stats.SkippedPages))
	}

	stateDBPath := filepath.Join(opts.DataDir, "db", "state.db")
	if _, serr := os.Stat(stateDBPath); serr == nil {
		report.State.ExistingStateDB = true
	}
	stateDB, err := state.Open(ctx, stateDBPath)
	if err != nil {
		return report, err
	}
	defer func() { _ = stateDB.Close() }()

	nowStr := state.FormatTimestamp(opts.Now().UTC())
	seedIfUnset := func(key, value string) (string, error) {
		cur, gerr := stateDB.GetSyncState(ctx, key)
		if gerr != nil {
			return "", gerr
		}
		if cur != "" {
			return cur, nil
		}
		if value == "" {
			return "", nil
		}
		if serr := stateDB.SetSyncState(ctx, key, value); serr != nil {
			return "", serr
		}
		return value, nil
	}

	// Advance last_origin_sha when unset or strictly behind HEAD (two-step --in-place adoption).
	originSHA, err := stateDB.GetSyncState(ctx, state.SyncKeyLastOriginSHA)
	if err != nil {
		return report, err
	}
	if originSHA == "" || (originSHA != report.HeadSHA && repo.IsAncestor(ctx, originSHA, report.HeadSHA)) {
		if serr := stateDB.SetSyncState(ctx, state.SyncKeyLastOriginSHA, report.HeadSHA); serr != nil {
			return report, serr
		}
		originSHA = report.HeadSHA
	}

	consSHA, err := stateDB.GetSyncState(ctx, state.SyncKeyLastConsolidationSHA)
	if err != nil {
		return report, err
	}
	switch {
	case opts.ConsolidationBaselineExplicit && opts.ConsolidationBaseline == BaselineHead:
		if serr := stateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationSHA, report.HeadSHA); serr != nil {
			return report, serr
		}
		consSHA = report.HeadSHA
	case opts.ConsolidationBaselineExplicit && opts.ConsolidationBaseline == BaselineFull:
		if serr := stateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationSHA, ""); serr != nil {
			return report, serr
		}
		consSHA = ""
	case consSHA == "":
		if serr := stateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationSHA, report.HeadSHA); serr != nil {
			return report, serr
		}
		consSHA = report.HeadSHA
	case report.ScaffoldCommitSHA != "" && consSHA == preScaffoldSHA:
		if serr := stateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationSHA, report.ScaffoldCommitSHA); serr != nil {
			return report, serr
		}
		consSHA = report.ScaffoldCommitSHA
	}

	if _, err := seedIfUnset(state.SyncKeyLastConsolidationRunAt, nowStr); err != nil {
		return report, err
	}
	if _, err := seedIfUnset(state.SyncKeyLastBlobGCAt, nowStr); err != nil {
		return report, err
	}

	report.State.Finalized = true
	report.State.LastOriginSHA = originSHA
	report.State.LastConsolidationSHA = consSHA
	return report, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
