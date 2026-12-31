package markdown

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/schema"
)

// Severity identifies whether a Tier 1 diagnostic blocks commits or warns.
type Severity string

const (
	SeverityError Severity = "error"
	SeverityWarn  Severity = "warn"
)

// Diagnostic is a single structured Tier 1 validation finding.
type Diagnostic struct {
	RuleID   string   `json:"rule_id"`
	Path     string   `json:"path"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// HasErrors reports whether any diagnostic in list has SeverityError.
func HasErrors(diags []Diagnostic) bool {
	for _, d := range diags {
		if d.Severity == SeverityError {
			return true
		}
	}
	return false
}

// DeleteCheck describes a proposed deletion with optional split/merge replacement targets.
type DeleteCheck struct {
	Path            string
	ReplacedByPaths []string
	OriginalSources []string // optional canonical or relative raw/ paths from pre-delete file
}

// ValidateChangesOpts configures worker/patch validation against a worktree overlay.
type ValidateChangesOpts struct {
	RepoRoot     string
	BlobsRoot    string
	Policy       *schema.Policy
	Modified     []string      // repo-root canonical paths added or modified by a worker
	Deleted      []DeleteCheck // wiki deletions (checked via T1-DELETE)
	EnforceRoles bool          // when true, T1-PATH blocks worker writes to raw/, schema/, generated paths
}

var (
	validSlugRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.md$`)
	validRawPathRe = regexp.MustCompile(`^raw/[0-9]{4}/(0[1-9]|1[0-2])/[a-z0-9][a-z0-9-]*\.md$`)
	validTagRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	validSHA256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	validTypes     = []string{"entity", "concept", "source", "synthesis", "hub"}
	validStatuses  = []string{"active", "stub", "deprecated", "disputed"}
	validTrusts    = []string{"owner_trusted", "external_untrusted"}

	standardDirToType = map[string]string{
		"entities":  "entity",
		"concepts":  "concept",
		"sources":   "source",
		"syntheses": "synthesis",
		"hubs":      "hub",
	}
)

// IsValidSlug reports whether name matches the lowercase ASCII kebab-case .md filename rule.
func IsValidSlug(name string) bool {
	return validSlugRe.MatchString(name)
}

// DirToPageType returns the canonical frontmatter type for a standard wiki/<dir>/ subdirectory.
func DirToPageType(dir string) (string, bool) {
	t, ok := standardDirToType[dir]
	return t, ok
}

// ValidateRepo validates every wiki/ and raw/ Markdown file inside repoRoot against policy.
func ValidateRepo(repoRoot, blobsRoot string, policy *schema.Policy) ([]Diagnostic, error) {
	diags, _, err := validateRepoInternal(repoRoot, blobsRoot, policy)
	return diags, err
}

func validateRepoInternal(repoRoot, blobsRoot string, policy *schema.Policy) ([]Diagnostic, map[string]*ParsedPage, error) {
	if policy == nil {
		policy = schema.DefaultPolicy()
	}
	wikiFiles, rawFiles, symlinks, err := walkRepoFiles(repoRoot)
	if err != nil {
		return nil, nil, err
	}

	var diags []Diagnostic
	slices.Sort(symlinks)
	for _, sym := range symlinks {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-PATH",
			Path:     sym,
			Severity: SeverityError,
			Message:  "symbolic links are forbidden in repository",
		})
	}

	parsedWiki := make(map[string]*ParsedPage, len(wikiFiles))
	allExisting := make(map[string]struct{}, len(wikiFiles)+len(rawFiles))
	for p := range rawFiles {
		allExisting[p] = struct{}{}
	}
	for p := range wikiFiles {
		allExisting[p] = struct{}{}
	}

	// Validate raw/ files and blob references in deterministic path order.
	for _, rel := range sortedKeys(rawFiles) {
		data, rerr := os.ReadFile(rawFiles[rel])
		if rerr != nil {
			return nil, nil, rerr
		}
		diags = append(diags, validateRawFile(rel, data, blobsRoot, policy)...)
	}

	// Parse & validate wiki/ files.
	aliasOwner := make(map[string]string)
	wikiPaths := sortedKeys(wikiFiles)
	for _, rel := range wikiPaths {
		if IsGeneratedPath(rel) {
			continue
		}
		diags = append(diags, validateSlugAndDir(rel, policy)...)

		data, rerr := os.ReadFile(wikiFiles[rel])
		if rerr != nil {
			return nil, nil, rerr
		}
		if !policy.IsSecretIgnored(rel) {
			diags = append(diags, ScanSecrets(rel, data)...)
		}
		pg, perr := ParseWikiPage(rel, data)
		if perr != nil {
			diags = append(diags, Diagnostic{
				RuleID:   "T1-FM-SCHEMA",
				Path:     rel,
				Severity: SeverityError,
				Message:  perr.Error(),
			})
			continue
		}
		parsedWiki[rel] = pg

		diags = append(diags, validateFrontmatter(pg, policy)...)
		diags = append(diags, validateHeadings(pg)...)
		diags = append(diags, validateSize(pg, policy)...)
		diags = append(diags, validateLinksAndSources(pg, allExisting)...)

		// T1-ALIAS-UNIQ across all wiki subdirectories.
		for _, ak := range PageAliases(rel, pg.FM.Title, pg.FM.Aliases) {
			if prev, exists := aliasOwner[ak]; exists && prev != rel {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-ALIAS-UNIQ",
					Path:     rel,
					Severity: SeverityError,
					Message:  fmt.Sprintf("normalized alias %q collides with %s", ak, prev),
				})
			} else {
				aliasOwner[ak] = rel
			}
		}
	}

	return diags, parsedWiki, nil
}

// ValidateWorktreeChanges enforces T1-PATH (when EnforceRoles is true), T1-DELETE,
// and full repository invariants over the resulting worktree state in a single repo pass.
func ValidateWorktreeChanges(opts ValidateChangesOpts) ([]Diagnostic, error) {
	policy := opts.Policy
	if policy == nil {
		policy = schema.DefaultPolicy()
	}

	var diags []Diagnostic
	if opts.EnforceRoles {
		for _, p := range opts.Modified {
			clean := CleanCanonicalPath(p)
			if msg := CheckWorkerWritePath(clean, policy); msg != "" {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-PATH",
					Path:     clean,
					Severity: SeverityError,
					Message:  msg,
				})
			}
		}
		for _, del := range opts.Deleted {
			clean := CleanCanonicalPath(del.Path)
			if msg := CheckWorkerWritePath(clean, policy); msg != "" {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-PATH",
					Path:     clean,
					Severity: SeverityError,
					Message:  msg,
				})
			}
		}
	}

	repoDiags, parsedWiki, err := validateRepoInternal(opts.RepoRoot, opts.BlobsRoot, policy)
	if err != nil {
		return nil, err
	}
	if len(opts.Modified) > 0 || len(opts.Deleted) > 0 {
		touched := make(map[string]struct{}, len(opts.Modified)+len(opts.Deleted))
		deleted := make(map[string]struct{}, len(opts.Deleted))
		for _, p := range opts.Modified {
			touched[CleanCanonicalPath(p)] = struct{}{}
		}
		for _, del := range opts.Deleted {
			clean := CleanCanonicalPath(del.Path)
			touched[clean] = struct{}{}
			deleted[clean] = struct{}{}
		}
		filtered := make([]Diagnostic, 0, len(repoDiags))
		for _, d := range repoDiags {
			if keepWorktreeDiagnostic(d, touched, deleted) {
				filtered = append(filtered, d)
			}
		}
		repoDiags = filtered
	}
	if len(opts.Deleted) > 0 {
		diags = append(diags, validateDeletes(parsedWiki, opts.Deleted)...)
	}
	diags = append(diags, repoDiags...)
	return diags, nil
}

func keepWorktreeDiagnostic(d Diagnostic, touched, deleted map[string]struct{}) bool {
	if d.RuleID == "T1-PATH" && strings.Contains(d.Message, "symbolic link") {
		return true
	}
	if _, ok := touched[d.Path]; ok {
		return true
	}
	if d.RuleID == "T1-ALIAS-UNIQ" {
		if _, other, ok := strings.Cut(d.Message, " collides with "); ok {
			if _, hit := touched[CleanCanonicalPath(other)]; hit {
				return true
			}
		}
	}
	if d.RuleID == "T1-LINKS" && len(deleted) > 0 {
		for delPath := range deleted {
			if strings.Contains(d.Message, delPath) {
				return true
			}
		}
	}
	return false
}

// CheckWorkerWritePath verifies whether a worker role is permitted to mutate cleanPath.
// It returns "" when permitted, or a non-empty T1-PATH violation description otherwise.
func CheckWorkerWritePath(clean string, policy *schema.Policy) string {
	switch {
	case clean == ".git" || strings.HasPrefix(clean, ".git/"):
		return "worker mutations to .git/ are forbidden"
	case clean == "schema" || strings.HasPrefix(clean, "schema/"):
		return "worker mutations to schema/ are forbidden"
	case clean == "raw" || strings.HasPrefix(clean, "raw/"):
		return "raw/ is 100% server-materialized and read-only to all worker roles"
	case IsGeneratedPath(clean):
		return "server-generated index and log paths are read-only to workers"
	case !strings.HasPrefix(clean, "wiki/"):
		return "worker mutations must target wiki/<approved-dir>/"
	}
	parts := strings.Split(clean, "/")
	if len(parts) != 3 || !policy.IsApprovedWikiDir(parts[1]) {
		return fmt.Sprintf("path %q is outside approved wiki subdirectories", clean)
	}
	return ""
}

func validateSlugAndDir(rel string, policy *schema.Policy) []Diagnostic {
	parts := strings.Split(rel, "/")
	if len(parts) != 3 || parts[0] != "wiki" || !policy.IsApprovedWikiDir(parts[1]) {
		return []Diagnostic{{
			RuleID:   "T1-SLUG",
			Path:     rel,
			Severity: SeverityError,
			Message:  fmt.Sprintf("path must match wiki/{%s}/<slug>.md", strings.Join(policy.ApprovedWikiDirs, ",")),
		}}
	}
	if !validSlugRe.MatchString(parts[2]) {
		return []Diagnostic{{
			RuleID:   "T1-SLUG",
			Path:     rel,
			Severity: SeverityError,
			Message:  fmt.Sprintf("filename %q must be lowercase ASCII kebab-case ending in .md", parts[2]),
		}}
	}
	return nil
}

func validateFrontmatter(pg *ParsedPage, policy *schema.Policy) []Diagnostic {
	var diags []Diagnostic
	fm := pg.FM
	addErr := func(msg string) {
		diags = append(diags, Diagnostic{RuleID: "T1-FM-SCHEMA", Path: pg.Path, Severity: SeverityError, Message: msg})
	}

	if !slices.Equal(pg.FMKeys, CanonicalWikiKeyOrder) {
		addErr(fmt.Sprintf("frontmatter keys must appear in canonical order %v (got %v)", CanonicalWikiKeyOrder, pg.FMKeys))
	}
	if strings.TrimSpace(fm.Title) == "" {
		addErr("title must be non-empty")
	}
	if !slices.Contains(validTypes, fm.Type) {
		addErr(fmt.Sprintf("invalid type %q", fm.Type))
	} else if parts := strings.Split(pg.Path, "/"); len(parts) >= 2 {
		dir := parts[1]
		if !policy.IsApprovedWikiDir(dir) {
			addErr(fmt.Sprintf("unapproved directory %q", dir))
		} else if wantType, ok := DirToPageType(dir); ok && fm.Type != wantType {
			addErr(fmt.Sprintf("page in wiki/%s/ must have frontmatter type %q (got %q)", dir, wantType, fm.Type))
		}
	}
	if !slices.Contains(validStatuses, fm.Status) {
		addErr(fmt.Sprintf("invalid status %q", fm.Status))
	}
	if _, err := time.Parse("2006-01-02", fm.Created); err != nil {
		addErr(fmt.Sprintf("created %q must be ISO-8601 YYYY-MM-DD", fm.Created))
	}
	if _, err := time.Parse("2006-01-02", fm.Updated); err != nil {
		addErr(fmt.Sprintf("updated %q must be ISO-8601 YYYY-MM-DD", fm.Updated))
	}
	if strings.TrimSpace(fm.Summary) == "" {
		addErr("summary must be non-empty")
	}
	if fm.Status != "stub" && len(fm.Sources) == 0 {
		addErr("non-stub wiki page must declare at least one entry in sources")
	}
	if !isSortedUnique(fm.Aliases) {
		addErr("aliases must be sorted and deduplicated")
	}
	if !isSortedUnique(fm.Tags) {
		addErr("tags must be sorted and deduplicated")
	}
	for _, t := range fm.Tags {
		if !validTagRe.MatchString(t) {
			addErr(fmt.Sprintf("tag %q must be lowercase ASCII kebab-case", t))
		}
	}
	return diags
}

func validateHeadings(pg *ParsedPage) []Diagnostic {
	var diags []Diagnostic
	h1Count := 0
	prevLevel := 0
	for _, h := range pg.Headings {
		if h.Level == 1 {
			h1Count++
			if h1Count == 1 && NormAlias(h.Text) != NormAlias(pg.FM.Title) {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-HEADING",
					Path:     pg.Path,
					Severity: SeverityError,
					Message:  fmt.Sprintf("H1 %q does not match frontmatter title %q", h.Text, pg.FM.Title),
				})
			}
		}
		if prevLevel > 0 && h.Level > prevLevel+1 {
			diags = append(diags, Diagnostic{
				RuleID:   "T1-HEADING",
				Path:     pg.Path,
				Severity: SeverityError,
				Message:  fmt.Sprintf("heading level skipped from H%d to H%d (%q)", prevLevel, h.Level, h.Text),
			})
		}
		prevLevel = h.Level
	}
	if h1Count != 1 {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-HEADING",
			Path:     pg.Path,
			Severity: SeverityError,
			Message:  fmt.Sprintf("expected exactly 1 H1 heading, found %d", h1Count),
		})
	}
	return diags
}

func validateSize(pg *ParsedPage, policy *schema.Policy) []Diagnostic {
	if policy.IsSizeExemptType(pg.FM.Type) {
		return nil
	}
	if pg.LineCount > policy.MaxPageLinesHard {
		return []Diagnostic{{
			RuleID:   "T1-SIZE",
			Path:     pg.Path,
			Severity: SeverityError,
			Message:  fmt.Sprintf("page has %d lines, exceeding hard limit %d", pg.LineCount, policy.MaxPageLinesHard),
		}}
	}
	if pg.LineCount > policy.MaxPageLinesWarn {
		return []Diagnostic{{
			RuleID:   "T1-SIZE",
			Path:     pg.Path,
			Severity: SeverityWarn,
			Message:  fmt.Sprintf("page has %d lines (soft split threshold %d)", pg.LineCount, policy.MaxPageLinesWarn),
		}}
	}
	return nil
}

func validateLinksAndSources(pg *ParsedPage, allExisting map[string]struct{}) []Diagnostic {
	var diags []Diagnostic
	seen := make(map[string]struct{})
	addDiag := func(sev Severity, msg string) {
		key := string(sev) + ":" + msg
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		diags = append(diags, Diagnostic{RuleID: "T1-LINKS", Path: pg.Path, Severity: sev, Message: msg})
	}
	addErr := func(msg string) { addDiag(SeverityError, msg) }

	// Reject raw HTML blocks and inline HTML tags in wiki pages (blocks <img src="..."> PR/UI exfiltration & XSS).
	if pg.RawHTMLCount > 0 {
		addErr("raw HTML is forbidden in wiki pages; use standard CommonMark/GFM syntax")
	}

	// Validate frontmatter sources: entries.
	for _, s := range pg.FM.Sources {
		res, err := ClassifyAndResolveLink(pg.Path, s)
		if err != nil {
			addErr(fmt.Sprintf("invalid sources entry %q: %v", s, err))
			continue
		}
		if res.Kind != LinkKindRaw {
			addErr(fmt.Sprintf("sources entry %q must resolve under raw/", s))
			continue
		}
		if _, ok := allExisting[res.CanonicalPath]; !ok {
			addErr(fmt.Sprintf("sources entry %q resolves to missing file %s", s, res.CanonicalPath))
		}
	}

	// Validate reference-style link definitions (forbidden for wiki/ or raw/ targets).
	for _, def := range pg.RefDefs {
		res, err := ClassifyAndResolveLink(pg.Path, def.RawDest)
		if err != nil {
			addErr(fmt.Sprintf("invalid reference link definition [%s]: %v", def.Label, err))
			continue
		}
		if res.Kind == LinkKindWiki || res.Kind == LinkKindRaw {
			addErr(fmt.Sprintf("reference-style internal link [%s]: %s is forbidden; use inline relative links", def.Label, def.RawDest))
		}
	}

	checkDest := func(isImage bool, rawDest string) {
		if isImage {
			addErr(fmt.Sprintf("markdown image embed %q is forbidden", rawDest))
			return
		}
		res, err := ClassifyAndResolveLink(pg.Path, rawDest)
		if err != nil {
			addErr(err.Error())
			return
		}
		switch res.Kind {
		case LinkKindRaw:
			if _, ok := allExisting[res.CanonicalPath]; !ok {
				addErr(fmt.Sprintf("broken raw/ link %q (resolved %s)", rawDest, res.CanonicalPath))
			}
		case LinkKindWiki:
			if _, ok := allExisting[res.CanonicalPath]; !ok {
				addDiag(SeverityWarn, fmt.Sprintf("unresolved wiki red link %q (resolved %s)", rawDest, res.CanonicalPath))
			}
		}
	}

	// Validate every goldmark AST link/image/autolink (covers inline, reference ![x][1], shortcut, and <x ![...] >).
	for _, al := range pg.ASTLinks {
		checkDest(al.IsImage, al.RawDest)
	}
	// Also validate all byte-scanned inline links/images.
	for _, l := range pg.Links {
		checkDest(l.Span.IsImage, l.Span.RawDest)
	}
	return diags
}

func validateRawFile(rel string, data []byte, blobsRoot string, policy *schema.Policy) []Diagnostic {
	var diags []Diagnostic
	if !policy.IsSecretIgnored(rel) {
		diags = append(diags, ScanSecrets(rel, data)...)
	}
	if !validRawPathRe.MatchString(rel) {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-PATH",
			Path:     rel,
			Severity: SeverityError,
			Message:  fmt.Sprintf("raw file path %q must match raw/YYYY/MM/<slug>.md", rel),
		})
	}
	fmRaw, _, _, err := SplitFrontmatter(data)
	if err != nil {
		return append(diags, Diagnostic{RuleID: "T1-FM-SCHEMA", Path: rel, Severity: SeverityError, Message: err.Error()})
	}
	fm, err := DecodeRawFrontmatter(fmRaw)
	if err != nil {
		return append(diags, Diagnostic{RuleID: "T1-FM-SCHEMA", Path: rel, Severity: SeverityError, Message: err.Error()})
	}
	if strings.TrimSpace(fm.Title) == "" || strings.TrimSpace(fm.SubmittedBy) == "" || strings.TrimSpace(fm.IngestedAt) == "" {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-FM-SCHEMA",
			Path:     rel,
			Severity: SeverityError,
			Message:  "raw frontmatter requires title, submitted_by, and ingested_at",
		})
	} else if _, err := time.Parse(time.RFC3339, fm.IngestedAt); err != nil {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-FM-SCHEMA",
			Path:     rel,
			Severity: SeverityError,
			Message:  fmt.Sprintf("invalid raw ingested_at %q: must be RFC3339", fm.IngestedAt),
		})
	}
	if !slices.Contains(validTrusts, fm.TrustLevel) {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-FM-SCHEMA",
			Path:     rel,
			Severity: SeverityError,
			Message:  fmt.Sprintf("invalid raw trust_level %q", fm.TrustLevel),
		})
	}
	if fm.BlobMime != "" && fm.BlobSHA256 == "" {
		diags = append(diags, Diagnostic{
			RuleID:   "T1-RAW-BLOB",
			Path:     rel,
			Severity: SeverityError,
			Message:  "blob_mime set without blob_sha256",
		})
	}
	if fm.BlobSHA256 != "" {
		if !validSHA256Re.MatchString(fm.BlobSHA256) {
			diags = append(diags, Diagnostic{
				RuleID:   "T1-RAW-BLOB",
				Path:     rel,
				Severity: SeverityError,
				Message:  fmt.Sprintf("invalid blob_sha256 %q", fm.BlobSHA256),
			})
		} else if blobsRoot != "" {
			blobPath := filepath.Join(blobsRoot, "sha256", fm.BlobSHA256[:2], fm.BlobSHA256[2:4], fm.BlobSHA256)
			if fi, serr := os.Lstat(blobPath); serr != nil || !fi.Mode().IsRegular() {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-RAW-BLOB",
					Path:     rel,
					Severity: SeverityError,
					Message:  fmt.Sprintf("referenced blob %s missing or invalid in %s", fm.BlobSHA256, blobsRoot),
				})
			} else if !policy.IsSecretIgnored(rel) {
				bDiags, berr := ScanTextualBlobFile(rel, blobPath, fm.BlobMime, 32<<20)
				if berr != nil {
					diags = append(diags, Diagnostic{
						RuleID:   "T1-RAW-BLOB",
						Path:     rel,
						Severity: SeverityError,
						Message:  fmt.Sprintf("failed to inspect referenced blob %s: %v", fm.BlobSHA256, berr),
					})
				} else {
					for _, bd := range bDiags {
						bd.Message = "referenced blob " + bd.Message
						diags = append(diags, bd)
					}
				}
			}
		}
	}
	return diags
}

func validateDeletes(parsedWiki map[string]*ParsedPage, deletes []DeleteCheck) []Diagnostic {
	var diags []Diagnostic
	wikiPaths := sortedKeys(parsedWiki)

	for _, del := range deletes {
		if len(del.ReplacedByPaths) == 0 {
			continue // Bare delete routes to Tier C; T1-DELETE applies when replacement targets are claimed.
		}
		delClean := CleanCanonicalPath(del.Path)
		retainedSources := make(map[string]struct{})
		for _, target := range del.ReplacedByPaths {
			tClean := CleanCanonicalPath(target)
			pg, ok := parsedWiki[tClean]
			if !ok {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-DELETE",
					Path:     delClean,
					Severity: SeverityError,
					Message:  fmt.Sprintf("replacement target %s does not exist in worktree", tClean),
				})
				continue
			}
			for _, s := range pg.FM.Sources {
				if res, lerr := ClassifyAndResolveLink(tClean, s); lerr == nil {
					retainedSources[res.CanonicalPath] = struct{}{}
				}
			}
		}

		// Ensure zero inbound links in remaining worktree files still point at delClean.
		for _, rel := range wikiPaths {
			if rel == delClean {
				continue
			}
			pg := parsedWiki[rel]
			for _, l := range pg.Links {
				if l.Err == nil && l.Resolved.Kind == LinkKindWiki && l.Resolved.CanonicalPath == delClean {
					diags = append(diags, Diagnostic{
						RuleID:   "T1-DELETE",
						Path:     delClean,
						Severity: SeverityError,
						Message:  fmt.Sprintf("inbound link from %s still targets deleted page %s", rel, delClean),
					})
				}
			}
		}

		// Verify all sources from the deleted page are retained in replaced_by_paths.
		var origSources []string
		hasOrigSources := false
		if del.OriginalSources != nil {
			origSources = del.OriginalSources
			hasOrigSources = true
		} else if origPg, ok := parsedWiki[delClean]; ok {
			origSources = origPg.FM.Sources
			hasOrigSources = true
		}
		if !hasOrigSources {
			diags = append(diags, Diagnostic{
				RuleID:   "T1-DELETE",
				Path:     delClean,
				Severity: SeverityError,
				Message:  fmt.Sprintf("cannot verify source retention for deleted page %s: pre-delete OriginalSources not provided", delClean),
			})
			continue
		}
		for _, s := range origSources {
			canon := s
			if !strings.HasPrefix(s, "raw/") {
				if res, lerr := ClassifyAndResolveLink(delClean, s); lerr == nil {
					canon = res.CanonicalPath
				}
			}
			if _, found := retainedSources[canon]; !found {
				diags = append(diags, Diagnostic{
					RuleID:   "T1-DELETE",
					Path:     delClean,
					Severity: SeverityError,
					Message:  fmt.Sprintf("source %s from %s is not retained in replaced_by_paths", canon, delClean),
				})
			}
		}
	}
	return diags
}

// walkRepoFiles returns maps of canonical repo-root path -> absolute path for wiki/ and raw/
// markdown files, plus any symlink paths encountered under wiki/, raw/, or schema/ (never followed).
func walkRepoFiles(repoRoot string) (wikiFiles, rawFiles map[string]string, symlinks []string, err error) {
	wikiFiles = make(map[string]string)
	rawFiles = make(map[string]string)

	for _, root := range []struct {
		sub string
		dst map[string]string
	}{
		{"wiki", wikiFiles},
		{"raw", rawFiles},
		{"schema", nil},
	} {
		dir := filepath.Join(repoRoot, root.sub)
		fi, serr := os.Lstat(dir)
		if os.IsNotExist(serr) {
			continue
		}
		if serr != nil {
			return nil, nil, nil, serr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			symlinks = append(symlinks, root.sub)
			continue
		}
		werr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.Type()&fs.ModeSymlink != 0 {
				rel, rerr := filepath.Rel(repoRoot, p)
				if rerr != nil {
					return rerr
				}
				symlinks = append(symlinks, filepath.ToSlash(rel))
				return nil
			}
			if d.IsDir() || root.dst == nil || !strings.HasSuffix(d.Name(), ".md") {
				return nil
			}
			rel, rerr := filepath.Rel(repoRoot, p)
			if rerr != nil {
				return rerr
			}
			root.dst[filepath.ToSlash(rel)] = p
			return nil
		})
		if werr != nil {
			return nil, nil, nil, werr
		}
	}
	return wikiFiles, rawFiles, symlinks, nil
}

func isSortedUnique(items []string) bool {
	for i := 1; i < len(items); i++ {
		if items[i] <= items[i-1] {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ResolveWikiRawRefs extracts sorted unique canonical raw/ paths referenced by a wiki page's
// frontmatter sources: list and inline body Markdown links.
func ResolveWikiRawRefs(relPath string, data []byte) []string {
	seen := make(map[string]struct{})
	fmRaw, body, bodyOffset, serr := SplitFrontmatter(data)
	if serr == nil && len(fmRaw) > 0 {
		if fm, _, derr := DecodeWikiFrontmatter(fmRaw); derr == nil && fm != nil {
			for _, src := range fm.Sources {
				if res, lerr := ClassifyAndResolveLink(relPath, src); lerr == nil && res.Kind == LinkKindRaw && res.CanonicalPath != "" {
					seen[res.CanonicalPath] = struct{}{}
				}
			}
		}
	}
	scanBody := data
	if serr == nil {
		scanBody = body
	} else {
		bodyOffset = 0
	}
	spans, _ := ScanInlineLinks(scanBody, bodyOffset)
	for _, sp := range spans {
		if res, lerr := ClassifyAndResolveLink(relPath, sp.RawDest); lerr == nil && res.Kind == LinkKindRaw && res.CanonicalPath != "" {
			seen[res.CanonicalPath] = struct{}{}
		}
	}
	return sortedKeys(seen)
}
