package index

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
)

// LogEntry represents one structured monthly log entry appended to wiki/logs/YYYY-MM.md.
type LogEntry struct {
	Timestamp   time.Time
	ChangeID    string
	SubmittedBy string
	ReviewTier  string
	Summary     string
	Paths       []string
}

var indexCategories = []struct {
	Dir   string
	Title string
	Type  string
}{
	{"hubs", "Topic Hubs", "hub"},
	{"entities", "Entities", "entity"},
	{"concepts", "Concepts", "concept"},
	{"syntheses", "Syntheses", "synthesis"},
	{"sources", "Sources", "source"},
}

type indexCategory struct {
	Dir   string
	Title string
}

var standardIndexCategoryMeta = map[string]indexCategory{
	"hubs":      {Dir: "hubs", Title: "Topic Hubs"},
	"entities":  {Dir: "entities", Title: "Entities"},
	"concepts":  {Dir: "concepts", Title: "Concepts"},
	"syntheses": {Dir: "syntheses", Title: "Syntheses"},
	"sources":   {Dir: "sources", Title: "Sources"},
}

func categoriesForPolicy(pol *schema.Policy) []indexCategory {
	if pol == nil {
		pol = schema.DefaultPolicy()
	}
	approved := make(map[string]struct{}, len(pol.ApprovedWikiDirs))
	for _, d := range pol.ApprovedWikiDirs {
		approved[d] = struct{}{}
	}
	var cats []indexCategory
	seen := make(map[string]struct{}, len(pol.ApprovedWikiDirs))
	for _, cat := range indexCategories {
		if _, ok := approved[cat.Dir]; ok {
			cats = append(cats, indexCategory{Dir: cat.Dir, Title: cat.Title})
			seen[cat.Dir] = struct{}{}
		}
	}
	for _, d := range pol.ApprovedWikiDirs {
		if _, ok := seen[d]; ok {
			continue
		}
		if meta, ok := standardIndexCategoryMeta[d]; ok {
			cats = append(cats, meta)
		} else {
			cats = append(cats, indexCategory{Dir: d, Title: humanizeDirTitle(d)})
		}
	}
	return cats
}

func humanizeDirTitle(dir string) string {
	parts := strings.Split(dir, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func listOrphanIndexFiles(repoRoot string, expected map[string][]byte) ([]string, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	// Verify wiki/ and wiki/indices/ explicitly as regular non-symlink directories.
	if wfi, serr := root.Lstat("wiki"); serr == nil {
		if wfi.Mode()&os.ModeSymlink != 0 || !wfi.IsDir() {
			return nil, fmt.Errorf("T1-PATH: wiki must be a regular non-symlink directory")
		}
	} else if os.IsNotExist(serr) {
		return nil, nil
	} else {
		return nil, serr
	}
	ifi, serr := root.Lstat("wiki/indices")
	if os.IsNotExist(serr) {
		return nil, nil
	}
	if serr != nil {
		return nil, serr
	}
	if ifi.Mode()&os.ModeSymlink != 0 || !ifi.IsDir() {
		return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki/indices")
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot, "wiki", "indices"))
	if err != nil {
		return nil, err
	}
	var orphans []string
	for _, ent := range entries {
		if ent.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki/indices/%s", ent.Name())
		}
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".md") {
			continue
		}
		rel := "wiki/indices/" + ent.Name()
		if _, ok := expected[rel]; !ok {
			orphans = append(orphans, rel)
		}
	}
	slices.Sort(orphans)
	return orphans, nil
}

// ComputeIndices deterministically computes expected bytes for wiki/index.md and
// wiki/indices/*.md from policy.ApprovedWikiDirs and current wiki files under repoRoot
// strictly via os.OpenRoot without writing to disk.
func ComputeIndices(repoRoot string) (map[string][]byte, error) {
	pol, err := schema.LoadRepoPolicy(repoRoot)
	if err != nil {
		return nil, err
	}
	cats := categoriesForPolicy(pol)
	diagsByType := make(map[string][]*markdown.ParsedPage, len(cats))
	allExisting := make(map[string]struct{})
	var allPages []*markdown.ParsedPage

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if wfi, serr := root.Lstat("wiki"); serr == nil {
		if wfi.Mode()&os.ModeSymlink != 0 || !wfi.IsDir() {
			return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki")
		}
		for _, cat := range cats {
			relDir := "wiki/" + cat.Dir
			dfi, dserr := root.Lstat(relDir)
			if os.IsNotExist(dserr) {
				continue
			}
			if dserr != nil {
				return nil, dserr
			}
			if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
				return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", relDir)
			}
			entries, rerr := os.ReadDir(filepath.Join(repoRoot, "wiki", cat.Dir))
			if rerr != nil {
				return nil, rerr
			}
			for _, ent := range entries {
				relFile := relDir + "/" + ent.Name()
				if ent.Type()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", relFile)
				}
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".md") {
					continue
				}
				allExisting[relFile] = struct{}{}
				data, ferr := markdown.ReadRegularFileUnder(repoRoot, relFile)
				if ferr != nil {
					return nil, ferr
				}
				pg, perr := markdown.ParseWikiPage(relFile, data)
				if perr != nil {
					// Skip malformed files already on main so external GitHub merges cannot wedge index generation.
					continue
				}
				diagsByType[cat.Dir] = append(diagsByType[cat.Dir], pg)
				allPages = append(allPages, pg)
			}
			slices.SortFunc(diagsByType[cat.Dir], func(a, b *markdown.ParsedPage) int {
				return strings.Compare(strings.ToLower(a.FM.Title), strings.ToLower(b.FM.Title))
			})
		}
	} else if !os.IsNotExist(serr) {
		return nil, serr
	}

	redLinks := 0
	for _, pg := range allPages {
		for _, l := range pg.Links {
			if l.Err == nil && l.Resolved.Kind == markdown.LinkKindWiki {
				if _, ok := allExisting[l.Resolved.CanonicalPath]; !ok {
					redLinks++
				}
			}
		}
	}

	out := make(map[string][]byte, len(cats)+1)
	for _, cat := range cats {
		pages := diagsByType[cat.Dir]
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "# %s\n\n", cat.Title)
		buf.WriteString("> Server-generated index. Do not edit manually.\n\n")
		if len(pages) == 0 {
			buf.WriteString("_No pages yet._\n")
		} else {
			buf.WriteString("| Title | Status | Updated | Summary |\n")
			buf.WriteString("| :--- | :--- | :--- | :--- |\n")
			for _, pg := range pages {
				rel := markdown.RelativeLinkPath("wiki/indices/"+cat.Dir+".md", pg.Path, "")
				fmt.Fprintf(&buf, "| [%s](%s) | `%s` | %s | %s |\n",
					escapeTableCell(pg.FM.Title), rel, pg.FM.Status, pg.FM.Updated, escapeTableCell(pg.FM.Summary))
			}
		}
		out["wiki/indices/"+cat.Dir+".md"] = buf.Bytes()
	}

	var top bytes.Buffer
	top.WriteString("# Wiki Index\n\n")
	top.WriteString("> Server-generated bounded directory. Do not edit manually.\n\n")
	fmt.Fprintf(&top, "- **Total pages:** %d\n", len(allPages))
	fmt.Fprintf(&top, "- **Unresolved wiki red links:** %d\n\n", redLinks)
	top.WriteString("## Directories\n\n")
	top.WriteString("| Section | Pages |\n")
	top.WriteString("| :--- | ---: |\n")
	for _, cat := range cats {
		fmt.Fprintf(&top, "| [%s](indices/%s.md) | %d |\n", cat.Title, cat.Dir, len(diagsByType[cat.Dir]))
	}
	out["wiki/index.md"] = top.Bytes()
	return out, nil
}

// CheckGeneratedIndices returns sorted canonical paths of generated index files that are
// missing, differ from ComputeIndices output, or are orphaned under wiki/indices/*.md,
// without modifying repoRoot. Symlinked directories or files fail closed.
func CheckGeneratedIndices(repoRoot string) ([]string, error) {
	expected, err := ComputeIndices(repoRoot)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var stale []string
	for relPath, want := range expected {
		if err := markdown.CheckNoSymlinkComponentsRoot(root, relPath); err != nil {
			return nil, err
		}
		got, rerr := root.ReadFile(relPath)
		if os.IsNotExist(rerr) {
			stale = append(stale, relPath)
			continue
		}
		if rerr != nil {
			return nil, rerr
		}
		if !bytes.Equal(got, want) {
			stale = append(stale, relPath)
		}
	}
	orphans, err := listOrphanIndexFiles(repoRoot, expected)
	if err != nil {
		return nil, err
	}
	stale = append(stale, orphans...)
	slices.Sort(stale)
	return stale, nil
}

// GenerateIndices deterministically generates wiki/index.md and policy-approved wiki/indices/*.md,
// and deletes orphaned wiki/indices/*.md files strictly beneath repoRoot via os.OpenRoot.
func GenerateIndices(repoRoot string) ([]string, error) {
	expected, err := ComputeIndices(repoRoot)
	if err != nil {
		return nil, err
	}
	orphans, err := listOrphanIndexFiles(repoRoot, expected)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var changed []string
	for relPath, data := range expected {
		if err := markdown.CheckNoSymlinkComponentsRoot(root, relPath); err != nil {
			return nil, err
		}
		if existing, rerr := root.ReadFile(relPath); rerr == nil && bytes.Equal(existing, data) {
			continue
		}
		if err := markdown.WriteFileAtomicUnder(repoRoot, relPath, data); err != nil {
			return nil, err
		}
		changed = append(changed, relPath)
	}
	for _, orphan := range orphans {
		if err := markdown.RemoveRegularFileUnder(repoRoot, orphan); err != nil {
			return nil, err
		}
		changed = append(changed, orphan)
	}
	slices.Sort(changed)
	return changed, nil
}

// AppendMonthlyLog appends a compact structured entry to wiki/logs/YYYY-MM.md.
// Entries are single-line sanitized and idempotent by ChangeID across push/commit retries.
func AppendMonthlyLog(repoRoot string, entry LogEntry) (string, error) {
	ts := entry.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ts = ts.UTC()
	month := ts.Format("2006-01")
	relPath := "wiki/logs/" + month + ".md"

	var existing []byte
	data, rerr := markdown.ReadRegularFileUnder(repoRoot, relPath)
	if rerr == nil {
		existing = data
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", rerr
	}

	changeID := sanitizeLogField(entry.ChangeID)
	submittedBy := sanitizeLogField(entry.SubmittedBy)
	reviewTier := sanitizeLogField(entry.ReviewTier)
	summary := sanitizeLogField(entry.Summary)

	if changeID != "" && len(existing) > 0 && strings.Contains(string(existing), " · `"+changeID+"` · ") {
		return relPath, nil
	}

	var buf bytes.Buffer
	if len(existing) == 0 {
		fmt.Fprintf(&buf, "# Wiki Log — %s\n\n", month)
		buf.WriteString("> Server-generated activity log. Do not edit manually.\n\n")
	} else {
		buf.Write(existing)
		if existing[len(existing)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}

	var pathStr string
	if len(entry.Paths) > 0 {
		sorted := make([]string, 0, len(entry.Paths))
		for _, p := range entry.Paths {
			sorted = append(sorted, sanitizeLogField(p))
		}
		slices.Sort(sorted)
		pathStr = " (" + strings.Join(sorted, ", ") + ")"
	}
	fmt.Fprintf(&buf, "- `%s` **Tier %s** · `%s` · by `%s`: %s%s\n",
		ts.Format(time.RFC3339), reviewTier, changeID, submittedBy, summary, pathStr)

	if err := markdown.WriteFileAtomicUnder(repoRoot, relPath, buf.Bytes()); err != nil {
		return "", err
	}
	return relPath, nil
}

func sanitizeLogField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func escapeTableCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
