package index

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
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

// GenerateIndices deterministically generates wiki/index.md and wiki/indices/*.md
// from the current wiki files under repoRoot, returning canonical paths that changed on disk.
func GenerateIndices(repoRoot string) ([]string, error) {
	diagsByType := make(map[string][]*markdown.ParsedPage, len(indexCategories))
	allExisting := make(map[string]struct{})
	var allPages []*markdown.ParsedPage

	wikiRoot := filepath.Join(repoRoot, "wiki")
	if fi, serr := os.Lstat(wikiRoot); serr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki")
	}

	for _, cat := range indexCategories {
		dir := filepath.Join(wikiRoot, cat.Dir)
		dfi, serr := os.Lstat(dir)
		if os.IsNotExist(serr) {
			continue
		}
		if serr != nil {
			return nil, serr
		}
		if dfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki/%s", cat.Dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, ent := range entries {
			if ent.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: wiki/%s/%s", cat.Dir, ent.Name())
			}
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".md") {
				continue
			}
			rel := "wiki/" + cat.Dir + "/" + ent.Name()
			allExisting[rel] = struct{}{}
			data, rerr := os.ReadFile(filepath.Join(dir, ent.Name()))
			if rerr != nil {
				return nil, rerr
			}
			pg, perr := markdown.ParseWikiPage(rel, data)
			if perr != nil {
				return nil, perr
			}
			diagsByType[cat.Dir] = append(diagsByType[cat.Dir], pg)
			allPages = append(allPages, pg)
		}
		slices.SortFunc(diagsByType[cat.Dir], func(a, b *markdown.ParsedPage) int {
			return strings.Compare(strings.ToLower(a.FM.Title), strings.ToLower(b.FM.Title))
		})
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

	var changed []string
	// Per-category sub-indices under wiki/indices/<dir>.md
	for _, cat := range indexCategories {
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
		relPath := "wiki/indices/" + cat.Dir + ".md"
		wrote, err := writeIfChanged(filepath.Join(repoRoot, filepath.FromSlash(relPath)), buf.Bytes())
		if err != nil {
			return nil, err
		}
		if wrote {
			changed = append(changed, relPath)
		}
	}

	// Bounded top-level wiki/index.md
	var top bytes.Buffer
	top.WriteString("# Wiki Index\n\n")
	top.WriteString("> Server-generated bounded directory. Do not edit manually.\n\n")
	fmt.Fprintf(&top, "- **Total pages:** %d\n", len(allPages))
	fmt.Fprintf(&top, "- **Unresolved wiki red links:** %d\n\n", redLinks)
	top.WriteString("## Directories\n\n")
	top.WriteString("| Section | Pages |\n")
	top.WriteString("| :--- | ---: |\n")
	for _, cat := range indexCategories {
		fmt.Fprintf(&top, "| [%s](indices/%s.md) | %d |\n", cat.Title, cat.Dir, len(diagsByType[cat.Dir]))
	}
	wrote, err := writeIfChanged(filepath.Join(repoRoot, "wiki", "index.md"), top.Bytes())
	if err != nil {
		return nil, err
	}
	if wrote {
		changed = append(changed, "wiki/index.md")
	}

	slices.Sort(changed)
	return changed, nil
}

// GenerateIndicesFromDB checks whether disk indices differ from generated output; helper for tests/sync.
func (db *DB) CountUnresolvedRedLinks(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM links WHERE target_kind = 'wiki' AND resolved = 0`).Scan(&n)
	return n, err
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
	absPath := filepath.Join(repoRoot, filepath.FromSlash(relPath))

	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return "", err
	}
	var existing []byte
	if fi, serr := os.Lstat(absPath); serr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("T1-PATH: symbolic link forbidden: %s", relPath)
		}
		data, err := os.ReadFile(absPath)
		if err != nil {
			return "", err
		}
		existing = data
	} else if !os.IsNotExist(serr) {
		return "", serr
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

	if err := os.WriteFile(absPath, buf.Bytes(), 0o644); err != nil {
		return "", err
	}
	return relPath, nil
}

func sanitizeLogField(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.Join(strings.Fields(s), " ")
}

func writeIfChanged(absPath string, next []byte) (bool, error) {
	if cur, err := os.ReadFile(absPath); err == nil && bytes.Equal(cur, next) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(absPath, next, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func escapeTableCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
