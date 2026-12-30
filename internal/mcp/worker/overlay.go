package worker

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
)

// searchWithWorktreeOverlay executes sanitized search against indexDB and overlays
// all non-generated wiki/ files currently present in worktreePath (adding/replacing
// dirty pages and filtering out pages deleted in the worktree).
func searchWithWorktreeOverlay(ctx context.Context, indexDB *index.DB, worktreePath string, opts index.SearchOpts) ([]index.SearchHit, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}

	wtPages, err := loadWorktreeWikiPages(worktreePath)
	if err != nil {
		return nil, err
	}

	dbHits, err := indexDB.Search(ctx, index.SearchOpts{
		Query:    opts.Query,
		PageType: opts.PageType,
		Tags:     opts.Tags,
		Limit:    limit * 2,
	})
	if err != nil {
		return nil, err
	}

	tokens := index.SanitizeFTSTokens(opts.Query)
	normQuery := markdown.NormAlias(opts.Query)

	merged := make(map[string]index.SearchHit)
	// First seed DB hits whose file still exists in the worktree with identical SHA-256.
	for _, h := range dbHits {
		pg, existsInWT := wtPages[h.Path]
		if !existsInWT {
			continue // deleted in worktree
		}
		// If modified in worktree, we recompute match against the live worktree page below.
		rec, rerr := indexDB.GetPageByPathOrAlias(ctx, h.Path)
		if rerr == nil && rec.FileSHA256 == pg.FileSHA256 {
			merged[h.Path] = h
		}
	}

	// Evaluate live worktree pages so newly created or modified pages appear immediately.
	for path, pg := range wtPages {
		if _, alreadyExactFromUnchangedDB := merged[path]; alreadyExactFromUnchangedDB {
			continue
		}
		if !matchesTypeAndTags(pg.FM.Type, pg.FM.Tags, opts.PageType, opts.Tags) {
			continue
		}
		if normQuery != "" && slices.Contains(markdown.PageAliases(pg.Path, pg.FM.Title, pg.FM.Aliases), normQuery) {
			merged[path] = index.SearchHit{
				Path:      pg.Path,
				Title:     pg.FM.Title,
				PageType:  pg.FM.Type,
				Status:    pg.FM.Status,
				Summary:   pg.FM.Summary,
				Snippet:   pg.FM.Summary,
				Score:     1000.0,
				MatchTier: "exact",
			}
			continue
		}
		if len(tokens) == 0 {
			continue
		}
		hay := strings.ToLower(pg.FM.Title + " " + strings.Join(pg.FM.Aliases, " ") + " " + strings.Join(pg.FM.Tags, " ") + " " + pg.FM.Summary + " " + pg.PlainText)
		matchCount := 0
		for _, tok := range tokens {
			if strings.Contains(hay, tok) {
				matchCount++
			}
		}
		if matchCount == len(tokens) {
			merged[path] = index.SearchHit{
				Path:      pg.Path,
				Title:     pg.FM.Title,
				PageType:  pg.FM.Type,
				Status:    pg.FM.Status,
				Summary:   pg.FM.Summary,
				Snippet:   pg.FM.Summary,
				Score:     50.0 + float64(matchCount),
				MatchTier: "and",
			}
		} else if len(tokens) > 1 && matchCount > 0 {
			merged[path] = index.SearchHit{
				Path:      pg.Path,
				Title:     pg.FM.Title,
				PageType:  pg.FM.Type,
				Status:    pg.FM.Status,
				Summary:   pg.FM.Summary,
				Snippet:   pg.FM.Summary,
				Score:     10.0 + float64(matchCount),
				MatchTier: "or",
			}
		}
	}

	out := make([]index.SearchHit, 0, len(merged))
	for _, h := range merged {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b index.SearchHit) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// neighborsWithWorktreeOverlay traverses the live worktree link graph (depth <= 2, node cap 40)
// so uncommitted pages, renames, and link edits inside the job worktree are immediately reflected.
func neighborsWithWorktreeOverlay(worktreePath, startPath string, depth int, direction string) ([]index.NeighborNode, error) {
	if depth < 1 {
		depth = 1
	}
	if depth > 2 {
		depth = 2
	}
	if direction == "" {
		direction = "both"
	}
	const maxNodes = 40

	wtPages, err := loadWorktreeWikiPages(worktreePath)
	if err != nil {
		return nil, err
	}

	outEdges := make(map[string][]string, len(wtPages))
	inEdges := make(map[string][]string, len(wtPages))
	for src, pg := range wtPages {
		for _, l := range pg.Links {
			if l.Err == nil && l.Resolved.Kind == markdown.LinkKindWiki {
				tgt := l.Resolved.CanonicalPath
				if _, ok := wtPages[tgt]; ok {
					outEdges[src] = appendUniqueSorted(outEdges[src], tgt)
					inEdges[tgt] = appendUniqueSorted(inEdges[tgt], src)
				}
			}
		}
	}

	type qItem struct {
		path  string
		depth int
		dir   string
	}
	visited := map[string]struct{}{startPath: {}}
	queue := []qItem{{path: startPath, depth: 0}}
	var nodes []index.NeighborNode

	for len(queue) > 0 && len(nodes) < maxNodes {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= depth {
			continue
		}
		var next []qItem
		if direction == "out" || direction == "both" {
			for _, t := range outEdges[cur.path] {
				next = append(next, qItem{path: t, depth: cur.depth + 1, dir: "out"})
			}
		}
		if direction == "in" || direction == "both" {
			for _, s := range inEdges[cur.path] {
				next = append(next, qItem{path: s, depth: cur.depth + 1, dir: "in"})
			}
		}
		for _, nxt := range next {
			if _, seen := visited[nxt.path]; seen {
				continue
			}
			visited[nxt.path] = struct{}{}
			pg, ok := wtPages[nxt.path]
			if !ok {
				continue
			}
			nodes = append(nodes, index.NeighborNode{
				Path:      pg.Path,
				Title:     pg.FM.Title,
				PageType:  pg.FM.Type,
				Summary:   pg.FM.Summary,
				Depth:     nxt.depth,
				Direction: nxt.dir,
			})
			queue = append(queue, nxt)
			if len(nodes) >= maxNodes {
				break
			}
		}
	}
	if nodes == nil {
		nodes = []index.NeighborNode{}
	}
	return nodes, nil
}

func loadWorktreeWikiPages(worktreePath string) (map[string]*markdown.ParsedPage, error) {
	pages := make(map[string]*markdown.ParsedPage)
	wikiDir := filepath.Join(worktreePath, "wiki")
	if _, err := os.Lstat(wikiDir); os.IsNotExist(err) {
		return pages, nil
	}
	err := filepath.WalkDir(wikiDir, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, rerr := filepath.Rel(worktreePath, p)
		if rerr != nil {
			return rerr
		}
		slash := filepath.ToSlash(rel)
		if markdown.IsGeneratedPath(slash) {
			return nil
		}
		data, rerr := markdown.ReadRegularFile(p, slash)
		if rerr != nil {
			return nil
		}
		pg, perr := markdown.ParseWikiPage(slash, data)
		if perr != nil {
			return nil
		}
		pages[slash] = pg
		return nil
	})
	return pages, err
}

func matchesTypeAndTags(pageType string, pageTags []string, wantType string, wantTags []string) bool {
	if wantType != "" && pageType != wantType {
		return false
	}
	for _, wt := range wantTags {
		norm := strings.ToLower(strings.TrimSpace(wt))
		if norm != "" && !slices.Contains(pageTags, norm) {
			return false
		}
	}
	return true
}

func appendUniqueSorted(list []string, val string) []string {
	if slices.Contains(list, val) {
		return list
	}
	list = append(list, val)
	slices.Sort(list)
	return list
}
