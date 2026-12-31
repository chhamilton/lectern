package worker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
)

type worktreeOverlay struct {
	dirtyPages   map[string]*markdown.ParsedPage
	deletedPaths map[string]struct{}
}

// loadWorktreeWikiOverlay inspects ONLY O(|dirty|) git-changed/untracked paths in worktreePath
// relative to baseCommit, avoiding full-repository directory walks and AST parses.
func loadWorktreeWikiOverlay(ctx context.Context, worktreePath, baseCommit string) (*worktreeOverlay, error) {
	seen, err := inspectDirtyWorktreePaths(ctx, worktreePath, baseCommit)
	if err != nil {
		return nil, err
	}
	ov := &worktreeOverlay{
		dirtyPages:   make(map[string]*markdown.ParsedPage),
		deletedPaths: make(map[string]struct{}),
	}
	for path, st := range seen {
		if !strings.HasPrefix(path, "wiki/") || !strings.HasSuffix(path, ".md") || markdown.IsGeneratedPath(path) {
			continue
		}
		if st == "D" {
			ov.deletedPaths[path] = struct{}{}
			continue
		}
		abs := filepath.Join(worktreePath, filepath.FromSlash(path))
		data, rerr := markdown.ReadRegularFile(abs, path)
		if rerr != nil {
			ov.deletedPaths[path] = struct{}{}
			continue
		}
		pg, perr := markdown.ParseWikiPage(path, data)
		if perr != nil {
			// Unparseable dirty file hides stale index.db entry until repaired.
			ov.deletedPaths[path] = struct{}{}
			continue
		}
		ov.dirtyPages[path] = pg
	}
	return ov, nil
}

// searchWithWorktreeOverlay executes sanitized search against indexDB and overlays O(|dirty|)
// uncommitted/modified wiki/ pages from worktreePath while suppressing deleted pages.
func searchWithWorktreeOverlay(ctx context.Context, indexDB *index.DB, worktreePath, baseCommit string, opts index.SearchOpts) ([]index.SearchHit, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}

	ov, err := loadWorktreeWikiOverlay(ctx, worktreePath, baseCommit)
	if err != nil {
		return nil, err
	}

	dbLimit := min(100, limit+len(ov.dirtyPages)+len(ov.deletedPaths)+5)
	dbHits, err := indexDB.Search(ctx, index.SearchOpts{
		Query:    opts.Query,
		PageType: opts.PageType,
		Tags:     opts.Tags,
		Limit:    dbLimit,
	})
	if err != nil {
		return nil, err
	}

	merged := make(map[string]index.SearchHit, len(dbHits)+len(ov.dirtyPages))
	for _, h := range dbHits {
		if _, deleted := ov.deletedPaths[h.Path]; deleted {
			continue
		}
		if _, dirty := ov.dirtyPages[h.Path]; dirty {
			continue // recomputed against dirty worktree page below
		}
		merged[h.Path] = h
	}

	tokens := index.SanitizeFTSTokens(opts.Query)
	normQuery := markdown.NormAlias(opts.Query)

	for path, pg := range ov.dirtyPages {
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
		ra, rb := matchTierRank(a.MatchTier), matchTierRank(b.MatchTier)
		if ra != rb {
			if ra > rb {
				return -1
			}
			return 1
		}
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

func matchTierRank(tier string) int {
	switch tier {
	case "exact":
		return 3
	case "and":
		return 2
	case "or":
		return 1
	default:
		return 0
	}
}

// neighborsWithWorktreeOverlay traverses the N-hop link graph (depth <= 2, node cap 40)
// overlaying O(|dirty|) uncommitted worktree edits and deletions onto indexDB.
func neighborsWithWorktreeOverlay(ctx context.Context, indexDB *index.DB, worktreePath, baseCommit, startPath string, depth int, direction string) ([]index.NeighborNode, error) {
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

	ov, err := loadWorktreeWikiOverlay(ctx, worktreePath, baseCommit)
	if err != nil {
		return nil, err
	}
	if _, startDeleted := ov.deletedPaths[startPath]; startDeleted {
		return []index.NeighborNode{}, nil
	}

	pageExists := func(p string) bool {
		if _, del := ov.deletedPaths[p]; del {
			return false
		}
		if _, dirty := ov.dirtyPages[p]; dirty {
			return true
		}
		fi, serr := os.Lstat(filepath.Join(worktreePath, filepath.FromSlash(p)))
		return serr == nil && fi.Mode().IsRegular() && !markdown.IsGeneratedPath(p)
	}

	// Precompute inbound edges originating from dirty pages in O(|dirty_links|).
	dirtyOut := make(map[string][]string, len(ov.dirtyPages))
	dirtyIn := make(map[string][]string)
	for src, pg := range ov.dirtyPages {
		for _, l := range pg.Links {
			if l.Err == nil && l.Resolved.Kind == markdown.LinkKindWiki {
				tgt := l.Resolved.CanonicalPath
				if pageExists(tgt) {
					dirtyOut[src] = appendUniqueSorted(dirtyOut[src], tgt)
					dirtyIn[tgt] = appendUniqueSorted(dirtyIn[tgt], src)
				}
			}
		}
	}

	getOutTargets := func(src string) []string {
		if _, isDirty := ov.dirtyPages[src]; isDirty {
			return dirtyOut[src]
		}
		edges, err := indexDB.GetOutgoingLinks(ctx, src)
		if err != nil {
			return nil
		}
		var targets []string
		for _, e := range edges {
			if e.TargetKind != "wiki" {
				continue
			}
			if _, del := ov.deletedPaths[e.TargetPath]; del {
				continue
			}
			if pageExists(e.TargetPath) {
				targets = appendUniqueSorted(targets, e.TargetPath)
			}
		}
		return targets
	}

	getInSources := func(tgt string) []string {
		var sources []string
		if edges, err := indexDB.GetBacklinks(ctx, tgt); err == nil {
			for _, e := range edges {
				if _, del := ov.deletedPaths[e.SourcePath]; del {
					continue
				}
				if _, dirty := ov.dirtyPages[e.SourcePath]; dirty {
					continue // dirty pages' outbound links are represented accurately by dirtyIn
				}
				sources = appendUniqueSorted(sources, e.SourcePath)
			}
		}
		for _, s := range dirtyIn[tgt] {
			sources = appendUniqueSorted(sources, s)
		}
		return sources
	}

	lookupNodeMeta := func(p string) (title, pageType, summary string, ok bool) {
		if _, del := ov.deletedPaths[p]; del {
			return "", "", "", false
		}
		if pg, dirty := ov.dirtyPages[p]; dirty {
			return pg.FM.Title, pg.FM.Type, pg.FM.Summary, true
		}
		rec, err := indexDB.GetPageByPathOrAlias(ctx, p)
		if err != nil {
			return "", "", "", false
		}
		return rec.Title, rec.PageType, rec.Summary, true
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
			for _, t := range getOutTargets(cur.path) {
				next = append(next, qItem{path: t, depth: cur.depth + 1, dir: "out"})
			}
		}
		if direction == "in" || direction == "both" {
			for _, s := range getInSources(cur.path) {
				next = append(next, qItem{path: s, depth: cur.depth + 1, dir: "in"})
			}
		}
		for _, nxt := range next {
			if _, seen := visited[nxt.path]; seen {
				continue
			}
			visited[nxt.path] = struct{}{}
			title, pageType, summary, ok := lookupNodeMeta(nxt.path)
			if !ok {
				continue
			}
			nodes = append(nodes, index.NeighborNode{
				Path:      nxt.path,
				Title:     title,
				PageType:  pageType,
				Summary:   summary,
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
