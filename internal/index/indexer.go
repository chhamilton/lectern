package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/markdown"
)

// FileChange describes a single git-diff entry passed to ApplyIncremental.
type FileChange struct {
	Status string // "A", "M", "D"
	Path   string // canonical repo-root POSIX path
}

// PageRecord holds indexed metadata returned by lookup queries.
type PageRecord struct {
	ID         int64    `json:"id"`
	Path       string   `json:"path"`
	PageType   string   `json:"page_type"`
	Status     string   `json:"status"`
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Created    string   `json:"created"`
	Updated    string   `json:"updated"`
	FileSHA256 string   `json:"file_sha256"`
	LineCount  int      `json:"line_count"`
	WordCount  int      `json:"word_count"`
	Tags       []string `json:"tags,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
}

// LinkEdge represents a directed edge in the wiki graph.
type LinkEdge struct {
	SourcePath string `json:"source_path"`
	TargetPath string `json:"target_path"`
	TargetKind string `json:"target_kind"`
	Fragment   string `json:"fragment,omitempty"`
	LinkText   string `json:"link_text,omitempty"`
	Resolved   bool   `json:"resolved"`
}

// NeighborNode is a node discovered by GetNeighbors.
type NeighborNode struct {
	Path      string `json:"path"`
	Title     string `json:"title"`
	PageType  string `json:"page_type"`
	Summary   string `json:"summary"`
	Depth     int    `json:"depth"`
	Direction string `json:"direction"`
}

// RawSourceRecord holds indexed metadata for an archived raw/**/*.md source.
type RawSourceRecord struct {
	ID          int64  `json:"id"`
	Path        string `json:"path"`
	Title       string `json:"title"`
	SubmittedBy string `json:"submitted_by,omitempty"`
	TrustLevel  string `json:"trust_level,omitempty"`
	SourceURI   string `json:"source_uri,omitempty"`
	IngestedAt  string `json:"ingested_at,omitempty"`
	MonthBucket string `json:"month_bucket,omitempty"`
	BlobSHA256  string `json:"blob_sha256,omitempty"`
	BlobMime    string `json:"blob_mime,omitempty"`
	FileSHA256  string `json:"file_sha256"`
	LineCount   int    `json:"line_count"`
	WordCount   int    `json:"word_count"`
	Snippet     string `json:"snippet,omitempty"`
}

// ErrNotFound is returned when a requested page or alias does not exist in index.db.
var ErrNotFound = errors.New("page not found")

// RebuildStats summarizes a full index.db rebuild.
type RebuildStats struct {
	IndexedPages int `json:"indexed_pages"`
	RawFiles     int `json:"raw_files"`
	SkippedPages int `json:"skipped_pages"`
}

// RebuildFull drops all indexed content and rebuilds index.db from repoRoot.
func (db *DB) RebuildFull(ctx context.Context, repoRoot, commitSHA string) error {
	_, err := db.RebuildFullWithStats(ctx, repoRoot, commitSHA)
	return err
}

// RebuildFullWithStats drops all indexed content, rebuilds index.db from repoRoot,
// and reports indexed, raw, and skipped (unparseable) page counts.
func (db *DB) RebuildFullWithStats(ctx context.Context, repoRoot, commitSHA string) (RebuildStats, error) {
	var stats RebuildStats
	wikiFiles, rawFiles, existingTargets, err := scanAllRepoMarkdown(repoRoot)
	if err != nil {
		return stats, err
	}
	stats.RawFiles = len(rawFiles)

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM pages`); err != nil {
		return stats, fmt.Errorf("clear pages: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM raw_sources`); err != nil {
		return stats, fmt.Errorf("clear raw_sources: %w", err)
	}

	for rel, abs := range wikiFiles {
		if markdown.IsGeneratedPath(rel) {
			continue
		}
		data, rerr := os.ReadFile(abs)
		if rerr != nil {
			return stats, rerr
		}
		pg, perr := markdown.ParseWikiPage(rel, data)
		if perr != nil {
			// Fault-tolerant post-commit indexing: skip malformed files on main so server startup never crash-loops.
			stats.SkippedPages++
			continue
		}
		if err := upsertPageTx(ctx, tx, pg, func(target string) (bool, error) {
			_, ok := existingTargets[target]
			return ok, nil
		}); err != nil {
			return stats, err
		}
		stats.IndexedPages++
	}

	for rel, abs := range rawFiles {
		data, rerr := os.ReadFile(abs)
		if rerr != nil {
			return stats, rerr
		}
		if err := upsertRawSourceTx(ctx, tx, rel, data); err != nil {
			return stats, err
		}
	}

	if err := setMetaTx(ctx, tx, "indexed_commit_sha", commitSHA); err != nil {
		return stats, err
	}
	if err := setMetaTx(ctx, tx, "indexed_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
		return stats, err
	}
	if err := tx.Commit(); err != nil {
		return stats, err
	}
	return stats, nil
}

// ApplyIncremental updates index.db in O(|changes|) using ON CONFLICT(path) DO UPDATE
// (preserving pages.id for external-content FTS5 triggers) plus explicit child-row DELETE + re-insert.
// If indexed_commit_sha is empty (e.g. uninitialized or invalidated by schema migration), it falls back to RebuildFull.
func (db *DB) ApplyIncremental(ctx context.Context, repoRoot, newSHA string, changes []FileChange) error {
	var curSHA string
	qerr := db.Writer.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'indexed_commit_sha'`).Scan(&curSHA)
	if errors.Is(qerr, sql.ErrNoRows) || (qerr == nil && strings.TrimSpace(curSHA) == "") {
		return db.RebuildFull(ctx, repoRoot, newSHA)
	}
	if qerr != nil {
		return qerr
	}

	tx, err := db.Writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	targetCache := make(map[string]bool, len(changes)*4)
	resolveTarget := func(target string) (bool, error) {
		return checkTargetExists(repoRoot, target, targetCache)
	}

	affectedTargets := make([]string, 0, len(changes))
	for _, ch := range changes {
		if !strings.HasSuffix(ch.Path, ".md") {
			continue
		}
		if strings.HasPrefix(ch.Path, "raw/") {
			affectedTargets = append(affectedTargets, ch.Path)
			if ch.Status == "D" {
				if _, err := tx.ExecContext(ctx, `DELETE FROM raw_sources WHERE path = ?`, ch.Path); err != nil {
					return fmt.Errorf("delete raw source %s: %w", ch.Path, err)
				}
				continue
			}
			abs := filepath.Join(repoRoot, filepath.FromSlash(ch.Path))
			data, rerr := markdown.ReadRegularFile(abs, ch.Path)
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					_, _ = tx.ExecContext(ctx, `DELETE FROM raw_sources WHERE path = ?`, ch.Path)
					continue
				}
				return rerr
			}
			targetCache[ch.Path] = true
			if err := upsertRawSourceTx(ctx, tx, ch.Path, data); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(ch.Path, "wiki/") || markdown.IsGeneratedPath(ch.Path) {
			continue
		}
		affectedTargets = append(affectedTargets, ch.Path)
		if ch.Status == "D" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM pages WHERE path = ?`, ch.Path); err != nil {
				return fmt.Errorf("delete page %s: %w", ch.Path, err)
			}
			continue
		}
		abs := filepath.Join(repoRoot, filepath.FromSlash(ch.Path))
		data, rerr := markdown.ReadRegularFile(abs, ch.Path)
		if rerr != nil {
			return rerr
		}
		pg, perr := markdown.ParseWikiPage(ch.Path, data)
		if perr != nil {
			// Remove any stale indexed row for a corrupted file on main and continue advancing indexed_commit_sha.
			_, _ = tx.ExecContext(ctx, `DELETE FROM pages WHERE path = ?`, ch.Path)
			continue
		}
		targetCache[ch.Path] = true
		if err := upsertPageTx(ctx, tx, pg, resolveTarget); err != nil {
			return err
		}
	}

	// Recompute resolved flags for existing edges pointing at any added/deleted path.
	for _, target := range affectedTargets {
		exists, terr := resolveTarget(target)
		if terr != nil {
			return terr
		}
		resolved := 0
		if exists {
			resolved = 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE links SET resolved = ? WHERE target_path = ?`, resolved, target); err != nil {
			return fmt.Errorf("refresh link resolution for %s: %w", target, err)
		}
	}

	if err := setMetaTx(ctx, tx, "indexed_commit_sha", newSHA); err != nil {
		return err
	}
	if err := setMetaTx(ctx, tx, "indexed_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

func checkTargetExists(repoRoot, canonicalTarget string, cache map[string]bool) (bool, error) {
	if v, ok := cache[canonicalTarget]; ok {
		return v, nil
	}
	abs := filepath.Join(repoRoot, filepath.FromSlash(canonicalTarget))
	fi, err := os.Lstat(abs)
	if os.IsNotExist(err) {
		cache[canonicalTarget] = false
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", canonicalTarget)
	}
	exists := !fi.IsDir()
	cache[canonicalTarget] = exists
	return exists, nil
}

func upsertPageTx(ctx context.Context, tx *sql.Tx, pg *markdown.ParsedPage, resolveTarget func(string) (bool, error)) error {
	aliasKeys := markdown.PageAliases(pg.Path, pg.FM.Title, pg.FM.Aliases)
	aliasesText := strings.Join(append([]string(nil), pg.FM.Aliases...), " ")
	tagsText := strings.Join(pg.FM.Tags, " ")

	dir := wikiDirFromPath(pg.Path)
	// Never use INSERT OR REPLACE (rotates pages.id and breaks FTS5 rowid stability).
	_, err := tx.ExecContext(ctx, `
		INSERT INTO pages (
			path, dir, page_type, status, title, summary, created, updated,
			file_sha256, line_count, word_count, aliases_text, tags_text, body_text
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			dir          = excluded.dir,
			page_type    = excluded.page_type,
			status       = excluded.status,
			title        = excluded.title,
			summary      = excluded.summary,
			created      = excluded.created,
			updated      = excluded.updated,
			file_sha256  = excluded.file_sha256,
			line_count   = excluded.line_count,
			word_count   = excluded.word_count,
			aliases_text = excluded.aliases_text,
			tags_text    = excluded.tags_text,
			body_text    = excluded.body_text
	`, pg.Path, dir, pg.FM.Type, pg.FM.Status, pg.FM.Title, pg.FM.Summary, pg.FM.Created, pg.FM.Updated,
		pg.FileSHA256, pg.LineCount, pg.WordCount, aliasesText, tagsText, pg.PlainText)
	if err != nil {
		return fmt.Errorf("upsert page %s: %w", pg.Path, err)
	}

	// DO UPDATE preserves pages.id and does not fire ON DELETE CASCADE; clear child rows explicitly.
	for _, tbl := range []string{"aliases", "tags", "headings"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE page_path = ?", pg.Path); err != nil {
			return fmt.Errorf("clear %s for %s: %w", tbl, pg.Path, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM links WHERE source_path = ?`, pg.Path); err != nil {
		return fmt.Errorf("clear links for %s: %w", pg.Path, err)
	}

	for _, ak := range aliasKeys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO aliases(alias_norm, page_path) VALUES(?, ?)`, ak, pg.Path); err != nil {
			return fmt.Errorf("insert alias %q for %s: %w", ak, pg.Path, err)
		}
	}
	for _, tag := range pg.FM.Tags {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tags(tag, page_path) VALUES(?, ?)`, tag, pg.Path); err != nil {
			return fmt.Errorf("insert tag %q for %s: %w", tag, pg.Path, err)
		}
	}
	for _, h := range pg.Headings {
		if _, err := tx.ExecContext(ctx, `INSERT INTO headings(page_path, ordinal, level, slug, text) VALUES(?, ?, ?, ?, ?)`,
			pg.Path, h.Ordinal, h.Level, h.Slug, h.Text); err != nil {
			return fmt.Errorf("insert heading for %s: %w", pg.Path, err)
		}
	}
	ord := 0
	for _, l := range pg.Links {
		if l.Err != nil || (l.Resolved.Kind != markdown.LinkKindWiki && l.Resolved.Kind != markdown.LinkKindRaw) {
			continue
		}
		exists, terr := resolveTarget(l.Resolved.CanonicalPath)
		if terr != nil {
			return terr
		}
		resolved := 0
		if exists {
			resolved = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO links(source_path, ordinal, target_path, target_kind, fragment, link_text, resolved)
			VALUES(?, ?, ?, ?, ?, ?, ?)
		`, pg.Path, ord, l.Resolved.CanonicalPath, string(l.Resolved.Kind), l.Resolved.Fragment, l.Span.Text, resolved); err != nil {
			return fmt.Errorf("insert link for %s: %w", pg.Path, err)
		}
		ord++
	}
	return nil
}

func setMetaTx(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// GetIndexedCommitSHA returns the commit SHA recorded in meta.indexed_commit_sha.
func (db *DB) GetIndexedCommitSHA(ctx context.Context) (string, error) {
	var sha string
	err := db.Reader.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'indexed_commit_sha'`).Scan(&sha)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return sha, err
}

const pageSelectCols = `p.id, p.path, p.page_type, p.status, p.title, p.summary, p.created, p.updated, p.file_sha256, p.line_count, p.word_count`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPageRow(s rowScanner) (PageRecord, error) {
	var r PageRecord
	err := s.Scan(
		&r.ID, &r.Path, &r.PageType, &r.Status, &r.Title, &r.Summary,
		&r.Created, &r.Updated, &r.FileSHA256, &r.LineCount, &r.WordCount,
	)
	return r, err
}

func scanPageRows(rows *sql.Rows) ([]PageRecord, error) {
	var out []PageRecord
	for rows.Next() {
		r, err := scanPageRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetPageByPathOrAlias resolves a page by canonical path or unified normalized alias.
func (db *DB) GetPageByPathOrAlias(ctx context.Context, pathOrAlias string) (*PageRecord, error) {
	rec, err := scanPageRow(db.Reader.QueryRowContext(ctx,
		`SELECT `+pageSelectCols+` FROM pages p WHERE p.path = ?`, pathOrAlias))
	if errors.Is(err, sql.ErrNoRows) {
		norm := markdown.NormAlias(pathOrAlias)
		rec, err = scanPageRow(db.Reader.QueryRowContext(ctx,
			`SELECT `+pageSelectCols+` FROM aliases a JOIN pages p ON p.path = a.page_path WHERE a.alias_norm = ?`, norm))
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.Tags, err = db.queryStrings(ctx, `SELECT tag FROM tags WHERE page_path = ? ORDER BY tag`, rec.Path)
	if err != nil {
		return nil, err
	}
	rec.Aliases, err = db.queryStrings(ctx, `SELECT alias_norm FROM aliases WHERE page_path = ? ORDER BY alias_norm`, rec.Path)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// GetOutgoingLinks returns all outbound link edges originating from canonicalPath in ordinal order.
func (db *DB) GetOutgoingLinks(ctx context.Context, canonicalPath string) ([]LinkEdge, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT source_path, target_path, target_kind, fragment, link_text, resolved
		FROM links WHERE source_path = ? ORDER BY ordinal ASC
	`, canonicalPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLinks(rows)
}

// GetBacklinks returns all inbound link edges targeting canonicalPath.
func (db *DB) GetBacklinks(ctx context.Context, canonicalPath string) ([]LinkEdge, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT source_path, target_path, target_kind, fragment, link_text, resolved
		FROM links WHERE target_path = ? ORDER BY source_path, ordinal
	`, canonicalPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLinks(rows)
}

// GetNeighbors performs a bounded BFS over the wiki graph (depth capped at 2, node cap 40).
func (db *DB) GetNeighbors(ctx context.Context, canonicalPath string, depth int, direction string) ([]NeighborNode, error) {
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

	type queueItem struct {
		path  string
		depth int
		dir   string
	}
	visited := map[string]struct{}{canonicalPath: {}}
	queue := []queueItem{{path: canonicalPath, depth: 0}}
	var out []NeighborNode

	for len(queue) > 0 && len(out) < maxNodes {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= depth {
			continue
		}
		var nextItems []queueItem
		if direction == "out" || direction == "both" {
			targets, err := db.queryStrings(ctx, `SELECT DISTINCT target_path FROM links WHERE source_path = ? AND target_kind = 'wiki' AND resolved = 1 ORDER BY target_path`, cur.path)
			if err != nil {
				return nil, err
			}
			for _, t := range targets {
				nextItems = append(nextItems, queueItem{path: t, depth: cur.depth + 1, dir: "out"})
			}
		}
		if direction == "in" || direction == "both" {
			sources, err := db.queryStrings(ctx, `SELECT DISTINCT source_path FROM links WHERE target_path = ? ORDER BY source_path`, cur.path)
			if err != nil {
				return nil, err
			}
			for _, s := range sources {
				nextItems = append(nextItems, queueItem{path: s, depth: cur.depth + 1, dir: "in"})
			}
		}
		for _, nxt := range nextItems {
			if _, seen := visited[nxt.path]; seen {
				continue
			}
			visited[nxt.path] = struct{}{}
			var node NeighborNode
			err := db.Reader.QueryRowContext(ctx, `SELECT path, title, page_type, summary FROM pages WHERE path = ?`, nxt.path).
				Scan(&node.Path, &node.Title, &node.PageType, &node.Summary)
			if err != nil {
				continue
			}
			node.Depth = nxt.depth
			node.Direction = nxt.dir
			out = append(out, node)
			queue = append(queue, nxt)
			if len(out) >= maxNodes {
				break
			}
		}
	}
	return out, nil
}

// CountPages returns the total number of indexed wiki pages in index.db.
func (db *DB) CountPages(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM pages`).Scan(&n)
	return n, err
}

// CountRawSources returns the total number of indexed raw/**/*.md sources in index.db.
func (db *DB) CountRawSources(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM raw_sources`).Scan(&n)
	return n, err
}

// CountUnresolvedRedLinks returns the total number of unresolved wiki red links in index.db.
func (db *DB) CountUnresolvedRedLinks(ctx context.Context) (int, error) {
	var n int
	err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM links WHERE target_kind = 'wiki' AND resolved = 0`).Scan(&n)
	return n, err
}

// ListUnresolvedLinks returns all wiki red links (resolved = 0).
func (db *DB) ListUnresolvedLinks(ctx context.Context) ([]LinkEdge, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT source_path, target_path, target_kind, fragment, link_text, resolved
		FROM links WHERE target_kind = 'wiki' AND resolved = 0 ORDER BY target_path, source_path
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLinks(rows)
}

// ListAllPages returns all indexed wiki pages sorted by canonical path.
func (db *DB) ListAllPages(ctx context.Context) ([]PageRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `SELECT `+pageSelectCols+` FROM pages p ORDER BY p.path ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPageRows(rows)
}

// ListOneHopNeighbors returns all uncapped 1-hop undirected wiki neighbors for each path in paths
// using chunked set-based SQL queries (avoiding GetNeighbors' 40-node UI cap).
func (db *DB) ListOneHopNeighbors(ctx context.Context, paths []string) (map[string][]string, error) {
	out := make(map[string][]string, len(paths))
	if len(paths) == 0 {
		return out, nil
	}
	sets := make(map[string]map[string]struct{}, len(paths))
	addEdge := func(a, b string) {
		if a == b {
			return
		}
		if sets[a] == nil {
			sets[a] = make(map[string]struct{})
		}
		sets[a][b] = struct{}{}
	}
	const chunkSize = 400
	for i := 0; i < len(paths); i += chunkSize {
		chunk := paths[i:min(i+chunkSize, len(paths))]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for j, p := range chunk {
			args[j] = p
		}
		outRows, err := db.Reader.QueryContext(ctx, `
			SELECT DISTINCT l.source_path, l.target_path
			FROM links l
			JOIN pages p ON p.path = l.target_path
			WHERE l.target_kind = 'wiki' AND l.resolved = 1 AND l.source_path IN (`+placeholders+`)
		`, args...)
		if err != nil {
			return nil, err
		}
		for outRows.Next() {
			var src, tgt string
			if err := outRows.Scan(&src, &tgt); err != nil {
				_ = outRows.Close()
				return nil, err
			}
			addEdge(src, tgt)
		}
		if err := outRows.Close(); err != nil {
			return nil, err
		}
		inRows, err := db.Reader.QueryContext(ctx, `
			SELECT DISTINCT l.target_path, l.source_path
			FROM links l
			JOIN pages p ON p.path = l.source_path
			WHERE l.target_kind = 'wiki' AND l.resolved = 1 AND l.target_path IN (`+placeholders+`)
		`, args...)
		if err != nil {
			return nil, err
		}
		for inRows.Next() {
			var tgt, src string
			if err := inRows.Scan(&tgt, &src); err != nil {
				_ = inRows.Close()
				return nil, err
			}
			addEdge(tgt, src)
		}
		if err := inRows.Close(); err != nil {
			return nil, err
		}
	}
	for k, m := range sets {
		list := make([]string, 0, len(m))
		for n := range m {
			list = append(list, n)
		}
		slices.Sort(list)
		out[k] = list
	}
	return out, nil
}

// ListOrphans returns indexed wiki pages with zero inbound links.
func (db *DB) ListOrphans(ctx context.Context) ([]PageRecord, error) {
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT `+pageSelectCols+`
		FROM pages p
		WHERE NOT EXISTS (SELECT 1 FROM links l WHERE l.target_path = p.path)
		ORDER BY p.path
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPageRows(rows)
}

func (db *DB) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := db.Reader.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func scanLinks(rows *sql.Rows) ([]LinkEdge, error) {
	var out []LinkEdge
	for rows.Next() {
		var e LinkEdge
		var res int
		if err := rows.Scan(&e.SourcePath, &e.TargetPath, &e.TargetKind, &e.Fragment, &e.LinkText, &res); err != nil {
			return nil, err
		}
		e.Resolved = res != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func upsertRawSourceTx(ctx context.Context, tx *sql.Tx, rel string, data []byte) error {
	title := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
	var submittedBy, trustLevel, sourceURI, ingestedAt, blobSHA, blobMime string
	body := data
	if fmRaw, rbody, _, serr := markdown.SplitFrontmatter(data); serr == nil {
		body = rbody
		if rfm, derr := markdown.DecodeRawFrontmatter(fmRaw); derr == nil && rfm != nil {
			if strings.TrimSpace(rfm.Title) != "" {
				title = strings.TrimSpace(rfm.Title)
			}
			submittedBy = strings.TrimSpace(rfm.SubmittedBy)
			trustLevel = strings.TrimSpace(rfm.TrustLevel)
			sourceURI = strings.TrimSpace(rfm.SourceURI)
			ingestedAt = strings.TrimSpace(rfm.IngestedAt)
			blobSHA = strings.ToLower(strings.TrimSpace(rfm.BlobSHA256))
			blobMime = strings.TrimSpace(rfm.BlobMime)
		}
	}
	monthBucket := deriveRawMonthBucket(rel, ingestedAt)
	bodyText := strings.Join(strings.Fields(string(body)), " ")
	lineCount := countNewlines(data)
	wordCount := len(strings.Fields(bodyText))
	sha := markdown.SHA256Hex(data)

	// Preserve raw_sources.id via ON CONFLICT(path) DO UPDATE for raw_fts rowid stability.
	_, err := tx.ExecContext(ctx, `
		INSERT INTO raw_sources (
			path, title, submitted_by, trust_level, source_uri, ingested_at,
			month_bucket, blob_sha256, blob_mime, file_sha256, line_count, word_count, body_text
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path) DO UPDATE SET
			title        = excluded.title,
			submitted_by = excluded.submitted_by,
			trust_level  = excluded.trust_level,
			source_uri   = excluded.source_uri,
			ingested_at  = excluded.ingested_at,
			month_bucket = excluded.month_bucket,
			blob_sha256  = excluded.blob_sha256,
			blob_mime    = excluded.blob_mime,
			file_sha256  = excluded.file_sha256,
			line_count   = excluded.line_count,
			word_count   = excluded.word_count,
			body_text    = excluded.body_text
	`, rel, title, submittedBy, trustLevel, sourceURI, ingestedAt,
		monthBucket, blobSHA, blobMime, sha, lineCount, wordCount, bodyText)
	if err != nil {
		return fmt.Errorf("upsert raw source %s: %w", rel, err)
	}
	return nil
}

func deriveRawMonthBucket(rel, ingestedAt string) string {
	parts := strings.Split(rel, "/")
	if len(parts) >= 4 && parts[0] == "raw" && len(parts[1]) == 4 && len(parts[2]) == 2 {
		return parts[1] + "-" + parts[2]
	}
	if len(ingestedAt) >= 7 && ingestedAt[4] == '-' {
		return ingestedAt[:7]
	}
	return ""
}

func countNewlines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := 0
	for _, b := range data {
		if b == '\n' {
			n++
		}
	}
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

func scanAllRepoMarkdown(repoRoot string) (wikiFiles, rawFiles map[string]string, allTargets map[string]struct{}, err error) {
	wikiFiles = make(map[string]string)
	rawFiles = make(map[string]string)
	allTargets = make(map[string]struct{})
	for _, sub := range []string{"wiki", "raw"} {
		dir := filepath.Join(repoRoot, sub)
		fi, serr := os.Lstat(dir)
		if os.IsNotExist(serr) {
			continue
		}
		if serr != nil {
			return nil, nil, nil, serr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, nil, nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", sub)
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
				return fmt.Errorf("T1-PATH: symbolic link forbidden: %s", filepath.ToSlash(rel))
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
				return nil
			}
			rel, rerr := filepath.Rel(repoRoot, p)
			if rerr != nil {
				return rerr
			}
			slash := filepath.ToSlash(rel)
			allTargets[slash] = struct{}{}
			if sub == "wiki" {
				wikiFiles[slash] = p
			} else {
				rawFiles[slash] = p
			}
			return nil
		})
		if werr != nil {
			return nil, nil, nil, werr
		}
	}
	return wikiFiles, rawFiles, allTargets, nil
}
