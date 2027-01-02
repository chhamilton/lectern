package index

import (
	"context"
	"slices"
	"strings"
)

// FacetCount holds a filter option value, display label, and matching document count.
type FacetCount struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// PageBrowseItem represents one row in paginated wiki catalog/search results.
type PageBrowseItem struct {
	Path      string `json:"path"`
	Dir       string `json:"dir"`
	Title     string `json:"title"`
	PageType  string `json:"page_type"`
	Status    string `json:"status"`
	Summary   string `json:"summary"`
	Snippet   string `json:"snippet"`
	Updated   string `json:"updated"`
	LineCount int    `json:"line_count"`
	MatchTier string `json:"match_tier,omitempty"`
}

// BrowsePagesOpts configures paginated, filterable browsing and FTS5 search across wiki pages.
type BrowsePagesOpts struct {
	Query    string
	Dir      string
	PageType string
	Status   string
	Tag      string
	Sort     string // "updated_desc" | "title_asc" | "lines_desc" | "relevance"
	Page     int
	PerPage  int
}

// BrowsePagesResult carries paginated wiki rows plus directory, type, and status facet counts.
type BrowsePagesResult struct {
	Items      []PageBrowseItem `json:"items"`
	Total      int              `json:"total"`
	Page       int              `json:"page"`
	PerPage    int              `json:"per_page"`
	TotalPages int              `json:"total_pages"`
	Dirs       []FacetCount     `json:"dirs"`
	Types      []FacetCount     `json:"types"`
	Statuses   []FacetCount     `json:"statuses"`
}

// BrowseRawOpts configures paginated, filterable browsing and FTS5 search across raw/**/*.md sources.
type BrowseRawOpts struct {
	Query      string
	Month      string
	TrustLevel string
	HasBlob    string // "" | "yes" | "no"
	Sort       string // "ingested_desc" | "title_asc" | "relevance"
	Page       int
	PerPage    int
}

// BrowseRawResult carries paginated raw source rows plus month facet counts.
type BrowseRawResult struct {
	Items      []RawSourceRecord `json:"items"`
	Total      int               `json:"total"`
	Page       int               `json:"page"`
	PerPage    int               `json:"per_page"`
	TotalPages int               `json:"total_pages"`
	Months     []FacetCount      `json:"months"`
}

func normalizePagination(page, perPage int) (p, pp, offset int) {
	pp = perPage
	if pp <= 0 {
		pp = 25
	} else if pp < 10 {
		pp = 10
	} else if pp > 100 {
		pp = 100
	}
	p = page
	if p < 1 {
		p = 1
	}
	return p, pp, (p - 1) * pp
}

func totalPagesFor(total, perPage int) int {
	if total <= 0 || perPage <= 0 {
		return 1
	}
	return (total + perPage - 1) / perPage
}

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func wikiDirFromPath(p string) string {
	rest := strings.TrimPrefix(p, "wiki/")
	if idx := strings.IndexByte(rest, '/'); idx > 0 {
		return rest[:idx]
	}
	return ""
}

// BrowsePages returns paginated, filtered wiki pages with FTS5 search (AND with OR fallback on 0 matches)
// and directory/type/status facet counts.
func (db *DB) BrowsePages(ctx context.Context, opts BrowsePagesOpts) (*BrowsePagesResult, error) {
	page, perPage, _ := normalizePagination(opts.Page, opts.PerPage)
	res := &BrowsePagesResult{
		Page:    page,
		PerPage: perPage,
	}

	var err error
	res.Dirs, err = db.queryDirFacets(ctx)
	if err != nil {
		return nil, err
	}
	res.Types, err = db.queryColumnFacets(ctx, `SELECT page_type, COUNT(*) FROM pages GROUP BY page_type ORDER BY page_type ASC`)
	if err != nil {
		return nil, err
	}
	res.Statuses, err = db.queryColumnFacets(ctx, `SELECT status, COUNT(*) FROM pages GROUP BY status ORDER BY status ASC`)
	if err != nil {
		return nil, err
	}

	var whereParts []string
	var baseArgs []any
	if dir := strings.Trim(strings.TrimSpace(opts.Dir), "/"); dir != "" {
		whereParts = append(whereParts, `p.path LIKE ? ESCAPE '\'`)
		baseArgs = append(baseArgs, escapeLikePattern("wiki/"+dir+"/")+"%")
	}
	if pt := strings.TrimSpace(opts.PageType); pt != "" {
		whereParts = append(whereParts, `p.page_type = ?`)
		baseArgs = append(baseArgs, pt)
	}
	if st := strings.TrimSpace(opts.Status); st != "" {
		whereParts = append(whereParts, `p.status = ?`)
		baseArgs = append(baseArgs, st)
	}
	if tag := strings.ToLower(strings.TrimSpace(opts.Tag)); tag != "" {
		whereParts = append(whereParts, `EXISTS (SELECT 1 FROM tags t WHERE t.page_path = p.path AND t.tag = ?)`)
		baseArgs = append(baseArgs, tag)
	}

	q := strings.TrimSpace(opts.Query)
	if q == "" {
		whereSQL := ""
		if len(whereParts) > 0 {
			whereSQL = " WHERE " + strings.Join(whereParts, " AND ")
		}
		if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM pages p`+whereSQL, baseArgs...).Scan(&res.Total); err != nil {
			return nil, err
		}
		res.TotalPages = totalPagesFor(res.Total, perPage)
		if page > res.TotalPages {
			page = res.TotalPages
			res.Page = page
		}
		offset := (page - 1) * perPage

		orderSQL := pageBrowseOrder(opts.Sort, false)
		args := append(append([]any(nil), baseArgs...), perPage, offset)
		rows, err := db.Reader.QueryContext(ctx, `
			SELECT p.path, p.title, p.page_type, p.status, p.summary, COALESCE(p.updated, ''), p.line_count
			FROM pages p`+whereSQL+` ORDER BY `+orderSQL+` LIMIT ? OFFSET ?`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var it PageBrowseItem
			if err := rows.Scan(&it.Path, &it.Title, &it.PageType, &it.Status, &it.Summary, &it.Updated, &it.LineCount); err != nil {
				return nil, err
			}
			it.Dir = wikiDirFromPath(it.Path)
			res.Items = append(res.Items, it)
		}
		return res, rows.Err()
	}

	tokens := SanitizeFTSTokens(q)
	if len(tokens) == 0 {
		res.TotalPages = 1
		return res, nil
	}
	quoted := make([]string, len(tokens))
	for i, tok := range tokens {
		quoted[i] = quoteFTSToken(tok)
	}
	matchTier := "and"
	matchExpr := strings.Join(quoted, " ")
	countParts := append([]string{`pages_fts MATCH ?`}, whereParts...)
	countArgs := append([]any{matchExpr}, baseArgs...)
	if err := db.Reader.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pages_fts JOIN pages p ON p.id = pages_fts.rowid WHERE `+strings.Join(countParts, " AND "), countArgs...).Scan(&res.Total); err != nil {
		return nil, err
	}
	if res.Total == 0 && len(quoted) > 1 {
		matchTier = "or"
		matchExpr = strings.Join(quoted, " OR ")
		countArgs[0] = matchExpr
		if err := db.Reader.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM pages_fts JOIN pages p ON p.id = pages_fts.rowid WHERE `+strings.Join(countParts, " AND "), countArgs...).Scan(&res.Total); err != nil {
			return nil, err
		}
	}
	res.TotalPages = totalPagesFor(res.Total, perPage)
	if page > res.TotalPages {
		page = res.TotalPages
		res.Page = page
	}
	offset := (page - 1) * perPage
	if res.Total == 0 {
		return res, nil
	}

	orderSQL := pageBrowseOrder(opts.Sort, true)
	args := append(append([]any(nil), countArgs...), perPage, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT p.path, p.title, p.page_type, p.status, p.summary, COALESCE(p.updated, ''), p.line_count,
		       snippet(pages_fts, -1, '[', ']', '...', 18),
		       -bm25(pages_fts, 10.0, 8.0, 5.0, 3.0, 1.0) AS score
		FROM pages_fts
		JOIN pages p ON p.id = pages_fts.rowid
		WHERE `+strings.Join(countParts, " AND ")+` ORDER BY `+orderSQL+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			it    PageBrowseItem
			score float64
		)
		if err := rows.Scan(&it.Path, &it.Title, &it.PageType, &it.Status, &it.Summary, &it.Updated, &it.LineCount, &it.Snippet, &score); err != nil {
			return nil, err
		}
		it.Dir = wikiDirFromPath(it.Path)
		it.MatchTier = matchTier
		res.Items = append(res.Items, it)
	}
	return res, rows.Err()
}

func pageBrowseOrder(sortKey string, hasQuery bool) string {
	switch strings.ToLower(strings.TrimSpace(sortKey)) {
	case "title_asc":
		return "LOWER(p.title) ASC, p.path ASC"
	case "lines_desc":
		return "p.line_count DESC, p.path ASC"
	case "updated_desc":
		return "COALESCE(p.updated, '') DESC, LOWER(p.title) ASC, p.path ASC"
	case "relevance":
		if hasQuery {
			return "score DESC, p.path ASC"
		}
		return "COALESCE(p.updated, '') DESC, LOWER(p.title) ASC, p.path ASC"
	default:
		if hasQuery {
			return "score DESC, p.path ASC"
		}
		return "COALESCE(p.updated, '') DESC, LOWER(p.title) ASC, p.path ASC"
	}
}

// BrowseRawSources returns paginated, filtered raw/**/*.md sources with optional FTS5 search.
func (db *DB) BrowseRawSources(ctx context.Context, opts BrowseRawOpts) (*BrowseRawResult, error) {
	page, perPage, _ := normalizePagination(opts.Page, opts.PerPage)
	res := &BrowseRawResult{
		Page:    page,
		PerPage: perPage,
	}
	var err error
	res.Months, err = db.queryColumnFacets(ctx, `SELECT month_bucket, COUNT(*) FROM raw_sources WHERE month_bucket != '' GROUP BY month_bucket ORDER BY month_bucket DESC`)
	if err != nil {
		return nil, err
	}

	var whereParts []string
	var baseArgs []any
	if m := strings.TrimSpace(opts.Month); m != "" {
		whereParts = append(whereParts, `r.month_bucket = ?`)
		baseArgs = append(baseArgs, m)
	}
	if tr := strings.TrimSpace(opts.TrustLevel); tr != "" {
		whereParts = append(whereParts, `r.trust_level = ?`)
		baseArgs = append(baseArgs, tr)
	}
	switch strings.ToLower(strings.TrimSpace(opts.HasBlob)) {
	case "yes", "true", "1":
		whereParts = append(whereParts, `r.blob_sha256 != ''`)
	case "no", "false", "0":
		whereParts = append(whereParts, `r.blob_sha256 = ''`)
	}

	q := strings.TrimSpace(opts.Query)
	if q == "" {
		whereSQL := ""
		if len(whereParts) > 0 {
			whereSQL = " WHERE " + strings.Join(whereParts, " AND ")
		}
		if err := db.Reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM raw_sources r`+whereSQL, baseArgs...).Scan(&res.Total); err != nil {
			return nil, err
		}
		res.TotalPages = totalPagesFor(res.Total, perPage)
		if page > res.TotalPages {
			page = res.TotalPages
			res.Page = page
		}
		offset := (page - 1) * perPage
		orderSQL := rawBrowseOrder(opts.Sort, false)
		args := append(append([]any(nil), baseArgs...), perPage, offset)
		rows, err := db.Reader.QueryContext(ctx, `
			SELECT r.id, r.path, r.title, r.submitted_by, r.trust_level, r.source_uri,
			       r.ingested_at, r.month_bucket, r.blob_sha256, r.blob_mime, r.file_sha256,
			       r.line_count, r.word_count, ''
			FROM raw_sources r`+whereSQL+` ORDER BY `+orderSQL+` LIMIT ? OFFSET ?`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		res.Items, err = scanRawSourceRows(rows)
		return res, err
	}

	tokens := SanitizeFTSTokens(q)
	if len(tokens) == 0 {
		res.TotalPages = 1
		return res, nil
	}
	quoted := make([]string, len(tokens))
	for i, tok := range tokens {
		quoted[i] = quoteFTSToken(tok)
	}
	matchExpr := strings.Join(quoted, " ")
	countParts := append([]string{`raw_fts MATCH ?`}, whereParts...)
	countArgs := append([]any{matchExpr}, baseArgs...)
	if err := db.Reader.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM raw_fts JOIN raw_sources r ON r.id = raw_fts.rowid WHERE `+strings.Join(countParts, " AND "), countArgs...).Scan(&res.Total); err != nil {
		return nil, err
	}
	if res.Total == 0 && len(quoted) > 1 {
		matchExpr = strings.Join(quoted, " OR ")
		countArgs[0] = matchExpr
		if err := db.Reader.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM raw_fts JOIN raw_sources r ON r.id = raw_fts.rowid WHERE `+strings.Join(countParts, " AND "), countArgs...).Scan(&res.Total); err != nil {
			return nil, err
		}
	}
	res.TotalPages = totalPagesFor(res.Total, perPage)
	if page > res.TotalPages {
		page = res.TotalPages
		res.Page = page
	}
	offset := (page - 1) * perPage
	if res.Total == 0 {
		return res, nil
	}
	orderSQL := rawBrowseOrder(opts.Sort, true)
	args := append(append([]any(nil), countArgs...), perPage, offset)
	rows, err := db.Reader.QueryContext(ctx, `
		SELECT r.id, r.path, r.title, r.submitted_by, r.trust_level, r.source_uri,
		       r.ingested_at, r.month_bucket, r.blob_sha256, r.blob_mime, r.file_sha256,
		       r.line_count, r.word_count,
		       snippet(raw_fts, -1, '[', ']', '...', 18),
		       -bm25(raw_fts, 8.0, 4.0, 2.0, 1.0) AS score
		FROM raw_fts
		JOIN raw_sources r ON r.id = raw_fts.rowid
		WHERE `+strings.Join(countParts, " AND ")+` ORDER BY `+orderSQL+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			rec   RawSourceRecord
			score float64
		)
		if err := rows.Scan(&rec.ID, &rec.Path, &rec.Title, &rec.SubmittedBy, &rec.TrustLevel, &rec.SourceURI,
			&rec.IngestedAt, &rec.MonthBucket, &rec.BlobSHA256, &rec.BlobMime, &rec.FileSHA256,
			&rec.LineCount, &rec.WordCount, &rec.Snippet, &score); err != nil {
			return nil, err
		}
		res.Items = append(res.Items, rec)
	}
	return res, rows.Err()
}

func rawBrowseOrder(sortKey string, hasQuery bool) string {
	switch strings.ToLower(strings.TrimSpace(sortKey)) {
	case "title_asc":
		return "LOWER(r.title) ASC, r.path ASC"
	case "ingested_desc":
		return "r.ingested_at DESC, r.path ASC"
	case "relevance":
		if hasQuery {
			return "score DESC, r.path ASC"
		}
		return "r.ingested_at DESC, r.path ASC"
	default:
		if hasQuery {
			return "score DESC, r.path ASC"
		}
		return "r.ingested_at DESC, r.path ASC"
	}
}

func scanRawSourceRows(rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}) ([]RawSourceRecord, error) {
	var out []RawSourceRecord
	for rows.Next() {
		var rec RawSourceRecord
		if err := rows.Scan(&rec.ID, &rec.Path, &rec.Title, &rec.SubmittedBy, &rec.TrustLevel, &rec.SourceURI,
			&rec.IngestedAt, &rec.MonthBucket, &rec.BlobSHA256, &rec.BlobMime, &rec.FileSHA256,
			&rec.LineCount, &rec.WordCount, &rec.Snippet); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (db *DB) queryDirFacets(ctx context.Context) ([]FacetCount, error) {
	rows, err := db.Reader.QueryContext(ctx, `SELECT path FROM pages`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		if d := wikiDirFromPath(p); d != "" {
			counts[d]++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	dirs := make([]string, 0, len(counts))
	for d := range counts {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	out := make([]FacetCount, 0, len(dirs))
	for _, d := range dirs {
		label := humanizeDirTitle(d)
		if meta, ok := standardIndexCategoryMeta[d]; ok {
			label = meta.Title
		}
		out = append(out, FacetCount{Value: d, Label: label, Count: counts[d]})
	}
	return out, nil
}

func (db *DB) queryColumnFacets(ctx context.Context, query string) ([]FacetCount, error) {
	rows, err := db.Reader.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FacetCount
	for rows.Next() {
		var fc FacetCount
		if err := rows.Scan(&fc.Value, &fc.Count); err != nil {
			return nil, err
		}
		fc.Label = fc.Value
		out = append(out, fc)
	}
	return out, rows.Err()
}
