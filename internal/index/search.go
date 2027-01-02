package index

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/markdown"
)

const (
	maxFTSQueryBytes = 1024
	maxFTSTokens     = 32
)

// SearchOpts configures a tiered wiki search query.
type SearchOpts struct {
	Query    string
	PageType string
	Tags     []string
	Limit    int
}

// SearchHit represents a single ranked search result.
type SearchHit struct {
	Path      string  `json:"path"`
	Title     string  `json:"title"`
	PageType  string  `json:"page_type"`
	Status    string  `json:"status"`
	Summary   string  `json:"summary"`
	Snippet   string  `json:"snippet"`
	Score     float64 `json:"score"`
	MatchTier string  `json:"match_tier"` // "exact" | "and" | "or"
}

// exactMatchScore is the positive score assigned to Tier 1 exact title/alias hits
// so SearchHit.Score is strictly positive (higher = better) across all match tiers.
const exactMatchScore = 1000.0

// SanitizeFTSTokens extracts safe, deduplicated word tokens (bounded at 1024 bytes / 32 tokens)
// from arbitrary user/LLM input, stripping FTS5 operators (:, ", -, *, (, ), ^).
func SanitizeFTSTokens(raw string) []string {
	if len(raw) > maxFTSQueryBytes {
		cut := maxFTSQueryBytes
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw = raw[:cut]
	}
	var tokens []string
	seen := make(map[string]struct{}, maxFTSTokens)
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if len(tokens) >= maxFTSTokens {
			return
		}
		if _, dup := seen[tok]; dup {
			return
		}
		seen[tok] = struct{}{}
		tokens = append(tokens, tok)
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(unicode.ToLower(r))
		} else {
			flush()
			if len(tokens) >= maxFTSTokens {
				return tokens
			}
		}
	}
	flush()
	return tokens
}

func quoteFTSToken(tok string) string {
	// Quoting every token guarantees FTS5 treats reserved words (AND/OR/NOT/NEAR) as literals.
	return `"` + strings.ReplaceAll(tok, `"`, `""`) + `"`
}

// Search executes sanitized tiered retrieval:
//  1. Exact normalized title/alias match
//  2. Implicit AND BM25 query via pages_fts with snippet()
//  3. OR fallback BM25 query when multi-word queries miss a synonym
func (db *DB) Search(ctx context.Context, opts SearchOpts) ([]SearchHit, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}

	seen := make(map[string]struct{}, limit)
	var hits []SearchHit

	// Tier 1: exact normalized title or alias match.
	norm := markdown.NormAlias(opts.Query)
	if norm != "" {
		rec, err := db.GetPageByPathOrAlias(ctx, norm)
		if err == nil && matchesFilters(rec.PageType, rec.Tags, opts.PageType, opts.Tags) {
			seen[rec.Path] = struct{}{}
			hits = append(hits, SearchHit{
				Path:      rec.Path,
				Title:     rec.Title,
				PageType:  rec.PageType,
				Status:    rec.Status,
				Summary:   rec.Summary,
				Snippet:   rec.Summary,
				Score:     exactMatchScore,
				MatchTier: "exact",
			})
		}
	}
	if len(hits) >= limit {
		return hits[:limit], nil
	}

	tokens := SanitizeFTSTokens(opts.Query)
	if len(tokens) == 0 {
		return hits, nil
	}
	quoted := make([]string, len(tokens))
	for i, t := range tokens {
		quoted[i] = quoteFTSToken(t)
	}

	// Tier 2: implicit AND BM25 query with snippet().
	andQuery := strings.Join(quoted, " ")
	andHits, err := db.queryFTS(ctx, andQuery, opts, limit, "and")
	if err != nil {
		return nil, err
	}
	for _, h := range andHits {
		if _, dup := seen[h.Path]; dup {
			continue
		}
		seen[h.Path] = struct{}{}
		hits = append(hits, h)
		if len(hits) >= limit {
			return hits, nil
		}
	}

	// Tier 3: OR BM25 fallback when multi-token AND returned fewer than limit.
	if len(quoted) > 1 && len(hits) < limit {
		orQuery := strings.Join(quoted, " OR ")
		orHits, err := db.queryFTS(ctx, orQuery, opts, limit, "or")
		if err != nil {
			return nil, err
		}
		for _, h := range orHits {
			if _, dup := seen[h.Path]; dup {
				continue
			}
			seen[h.Path] = struct{}{}
			hits = append(hits, h)
			if len(hits) >= limit {
				return hits, nil
			}
		}
	}
	return hits, nil
}

func (db *DB) queryFTS(ctx context.Context, matchExpr string, opts SearchOpts, limit int, tier string) ([]SearchHit, error) {
	var where strings.Builder
	args := []any{matchExpr}
	where.WriteString(`WHERE pages_fts MATCH ?`)
	if opts.PageType != "" {
		where.WriteString(` AND p.page_type = ?`)
		args = append(args, opts.PageType)
	}
	for _, tag := range opts.Tags {
		where.WriteString(` AND EXISTS (SELECT 1 FROM tags t WHERE t.page_path = p.path AND t.tag = ?)`)
		args = append(args, strings.ToLower(strings.TrimSpace(tag)))
	}
	args = append(args, limit)

	// Column weights for pages_fts(path, title, aliases_text, tags_text, summary, body_text):
	// path=2.0, title=10.0, aliases=8.0, tags=5.0, summary=3.0, body=1.0.
	// Negate SQLite's negative bm25() so SearchHit.Score > 0 (higher = better).
	sqlQuery := `
		SELECT p.path, p.title, p.page_type, p.status, p.summary,
		       snippet(pages_fts, -1, '[', ']', '...', 18),
		       -bm25(pages_fts, 2.0, 10.0, 8.0, 5.0, 3.0, 1.0) AS score
		FROM pages_fts
		JOIN pages p ON p.id = pages_fts.rowid
	` + where.String() + ` ORDER BY score DESC, p.path ASC LIMIT ?`

	rows, err := db.Reader.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SearchHit
	for rows.Next() {
		var h SearchHit
		if err := rows.Scan(&h.Path, &h.Title, &h.PageType, &h.Status, &h.Summary, &h.Snippet, &h.Score); err != nil {
			return nil, err
		}
		h.MatchTier = tier
		out = append(out, h)
	}
	return out, rows.Err()
}

func matchesFilters(pageType string, pageTags []string, wantType string, wantTags []string) bool {
	if wantType != "" && pageType != wantType {
		return false
	}
	if len(wantTags) == 0 {
		return true
	}
	tagSet := make(map[string]struct{}, len(pageTags))
	for _, t := range pageTags {
		tagSet[t] = struct{}{}
	}
	for _, wt := range wantTags {
		if _, ok := tagSet[strings.ToLower(strings.TrimSpace(wt))]; !ok {
			return false
		}
	}
	return true
}
