package web

import (
	"html/template"
	"net/url"
	"strconv"
	"strings"
)

// MarkdownBox drives the universal Formatted (default) | Raw + Copy viewer partial.
type MarkdownBox struct {
	ID          string
	Title       string
	Subtitle    string
	Formatted   template.HTML
	RawMarkdown string
	ExtraLink   string
	ExtraLabel  string
	Compact     bool
}

// PageLink represents a single control inside pagination_nav.
type PageLink struct {
	Label    string
	URL      string
	Current  bool
	Disabled bool
}

// PaginationView holds range counters and bookmarkable GET page links.
type PaginationView struct {
	Total      int
	Start      int
	End        int
	Page       int
	TotalPages int
	Links      []PageLink
}

func parsePageParams(q url.Values) (page, perPage int) {
	page = 1
	if p, err := strconv.Atoi(strings.TrimSpace(q.Get("page"))); err == nil && p > 0 {
		page = p
	}
	perPage = 25
	if pp, err := strconv.Atoi(strings.TrimSpace(q.Get("per_page"))); err == nil && pp > 0 {
		switch {
		case pp < 10:
			perPage = 10
		case pp > 100:
			perPage = 100
		default:
			perPage = pp
		}
	}
	return page, perPage
}

func buildPageURL(basePath string, baseQ url.Values, overrides map[string]string) string {
	cloned := make(url.Values, len(baseQ)+len(overrides))
	for k, vals := range baseQ {
		cp := make([]string, len(vals))
		copy(cp, vals)
		cloned[k] = cp
	}
	for k, v := range overrides {
		if v == "" {
			cloned.Del(k)
		} else {
			cloned.Set(k, v)
		}
	}
	enc := cloned.Encode()
	if enc == "" {
		return basePath
	}
	return basePath + "?" + enc
}

func buildPaginationView(basePath string, q url.Values, total, page, perPage int) PaginationView {
	if perPage <= 0 {
		perPage = 25
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	if page < 1 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}
	start, end := 0, 0
	if total > 0 {
		start = (page-1)*perPage + 1
		end = min(page*perPage, total)
	}
	pv := PaginationView{
		Total:      total,
		Start:      start,
		End:        end,
		Page:       page,
		TotalPages: totalPages,
	}
	if totalPages <= 1 {
		return pv
	}

	prevURL := ""
	if page > 1 {
		prevURL = buildPageURL(basePath, q, map[string]string{"page": strconv.Itoa(page - 1)})
	}
	pv.Links = append(pv.Links, PageLink{Label: "Prev", URL: prevURL, Disabled: page <= 1})

	winStart := max(1, page-2)
	winEnd := min(totalPages, page+2)
	if winStart > 1 {
		pv.Links = append(pv.Links, PageLink{Label: "1", URL: buildPageURL(basePath, q, map[string]string{"page": "1"})})
		if winStart > 2 {
			pv.Links = append(pv.Links, PageLink{Label: "...", Disabled: true})
		}
	}
	for p := winStart; p <= winEnd; p++ {
		pv.Links = append(pv.Links, PageLink{
			Label:   strconv.Itoa(p),
			URL:     buildPageURL(basePath, q, map[string]string{"page": strconv.Itoa(p)}),
			Current: p == page,
		})
	}
	if winEnd < totalPages {
		if winEnd < totalPages-1 {
			pv.Links = append(pv.Links, PageLink{Label: "...", Disabled: true})
		}
		pv.Links = append(pv.Links, PageLink{Label: strconv.Itoa(totalPages), URL: buildPageURL(basePath, q, map[string]string{"page": strconv.Itoa(totalPages)})})
	}

	nextURL := ""
	if page < totalPages {
		nextURL = buildPageURL(basePath, q, map[string]string{"page": strconv.Itoa(page + 1)})
	}
	pv.Links = append(pv.Links, PageLink{Label: "Next", URL: nextURL, Disabled: page >= totalPages})
	return pv
}
