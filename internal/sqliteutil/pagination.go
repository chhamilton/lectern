package sqliteutil

import (
	"math"
	"strings"
)

// DefaultPageSize and MaxPageSize govern server-side paginated listings across index, state, and web.
const (
	DefaultPageSize = 25
	MaxPageSize     = 100
)

// NormalizePage clamps page >= 1 and perPage into [1, MaxPageSize] (defaulting non-positive perPage to DefaultPageSize).
func NormalizePage(page, perPage int) (int, int) {
	p := page
	if p < 1 {
		p = 1
	}
	pp := perPage
	if pp <= 0 {
		pp = DefaultPageSize
	} else if pp > MaxPageSize {
		pp = MaxPageSize
	}
	return p, pp
}

// TotalPages computes ceiling division of total by perPage with a minimum of 1 page.
func TotalPages(total, perPage int) int {
	if total <= 0 || perPage <= 0 {
		return 1
	}
	return (total + perPage - 1) / perPage
}

// ClampPageOffset normalizes page and perPage, clamps page into [1, TotalPages(total, perPage)]
// before multiplying to avoid integer overflow on arbitrarily large page inputs, and returns
// (clampedPage, totalPages, offset).
func ClampPageOffset(page, perPage, total int) (clampedPage, totalPages, offset int) {
	p, pp := NormalizePage(page, perPage)
	tp := TotalPages(total, pp)
	if p > tp {
		p = tp
	}
	if p-1 > math.MaxInt/pp {
		return tp, tp, (tp - 1) * pp
	}
	return p, tp, (p - 1) * pp
}

// EscapeLike escapes SQLite LIKE metacharacters (`\`, `%`, `_`) for use with `ESCAPE '\'`.
func EscapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
