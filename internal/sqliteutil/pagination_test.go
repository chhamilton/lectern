package sqliteutil

import (
	"math"
	"testing"
)

func TestPaginationHelpersAndEscapeLike(t *testing.T) {
	p, pp := NormalizePage(0, 0)
	if p != 1 || pp != DefaultPageSize {
		t.Fatalf("NormalizePage(0,0) = (%d, %d)", p, pp)
	}
	p, pp = NormalizePage(-5, 999)
	if p != 1 || pp != MaxPageSize {
		t.Fatalf("NormalizePage(-5,999) = (%d, %d)", p, pp)
	}
	if tp := TotalPages(0, 25); tp != 1 {
		t.Fatalf("TotalPages(0,25) = %d", tp)
	}
	if tp := TotalPages(51, 25); tp != 3 {
		t.Fatalf("TotalPages(51,25) = %d", tp)
	}
	// Overflow-safe clamping on math.MaxInt page input.
	cp, tp, off := ClampPageOffset(math.MaxInt, 25, 60)
	if cp != 3 || tp != 3 || off != 50 {
		t.Fatalf("ClampPageOffset(MaxInt,25,60) = (%d, %d, %d)", cp, tp, off)
	}
	if got := EscapeLike(`100%_a\b`); got != `100\%\_a\\b` {
		t.Fatalf("EscapeLike = %q", got)
	}
}
