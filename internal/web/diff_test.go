package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/schema"
)

func TestBuildReviewFileViews_TableCodeListRefLinksAndAnchors(t *testing.T) {
	mr := NewMarkdownRenderer()
	base := strings.Join([]string{
		"---",
		"title: Engine",
		"status: stub",
		"tags:",
		"  - db",
		"old_key: drop-me",
		"---",
		"# Engine",
		"",
		"Intro referencing [Spec][spec-ref] and [New Page](new-page.md).",
		"",
		"1. First step",
		"2. Second step",
		"3. Third step",
		"4. Fourth step",
		"5. Fifth step",
		"",
		"| Col A | Col B |",
		"| --- | --- |",
		"| r1 | v1 |",
		"| r2 | v2 |",
		"| r3 | v3 |",
		"| r4 | v4 |",
		"| r5 | v5 |",
		"",
		"```go",
		"fmt.Println(\"old\")",
		"```",
		"",
		"Old link [Docs](https://old.example/doc).",
		"",
		"[spec-ref]: https://spec.example/v1",
		"",
	}, "\n")
	prop := strings.Join([]string{
		"---",
		"title: Engine",
		"status: active",
		"tags:",
		"  - db",
		"  - core",
		"new_key: hello",
		"---",
		"# Engine",
		"",
		"Intro referencing [Spec][spec-ref] and [New Page](new-page.md).",
		"",
		"1. First step",
		"2. Second step",
		"3. Third step changed",
		"4. Fourth step",
		"5. Fifth step",
		"",
		"| Col A | Col B |",
		"| --- | --- |",
		"| r1 | v1 |",
		"| r2 | v2 |",
		"| r3 | v3-new |",
		"| r4 | v4 |",
		"| r5 | v5 |",
		"",
		"```go",
		"fmt.Println(\"new\")",
		"```",
		"",
		"Old link [Docs](https://new.example/doc).",
		"",
		"[spec-ref]: https://spec.example/v1",
		"",
	}, "\n")

	diff := &ReviewDetail{
		ReviewItem: ReviewItem{ChangeID: "rev-1"},
		Files: []ReviewFileSnapshot{
			{
				Path:        "wiki/concepts/engine.md",
				ChangeType:  "modified",
				BaseRaw:     base,
				ProposedRaw: prop,
			},
			{
				Path:        "wiki/concepts/new-page.md",
				ChangeType:  "added",
				ProposedRaw: "# New Page\n\nBody.\n",
			},
			{
				Path:        "raw/2026/12/src.md",
				ChangeType:  "added",
				ProposedRaw: "# Raw\n\nImmutable.\n",
			},
			{
				Path:       "wiki/concepts/huge.md",
				ChangeType: "modified",
				Oversized:  true,
			},
		},
	}

	views := buildReviewFileViews(mr, diff, "", schema.DefaultPolicy())
	if len(views) != 4 {
		t.Fatalf("expected 4 file views, got %d", len(views))
	}
	eng := views[0]
	if !eng.CanComment || !eng.IsMarkdown || !eng.HasFrontmatter || !eng.HasFrontmatterDelta {
		t.Fatalf("unexpected engine metadata: can=%v md=%v fm=%v delta=%v", eng.CanComment, eng.IsMarkdown, eng.HasFrontmatter, eng.HasFrontmatterDelta)
	}
	// Frontmatter statuses: status modified, tags modified, old_key deleted, new_key added, title equal.
	fmStatus := make(map[string]string)
	for _, r := range eng.Frontmatter {
		fmStatus[r.Key] = r.Status
	}
	if fmStatus["status"] != "modified" || fmStatus["old_key"] != "deleted" || fmStatus["new_key"] != "added" || fmStatus["title"] != "equal" {
		t.Fatalf("unexpected frontmatter delta statuses: %+v", fmStatus)
	}

	var allRight, allLeft strings.Builder
	var sawTable, sawOL, sawCode, sawHrefBadge, sawInReviewAnchor, sawRefLink bool
	for _, row := range eng.FormattedRows {
		l := string(row.LeftHTML)
		r := string(row.RightHTML)
		allLeft.WriteString(l)
		allRight.WriteString(r)
		if strings.Contains(r, "<thead>") && strings.Contains(r, "diff-add") && strings.Contains(r, "v3") {
			sawTable = true
		}
		if strings.Contains(r, `<li value="3"`) && strings.Contains(r, `value="5"`) {
			sawOL = true
		}
		if strings.Contains(r, "<code") && strings.Contains(r, `diff-tok-add`) && strings.Contains(r, "new") {
			sawCode = true
		}
		if strings.Contains(r, "diff-href-badge") && strings.Contains(r, "https://new.example/doc") {
			sawHrefBadge = true
		}
		if strings.Contains(r, `href="#review-file-wiki-concepts-new-page-md"`) {
			sawInReviewAnchor = true
		}
		if strings.Contains(r, `href="https://spec.example/v1"`) {
			sawRefLink = true
		}
	}
	if !sawTable {
		t.Fatalf("expected GFM table diff keeping thead with row add class; right=\n%s", allRight.String())
	}
	if !sawOL {
		t.Fatalf("expected <ol> <li value=N> stamping across list diff; right=\n%s", allRight.String())
	}
	if !sawCode {
		t.Fatalf("expected fenced code block diff; right=\n%s", allRight.String())
	}
	if !sawHrefBadge {
		t.Fatalf("expected [href: old -> new] badge; right=\n%s", allRight.String())
	}
	if !sawInReviewAnchor {
		t.Fatalf("expected link to newly added sibling page rewritten to #review-file-...; right=\n%s", allRight.String())
	}
	if !sawRefLink {
		t.Fatalf("expected reference link [Spec][spec-ref] preserved via full-blob render; right=\n%s", allRight.String())
	}

	// Immutable raw/ file must disallow comments; oversized file skips inline panes.
	if views[2].CanComment {
		t.Fatalf("expected raw/ file CanComment == false")
	}
	if !views[3].Oversized || len(views[3].RawRows) != 0 {
		t.Fatalf("expected oversized file to skip inline diff rows")
	}
	if !strings.Contains(eng.UnifiedPatch, "@@") || len(eng.UnifiedRows) == 0 {
		t.Fatalf("expected unified patch and rows for engine.md")
	}
}

func TestDiffXSSSafetyTruncationFoldingAndFallback(t *testing.T) {
	mr := NewMarkdownRenderer()
	// 1. Intraline diff & formatted diff must neutralize raw HTML/script payloads.
	lh, rh := renderIntralineDiff(`<script>alert(1)</script> old`, `<img src=x onerror=alert(2)> new`)
	if strings.Contains(string(lh), "<script") || strings.Contains(string(rh), "<img") {
		t.Fatalf("XSS payload leaked in intraline diff: left=%q right=%q", lh, rh)
	}
	if !strings.Contains(string(lh), "&lt;") || !strings.Contains(string(lh), "&gt;") ||
		!strings.Contains(string(rh), "&lt;") || !strings.Contains(string(rh), "&gt;") {
		t.Fatalf("expected escaped HTML entities in intraline diff: left=%q right=%q", lh, rh)
	}

	fmtRows, _ := buildFormattedSideBySide(mr, "wiki/concepts/xss.md", "Hello <script>bad()</script> world\n", "Hello [click](javascript:alert(1)) safe\n", nil, false)
	for _, r := range fmtRows {
		if strings.Contains(string(r.LeftHTML), "<script") || strings.Contains(string(r.RightHTML), "javascript:") {
			t.Fatalf("XSS leaked in formatted SxS row: %+v", r)
		}
	}

	// 2. Large file (>800 lines) truncates by default and expands with ?full=0 / ?full=all.
	var sb strings.Builder
	for i := 1; i <= 900; i++ {
		fmt.Fprintf(&sb, "Paragraph line %d.\n\n", i)
	}
	bigBase := sb.String()
	bigProp := strings.Replace(bigBase, "Paragraph line 2.", "Paragraph line 2 edited.", 1)
	bigDiff := &ReviewDetail{
		ReviewItem: ReviewItem{ChangeID: "rev-big"},
		Files:      []ReviewFileSnapshot{{Path: "wiki/concepts/big.md", ChangeType: "modified", BaseRaw: bigBase, ProposedRaw: bigProp}},
	}
	truncViews := buildReviewFileViews(mr, bigDiff, "", schema.DefaultPolicy())
	if !truncViews[0].Truncated || !strings.Contains(truncViews[0].FullURL, "full=0") {
		t.Fatalf("expected truncation on 900-paragraph file, got %+v", truncViews[0].Truncated)
	}
	var sawRawFold, sawFmtFold bool
	for _, r := range truncViews[0].RawRows {
		if r.Kind == "fold" && r.FoldCount > 0 {
			sawRawFold = true
		}
	}
	for _, r := range truncViews[0].FormattedRows {
		if r.Kind == "fold" && r.FoldCount > 0 {
			sawFmtFold = true
		}
	}
	if !sawRawFold || !sawFmtFold {
		t.Fatalf("expected fold dividers in raw (%v) and formatted (%v) diffs", sawRawFold, sawFmtFold)
	}
	fullViews := buildReviewFileViews(mr, bigDiff, "0", schema.DefaultPolicy())
	if fullViews[0].Truncated {
		t.Fatalf("expected ?full=0 to disable truncation")
	}

	// 3. Fallback when Files is empty preserves UnifiedDiff lines.
	fallback := buildReviewFileViews(mr, &ReviewDetail{
		UnifiedDiff: "--- a/wiki/a.md\n+++ b/wiki/a.md\n@@ -1,2 +1,2 @@\n same\n-old\n+added line\n",
	}, "", schema.DefaultPolicy())
	if len(fallback) != 1 || !fallback[0].FallbackOnly || fallback[0].AddedLines != 1 || fallback[0].DeletedLines != 1 {
		t.Fatalf("unexpected fallback view: %+v", fallback)
	}
	foundAdded := false
	for _, ur := range fallback[0].UnifiedRows {
		if strings.Contains(ur.Text, "added line") {
			foundAdded = true
		}
	}
	if !foundAdded {
		t.Fatalf("expected fallback unified rows to contain 'added line'")
	}

	// 4. Duplicate path slugging and non-markdown files + edge helpers.
	if got := slugForAnchor("///"); got != "file" {
		t.Fatalf("slugForAnchor fallback = %q", got)
	}
	dup := buildReviewFileViews(mr, &ReviewDetail{
		Files: []ReviewFileSnapshot{
			{Path: "wiki/concepts/same.md", ChangeType: "added", ProposedRaw: "a\n"},
			{Path: "wiki/concepts/same.md", ChangeType: "modified", BaseRaw: "a\n", ProposedRaw: "b\n"},
			{Path: "notes.txt", ChangeType: "modified", BaseRaw: "alpha\nbeta\n", ProposedRaw: "alpha\ngamma\ndelta\n"},
		},
	}, "all", schema.DefaultPolicy())
	if dup[0].Slug == dup[1].Slug {
		t.Fatalf("expected unique slugs for duplicate paths, got %q", dup[0].Slug)
	}
	if dup[2].IsMarkdown {
		t.Fatalf("expected notes.txt IsMarkdown == false")
	}

	// 5. Large diff DP guard triggers cleanly without hanging.
	var aLines, bLines []string
	for i := 0; i < 1500; i++ {
		aLines = append(aLines, fmt.Sprintf("a-%d", i))
		bLines = append(bLines, fmt.Sprintf("b-%d", i))
	}
	edits := diffLines(aLines, bLines)
	if len(edits) != 3000 {
		t.Fatalf("expected DP fallback delete+insert edits = 3000, got %d", len(edits))
	}

	// 6. Test table/list sub-folding directly for >2 unchanged rows/items and nested lists fallback.
	tblBase := "| K | V |\n| - | - |\n| a | 1 |\n| b | 2 |\n| c | 3 |\n| d | 4 |\n| e | 5 |\n| f | 6 |\n| g | 7 |\n"
	tblProp := strings.Replace(tblBase, "| g | 7 |", "| g | 77 |", 1)
	tRows, _ := buildFormattedSideBySide(mr, "wiki/concepts/tbl.md", tblBase, tblProp, nil, false)
	if len(tRows) != 1 || !strings.Contains(string(tRows[0].RightHTML), "data-subfold-expand") || !strings.Contains(string(tRows[0].RightHTML), "diff-sub-hidden") {
		t.Fatalf("expected sub-folded table rows, got %+v", tRows)
	}
	lstBase := "1. one\n2. two\n3. three\n4. four\n5. five\n6. six\n7. seven\n"
	lstProp := strings.Replace(lstBase, "7. seven", "7. seven-new", 1)
	lRows, _ := buildFormattedSideBySide(mr, "wiki/concepts/lst.md", lstBase, lstProp, nil, false)
	if len(lRows) != 1 || !strings.Contains(string(lRows[0].RightHTML), "data-subfold-expand") || !strings.Contains(string(lRows[0].RightHTML), `value="7"`) {
		t.Fatalf("expected sub-folded ordered list with value=7, got %+v", lRows)
	}
	nestedBase := "- parent\n  - child a\n- other\n"
	nestedProp := "- parent\n  - child b\n- other\n"
	nRows, _ := buildFormattedSideBySide(mr, "wiki/concepts/nest.md", nestedBase, nestedProp, nil, false)
	if len(nRows) != 1 || strings.Contains(string(nRows[0].RightHTML), "data-subfold-expand") {
		t.Fatalf("expected nested list to fall back without sub-folding, got %+v", nRows)
	}
}
