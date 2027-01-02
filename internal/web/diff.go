package web

import (
	"fmt"
	"html"
	"html/template"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"gopkg.in/yaml.v3"
)

const (
	rawDiffContextLines        = 3
	formattedDiffContextBlocks = 1
	maxDefaultDiffLines        = 800
	maxDiffDPCells             = 2_000_000
	maxDiffFrontmatterBytes    = 64 << 10
	maxYAMLDepth               = 6
	maxCopyBufferBytes         = 256 << 10
)

// FrontmatterDeltaRow captures one YAML frontmatter key comparison between base and proposed versions.
type FrontmatterDeltaRow struct {
	Key         string
	BaseVal     string
	ProposedVal string
	Status      string // "equal" | "modified" | "added" | "deleted"
}

// RawDiffRow represents one aligned side-by-side line, fold divider, or truncation divider in the Raw SxS diff view.
type RawDiffRow struct {
	Kind       string // "equal" | "replace" | "delete" | "insert" | "fold" | "truncated"
	LeftLine   int
	RightLine  int
	LeftHTML   template.HTML
	RightHTML  template.HTML
	FoldGroup  int
	FoldCount  int
	Hidden     bool
	AnchorLine int
	AnchorSide string // "left" | "right"
}

// UnifiedDiffRow represents one line or hunk header in the Raw Unified diff view.
type UnifiedDiffRow struct {
	Kind    string // "hunk" | "equal" | "add" | "del"
	OldLine int
	NewLine int
	Prefix  string
	Text    string
}

// ReviewFileView holds dual-mode diff data for one changed file on /reviews/{id}.
type ReviewFileView struct {
	Index               int
	Path                string
	OldPath             string
	Slug                string
	ChangeType          string // "added" | "modified" | "deleted" | "renamed"
	AddedLines          int
	DeletedLines        int
	CanComment          bool
	CanCommentLines     bool
	IsMarkdown          bool
	FallbackOnly        bool
	Oversized           bool
	Binary              bool
	Truncated           bool
	TruncatedNotice     string
	FullURL             string
	ProposedRaw         string
	UnifiedPatch        string
	Frontmatter         []FrontmatterDeltaRow
	HasFrontmatter      bool
	HasFrontmatterDelta bool
	FormattedRows       []FormattedBlockRow
	RawRows             []RawDiffRow
	UnifiedRows         []UnifiedDiffRow
}

type lineEditOp int

const (
	opEqual lineEditOp = iota
	opDelete
	opInsert
)

type lineEdit struct {
	op       lineEditOp
	leftIdx  int
	rightIdx int
	text     string
}

var nonSlugCharsRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugForAnchor(p string) string {
	s := strings.ToLower(strings.TrimSpace(p))
	s = nonSlugCharsRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "file"
	}
	return s
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func splitForDiff(raw string) (fmMap map[string]string, fmOrder []string, body string, bodyStartLine int, hasFM bool) {
	if raw == "" {
		return nil, nil, "", 1, false
	}
	fmRaw, bodyBytes, bodyOffset, err := markdown.SplitFrontmatter([]byte(raw))
	if err != nil {
		return nil, nil, raw, 1, false
	}
	bodyStartLine = 1 + strings.Count(raw[:bodyOffset], "\n")
	fmMap = make(map[string]string)
	if len(fmRaw) > maxDiffFrontmatterBytes {
		return fmMap, fmOrder, string(bodyBytes), bodyStartLine, true
	}

	var doc yaml.Node
	if uerr := yaml.Unmarshal(fmRaw, &doc); uerr == nil && doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 && doc.Content[0].Kind == yaml.MappingNode {
		mapping := doc.Content[0]
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			k := mapping.Content[i].Value
			v := formatYAMLNodeDepth(mapping.Content[i+1], 0)
			if _, exists := fmMap[k]; !exists {
				fmOrder = append(fmOrder, k)
			}
			fmMap[k] = v
		}
	}
	return fmMap, fmOrder, string(bodyBytes), bodyStartLine, true
}

func formatYAMLNode(n *yaml.Node) string {
	return formatYAMLNodeDepth(n, 0)
}

func formatYAMLNodeDepth(n *yaml.Node, depth int) string {
	if n == nil {
		return ""
	}
	if depth > maxYAMLDepth {
		return "(nested)"
	}
	switch n.Kind {
	case yaml.AliasNode:
		return "(alias)"
	case yaml.ScalarNode:
		return n.Value
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return "[]"
		}
		limit := min(len(n.Content), 32)
		parts := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			parts = append(parts, formatYAMLNodeDepth(n.Content[i], depth+1))
		}
		if len(n.Content) > limit {
			parts = append(parts, "...")
		}
		return strings.Join(parts, ", ")
	case yaml.MappingNode:
		if len(n.Content) == 0 {
			return "{}"
		}
		limit := min(len(n.Content)/2, 16)
		parts := make([]string, 0, limit+1)
		for i := 0; i < limit; i++ {
			k := n.Content[i*2].Value
			v := formatYAMLNodeDepth(n.Content[i*2+1], depth+1)
			parts = append(parts, k+": "+v)
		}
		if len(n.Content)/2 > limit {
			parts = append(parts, "...")
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		return ""
	}
}

func buildFrontmatterDelta(baseRaw, propRaw string) (rows []FrontmatterDeltaRow, hasAnyFM bool, hasDelta bool) {
	baseMap, baseOrder, _, _, baseHas := splitForDiff(baseRaw)
	propMap, propOrder, _, _, propHas := splitForDiff(propRaw)
	if !baseHas && !propHas {
		return nil, false, false
	}
	seen := make(map[string]bool)
	keys := make([]string, 0, len(baseOrder)+len(propOrder))
	for _, k := range baseOrder {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for _, k := range propOrder {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	rows = make([]FrontmatterDeltaRow, 0, len(keys))
	for _, k := range keys {
		bv, bOK := baseMap[k]
		pv, pOK := propMap[k]
		status := "equal"
		switch {
		case !bOK && pOK:
			status = "added"
			hasDelta = true
		case bOK && !pOK:
			status = "deleted"
			hasDelta = true
		case bv != pv:
			status = "modified"
			hasDelta = true
		}
		rows = append(rows, FrontmatterDeltaRow{
			Key:         k,
			BaseVal:     bv,
			ProposedVal: pv,
			Status:      status,
		})
	}
	return rows, true, hasDelta
}

// diffLines performs a prefix/suffix-trimmed LCS diff with a bounded DP guard for very large inputs.
func diffLines(baseLines, propLines []string) []lineEdit {
	n, m := len(baseLines), len(propLines)
	prefix := 0
	for prefix < n && prefix < m && baseLines[prefix] == propLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < n-prefix && suffix < m-prefix && baseLines[n-1-suffix] == propLines[m-1-suffix] {
		suffix++
	}

	out := make([]lineEdit, 0, max(n, m))
	for i := 0; i < prefix; i++ {
		out = append(out, lineEdit{op: opEqual, leftIdx: i, rightIdx: i, text: baseLines[i]})
	}

	midN := n - prefix - suffix
	midM := m - prefix - suffix
	if midN > 0 || midM > 0 {
		if midN == 0 {
			for j := 0; j < midM; j++ {
				out = append(out, lineEdit{op: opInsert, leftIdx: -1, rightIdx: prefix + j, text: propLines[prefix+j]})
			}
		} else if midM == 0 {
			for i := 0; i < midN; i++ {
				out = append(out, lineEdit{op: opDelete, leftIdx: prefix + i, rightIdx: -1, text: baseLines[prefix+i]})
			}
		} else if midN*midM > maxDiffDPCells {
			for i := 0; i < midN; i++ {
				out = append(out, lineEdit{op: opDelete, leftIdx: prefix + i, rightIdx: -1, text: baseLines[prefix+i]})
			}
			for j := 0; j < midM; j++ {
				out = append(out, lineEdit{op: opInsert, leftIdx: -1, rightIdx: prefix + j, text: propLines[prefix+j]})
			}
		} else {
			dp := make([]int32, (midN+1)*(midM+1))
			stride := midM + 1
			for i := midN - 1; i >= 0; i-- {
				a := baseLines[prefix+i]
				row := i * stride
				nextRow := (i + 1) * stride
				for j := midM - 1; j >= 0; j-- {
					if a == propLines[prefix+j] {
						dp[row+j] = dp[nextRow+j+1] + 1
					} else if dp[nextRow+j] >= dp[row+j+1] {
						dp[row+j] = dp[nextRow+j]
					} else {
						dp[row+j] = dp[row+j+1]
					}
				}
			}
			i, j := 0, 0
			for i < midN && j < midM {
				if baseLines[prefix+i] == propLines[prefix+j] {
					out = append(out, lineEdit{op: opEqual, leftIdx: prefix + i, rightIdx: prefix + j, text: baseLines[prefix+i]})
					i++
					j++
				} else if dp[(i+1)*stride+j] >= dp[i*stride+j+1] {
					out = append(out, lineEdit{op: opDelete, leftIdx: prefix + i, rightIdx: -1, text: baseLines[prefix+i]})
					i++
				} else {
					out = append(out, lineEdit{op: opInsert, leftIdx: -1, rightIdx: prefix + j, text: propLines[prefix+j]})
					j++
				}
			}
			for ; i < midN; i++ {
				out = append(out, lineEdit{op: opDelete, leftIdx: prefix + i, rightIdx: -1, text: baseLines[prefix+i]})
			}
			for ; j < midM; j++ {
				out = append(out, lineEdit{op: opInsert, leftIdx: -1, rightIdx: prefix + j, text: propLines[prefix+j]})
			}
		}
	}

	for s := 0; s < suffix; s++ {
		li := n - suffix + s
		ri := m - suffix + s
		out = append(out, lineEdit{op: opEqual, leftIdx: li, rightIdx: ri, text: baseLines[li]})
	}
	return out
}

func tokenizeForIntraline(s string) []string {
	if s == "" {
		return nil
	}
	runes := []rune(s)
	var toks []string
	start := 0
	kind := func(r rune) int {
		switch {
		case unicode.IsSpace(r):
			return 0
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			return 1
		default:
			return 2
		}
	}
	cur := kind(runes[0])
	for i := 1; i < len(runes); i++ {
		k := kind(runes[i])
		if k != cur || k == 2 {
			toks = append(toks, string(runes[start:i]))
			start = i
			cur = k
		}
	}
	toks = append(toks, string(runes[start:]))
	return toks
}

func renderIntralineDiff(left, right string) (template.HTML, template.HTML) {
	if left == right {
		esc := template.HTML(html.EscapeString(left))
		return esc, esc
	}
	lt := tokenizeForIntraline(left)
	rt := tokenizeForIntraline(right)
	edits := diffLines(lt, rt)

	var lb, rb strings.Builder
	var delBuf, insBuf strings.Builder
	flushDel := func() {
		if delBuf.Len() > 0 {
			lb.WriteString(`<del class="diff-tok-del">`)
			lb.WriteString(html.EscapeString(delBuf.String()))
			lb.WriteString(`</del>`)
			delBuf.Reset()
		}
	}
	flushIns := func() {
		if insBuf.Len() > 0 {
			rb.WriteString(`<ins class="diff-tok-add">`)
			rb.WriteString(html.EscapeString(insBuf.String()))
			rb.WriteString(`</ins>`)
			insBuf.Reset()
		}
	}

	for _, e := range edits {
		switch e.op {
		case opEqual:
			flushDel()
			flushIns()
			esc := html.EscapeString(e.text)
			lb.WriteString(esc)
			rb.WriteString(esc)
		case opDelete:
			delBuf.WriteString(e.text)
		case opInsert:
			insBuf.WriteString(e.text)
		}
	}
	flushDel()
	flushIns()
	return template.HTML(lb.String()), template.HTML(rb.String())
}

func pairRawEdits(edits []lineEdit) (raw []RawDiffRow, added, deleted int) {
	for i := 0; i < len(edits); {
		e := edits[i]
		if e.op == opEqual {
			esc := template.HTML(html.EscapeString(e.text))
			raw = append(raw, RawDiffRow{
				Kind:       "equal",
				LeftLine:   e.leftIdx + 1,
				RightLine:  e.rightIdx + 1,
				LeftHTML:   esc,
				RightHTML:  esc,
				AnchorLine: e.rightIdx + 1,
				AnchorSide: "right",
			})
			i++
			continue
		}
		var dels, ins []lineEdit
		for i < len(edits) && edits[i].op == opDelete {
			dels = append(dels, edits[i])
			i++
		}
		for i < len(edits) && edits[i].op == opInsert {
			ins = append(ins, edits[i])
			i++
		}
		deleted += len(dels)
		added += len(ins)
		pairs := min(len(dels), len(ins))
		for k := 0; k < pairs; k++ {
			lh, rh := renderIntralineDiff(dels[k].text, ins[k].text)
			raw = append(raw, RawDiffRow{
				Kind:       "replace",
				LeftLine:   dels[k].leftIdx + 1,
				RightLine:  ins[k].rightIdx + 1,
				LeftHTML:   lh,
				RightHTML:  rh,
				AnchorLine: ins[k].rightIdx + 1,
				AnchorSide: "right",
			})
		}
		for k := pairs; k < len(dels); k++ {
			raw = append(raw, RawDiffRow{
				Kind:       "delete",
				LeftLine:   dels[k].leftIdx + 1,
				LeftHTML:   template.HTML(html.EscapeString(dels[k].text)),
				AnchorLine: dels[k].leftIdx + 1,
				AnchorSide: "left",
			})
		}
		for k := pairs; k < len(ins); k++ {
			raw = append(raw, RawDiffRow{
				Kind:       "insert",
				RightLine:  ins[k].rightIdx + 1,
				RightHTML:  template.HTML(html.EscapeString(ins[k].text)),
				AnchorLine: ins[k].rightIdx + 1,
				AnchorSide: "right",
			})
		}
	}
	return raw, added, deleted
}

func buildRawSideBySide(baseRaw, propRaw string, showFull bool) (rows []RawDiffRow, added, deleted int, truncated bool) {
	baseLines := splitLines(baseRaw)
	propLines := splitLines(propRaw)
	edits := diffLines(baseLines, propLines)
	allRows, added, deleted := pairRawEdits(edits)
	if len(allRows) == 0 {
		return nil, added, deleted, false
	}

	// Mark lines within ±rawDiffContextLines of any change BEFORE truncation so edits past line 800 keep full context.
	visible := make([]bool, len(allRows))
	hasChange := false
	for i, r := range allRows {
		if r.Kind != "equal" {
			hasChange = true
			lo := max(0, i-rawDiffContextLines)
			hi := min(len(allRows)-1, i+rawDiffContextLines)
			for j := lo; j <= hi; j++ {
				visible[j] = true
			}
		}
	}
	if !hasChange {
		for i := 0; i < min(len(allRows), rawDiffContextLines*2); i++ {
			visible[i] = true
		}
	}

	capUnchanged := !showFull && max(len(baseLines), len(propLines)) > maxDefaultDiffLines
	isFar := func(i int) bool {
		return capUnchanged && !visible[i] && allRows[i].LeftLine > maxDefaultDiffLines && allRows[i].RightLine > maxDefaultDiffLines
	}

	out := make([]RawDiffRow, 0, min(len(allRows), maxDefaultDiffLines+64))
	foldGroup := 0
	for i := 0; i < len(allRows); {
		if visible[i] {
			out = append(out, allRows[i])
			i++
			continue
		}
		if isFar(i) {
			j := i
			for j < len(allRows) && isFar(j) {
				j++
			}
			truncated = true
			out = append(out, RawDiffRow{
				Kind:      "truncated",
				FoldCount: j - i,
			})
			i = j
			continue
		}
		j := i
		for j < len(allRows) && !visible[j] && !isFar(j) {
			j++
		}
		count := j - i
		if count <= 2 {
			for k := i; k < j; k++ {
				out = append(out, allRows[k])
			}
			i = j
			continue
		}
		foldGroup++
		out = append(out, RawDiffRow{
			Kind:      "fold",
			FoldGroup: foldGroup,
			FoldCount: count,
		})
		for k := i; k < j; k++ {
			r := allRows[k]
			r.FoldGroup = foldGroup
			r.Hidden = true
			out = append(out, r)
		}
		i = j
	}
	return out, added, deleted, truncated
}

func buildUnifiedView(filePath, baseRaw, propRaw string) ([]UnifiedDiffRow, string) {
	baseLines := splitLines(baseRaw)
	propLines := splitLines(propRaw)
	edits := diffLines(baseLines, propLines)

	rows := make([]UnifiedDiffRow, 0, len(edits)+2)
	var patch strings.Builder
	fmt.Fprintf(&patch, "--- a/%s\n+++ b/%s\n", filePath, filePath)

	changed := make([]int, 0)
	for i, e := range edits {
		if e.op != opEqual {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return nil, patch.String()
	}

	type span struct{ start, end int }
	var hunks []span
	for _, idx := range changed {
		lo := max(0, idx-rawDiffContextLines)
		hi := min(len(edits)-1, idx+rawDiffContextLines)
		if len(hunks) > 0 && lo <= hunks[len(hunks)-1].end+1 {
			hunks[len(hunks)-1].end = max(hunks[len(hunks)-1].end, hi)
		} else {
			hunks = append(hunks, span{lo, hi})
		}
	}

	for _, hk := range hunks {
		oldStart, newStart := 1, 1
		for k := 0; k < hk.start; k++ {
			if edits[k].op != opInsert {
				oldStart++
			}
			if edits[k].op != opDelete {
				newStart++
			}
		}
		oldCount, newCount := 0, 0
		for k := hk.start; k <= hk.end; k++ {
			if edits[k].op != opInsert {
				oldCount++
			}
			if edits[k].op != opDelete {
				newCount++
			}
		}
		hdr := fmt.Sprintf("@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount)
		rows = append(rows, UnifiedDiffRow{Kind: "hunk", Text: hdr})
		patch.WriteString(hdr)
		patch.WriteByte('\n')
		ol, nl := oldStart, newStart
		for k := hk.start; k <= hk.end; k++ {
			e := edits[k]
			switch e.op {
			case opEqual:
				rows = append(rows, UnifiedDiffRow{Kind: "equal", OldLine: ol, NewLine: nl, Prefix: " ", Text: e.text})
				patch.WriteByte(' ')
				patch.WriteString(e.text)
				patch.WriteByte('\n')
				ol++
				nl++
			case opDelete:
				rows = append(rows, UnifiedDiffRow{Kind: "del", OldLine: ol, Prefix: "-", Text: e.text})
				patch.WriteByte('-')
				patch.WriteString(e.text)
				patch.WriteByte('\n')
				ol++
			case opInsert:
				rows = append(rows, UnifiedDiffRow{Kind: "add", NewLine: nl, Prefix: "+", Text: e.text})
				patch.WriteByte('+')
				patch.WriteString(e.text)
				patch.WriteByte('\n')
				nl++
			}
		}
	}
	return rows, patch.String()
}

func buildFallbackFileDiffsFromUnified(unified string) []ReviewFileView {
	lines := splitLines(unified)
	if len(lines) == 0 {
		return nil
	}
	rows := make([]UnifiedDiffRow, 0, len(lines))
	added, deleted := 0, 0
	filePath := "diff.patch"
	for _, ln := range lines {
		switch {
		case strings.HasPrefix(ln, "+++ b/"):
			filePath = strings.TrimPrefix(ln, "+++ b/")
			rows = append(rows, UnifiedDiffRow{Kind: "hunk", Text: ln})
		case strings.HasPrefix(ln, "--- ") || strings.HasPrefix(ln, "+++ ") || strings.HasPrefix(ln, "@@"):
			rows = append(rows, UnifiedDiffRow{Kind: "hunk", Text: ln})
		case strings.HasPrefix(ln, "+"):
			added++
			rows = append(rows, UnifiedDiffRow{Kind: "add", Prefix: "+", Text: ln[1:]})
		case strings.HasPrefix(ln, "-"):
			deleted++
			rows = append(rows, UnifiedDiffRow{Kind: "del", Prefix: "-", Text: ln[1:]})
		default:
			txt := ln
			if strings.HasPrefix(ln, " ") {
				txt = ln[1:]
			}
			rows = append(rows, UnifiedDiffRow{Kind: "equal", Prefix: " ", Text: txt})
		}
	}
	return []ReviewFileView{{
		Index:        0,
		Path:         filePath,
		Slug:         slugForAnchor(filePath),
		ChangeType:   "modified",
		AddedLines:   added,
		DeletedLines: deleted,
		FallbackOnly: true,
		UnifiedPatch: unified,
		UnifiedRows:  rows,
	}}
}

func buildReviewFileViews(renderer *MarkdownRenderer, diff *ReviewDetail, fullParam string, pol *schema.Policy) []ReviewFileView {
	if diff == nil {
		return nil
	}
	if len(diff.Files) == 0 {
		if strings.TrimSpace(diff.UnifiedDiff) != "" {
			return buildFallbackFileDiffsFromUnified(diff.UnifiedDiff)
		}
		return nil
	}
	if pol == nil {
		pol = schema.DefaultPolicy()
	}

	addedAnchors := make(map[string]string, len(diff.Files))
	slugCounts := make(map[string]int, len(diff.Files))
	slugs := make([]string, len(diff.Files))
	for i, f := range diff.Files {
		base := slugForAnchor(f.Path)
		slugCounts[base]++
		if slugCounts[base] > 1 {
			base = fmt.Sprintf("%s-%d", base, slugCounts[base])
		}
		slugs[i] = base
		if f.ChangeType == "added" {
			canon := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(f.Path, `\`, "/")), "/")
			addedAnchors[canon] = "review-file-" + base
		}
	}

	views := make([]ReviewFileView, 0, len(diff.Files))
	for i, f := range diff.Files {
		showFull := fullParam == "all" || fullParam == strconv.Itoa(i)
		isMD := strings.HasSuffix(strings.ToLower(f.Path), ".md")
		canComment := markdown.CheckWorkerWritePath(f.Path, pol) == ""
		canCommentLines := canComment && f.ChangeType != "deleted" && markdown.IsValidSlug(path.Base(f.Path))
		view := ReviewFileView{
			Index:           i,
			Path:            f.Path,
			OldPath:         f.OldPath,
			Slug:            slugs[i],
			ChangeType:      f.ChangeType,
			CanComment:      canComment,
			CanCommentLines: canCommentLines,
			IsMarkdown:      isMD,
			Oversized:       f.Oversized,
			Binary:          f.Binary,
			FullURL:         fmt.Sprintf("/reviews/%s?full=%d#review-file-%s", diff.ChangeID, i, slugs[i]),
		}
		if f.Binary {
			view.TruncatedNotice = "Binary or non-UTF-8 file; inline diff omitted."
			views = append(views, view)
			continue
		}
		if f.Oversized {
			view.TruncatedNotice = "File exceeds the inline diff snapshot size limit."
			views = append(views, view)
			continue
		}

		rawRows, added, deleted, rawTrunc := buildRawSideBySide(f.BaseRaw, f.ProposedRaw, showFull)
		view.RawRows = rawRows
		view.AddedLines = added
		view.DeletedLines = deleted
		unifiedRows, unifiedPatch := buildUnifiedView(f.Path, f.BaseRaw, f.ProposedRaw)
		view.UnifiedRows = unifiedRows

		var fmtTrunc bool
		if isMD {
			view.Frontmatter, view.HasFrontmatter, view.HasFrontmatterDelta = buildFrontmatterDelta(f.BaseRaw, f.ProposedRaw)
			if renderer != nil {
				view.FormattedRows, fmtTrunc = buildFormattedSideBySide(renderer, f.Path, f.BaseRaw, f.ProposedRaw, addedAnchors, showFull)
			}
		}

		if rawTrunc || fmtTrunc {
			view.Truncated = true
			maxLines := max(countLines(f.BaseRaw), countLines(f.ProposedRaw))
			view.TruncatedNotice = fmt.Sprintf("Large file (%d lines): unchanged sections past line %d are omitted by default.", maxLines, maxDefaultDiffLines)
		}
		if !view.Truncated && len(f.ProposedRaw) <= maxCopyBufferBytes {
			view.ProposedRaw = f.ProposedRaw
		}
		if !view.Truncated && len(unifiedPatch) <= maxCopyBufferBytes {
			view.UnifiedPatch = unifiedPatch
		}
		views = append(views, view)
	}
	return views
}
