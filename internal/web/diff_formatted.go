package web

import (
	"bytes"
	"fmt"
	"html/template"
	"strconv"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	nethtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// FormattedBlockRow represents one aligned top-level rendered Markdown block, fold divider, or truncation divider.
type FormattedBlockRow struct {
	Kind           string // "equal" | "replace" | "delete" | "insert" | "fold" | "truncated"
	LeftStartLine  int
	LeftEndLine    int
	RightStartLine int
	RightEndLine   int
	AnchorLine     int
	AnchorSide     string // "left" | "right"
	LineLabel      string
	SectionHeading string
	LeftHTML       template.HTML
	RightHTML      template.HTML
	FoldGroup      int
	FoldCount      int
	Hidden         bool
}

type parsedBlock struct {
	startLine int
	endLine   int
	heading   string
	signature string
	node      *nethtml.Node
	html      string
}

func lineNumberTable(src []byte) []int {
	starts := []int{0}
	for i, b := range src {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

func offsetToLine(starts []int, off int) int {
	lo, hi := 0, len(starts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if starts[mid] <= off {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo + 1
}

func astBlockLineSpan(child ast.Node, src []byte, srcLines []string, starts []int, totalLines, prevEndRel int) (int, int) {
	minOff, maxOff := -1, -1
	_ = ast.Walk(child, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if n.Type() == ast.TypeBlock {
			segs := n.Lines()
			for i := 0; i < segs.Len(); i++ {
				seg := segs.At(i)
				if minOff == -1 || seg.Start < minOff {
					minOff = seg.Start
				}
				if seg.Stop > maxOff {
					maxOff = seg.Stop
				}
			}
		}
		return ast.WalkContinue, nil
	})
	if minOff >= 0 {
		sl := offsetToLine(starts, minOff)
		el := offsetToLine(starts, max(minOff, maxOff-1))
		if child.Kind() == ast.KindFencedCodeBlock {
			if sl > 1 {
				sl--
			}
			if el < totalLines {
				el++
			}
		}
		return sl, max(sl, el)
	}
	if fcb, ok := child.(*ast.FencedCodeBlock); ok {
		if fcb.Info != nil && fcb.Info.Segment.Start >= 0 {
			sl := offsetToLine(starts, fcb.Info.Segment.Start)
			el := sl
			for idx := sl; idx < len(srcLines); idx++ {
				tr := strings.TrimLeft(srcLines[idx], " \t")
				if strings.HasPrefix(tr, "```") || strings.HasPrefix(tr, "~~~") {
					el = idx + 1
					break
				}
			}
			return sl, el
		}
		for idx := max(0, prevEndRel); idx < len(srcLines); idx++ {
			tr := strings.TrimLeft(srcLines[idx], " \t")
			if strings.HasPrefix(tr, "```") || strings.HasPrefix(tr, "~~~") {
				fence := tr[:3]
				sl := idx + 1
				el := sl
				for c := idx + 1; c < len(srcLines); c++ {
					if strings.HasPrefix(strings.TrimLeft(srcLines[c], " \t"), fence) {
						el = c + 1
						break
					}
				}
				return sl, el
			}
		}
	}
	sl := max(1, prevEndRel+1)
	return sl, sl
}

func renderNodeHTML(n *nethtml.Node) string {
	if n == nil {
		return ""
	}
	var buf bytes.Buffer
	_ = nethtml.Render(&buf, n)
	return buf.String()
}

func nodeText(n *nethtml.Node) string {
	if n == nil {
		return ""
	}
	var sb strings.Builder
	var walk func(*nethtml.Node)
	walk = func(cur *nethtml.Node) {
		if cur.Type == nethtml.TextNode {
			sb.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return sb.String()
}

func cloneNode(n *nethtml.Node) *nethtml.Node {
	if n == nil {
		return nil
	}
	cp := &nethtml.Node{
		Type:      n.Type,
		DataAtom:  n.DataAtom,
		Data:      n.Data,
		Namespace: n.Namespace,
		Attr:      append([]nethtml.Attribute(nil), n.Attr...),
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		cp.AppendChild(cloneNode(c))
	}
	return cp
}

func getAttr(n *nethtml.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

func setAttr(n *nethtml.Node, key, val string) {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			n.Attr[i].Val = val
			return
		}
	}
	n.Attr = append(n.Attr, nethtml.Attribute{Key: key, Val: val})
}

func addClass(n *nethtml.Node, cls string) {
	if n == nil || cls == "" {
		return
	}
	cur, ok := getAttr(n, "class")
	if !ok || strings.TrimSpace(cur) == "" {
		setAttr(n, "class", cls)
		return
	}
	for _, tok := range strings.Fields(cur) {
		if tok == cls {
			return
		}
	}
	setAttr(n, "class", cur+" "+cls)
}

func stampOrderedListValues(n *nethtml.Node) {
	if n == nil {
		return
	}
	if n.Type == nethtml.ElementNode && n.Data == "ol" {
		num := 1
		if rawStart, ok := getAttr(n, "start"); ok {
			if parsed, err := strconv.Atoi(strings.TrimSpace(rawStart)); err == nil {
				num = parsed
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == nethtml.ElementNode && c.Data == "li" {
				if rawVal, ok := getAttr(c, "value"); ok {
					if parsed, err := strconv.Atoi(strings.TrimSpace(rawVal)); err == nil {
						num = parsed
					}
				} else {
					setAttr(c, "value", strconv.Itoa(num))
				}
				num++
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		stampOrderedListValues(c)
	}
}

func isHeadingTag(tag string) bool {
	return len(tag) == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6'
}

func parseRenderedBlocks(renderer *MarkdownRenderer, filePath, body string, bodyStartLine int) []parsedBlock {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	src := []byte(body)
	starts := lineNumberTable(src)
	totalLines := len(starts)
	if len(src) > 0 && src[len(src)-1] == '\n' && totalLines > 1 {
		totalLines--
	}
	srcLines := strings.Split(body, "\n")
	doc := renderer.md.Parser().Parse(text.NewReader(src))
	lineOffset := bodyStartLine - 1
	currentHeading := ""
	prevEndRel := 0

	var blocks []parsedBlock
	for child := doc.FirstChild(); child != nil; child = child.NextSibling() {
		if child.Kind() == ast.KindLinkReferenceDefinition || child.Kind() == ast.KindHTMLBlock {
			continue
		}
		sl, el := astBlockLineSpan(child, src, srcLines, starts, totalLines, prevEndRel)
		prevEndRel = max(prevEndRel, el)
		elems := renderer.renderASTNodeFragment(filePath, src, child)
		if len(elems) == 0 {
			continue
		}
		for _, elNode := range elems {
			stampOrderedListValues(elNode)
			if isHeadingTag(elNode.Data) {
				if txt := strings.TrimSpace(nodeText(elNode)); txt != "" {
					currentHeading = txt
				}
			}
			rendered := renderNodeHTML(elNode)
			blocks = append(blocks, parsedBlock{
				startLine: lineOffset + sl,
				endLine:   lineOffset + max(sl, el),
				heading:   currentHeading,
				signature: rendered,
				node:      elNode,
				html:      rendered,
			})
		}
	}
	return blocks
}

func formatLineLabel(sl, el int) string {
	if sl <= 0 {
		return ""
	}
	if el <= sl {
		return fmt.Sprintf("L%d", sl)
	}
	return fmt.Sprintf("L%d–%d", sl, el)
}

func makeSpanNode(className, text string) *nethtml.Node {
	el := &nethtml.Node{
		Type: nethtml.ElementNode,
		Data: "span",
		Attr: []nethtml.Attribute{{Key: "class", Val: className}},
	}
	el.AppendChild(&nethtml.Node{Type: nethtml.TextNode, Data: text})
	return el
}

func makeDiffTokNode(tag, className, text string) *nethtml.Node {
	el := &nethtml.Node{
		Type: nethtml.ElementNode,
		Data: tag,
		Attr: []nethtml.Attribute{{Key: "class", Val: className}},
	}
	el.AppendChild(&nethtml.Node{Type: nethtml.TextNode, Data: text})
	return el
}

func collectTextNodes(n *nethtml.Node, out *[]*nethtml.Node) {
	if n == nil {
		return
	}
	if n.Type == nethtml.TextNode {
		*out = append(*out, n)
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectTextNodes(c, out)
	}
}

func collectAnchors(n *nethtml.Node, out *[]*nethtml.Node) {
	if n == nil {
		return
	}
	if n.Type == nethtml.ElementNode && n.Data == "a" {
		*out = append(*out, n)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectAnchors(c, out)
	}
}

type flatTok struct {
	nodeIdx int
	text    string
	marked  bool
}

func rebuildTextNodeRuns(tn *nethtml.Node, toks []flatTok, isLeft bool) {
	if tn.Parent == nil || len(toks) == 0 {
		return
	}
	parent := tn.Parent
	var buf strings.Builder
	inMark := false
	flush := func() {
		if buf.Len() == 0 {
			return
		}
		if inMark {
			if isLeft {
				parent.InsertBefore(makeDiffTokNode("del", "diff-tok-del", buf.String()), tn)
			} else {
				parent.InsertBefore(makeDiffTokNode("ins", "diff-tok-add", buf.String()), tn)
			}
		} else {
			parent.InsertBefore(&nethtml.Node{Type: nethtml.TextNode, Data: buf.String()}, tn)
		}
		buf.Reset()
	}
	for _, tk := range toks {
		if buf.Len() > 0 && tk.marked != inMark {
			flush()
		}
		inMark = tk.marked
		buf.WriteString(tk.text)
	}
	flush()
	parent.RemoveChild(tn)
}

func annotateHrefChanges(leftRoot, rightRoot *nethtml.Node) {
	var la, ra []*nethtml.Node
	collectAnchors(leftRoot, &la)
	collectAnchors(rightRoot, &ra)
	pairs := min(len(la), len(ra))
	for i := 0; i < pairs; i++ {
		lh, _ := getAttr(la[i], "href")
		rh, _ := getAttr(ra[i], "href")
		if lh != rh && (lh != "" || rh != "") {
			badgeText := fmt.Sprintf(" [href: %s → %s]", lh, rh)
			if ra[i].Parent != nil {
				ra[i].Parent.InsertBefore(makeSpanNode("diff-href-badge", badgeText), ra[i].NextSibling)
			}
		}
	}
}

func highlightDOMTextDiff(leftSrc, rightSrc *nethtml.Node) (template.HTML, template.HTML) {
	ln := cloneNode(leftSrc)
	rn := cloneNode(rightSrc)

	// Collect text nodes BEFORE inserting [href: ...] badges so badge text is never diffed.
	var lTexts, rTexts []*nethtml.Node
	collectTextNodes(ln, &lTexts)
	collectTextNodes(rn, &rTexts)

	annotateHrefChanges(ln, rn)

	var lFlat, rFlat []flatTok
	var lStrs, rStrs []string
	for i, tn := range lTexts {
		for _, tok := range tokenizeForIntraline(tn.Data) {
			lFlat = append(lFlat, flatTok{nodeIdx: i, text: tok})
			lStrs = append(lStrs, tok)
		}
	}
	for i, tn := range rTexts {
		for _, tok := range tokenizeForIntraline(tn.Data) {
			rFlat = append(rFlat, flatTok{nodeIdx: i, text: tok})
			rStrs = append(rStrs, tok)
		}
	}

	edits := diffLines(lStrs, rStrs)
	for _, e := range edits {
		if e.op == opDelete && e.leftIdx >= 0 && e.leftIdx < len(lFlat) {
			lFlat[e.leftIdx].marked = true
		} else if e.op == opInsert && e.rightIdx >= 0 && e.rightIdx < len(rFlat) {
			rFlat[e.rightIdx].marked = true
		}
	}

	lRuns := make([][]flatTok, len(lTexts))
	for _, ft := range lFlat {
		lRuns[ft.nodeIdx] = append(lRuns[ft.nodeIdx], ft)
	}
	rRuns := make([][]flatTok, len(rTexts))
	for _, ft := range rFlat {
		rRuns[ft.nodeIdx] = append(rRuns[ft.nodeIdx], ft)
	}
	for i, tn := range lTexts {
		anyMark := false
		for _, ft := range lRuns[i] {
			if ft.marked {
				anyMark = true
				break
			}
		}
		if anyMark {
			rebuildTextNodeRuns(tn, lRuns[i], true)
		}
	}
	for i, tn := range rTexts {
		anyMark := false
		for _, ft := range rRuns[i] {
			if ft.marked {
				anyMark = true
				break
			}
		}
		if anyMark {
			rebuildTextNodeRuns(tn, rRuns[i], false)
		}
	}
	return template.HTML(renderNodeHTML(ln)), template.HTML(renderNodeHTML(rn))
}

func directChildrenByTag(n *nethtml.Node, tag string) []*nethtml.Node {
	var out []*nethtml.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == nethtml.ElementNode && c.Data == tag {
			out = append(out, c)
		}
	}
	return out
}

func makeSubfoldButton(groupID string, count int, unit string) *nethtml.Node {
	btn := &nethtml.Node{
		Type: nethtml.ElementNode,
		Data: "button",
		Attr: []nethtml.Attribute{
			{Key: "type", Val: "button"},
			{Key: "class", Val: "btn sm diff-fold-btn"},
			{Key: "data-subfold-expand", Val: groupID},
		},
	}
	btn.AppendChild(&nethtml.Node{
		Type: nethtml.TextNode,
		Data: fmt.Sprintf("Show %d unchanged %s", count, unit),
	})
	return btn
}

func hasNestedList(li *nethtml.Node) bool {
	var found bool
	var walk func(*nethtml.Node)
	walk = func(n *nethtml.Node) {
		if found {
			return
		}
		if n != li && n.Type == nethtml.ElementNode && (n.Data == "ul" || n.Data == "ol") {
			found = true
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(li)
	return found
}

func buildSubfoldedTablePair(leftTbl, rightTbl *nethtml.Node, subfoldSeed int) (template.HTML, template.HTML, bool) {
	lBodies := directChildrenByTag(leftTbl, "tbody")
	rBodies := directChildrenByTag(rightTbl, "tbody")
	if len(lBodies) != 1 || len(rBodies) != 1 {
		return "", "", false
	}
	lRows := directChildrenByTag(lBodies[0], "tr")
	rRows := directChildrenByTag(rBodies[0], "tr")
	if len(lRows) == 0 || len(rRows) == 0 {
		return "", "", false
	}

	lSigs := make([]string, len(lRows))
	rSigs := make([]string, len(rRows))
	for i, tr := range lRows {
		lSigs[i] = renderNodeHTML(tr)
	}
	for i, tr := range rRows {
		rSigs[i] = renderNodeHTML(tr)
	}
	edits := diffLines(lSigs, rSigs)

	// Determine header column count for colspan on fold rows.
	cols := 1
	if hdrs := directChildrenByTag(leftTbl, "thead"); len(hdrs) > 0 {
		if trs := directChildrenByTag(hdrs[0], "tr"); len(trs) > 0 {
			c := len(directChildrenByTag(trs[0], "th"))
			if c > cols {
				cols = c
			}
		}
	}

	type pairedTR struct {
		kind  string
		left  *nethtml.Node
		right *nethtml.Node
	}
	var pairs []pairedTR
	for i := 0; i < len(edits); {
		if edits[i].op == opEqual {
			pairs = append(pairs, pairedTR{kind: "equal", left: cloneNode(lRows[edits[i].leftIdx]), right: cloneNode(rRows[edits[i].rightIdx])})
			i++
			continue
		}
		var ds, is []lineEdit
		for i < len(edits) && edits[i].op == opDelete {
			ds = append(ds, edits[i])
			i++
		}
		for i < len(edits) && edits[i].op == opInsert {
			is = append(is, edits[i])
			i++
		}
		common := min(len(ds), len(is))
		for k := 0; k < common; k++ {
			lt := cloneNode(lRows[ds[k].leftIdx])
			rt := cloneNode(rRows[is[k].rightIdx])
			addClass(lt, "diff-del")
			addClass(rt, "diff-add")
			lh, rh := highlightDOMTextDiff(lt, rt)
			ltNode, rtNode := parseSingleElement(string(lh), atom.Tbody, "tbody"), parseSingleElement(string(rh), atom.Tbody, "tbody")
			if ltNode != nil && rtNode != nil {
				pairs = append(pairs, pairedTR{kind: "replace", left: ltNode, right: rtNode})
			} else {
				pairs = append(pairs, pairedTR{kind: "replace", left: lt, right: rt})
			}
		}
		for k := common; k < len(ds); k++ {
			lt := cloneNode(lRows[ds[k].leftIdx])
			addClass(lt, "diff-del")
			pairs = append(pairs, pairedTR{kind: "delete", left: lt})
		}
		for k := common; k < len(is); k++ {
			rt := cloneNode(rRows[is[k].rightIdx])
			addClass(rt, "diff-add")
			pairs = append(pairs, pairedTR{kind: "insert", right: rt})
		}
	}

	visible := make([]bool, len(pairs))
	for i, p := range pairs {
		if p.kind != "equal" {
			for j := max(0, i-1); j <= min(len(pairs)-1, i+1); j++ {
				visible[j] = true
			}
		}
	}

	outL := cloneNode(leftTbl)
	outR := cloneNode(rightTbl)
	outLB := directChildrenByTag(outL, "tbody")[0]
	outRB := directChildrenByTag(outR, "tbody")[0]
	for outLB.FirstChild != nil {
		outLB.RemoveChild(outLB.FirstChild)
	}
	for outRB.FirstChild != nil {
		outRB.RemoveChild(outRB.FirstChild)
	}

	makeFoldTR := func(groupID string, count int) *nethtml.Node {
		unit := "rows"
		if count == 1 {
			unit = "row"
		}
		td := &nethtml.Node{
			Type: nethtml.ElementNode,
			Data: "td",
			Attr: []nethtml.Attribute{{Key: "colspan", Val: strconv.Itoa(cols)}},
		}
		td.AppendChild(makeSubfoldButton(groupID, count, unit))
		tr := &nethtml.Node{
			Type: nethtml.ElementNode,
			Data: "tr",
			Attr: []nethtml.Attribute{
				{Key: "class", Val: "diff-subfold-row"},
				{Key: "data-subfold-divider", Val: groupID},
			},
		}
		tr.AppendChild(td)
		return tr
	}

	foldSeq := 0
	for i := 0; i < len(pairs); {
		if visible[i] {
			if pairs[i].left != nil {
				outLB.AppendChild(pairs[i].left)
			}
			if pairs[i].right != nil {
				outRB.AppendChild(pairs[i].right)
			}
			i++
			continue
		}
		j := i
		for j < len(pairs) && !visible[j] {
			j++
		}
		count := j - i
		if count <= 1 {
			if pairs[i].left != nil {
				outLB.AppendChild(pairs[i].left)
			}
			if pairs[i].right != nil {
				outRB.AppendChild(pairs[i].right)
			}
			i++
			continue
		}
		foldSeq++
		gid := fmt.Sprintf("tbl-%d-%d", subfoldSeed, foldSeq)
		outLB.AppendChild(makeFoldTR(gid, count))
		outRB.AppendChild(makeFoldTR(gid, count))
		for k := i; k < j; k++ {
			if pairs[k].left != nil {
				addClass(pairs[k].left, "diff-sub-hidden")
				setAttr(pairs[k].left, "data-subfold-group", gid)
				outLB.AppendChild(pairs[k].left)
			}
			if pairs[k].right != nil {
				addClass(pairs[k].right, "diff-sub-hidden")
				setAttr(pairs[k].right, "data-subfold-group", gid)
				outRB.AppendChild(pairs[k].right)
			}
		}
		i = j
	}
	return template.HTML(renderNodeHTML(outL)), template.HTML(renderNodeHTML(outR)), true
}

func buildSubfoldedListPair(leftList, rightList *nethtml.Node, subfoldSeed int) (template.HTML, template.HTML, bool) {
	lItems := directChildrenByTag(leftList, "li")
	rItems := directChildrenByTag(rightList, "li")
	if len(lItems) == 0 || len(rItems) == 0 {
		return "", "", false
	}
	for _, li := range lItems {
		if hasNestedList(li) {
			return "", "", false
		}
	}
	for _, li := range rItems {
		if hasNestedList(li) {
			return "", "", false
		}
	}

	lSigs := make([]string, len(lItems))
	rSigs := make([]string, len(rItems))
	for i, li := range lItems {
		lSigs[i] = renderNodeHTML(li)
	}
	for i, li := range rItems {
		rSigs[i] = renderNodeHTML(li)
	}
	edits := diffLines(lSigs, rSigs)

	type pairedLI struct {
		kind  string
		left  *nethtml.Node
		right *nethtml.Node
	}
	var pairs []pairedLI
	for i := 0; i < len(edits); {
		if edits[i].op == opEqual {
			pairs = append(pairs, pairedLI{kind: "equal", left: cloneNode(lItems[edits[i].leftIdx]), right: cloneNode(rItems[edits[i].rightIdx])})
			i++
			continue
		}
		var ds, is []lineEdit
		for i < len(edits) && edits[i].op == opDelete {
			ds = append(ds, edits[i])
			i++
		}
		for i < len(edits) && edits[i].op == opInsert {
			is = append(is, edits[i])
			i++
		}
		common := min(len(ds), len(is))
		for k := 0; k < common; k++ {
			lt := cloneNode(lItems[ds[k].leftIdx])
			rt := cloneNode(rItems[is[k].rightIdx])
			addClass(lt, "diff-del")
			addClass(rt, "diff-add")
			lh, rh := highlightDOMTextDiff(lt, rt)
			listAtom, listTag := leftList.DataAtom, leftList.Data
			if listAtom == 0 {
				listAtom = atom.Ul
				if listTag == "" {
					listTag = "ul"
				}
			}
			ln, rn := parseSingleElement(string(lh), listAtom, listTag), parseSingleElement(string(rh), listAtom, listTag)
			if ln != nil && rn != nil {
				pairs = append(pairs, pairedLI{kind: "replace", left: ln, right: rn})
			} else {
				pairs = append(pairs, pairedLI{kind: "replace", left: lt, right: rt})
			}
		}
		for k := common; k < len(ds); k++ {
			lt := cloneNode(lItems[ds[k].leftIdx])
			addClass(lt, "diff-del")
			pairs = append(pairs, pairedLI{kind: "delete", left: lt})
		}
		for k := common; k < len(is); k++ {
			rt := cloneNode(rItems[is[k].rightIdx])
			addClass(rt, "diff-add")
			pairs = append(pairs, pairedLI{kind: "insert", right: rt})
		}
	}

	visible := make([]bool, len(pairs))
	for i, p := range pairs {
		if p.kind != "equal" {
			for j := max(0, i-1); j <= min(len(pairs)-1, i+1); j++ {
				visible[j] = true
			}
		}
	}

	outL := &nethtml.Node{Type: nethtml.ElementNode, Data: leftList.Data, Attr: append([]nethtml.Attribute(nil), leftList.Attr...)}
	outR := &nethtml.Node{Type: nethtml.ElementNode, Data: rightList.Data, Attr: append([]nethtml.Attribute(nil), rightList.Attr...)}
	makeFoldLI := func(groupID string, count int) *nethtml.Node {
		unit := "items"
		if count == 1 {
			unit = "item"
		}
		li := &nethtml.Node{
			Type: nethtml.ElementNode,
			Data: "li",
			Attr: []nethtml.Attribute{
				{Key: "class", Val: "diff-subfold-row"},
				{Key: "data-subfold-divider", Val: groupID},
			},
		}
		li.AppendChild(makeSubfoldButton(groupID, count, unit))
		return li
	}

	foldSeq := 0
	for i := 0; i < len(pairs); {
		if visible[i] {
			if pairs[i].left != nil {
				outL.AppendChild(pairs[i].left)
			}
			if pairs[i].right != nil {
				outR.AppendChild(pairs[i].right)
			}
			i++
			continue
		}
		j := i
		for j < len(pairs) && !visible[j] {
			j++
		}
		count := j - i
		if count <= 1 {
			if pairs[i].left != nil {
				outL.AppendChild(pairs[i].left)
			}
			if pairs[i].right != nil {
				outR.AppendChild(pairs[i].right)
			}
			i++
			continue
		}
		foldSeq++
		gid := fmt.Sprintf("lst-%d-%d", subfoldSeed, foldSeq)
		outL.AppendChild(makeFoldLI(gid, count))
		outR.AppendChild(makeFoldLI(gid, count))
		for k := i; k < j; k++ {
			if pairs[k].left != nil {
				addClass(pairs[k].left, "diff-sub-hidden")
				setAttr(pairs[k].left, "data-subfold-group", gid)
				outL.AppendChild(pairs[k].left)
			}
			if pairs[k].right != nil {
				addClass(pairs[k].right, "diff-sub-hidden")
				setAttr(pairs[k].right, "data-subfold-group", gid)
				outR.AppendChild(pairs[k].right)
			}
		}
		i = j
	}
	return template.HTML(renderNodeHTML(outL)), template.HTML(renderNodeHTML(outR)), true
}

func parseSingleElement(frag string, parentAtom atom.Atom, parentTag string) *nethtml.Node {
	ctxNode := &nethtml.Node{Type: nethtml.ElementNode, DataAtom: parentAtom, Data: parentTag}
	nodes, err := nethtml.ParseFragment(strings.NewReader(frag), ctxNode)
	if err != nil {
		return nil
	}
	for _, n := range nodes {
		if n.Type == nethtml.ElementNode {
			return n
		}
	}
	return nil
}

func buildFormattedSideBySide(renderer *MarkdownRenderer, filePath, baseRaw, propRaw string, addedAnchors map[string]string, showFull bool) ([]FormattedBlockRow, bool) {
	_, _, baseBody, baseStart, _ := splitForDiff(baseRaw)
	_, _, propBody, propStart, _ := splitForDiff(propRaw)

	leftBlocks := parseRenderedBlocks(renderer, filePath, baseBody, baseStart)
	rightBlocks := parseRenderedBlocks(renderer, filePath, propBody, propStart)
	if len(leftBlocks) == 0 && len(rightBlocks) == 0 {
		return nil, false
	}

	lSigs := make([]string, len(leftBlocks))
	rSigs := make([]string, len(rightBlocks))
	for i, b := range leftBlocks {
		lSigs[i] = b.signature
	}
	for i, b := range rightBlocks {
		rSigs[i] = b.signature
	}
	edits := diffLines(lSigs, rSigs)

	var allRows []FormattedBlockRow
	subfoldSeed := 0
	for i := 0; i < len(edits); {
		e := edits[i]
		if e.op == opEqual {
			lb := leftBlocks[e.leftIdx]
			rb := rightBlocks[e.rightIdx]
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "equal",
				LeftStartLine:  lb.startLine,
				LeftEndLine:    lb.endLine,
				RightStartLine: rb.startLine,
				RightEndLine:   rb.endLine,
				AnchorLine:     rb.startLine,
				AnchorSide:     "right",
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				LeftHTML:       rewriteAddedAnchorsHTML(template.HTML(lb.html), addedAnchors),
				RightHTML:      rewriteAddedAnchorsHTML(template.HTML(rb.html), addedAnchors),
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
		pairs := min(len(dels), len(ins))
		for k := 0; k < pairs; k++ {
			lb := leftBlocks[dels[k].leftIdx]
			rb := rightBlocks[ins[k].rightIdx]
			subfoldSeed++
			var lh, rh template.HTML
			var handled bool
			if lb.node.Data == "table" && rb.node.Data == "table" {
				lh, rh, handled = buildSubfoldedTablePair(lb.node, rb.node, subfoldSeed)
			} else if (lb.node.Data == "ul" && rb.node.Data == "ul") || (lb.node.Data == "ol" && rb.node.Data == "ol") {
				lh, rh, handled = buildSubfoldedListPair(lb.node, rb.node, subfoldSeed)
			}
			if !handled {
				lh, rh = highlightDOMTextDiff(lb.node, rb.node)
			}
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "replace",
				LeftStartLine:  lb.startLine,
				LeftEndLine:    lb.endLine,
				RightStartLine: rb.startLine,
				RightEndLine:   rb.endLine,
				AnchorLine:     rb.startLine,
				AnchorSide:     "right",
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				LeftHTML:       rewriteAddedAnchorsHTML(lh, addedAnchors),
				RightHTML:      rewriteAddedAnchorsHTML(rh, addedAnchors),
			})
		}
		for k := pairs; k < len(dels); k++ {
			lb := leftBlocks[dels[k].leftIdx]
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "delete",
				LeftStartLine:  lb.startLine,
				LeftEndLine:    lb.endLine,
				AnchorLine:     lb.startLine,
				AnchorSide:     "left",
				LineLabel:      formatLineLabel(lb.startLine, lb.endLine),
				SectionHeading: lb.heading,
				LeftHTML:       rewriteAddedAnchorsHTML(template.HTML(lb.html), addedAnchors),
			})
		}
		for k := pairs; k < len(ins); k++ {
			rb := rightBlocks[ins[k].rightIdx]
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "insert",
				RightStartLine: rb.startLine,
				RightEndLine:   rb.endLine,
				AnchorLine:     rb.startLine,
				AnchorSide:     "right",
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				RightHTML:      rewriteAddedAnchorsHTML(template.HTML(rb.html), addedAnchors),
			})
		}
	}

	if len(allRows) == 0 {
		return nil, false
	}

	// Compute ±context visibility BEFORE truncating far unchanged blocks past maxDefaultDiffLines.
	visible := make([]bool, len(allRows))
	hasChange := false
	for i, r := range allRows {
		if r.Kind != "equal" {
			hasChange = true
			lo := max(0, i-formattedDiffContextBlocks)
			hi := min(len(allRows)-1, i+formattedDiffContextBlocks)
			for j := lo; j <= hi; j++ {
				visible[j] = true
			}
		}
	}
	if !hasChange {
		for i := 0; i < min(len(allRows), 4); i++ {
			visible[i] = true
		}
	}

	capUnchanged := !showFull && max(countLines(baseRaw), countLines(propRaw)) > maxDefaultDiffLines
	isFar := func(i int) bool {
		return capUnchanged && !visible[i] && allRows[i].LeftStartLine > maxDefaultDiffLines && allRows[i].RightStartLine > maxDefaultDiffLines
	}

	truncated := false
	out := make([]FormattedBlockRow, 0, len(allRows))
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
			out = append(out, FormattedBlockRow{
				Kind:           "truncated",
				FoldCount:      j - i,
				SectionHeading: allRows[i].SectionHeading,
			})
			i = j
			continue
		}
		j := i
		for j < len(allRows) && !visible[j] && !isFar(j) {
			j++
		}
		count := j - i
		if count <= 1 {
			out = append(out, allRows[i])
			i++
			continue
		}
		foldGroup++
		out = append(out, FormattedBlockRow{
			Kind:           "fold",
			FoldGroup:      foldGroup,
			FoldCount:      count,
			SectionHeading: allRows[i].SectionHeading,
		})
		for k := i; k < j; k++ {
			r := allRows[k]
			r.FoldGroup = foldGroup
			r.Hidden = true
			out = append(out, r)
		}
		i = j
	}
	return out, truncated
}
