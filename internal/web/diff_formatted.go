package web

import (
	"bytes"
	"fmt"
	"html/template"
	"strconv"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	nethtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// FormattedBlockRow represents one aligned top-level rendered Markdown block or fold divider.
type FormattedBlockRow struct {
	Kind           string // "equal" | "replace" | "delete" | "insert" | "fold"
	LeftStartLine  int
	LeftEndLine    int
	RightStartLine int
	RightEndLine   int
	AnchorLine     int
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

type blockSpan struct {
	startLine int
	endLine   int
	heading   string
}

func collectASTSpans(md goldmark.Markdown, src []byte, bodyStartLine int) []blockSpan {
	if len(bytes.TrimSpace(src)) == 0 {
		return nil
	}
	starts := lineNumberTable(src)
	totalLines := len(starts)
	if len(src) > 0 && src[len(src)-1] == '\n' && totalLines > 1 {
		totalLines--
	}

	doc := md.Parser().Parse(text.NewReader(src))
	lineOffset := bodyStartLine - 1
	currentHeading := ""

	var spans []blockSpan
	for child := doc.FirstChild(); child != nil; child = child.NextSibling() {
		if child.Kind() == ast.KindLinkReferenceDefinition {
			continue
		}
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
		sl, el := 1, 1
		if minOff >= 0 {
			sl = offsetToLine(starts, minOff)
			elOff := max(minOff, maxOff-1)
			el = offsetToLine(starts, elOff)
		}
		// Include opening/closing fence lines on fenced code blocks when present.
		if child.Kind() == ast.KindFencedCodeBlock {
			if sl > 1 {
				sl--
			}
			if el < totalLines {
				el++
			}
		}
		headingText := currentHeading
		if child.Kind() == ast.KindHeading {
			var hb strings.Builder
			for c := child.FirstChild(); c != nil; c = c.NextSibling() {
				if t, ok := c.(*ast.Text); ok {
					hb.Write(t.Segment.Value(src))
				} else if cs, ok := c.(*ast.CodeSpan); ok {
					for cc := cs.FirstChild(); cc != nil; cc = cc.NextSibling() {
						if t, ok := cc.(*ast.Text); ok {
							hb.Write(t.Segment.Value(src))
						}
					}
				}
			}
			txt := strings.TrimSpace(hb.String())
			if txt != "" {
				currentHeading = txt
				headingText = txt
			}
		}
		spans = append(spans, blockSpan{
			startLine: lineOffset + sl,
			endLine:   lineOffset + max(sl, el),
			heading:   headingText,
		})
	}
	return spans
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

func parseRenderedBlocks(renderer *MarkdownRenderer, filePath, body string, bodyStartLine int, inReviewAnchors map[string]string) []parsedBlock {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	md := goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	spans := collectASTSpans(md, []byte(body), bodyStartLine)
	sanitized := string(renderer.RenderWithAnchors(filePath, []byte(body), inReviewAnchors))

	ctxNode := &nethtml.Node{Type: nethtml.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := nethtml.ParseFragment(strings.NewReader(sanitized), ctxNode)
	if err != nil {
		return nil
	}

	var elemNodes []*nethtml.Node
	for _, n := range nodes {
		if n.Type == nethtml.ElementNode {
			stampOrderedListValues(n)
			elemNodes = append(elemNodes, n)
		}
	}
	if len(elemNodes) == 0 {
		return nil
	}

	blocks := make([]parsedBlock, 0, len(elemNodes))
	lastEnd := bodyStartLine
	lastHeading := ""
	for i, n := range elemNodes {
		sl, el := lastEnd, lastEnd
		heading := lastHeading
		if i < len(spans) {
			sl = spans[i].startLine
			el = spans[i].endLine
			heading = spans[i].heading
		}
		if el < sl {
			el = sl
		}
		lastEnd = el
		lastHeading = heading
		rendered := renderNodeHTML(n)
		blocks = append(blocks, parsedBlock{
			startLine: sl,
			endLine:   el,
			heading:   heading,
			signature: rendered,
			node:      n,
			html:      rendered,
		})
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

func replaceTextNodeWithDiff(tn *nethtml.Node, otherText string, isLeft bool) {
	if tn.Parent == nil {
		return
	}
	var lt, rt []string
	if isLeft {
		lt = tokenizeForIntraline(tn.Data)
		rt = tokenizeForIntraline(otherText)
	} else {
		lt = tokenizeForIntraline(otherText)
		rt = tokenizeForIntraline(tn.Data)
	}
	edits := diffLines(lt, rt)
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
	for _, e := range edits {
		if isLeft && e.op == opInsert {
			continue
		}
		if !isLeft && e.op == opDelete {
			continue
		}
		wantMark := (isLeft && e.op == opDelete) || (!isLeft && e.op == opInsert)
		if buf.Len() > 0 && wantMark != inMark {
			flush()
		}
		inMark = wantMark
		buf.WriteString(e.text)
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

	annotateHrefChanges(ln, rn)

	var lTexts, rTexts []*nethtml.Node
	collectTextNodes(ln, &lTexts)
	collectTextNodes(rn, &rTexts)

	if len(lTexts) == len(rTexts) {
		for i := range lTexts {
			if lTexts[i].Data != rTexts[i].Data {
				origL := lTexts[i].Data
				origR := rTexts[i].Data
				replaceTextNodeWithDiff(lTexts[i], origR, true)
				replaceTextNodeWithDiff(rTexts[i], origL, false)
			}
		}
	} else {
		// Fall back safely when inline DOM structure differs (e.g. added <strong> or <a> tag).
		lAll := nodeText(leftSrc)
		rAll := nodeText(rightSrc)
		if len(lTexts) > 0 && lAll != rAll {
			for _, tn := range lTexts {
				if tn.Data != "" && !strings.Contains(rAll, tn.Data) {
					replaceTextNodeWithDiff(tn, "", true)
				}
			}
		}
		if len(rTexts) > 0 && lAll != rAll {
			for _, tn := range rTexts {
				if tn.Data != "" && !strings.Contains(lAll, tn.Data) {
					replaceTextNodeWithDiff(tn, "", false)
				}
			}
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
			setAttr(lt, "class", "diff-del")
			setAttr(rt, "class", "diff-add")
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
			setAttr(lt, "class", "diff-del")
			pairs = append(pairs, pairedTR{kind: "delete", left: lt})
		}
		for k := common; k < len(is); k++ {
			rt := cloneNode(rRows[is[k].rightIdx])
			setAttr(rt, "class", "diff-add")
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
				setAttr(pairs[k].left, "class", "diff-sub-hidden")
				setAttr(pairs[k].left, "data-subfold-group", gid)
				outLB.AppendChild(pairs[k].left)
			}
			if pairs[k].right != nil {
				setAttr(pairs[k].right, "class", "diff-sub-hidden")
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
			setAttr(lt, "class", "diff-del")
			setAttr(rt, "class", "diff-add")
			lh, rh := highlightDOMTextDiff(lt, rt)
			ln, rn := parseSingleElement(string(lh), atom.Ul, "ul"), parseSingleElement(string(rh), atom.Ul, "ul")
			if ln != nil && rn != nil {
				pairs = append(pairs, pairedLI{kind: "replace", left: ln, right: rn})
			} else {
				pairs = append(pairs, pairedLI{kind: "replace", left: lt, right: rt})
			}
		}
		for k := common; k < len(ds); k++ {
			lt := cloneNode(lItems[ds[k].leftIdx])
			setAttr(lt, "class", "diff-del")
			pairs = append(pairs, pairedLI{kind: "delete", left: lt})
		}
		for k := common; k < len(is); k++ {
			rt := cloneNode(rItems[is[k].rightIdx])
			setAttr(rt, "class", "diff-add")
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
				setAttr(pairs[k].left, "class", "diff-sub-hidden")
				setAttr(pairs[k].left, "data-subfold-group", gid)
				outL.AppendChild(pairs[k].left)
			}
			if pairs[k].right != nil {
				setAttr(pairs[k].right, "class", "diff-sub-hidden")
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

func buildFormattedSideBySide(renderer *MarkdownRenderer, filePath, baseRaw, propRaw string, inReviewAnchors map[string]string, showFull bool) ([]FormattedBlockRow, bool) {
	_, _, baseBody, baseStart, _ := splitForDiff(baseRaw)
	_, _, propBody, propStart, _ := splitForDiff(propRaw)

	leftBlocks := parseRenderedBlocks(renderer, filePath, baseBody, baseStart, inReviewAnchors)
	rightBlocks := parseRenderedBlocks(renderer, filePath, propBody, propStart, inReviewAnchors)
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
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				LeftHTML:       template.HTML(lb.html),
				RightHTML:      template.HTML(rb.html),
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
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				LeftHTML:       lh,
				RightHTML:      rh,
			})
		}
		for k := pairs; k < len(dels); k++ {
			lb := leftBlocks[dels[k].leftIdx]
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "delete",
				LeftStartLine:  lb.startLine,
				LeftEndLine:    lb.endLine,
				AnchorLine:     lb.startLine,
				LineLabel:      formatLineLabel(lb.startLine, lb.endLine),
				SectionHeading: lb.heading,
				LeftHTML:       template.HTML(lb.html),
			})
		}
		for k := pairs; k < len(ins); k++ {
			rb := rightBlocks[ins[k].rightIdx]
			allRows = append(allRows, FormattedBlockRow{
				Kind:           "insert",
				RightStartLine: rb.startLine,
				RightEndLine:   rb.endLine,
				AnchorLine:     rb.startLine,
				LineLabel:      formatLineLabel(rb.startLine, rb.endLine),
				SectionHeading: rb.heading,
				RightHTML:      template.HTML(rb.html),
			})
		}
	}

	truncated := false
	if !showFull && max(countLines(baseRaw), countLines(propRaw)) > maxDefaultDiffLines {
		truncated = true
		filtered := make([]FormattedBlockRow, 0, len(allRows))
		for _, r := range allRows {
			if r.Kind == "equal" && r.LeftStartLine > maxDefaultDiffLines && r.RightStartLine > maxDefaultDiffLines {
				continue
			}
			filtered = append(filtered, r)
		}
		allRows = filtered
	}

	if len(allRows) == 0 {
		return nil, truncated
	}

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

	out := make([]FormattedBlockRow, 0, len(allRows))
	foldGroup := 0
	for i := 0; i < len(allRows); {
		if visible[i] {
			out = append(out, allRows[i])
			i++
			continue
		}
		j := i
		for j < len(allRows) && !visible[j] {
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
