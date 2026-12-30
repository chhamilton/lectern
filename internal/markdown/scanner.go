package markdown

import (
	"slices"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
)

// LinkSpan describes an inline Markdown link or image with exact byte offsets in the full file.
type LinkSpan struct {
	IsImage      bool
	Text         string
	RawDest      string // unwrapped destination bytes (angle brackets stripped if present)
	AngleBracket bool
	DestStart    int // full-file byte offset of RawDest start
	DestEnd      int // full-file byte offset of RawDest end (exclusive)
}

// RefLinkDef describes a Markdown reference link definition line (e.g. "[id]: dest").
type RefLinkDef struct {
	Label   string
	RawDest string
	Start   int
	End     int
}

type byteRange struct {
	start int
	end   int
}

var gfmParser = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
)

// ScanInlineLinks uses excluded-interval masking derived from the goldmark GFM AST
// (masking fenced/indented code blocks and HTML blocks while scanning prose, headings,
// lists, blockquotes, AND GFM table cells) to locate exact destination byte spans.
// bodyOffset is the byte offset where body begins inside the full file.
func ScanInlineLinks(body []byte, bodyOffset int) (links []LinkSpan, refDefs []RefLinkDef) {
	if len(body) == 0 {
		return nil, nil
	}
	excluded := collectExcludedBlockRanges(body)
	scannable := invertRanges(len(body), excluded)

	for _, seg := range scannable {
		segBytes := body[seg.start:seg.end]
		defs := scanRefLinkDefs(segBytes, bodyOffset+seg.start)
		refDefs = append(refDefs, defs...)
		// Mask out reference definition lines when scanning inline links so we don't double-parse.
		subExcluded := make([]byteRange, 0, len(defs))
		for _, d := range defs {
			subExcluded = append(subExcluded, byteRange{
				start: d.Start - (bodyOffset + seg.start),
				end:   d.End - (bodyOffset + seg.start),
			})
		}
		for _, sub := range invertRanges(len(segBytes), subExcluded) {
			found := scanInlineSegment(segBytes[sub.start:sub.end], bodyOffset+seg.start+sub.start)
			links = append(links, found...)
		}
	}
	return links, refDefs
}

// collectExcludedBlockRanges walks the goldmark GFM AST and collects byte ranges for
// fenced code blocks (including opening/closing fence lines), indented code blocks, and HTML blocks.
func collectExcludedBlockRanges(body []byte) []byteRange {
	reader := text.NewReader(body)
	doc := gfmParser.Parser().Parse(reader)

	var excluded []byteRange
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch blk := n.(type) {
		case *ast.FencedCodeBlock:
			lines := blk.Lines()
			if lines.Len() > 0 {
				s := lines.At(0).Start
				e := lines.At(lines.Len() - 1).Stop
				s = expandToPrevLineStart(body, s)
				e = expandToClosingFenceEnd(body, e)
				excluded = append(excluded, byteRange{start: s, end: e})
			} else {
				// Empty fenced code block is rare; handled conservatively by line scan below.
			}
			return ast.WalkSkipChildren, nil
		case *ast.CodeBlock:
			lines := blk.Lines()
			if lines.Len() > 0 {
				excluded = append(excluded, byteRange{
					start: lines.At(0).Start,
					end:   lines.At(lines.Len() - 1).Stop,
				})
			}
			return ast.WalkSkipChildren, nil
		case *ast.HTMLBlock:
			lines := blk.Lines()
			if lines.Len() > 0 {
				s := lines.At(0).Start
				e := lines.At(lines.Len() - 1).Stop
				if blk.HasClosure() {
					c := blk.ClosureLine
					if c.Stop > e {
						e = c.Stop
					}
				}
				excluded = append(excluded, byteRange{start: s, end: e})
			}
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})

	// Also catch empty fenced code blocks (```lang\n```) where goldmark stores 0 content lines.
	excluded = append(excluded, scanFencedCodeBlocks(body)...)
	return mergeRanges(excluded)
}

func scanFencedCodeBlocks(body []byte) []byteRange {
	var out []byteRange
	pos := 0
	inFence := false
	fenceChar := byte(0)
	fenceLen := 0
	fenceStart := 0

	for pos < len(body) {
		lineStart := pos
		nl := indexByte(body[pos:], '\n')
		var lineEnd, nextPos int
		if nl == -1 {
			lineEnd = len(body)
			nextPos = len(body)
		} else {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		}
		line := body[lineStart:lineEnd]
		trimmed := trimLeadingUpToThreeSpaces(line)
		if !inFence {
			if ch, n := parseFenceRun(trimmed); n >= 3 {
				if ch != '`' || !bytesContainsByte(trimmed[n:], '`') {
					inFence = true
					fenceChar = ch
					fenceLen = n
					fenceStart = lineStart
				}
			}
		} else {
			if ch, n := parseFenceRun(trimmed); ch == fenceChar && n >= fenceLen && isOnlyASCIIWhitespace(trimmed[n:]) {
				out = append(out, byteRange{start: fenceStart, end: nextPos})
				inFence = false
			}
		}
		pos = nextPos
	}
	if inFence {
		out = append(out, byteRange{start: fenceStart, end: len(body)})
	}
	return out
}

func expandToPrevLineStart(body []byte, pos int) int {
	if pos <= 0 {
		return 0
	}
	// Step back before the preceding newline to capture the opening fence line.
	p := pos - 1
	if p > 0 && body[p] == '\n' {
		p--
	}
	for p > 0 && body[p-1] != '\n' {
		p--
	}
	return p
}

func expandToClosingFenceEnd(body []byte, pos int) int {
	if pos >= len(body) {
		return len(body)
	}
	nl := indexByte(body[pos:], '\n')
	if nl == -1 {
		return len(body)
	}
	return pos + nl + 1
}

func mergeRanges(in []byteRange) []byteRange {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b byteRange) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	out := []byteRange{in[0]}
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func invertRanges(totalLen int, excluded []byteRange) []byteRange {
	if totalLen <= 0 {
		return nil
	}
	merged := mergeRanges(excluded)
	var out []byteRange
	cursor := 0
	for _, r := range merged {
		if r.start > cursor {
			out = append(out, byteRange{start: cursor, end: min(r.start, totalLen)})
		}
		if r.end > cursor {
			cursor = r.end
		}
	}
	if cursor < totalLen {
		out = append(out, byteRange{start: cursor, end: totalLen})
	}
	return out
}

// scanRefLinkDefs detects lines shaped like "[label]: destination" at start of line.
func scanRefLinkDefs(seg []byte, absOffset int) []RefLinkDef {
	var defs []RefLinkDef
	pos := 0
	for pos < len(seg) {
		lineStart := pos
		nl := indexByte(seg[pos:], '\n')
		var lineEnd, nextPos int
		if nl == -1 {
			lineEnd = len(seg)
			nextPos = len(seg)
		} else {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		}
		line := trimLeadingUpToThreeSpaces(seg[lineStart:lineEnd])
		if len(line) > 4 && line[0] == '[' {
			closeIdx := findUnescapedByte(line, 1, ']')
			if closeIdx > 1 && closeIdx+1 < len(line) && line[closeIdx+1] == ':' {
				rest := strings.TrimSpace(string(line[closeIdx+2:]))
				if rest != "" {
					rawDest := parseRefDefDest(rest)
					if rawDest != "" {
						defs = append(defs, RefLinkDef{
							Label:   string(line[1:closeIdx]),
							RawDest: rawDest,
							Start:   absOffset + lineStart,
							End:     absOffset + nextPos,
						})
					}
				}
			}
		}
		pos = nextPos
	}
	return defs
}

func parseRefDefDest(rest string) string {
	if strings.HasPrefix(rest, "<") {
		if end := strings.IndexByte(rest, '>'); end > 1 {
			return rest[1:end]
		}
		return ""
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// scanInlineSegment performs a single-pass CommonMark scan for inline links/images,
// skipping backslash escapes, inline backtick code spans, and raw inline HTML tags.
func scanInlineSegment(seg []byte, absOffset int) []LinkSpan {
	var out []LinkSpan
	i := 0
	n := len(seg)

	for i < n {
		switch seg[i] {
		case '\\':
			i += 2
			continue
		case '`':
			tickStart := i
			for i < n && seg[i] == '`' {
				i++
			}
			tickLen := i - tickStart
			if closeEnd := findClosingBackticks(seg, i, tickLen); closeEnd != -1 {
				i = closeEnd
			}
			continue
		case '<':
			// Skip autolinks and inline HTML tags like <a href="..."> so we don't scan inside them.
			if tagEnd := findTagClose(seg, i); tagEnd != -1 {
				i = tagEnd
				continue
			}
			i++
			continue
		}

		isImage := false
		bracketStart := -1
		if seg[i] == '!' && i+1 < n && seg[i+1] == '[' {
			isImage = true
			bracketStart = i + 1
		} else if seg[i] == '[' {
			bracketStart = i
		} else {
			i++
			continue
		}

		closeBracket := findMatchingBracket(seg, bracketStart)
		if closeBracket == -1 || closeBracket+1 >= n || seg[closeBracket+1] != '(' {
			i = bracketStart + 1
			continue
		}
		destStart, destEnd, angle, parenEnd, ok := parseInlineDestination(seg, closeBracket+1)
		if !ok {
			i = bracketStart + 1
			continue
		}
		linkText := string(seg[bracketStart+1 : closeBracket])
		out = append(out, LinkSpan{
			IsImage:      isImage,
			Text:         linkText,
			RawDest:      string(seg[destStart:destEnd]),
			AngleBracket: angle,
			DestStart:    absOffset + destStart,
			DestEnd:      absOffset + destEnd,
		})
		i = parenEnd + 1
	}
	return out
}

func findClosingBackticks(seg []byte, from, tickLen int) int {
	i := from
	n := len(seg)
	for i < n {
		if seg[i] == '`' {
			start := i
			for i < n && seg[i] == '`' {
				i++
			}
			if i-start == tickLen {
				return i
			}
			continue
		}
		i++
	}
	return -1
}

func findTagClose(seg []byte, start int) int {
	if start+1 >= len(seg) {
		return -1
	}
	next := seg[start+1]
	// Only skip plausible HTML tags/comments/autolinks (not bare "a < b").
	if !((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || next == '/' || next == '!') {
		return -1
	}
	for i := start + 1; i < len(seg); i++ {
		if seg[i] == '\n' {
			return -1
		}
		if seg[i] == '>' {
			return i + 1
		}
	}
	return -1
}

func findMatchingBracket(seg []byte, openIdx int) int {
	depth := 1
	i := openIdx + 1
	n := len(seg)
	for i < n {
		switch seg[i] {
		case '\\':
			i += 2
			continue
		case '`':
			tStart := i
			for i < n && seg[i] == '`' {
				i++
			}
			if closeEnd := findClosingBackticks(seg, i, i-tStart); closeEnd != -1 {
				i = closeEnd
			}
			continue
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

func parseInlineDestination(seg []byte, openParen int) (destStart, destEnd int, angle bool, closeParen int, ok bool) {
	n := len(seg)
	i := openParen + 1
	for i < n && isInlineWhitespace(seg[i]) {
		i++
	}
	if i >= n || seg[i] == ')' {
		return 0, 0, false, 0, false
	}

	if seg[i] == '<' {
		angle = true
		i++
		destStart = i
		for i < n && seg[i] != '>' {
			if seg[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			if seg[i] == '\n' {
				return 0, 0, false, 0, false
			}
			i++
		}
		if i >= n || seg[i] != '>' {
			return 0, 0, false, 0, false
		}
		destEnd = i
		i++
	} else {
		destStart = i
		parenDepth := 0
		for i < n {
			c := seg[i]
			if c == '\\' && i+1 < n {
				i += 2
				continue
			}
			if c == '(' {
				parenDepth++
				i++
				continue
			}
			if c == ')' {
				if parenDepth == 0 {
					break
				}
				parenDepth--
				i++
				continue
			}
			if isInlineWhitespace(c) {
				break
			}
			i++
		}
		destEnd = i
	}

	// Consume optional whitespace and optional title ("...", '...', (...)) until ')'.
	for i < n && isInlineWhitespace(seg[i]) {
		i++
	}
	if i < n && (seg[i] == '"' || seg[i] == '\'' || seg[i] == '(') {
		endDelim := seg[i]
		if endDelim == '(' {
			endDelim = ')'
		}
		i++
		for i < n && seg[i] != endDelim {
			if seg[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			i++
		}
		if i >= n {
			return 0, 0, false, 0, false
		}
		i++
		for i < n && isInlineWhitespace(seg[i]) {
			i++
		}
	}
	if i >= n || seg[i] != ')' {
		return 0, 0, false, 0, false
	}
	return destStart, destEnd, angle, i, true
}

func trimLeadingUpToThreeSpaces(line []byte) []byte {
	count := 0
	for count < len(line) && count < 3 && line[count] == ' ' {
		count++
	}
	return line[count:]
}

func parseFenceRun(b []byte) (byte, int) {
	if len(b) == 0 || (b[0] != '`' && b[0] != '~') {
		return 0, 0
	}
	ch := b[0]
	n := 0
	for n < len(b) && b[n] == ch {
		n++
	}
	return ch, n
}

func findUnescapedByte(b []byte, from int, target byte) int {
	for i := from; i < len(b); i++ {
		if b[i] == '\\' {
			i++
			continue
		}
		if b[i] == target {
			return i
		}
	}
	return -1
}

func indexByte(b []byte, target byte) int {
	for i, c := range b {
		if c == target {
			return i
		}
	}
	return -1
}

func bytesContainsByte(b []byte, target byte) bool {
	return indexByte(b, target) >= 0
}

func isInlineWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func isOnlyASCIIWhitespace(b []byte) bool {
	for _, c := range b {
		if !isInlineWhitespace(c) {
			return false
		}
	}
	return true
}
