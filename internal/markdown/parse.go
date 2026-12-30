package markdown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// Heading represents a Markdown heading extracted from the AST.
type Heading struct {
	Ordinal int
	Level   int
	Slug    string
	Text    string
}

// ParsedLink combines an inline scan span with its resolved canonical target.
type ParsedLink struct {
	Ordinal  int
	Span     LinkSpan
	Resolved ResolvedLink
	Err      error
}

// ASTLink represents a link, image, or autolink node extracted directly from goldmark's AST
// (covering inline, reference, collapsed, shortcut, and autolink syntax).
type ASTLink struct {
	IsImage bool
	RawDest string
}

// ParsedPage holds the full parsed representation of a wiki Markdown page.
type ParsedPage struct {
	Path         string
	RawBytes     []byte
	FileSHA256   string
	FM           *WikiFrontmatter
	FMKeys       []string
	Body         []byte
	BodyOffset   int
	Headings     []Heading
	Links        []ParsedLink
	ASTLinks     []ASTLink
	RefDefs      []RefLinkDef
	RawHTMLCount int
	PlainText    string
	LineCount    int
	WordCount    int
}

// IsGeneratedPath reports whether a canonical repo-root path is server-generated.
func IsGeneratedPath(canonicalPath string) bool {
	return canonicalPath == "wiki/index.md" ||
		strings.HasPrefix(canonicalPath, "wiki/indices/") ||
		strings.HasPrefix(canonicalPath, "wiki/logs/")
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ParseWikiPage parses frontmatter, headings, inline links, reference definitions,
// plain text, line count, word count, and full-file SHA-256 for a wiki page.
func ParseWikiPage(canonicalPath string, data []byte) (*ParsedPage, error) {
	fmRaw, body, bodyOffset, err := SplitFrontmatter(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", canonicalPath, err)
	}
	fm, keys, err := DecodeWikiFrontmatter(fmRaw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", canonicalPath, err)
	}

	// Parse the goldmark GFM AST once and share it across AST metadata extraction and span masking.
	doc := gfmParser.Parser().Parse(text.NewReader(body))
	headings, plainText, astLinks, rawHTMLCount := extractASTData(doc, body)
	rawLinks, refDefs := scanInlineLinksWithAST(doc, body, bodyOffset)

	links := make([]ParsedLink, 0, len(rawLinks))
	for i, sp := range rawLinks {
		res, lerr := ClassifyAndResolveLink(canonicalPath, sp.RawDest)
		links = append(links, ParsedLink{
			Ordinal:  i,
			Span:     sp,
			Resolved: res,
			Err:      lerr,
		})
	}

	lineCount := countLines(data)
	wordCount := len(strings.Fields(plainText))

	return &ParsedPage{
		Path:         canonicalPath,
		RawBytes:     data,
		FileSHA256:   SHA256Hex(data),
		FM:           fm,
		FMKeys:       keys,
		Body:         body,
		BodyOffset:   bodyOffset,
		Headings:     headings,
		Links:        links,
		ASTLinks:     astLinks,
		RefDefs:      refDefs,
		RawHTMLCount: rawHTMLCount,
		PlainText:    plainText,
		LineCount:    lineCount,
		WordCount:    wordCount,
	}, nil
}

func extractASTData(doc ast.Node, body []byte) ([]Heading, string, []ASTLink, int) {
	var headings []Heading
	var astLinks []ASTLink
	rawHTMLCount := 0
	var plain bytes.Buffer
	ord := 0

	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		switch node := n.(type) {
		case *ast.Heading:
			if entering {
				htext := strings.TrimSpace(extractNodeText(node, body))
				headings = append(headings, Heading{
					Ordinal: ord,
					Level:   node.Level,
					Slug:    NormAlias(htext),
					Text:    htext,
				})
				ord++
			} else {
				plain.WriteByte('\n')
			}
		case *ast.Link:
			if entering {
				astLinks = append(astLinks, ASTLink{IsImage: false, RawDest: string(node.Destination)})
			}
		case *ast.Image:
			if entering {
				astLinks = append(astLinks, ASTLink{IsImage: true, RawDest: string(node.Destination)})
			}
		case *ast.AutoLink:
			if entering {
				dest := string(node.URL(body))
				if node.AutoLinkType == ast.AutoLinkEmail && !strings.HasPrefix(strings.ToLower(dest), "mailto:") {
					dest = "mailto:" + dest
				}
				astLinks = append(astLinks, ASTLink{IsImage: false, RawDest: dest})
			}
		case *ast.HTMLBlock:
			if entering {
				rawHTMLCount++
				return ast.WalkSkipChildren, nil
			}
		case *ast.RawHTML:
			if entering {
				rawHTMLCount++
				return ast.WalkSkipChildren, nil
			}
		case *ast.Text:
			if entering {
				plain.Write(node.Segment.Value(body))
				plain.WriteByte(' ')
			}
		case *ast.CodeSpan:
			if entering {
				plain.Write(node.Text(body))
				plain.WriteByte(' ')
				return ast.WalkSkipChildren, nil
			}
		case *ast.FencedCodeBlock, *ast.CodeBlock:
			if entering {
				lines := node.Lines()
				for i := 0; i < lines.Len(); i++ {
					seg := lines.At(i)
					plain.Write(seg.Value(body))
				}
				plain.WriteByte('\n')
				return ast.WalkSkipChildren, nil
			}
		case *ast.Paragraph, *ast.ListItem:
			if !entering {
				plain.WriteByte('\n')
			}
		}
		return ast.WalkContinue, nil
	})

	cleaned := strings.Join(strings.Fields(plain.String()), " ")
	return headings, cleaned, astLinks, rawHTMLCount
}

func extractNodeText(n ast.Node, src []byte) string {
	var b bytes.Buffer
	_ = ast.Walk(n, func(cur ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch t := cur.(type) {
		case *ast.Text:
			b.Write(t.Segment.Value(src))
			if t.SoftLineBreak() || t.HardLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.CodeSpan:
			b.Write(t.Text(src))
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte("\n"))
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// ComputeLineDeletionRatio computes the fraction of non-empty trimmed lines in oldBytes
// that are no longer present in newBytes (in [0.0, 1.0]), used for Tier A/B/C deletion thresholds.
func ComputeLineDeletionRatio(oldBytes, newBytes []byte) float64 {
	oldLines := strings.Split(string(oldBytes), "\n")
	newSet := make(map[string]int, len(oldLines))
	for _, l := range strings.Split(string(newBytes), "\n") {
		t := strings.TrimSpace(l)
		if t != "" {
			newSet[t]++
		}
	}
	total := 0
	removed := 0
	for _, l := range oldLines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		total++
		if newSet[t] > 0 {
			newSet[t]--
		} else {
			removed++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(removed) / float64(total)
}
