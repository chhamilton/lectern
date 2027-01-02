package web

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	nethtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// StrictCSPHeader enforces same-origin script, style, and image loading with zero inline JS/CSS or framing.
const StrictCSPHeader = "default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"

// SetSecurityHeaders applies strict CSP and browser-hardening headers on all Web UI responses.
func SetSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", StrictCSPHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
}

// MarkdownRenderer renders CommonMark/GFM Markdown into bluemonday-sanitized HTML without unsafe raw HTML
// and strips all external image embeds while rewriting relative repository links to Web UI routes.
type MarkdownRenderer struct {
	md     goldmark.Markdown
	policy *bluemonday.Policy
}

// NewMarkdownRenderer constructs a hardened goldmark + bluemonday renderer.
func NewMarkdownRenderer() *MarkdownRenderer {
	// Never enable goldmark html.WithUnsafe(); raw HTML in Markdown is omitted before sanitization.
	md := goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)

	pol := bluemonday.UGCPolicy()
	pol.AllowRelativeURLs(true)
	pol.AllowURLSchemes("http", "https", "mailto")
	pol.AllowAttrs("start").Matching(regexp.MustCompile(`^[0-9]+$`)).OnElements("ol")
	pol.RequireNoFollowOnLinks(true)
	pol.RequireNoReferrerOnLinks(true)
	pol.AddTargetBlankToFullyQualifiedLinks(false)

	return &MarkdownRenderer{
		md:     md,
		policy: pol,
	}
}

// Render converts markdownSrc from canonical repo path sourceRelPath (e.g. "wiki/concepts/mvcc.md")
// into sanitized HTML safe for template.HTML embedding.
func (mr *MarkdownRenderer) Render(sourceRelPath string, markdownSrc []byte) template.HTML {
	return mr.RenderWithAnchors(sourceRelPath, markdownSrc, nil)
}

// RenderWithAnchors converts markdownSrc into sanitized HTML and rewrites relative links whose
// canonical repo path appears in inReviewAnchors (e.g. "wiki/concepts/new.md" -> "review-file-...")
// to local in-page fragment links (#review-file-...).
func (mr *MarkdownRenderer) RenderWithAnchors(sourceRelPath string, markdownSrc []byte, inReviewAnchors map[string]string) template.HTML {
	var rawBuf bytes.Buffer
	if err := mr.md.Convert(markdownSrc, &rawBuf); err != nil {
		return template.HTML("<p>Failed to render Markdown.</p>")
	}
	rewritten := rewriteAndFilterHTML(sourceRelPath, rawBuf.Bytes(), inReviewAnchors)
	clean := mr.policy.SanitizeBytes(rewritten)
	return template.HTML(clean)
}

// renderASTNodeFragment renders one top-level goldmark AST block through the exact same
// link-rewrite and bluemonday pipeline as Render, returning its top-level sanitized ElementNodes.
// Links are kept canonical (no in-review anchor rewriting) so diff signatures preserve #fragments.
func (mr *MarkdownRenderer) renderASTNodeFragment(sourceRelPath string, src []byte, child ast.Node) []*nethtml.Node {
	var rawBuf bytes.Buffer
	if err := mr.md.Renderer().Render(&rawBuf, src, child); err != nil {
		return nil
	}
	rewritten := rewriteAndFilterHTML(sourceRelPath, rawBuf.Bytes(), nil)
	clean := mr.policy.SanitizeBytes(rewritten)
	ctxNode := &nethtml.Node{Type: nethtml.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := nethtml.ParseFragment(bytes.NewReader(clean), ctxNode)
	if err != nil {
		return nil
	}
	var elems []*nethtml.Node
	for _, n := range nodes {
		if n.Type == nethtml.ElementNode {
			elems = append(elems, n)
		}
	}
	return elems
}

// rewriteAddedInReviewAnchors rewrites canonical hrefs targeting newly added in-review files
// to #review-file-<slug> jump anchors strictly after diffing and [href: ...] badge annotation.
func rewriteAddedInReviewAnchors(n *nethtml.Node, addedAnchors map[string]string) {
	if n == nil || len(addedAnchors) == 0 {
		return
	}
	var walk func(cur *nethtml.Node)
	walk = func(cur *nethtml.Node) {
		if cur.Type == nethtml.ElementNode && cur.Data == "a" {
			for i := range cur.Attr {
				if strings.EqualFold(cur.Attr[i].Key, "href") {
					href := strings.TrimSpace(cur.Attr[i].Val)
					if strings.HasPrefix(href, "/") && !strings.HasPrefix(href, "//") {
						canon := strings.TrimPrefix(href, "/")
						if idx := strings.IndexByte(canon, '#'); idx >= 0 {
							canon = canon[:idx]
						}
						if anchor, ok := addedAnchors[canon]; ok && anchor != "" {
							cur.Attr[i].Val = "#" + anchor
						}
					}
					break
				}
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
}

func rewriteAddedAnchorsHTML(frag template.HTML, addedAnchors map[string]string) template.HTML {
	if frag == "" || len(addedAnchors) == 0 {
		return frag
	}
	ctxNode := &nethtml.Node{Type: nethtml.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := nethtml.ParseFragment(strings.NewReader(string(frag)), ctxNode)
	if err != nil {
		return frag
	}
	var buf bytes.Buffer
	for _, n := range nodes {
		rewriteAddedInReviewAnchors(n, addedAnchors)
		_ = nethtml.Render(&buf, n)
	}
	return template.HTML(buf.String())
}

// rewriteAndFilterHTML parses rendered HTML tokens using golang.org/x/net/html to:
//  1. Drop any <img> element whose src is external (http://, https://, //) or uses non-relative schemes (data:, javascript:).
//  2. Rewrite relative internal links (e.g. ../entities/postgres.md#sec) into rooted Web UI routes (/wiki/..., /raw/..., /schema/...)
//     or in-review card anchors (#review-file-...) when present in inReviewAnchors.
func rewriteAndFilterHTML(sourceRelPath string, rawHTML []byte, inReviewAnchors map[string]string) []byte {
	baseDir := path.Dir(strings.TrimPrefix(sourceRelPath, "/"))
	if baseDir == "." {
		baseDir = ""
	}

	doc, err := nethtml.Parse(bytes.NewReader(rawHTML))
	if err != nil {
		return rawHTML
	}

	var walk func(n *nethtml.Node)
	walk = func(n *nethtml.Node) {
		for child := n.FirstChild; child != nil; {
			next := child.NextSibling
			if child.Type == nethtml.ElementNode {
				switch child.Data {
				case "img":
					if !filterLocalImageAttrs(baseDir, child) {
						n.RemoveChild(child)
						child = next
						continue
					}
				case "a":
					rewriteRelativeAnchor(baseDir, child, inReviewAnchors)
				}
			}
			walk(child)
			child = next
		}
	}
	walk(doc)

	// Render children of <body> back to HTML fragment.
	var bodyNode *nethtml.Node
	var findBody func(n *nethtml.Node)
	findBody = func(n *nethtml.Node) {
		if n.Type == nethtml.ElementNode && n.Data == "body" {
			bodyNode = n
			return
		}
		for c := n.FirstChild; c != nil && bodyNode == nil; c = c.NextSibling {
			findBody(c)
		}
	}
	findBody(doc)
	if bodyNode == nil {
		return rawHTML
	}
	var out bytes.Buffer
	for c := bodyNode.FirstChild; c != nil; c = c.NextSibling {
		_ = nethtml.Render(&out, c)
	}
	return out.Bytes()
}

var blobSHA256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func filterLocalImageAttrs(baseDir string, img *nethtml.Node) bool {
	for i := range img.Attr {
		if strings.EqualFold(img.Attr[i].Key, "src") {
			src := strings.TrimSpace(img.Attr[i].Val)
			lower := strings.ToLower(src)
			if src == "" ||
				strings.HasPrefix(lower, "http://") ||
				strings.HasPrefix(lower, "https://") ||
				strings.HasPrefix(lower, "//") ||
				strings.Contains(lower, ":") {
				return false
			}
			resolved := resolveRepoHref(baseDir, src, true)
			if resolved == "" {
				return false
			}
			img.Attr[i].Val = resolved
			return true
		}
	}
	return false
}

func rewriteRelativeAnchor(baseDir string, a *nethtml.Node, inReviewAnchors map[string]string) {
	for i := range a.Attr {
		if strings.EqualFold(a.Attr[i].Key, "href") {
			href := strings.TrimSpace(a.Attr[i].Val)
			if href == "" || strings.HasPrefix(href, "#") {
				return
			}
			u, err := url.Parse(href)
			if err != nil || u.Scheme != "" || u.Host != "" || strings.HasPrefix(href, "//") {
				return
			}
			resolved := resolveRepoHref(baseDir, href, false)
			if resolved != "" {
				if len(inReviewAnchors) > 0 {
					canon := strings.TrimPrefix(resolved, "/")
					if idx := strings.IndexByte(canon, '#'); idx >= 0 {
						canon = canon[:idx]
					}
					if anchor, ok := inReviewAnchors[canon]; ok && anchor != "" {
						a.Attr[i].Val = "#" + anchor
						return
					}
				}
				a.Attr[i].Val = resolved
			}
			return
		}
	}
}

func resolveRepoHref(baseDir, relHref string, isImage bool) string {
	frag := ""
	pathPart := relHref
	if idx := strings.IndexByte(pathPart, '#'); idx >= 0 {
		frag = pathPart[idx:]
		pathPart = pathPart[:idx]
	}
	if idx := strings.IndexByte(pathPart, '?'); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	if pathPart == "" {
		return ""
	}
	var joined string
	if strings.HasPrefix(pathPart, "/") {
		joined = path.Clean(strings.TrimPrefix(pathPart, "/"))
	} else if baseDir != "" {
		joined = path.Clean(baseDir + "/" + pathPart)
	} else {
		joined = path.Clean(pathPart)
	}
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") {
		return ""
	}

	if strings.HasPrefix(joined, "blobs/") {
		// Accept only content-addressed blobs/sha256/<64-hex> or blobs/sha256/<aa>/<bb>/<64-hex>.
		rest := strings.TrimPrefix(joined, "blobs/sha256/")
		if rest == joined {
			return ""
		}
		parts := strings.Split(strings.ToLower(rest), "/")
		var hash string
		switch len(parts) {
		case 1:
			hash = parts[0]
		case 3:
			if parts[0] == parts[2][:min(2, len(parts[2]))] {
				hash = parts[2]
			}
		}
		if !blobSHA256HexRe.MatchString(hash) {
			return ""
		}
		return "/blobs/sha256/" + hash
	}

	if isImage {
		return ""
	}
	if strings.HasPrefix(joined, "wiki/") || strings.HasPrefix(joined, "raw/") || strings.HasPrefix(joined, "schema/") {
		return "/" + joined + frag
	}
	return ""
}
