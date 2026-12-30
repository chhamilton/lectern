package markdown

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// LinkKind classifies a Markdown link or image destination.
type LinkKind string

const (
	LinkKindWiki     LinkKind = "wiki"
	LinkKindRaw      LinkKind = "raw"
	LinkKindExternal LinkKind = "external"
	LinkKindAnchor   LinkKind = "anchor"
)

// ResolvedLink holds the validated, canonicalized target of a Markdown link.
type ResolvedLink struct {
	Kind          LinkKind
	CanonicalPath string // repo-root POSIX path for wiki/raw targets (e.g. "wiki/entities/foo.md")
	Fragment      string // fragment without leading '#', or ""
	RawDest       string
}

// rfc3986SchemeRe matches any leading RFC 3986 URI scheme ("scheme:").
var rfc3986SchemeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

// SplitFragment splits a destination into path and fragment (without leading '#').
func SplitFragment(rawDest string) (pathPart, fragment string) {
	if idx := strings.IndexByte(rawDest, '#'); idx >= 0 {
		return rawDest[:idx], rawDest[idx+1:]
	}
	return rawDest, ""
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ClassifyAndResolveLink validates a link destination relative to sourceCanonicalPath.
// It rejects ASCII control bytes, non-allowlisted RFC 3986 schemes (including single-slash
// schemes such as file:/... or blob:...), colons in internal paths, absolute paths,
// and traversal outside wiki/ or raw/.
func ClassifyAndResolveLink(sourceCanonicalPath, rawDest string) (ResolvedLink, error) {
	if hasASCIIControl(rawDest) {
		return ResolvedLink{}, fmt.Errorf("control characters are forbidden in link destination %q", rawDest)
	}
	trimmed := strings.TrimSpace(rawDest)
	if trimmed == "" {
		return ResolvedLink{}, fmt.Errorf("empty link destination")
	}
	if strings.HasPrefix(trimmed, "#") {
		return ResolvedLink{
			Kind:          LinkKindAnchor,
			CanonicalPath: path.Clean(sourceCanonicalPath),
			Fragment:      trimmed[1:],
			RawDest:       trimmed,
		}, nil
	}
	lower := strings.ToLower(trimmed)
	if rfc3986SchemeRe.MatchString(trimmed) {
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "mailto:") {
			return ResolvedLink{
				Kind:    LinkKindExternal,
				RawDest: trimmed,
			}, nil
		}
		return ResolvedLink{}, fmt.Errorf("unsupported or forbidden URI scheme in %q", trimmed)
	}
	if strings.Contains(trimmed, "://") {
		return ResolvedLink{}, fmt.Errorf("unsupported URI scheme in %q", trimmed)
	}
	if strings.ContainsRune(trimmed, '\\') {
		return ResolvedLink{}, fmt.Errorf("internal link %q must use POSIX forward slashes", trimmed)
	}
	pathPart, frag := SplitFragment(trimmed)
	if strings.ContainsRune(pathPart, ':') {
		return ResolvedLink{}, fmt.Errorf("colon is forbidden in internal link path %q", trimmed)
	}
	if path.IsAbs(pathPart) || strings.HasPrefix(pathPart, "/") {
		return ResolvedLink{}, fmt.Errorf("absolute path %q is forbidden", trimmed)
	}
	if pathPart == "" {
		return ResolvedLink{
			Kind:          LinkKindAnchor,
			CanonicalPath: path.Clean(sourceCanonicalPath),
			Fragment:      frag,
			RawDest:       trimmed,
		}, nil
	}

	srcDir := path.Dir(path.Clean(sourceCanonicalPath))
	resolved := path.Clean(path.Join(srcDir, pathPart))
	if resolved == "." || resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return ResolvedLink{}, fmt.Errorf("link %q escapes repository root", trimmed)
	}
	if resolved == ".git" || strings.HasPrefix(resolved, ".git/") {
		return ResolvedLink{}, fmt.Errorf("link %q targets forbidden .git path", trimmed)
	}
	if resolved == "schema" || strings.HasPrefix(resolved, "schema/") {
		return ResolvedLink{}, fmt.Errorf("link %q targets protected schema path", trimmed)
	}
	switch {
	case strings.HasPrefix(resolved, "wiki/"):
		return ResolvedLink{
			Kind:          LinkKindWiki,
			CanonicalPath: resolved,
			Fragment:      frag,
			RawDest:       trimmed,
		}, nil
	case strings.HasPrefix(resolved, "raw/"):
		return ResolvedLink{
			Kind:          LinkKindRaw,
			CanonicalPath: resolved,
			Fragment:      frag,
			RawDest:       trimmed,
		}, nil
	default:
		return ResolvedLink{}, fmt.Errorf("link %q escapes wiki/ and raw/ boundaries (resolved %q)", trimmed, resolved)
	}
}

// RelativeLinkPath computes the relative POSIX path from fromCanonicalPath's directory
// to toCanonicalPath, appending "#fragment" when non-empty.
func RelativeLinkPath(fromCanonicalPath, toCanonicalPath, fragment string) string {
	fromDir := path.Dir(path.Clean(fromCanonicalPath))
	toClean := path.Clean(toCanonicalPath)

	fromParts := splitPath(fromDir)
	toParts := splitPath(toClean)

	common := 0
	for common < len(fromParts) && common < len(toParts) && fromParts[common] == toParts[common] {
		common++
	}
	var relParts []string
	for i := common; i < len(fromParts); i++ {
		relParts = append(relParts, "..")
	}
	relParts = append(relParts, toParts[common:]...)
	rel := strings.Join(relParts, "/")
	if rel == "" {
		rel = path.Base(toClean)
	}
	if fragment != "" {
		return rel + "#" + fragment
	}
	return rel
}

func splitPath(p string) []string {
	if p == "." || p == "" {
		return nil
	}
	return strings.Split(strings.Trim(p, "/"), "/")
}
