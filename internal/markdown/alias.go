package markdown

import (
	"path"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// NormAlias normalizes an alias, title, or filename stem into one canonical lookup key:
// Unicode NFC -> lowercase -> trim -> collapse contiguous whitespace/underscores/hyphens to '-'.
func NormAlias(s string) string {
	s = norm.NFC.String(s)
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastHyphen := false
	for _, r := range s {
		if unicode.IsSpace(r) || r == '_' || r == '-' {
			if b.Len() > 0 && !lastHyphen {
				b.WriteByte('-')
				lastHyphen = true
			}
			continue
		}
		b.WriteRune(r)
		lastHyphen = false
	}
	out := strings.TrimRight(b.String(), "-")
	return out
}

// FileStem returns the base filename without the trailing ".md" extension.
func FileStem(canonicalPath string) string {
	base := path.Base(canonicalPath)
	return strings.TrimSuffix(base, ".md")
}

// PageAliases returns the deduplicated canonical alias keys for a page:
// explicit frontmatter aliases, normalized title, and filename stem.
func PageAliases(canonicalPath, title string, explicit []string) []string {
	seen := make(map[string]struct{}, len(explicit)+2)
	out := make([]string, 0, len(explicit)+2)
	add := func(raw string) {
		k := NormAlias(raw)
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	for _, a := range explicit {
		add(a)
	}
	add(title)
	add(FileStem(canonicalPath))
	return out
}
