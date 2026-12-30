package markdown

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// WikiFrontmatter defines the canonical YAML frontmatter for pages under wiki/<approved-dir>/.
type WikiFrontmatter struct {
	Aliases []string `yaml:"aliases"`
	Created string   `yaml:"created"`
	Sources []string `yaml:"sources"`
	Status  string   `yaml:"status"`
	Summary string   `yaml:"summary"`
	Tags    []string `yaml:"tags"`
	Title   string   `yaml:"title"`
	Type    string   `yaml:"type"`
	Updated string   `yaml:"updated"`
}

// RawFrontmatter defines the server-materialized YAML frontmatter for files under raw/.
type RawFrontmatter struct {
	BlobMime    string `yaml:"blob_mime,omitempty"`
	BlobSHA256  string `yaml:"blob_sha256,omitempty"`
	IngestedAt  string `yaml:"ingested_at"`
	SourceURI   string `yaml:"source_uri,omitempty"`
	SubmittedBy string `yaml:"submitted_by"`
	Title       string `yaml:"title"`
	TrustLevel  string `yaml:"trust_level"`
}

// CanonicalWikiKeyOrder is the required alphabetical frontmatter key order for wiki pages.
var CanonicalWikiKeyOrder = []string{
	"aliases",
	"created",
	"sources",
	"status",
	"summary",
	"tags",
	"title",
	"type",
	"updated",
}

// SplitFrontmatter extracts YAML frontmatter delimited by "---\n" ... "\n---\n" (or "\r\n").
// It returns raw YAML bytes (without delimiters), the body bytes, and bodyOffset in data.
func SplitFrontmatter(data []byte) (fmRaw, body []byte, bodyOffset int, err error) {
	// Normalize check for leading "---\n" or "---\r\n" without modifying body bytes.
	var openLen int
	switch {
	case bytes.HasPrefix(data, []byte("---\n")):
		openLen = 4
	case bytes.HasPrefix(data, []byte("---\r\n")):
		openLen = 5
	default:
		return nil, nil, 0, errors.New("missing opening YAML frontmatter delimiter '---'")
	}

	rest := data[openLen:]
	searchFrom := 0
	for {
		idx := bytes.IndexByte(rest[searchFrom:], '\n')
		var lineEnd int
		var nextStart int
		if idx == -1 {
			lineEnd = len(rest)
			nextStart = len(rest)
		} else {
			lineEnd = searchFrom + idx
			nextStart = lineEnd + 1
		}
		line := bytes.TrimSuffix(rest[searchFrom:lineEnd], []byte("\r"))
		if bytes.Equal(line, []byte("---")) {
			fmRaw = rest[:searchFrom]
			bodyOffset = openLen + nextStart
			body = data[bodyOffset:]
			return fmRaw, body, bodyOffset, nil
		}
		if idx == -1 {
			return nil, nil, 0, errors.New("missing closing YAML frontmatter delimiter '---'")
		}
		searchFrom = nextStart
	}
}

// DecodeWikiFrontmatter strictly parses YAML frontmatter bytes and reports the observed key order.
func DecodeWikiFrontmatter(fmRaw []byte) (*WikiFrontmatter, []string, error) {
	var node yaml.Node
	if err := yaml.Unmarshal(fmRaw, &node); err != nil {
		return nil, nil, fmt.Errorf("parse frontmatter yaml: %w", err)
	}
	if node.Kind == 0 || len(node.Content) == 0 || node.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("frontmatter must be a YAML mapping")
	}
	mapping := node.Content[0]
	keys := make([]string, 0, len(mapping.Content)/2)
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		keys = append(keys, mapping.Content[i].Value)
	}

	dec := yaml.NewDecoder(bytes.NewReader(fmRaw))
	dec.KnownFields(true)
	var fm WikiFrontmatter
	if err := dec.Decode(&fm); err != nil {
		return nil, keys, fmt.Errorf("decode wiki frontmatter: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, keys, errors.New("frontmatter must contain a single YAML document")
	}
	return &fm, keys, nil
}

// DecodeRawFrontmatter strictly parses raw source YAML frontmatter bytes.
func DecodeRawFrontmatter(fmRaw []byte) (*RawFrontmatter, error) {
	dec := yaml.NewDecoder(bytes.NewReader(fmRaw))
	dec.KnownFields(true)
	var fm RawFrontmatter
	if err := dec.Decode(&fm); err != nil {
		return nil, fmt.Errorf("decode raw frontmatter: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("raw frontmatter must contain a single YAML document")
	}
	return &fm, nil
}

// CanonicalizeWikiFrontmatter sorts and deduplicates aliases/tags/sources and emits YAML
// wrapped in "---\n...\n---\n" with keys in canonical alphabetical order.
func CanonicalizeWikiFrontmatter(fm *WikiFrontmatter) ([]byte, error) {
	if fm == nil {
		return nil, errors.New("frontmatter is nil")
	}
	norm := *fm
	norm.Aliases = sortUniqueTrimmed(fm.Aliases, false)
	norm.Tags = sortUniqueTrimmed(fm.Tags, true)
	norm.Sources = sortUniqueTrimmed(fm.Sources, false)
	norm.Title = strings.TrimSpace(fm.Title)
	norm.Summary = strings.TrimSpace(fm.Summary)
	norm.Status = strings.TrimSpace(fm.Status)
	norm.Type = strings.TrimSpace(fm.Type)
	norm.Created = strings.TrimSpace(fm.Created)
	norm.Updated = strings.TrimSpace(fm.Updated)
	return encodeFrontmatterBlock(&norm)
}

// CanonicalizeRawFrontmatter trims fields and emits deterministic YAML frontmatter
// wrapped in "---\n...\n---\n" for server-materialized raw/ source files.
func CanonicalizeRawFrontmatter(fm *RawFrontmatter) ([]byte, error) {
	if fm == nil {
		return nil, errors.New("raw frontmatter is nil")
	}
	norm := RawFrontmatter{
		BlobMime:    strings.TrimSpace(fm.BlobMime),
		BlobSHA256:  strings.ToLower(strings.TrimSpace(fm.BlobSHA256)),
		IngestedAt:  strings.TrimSpace(fm.IngestedAt),
		SourceURI:   strings.TrimSpace(fm.SourceURI),
		SubmittedBy: strings.TrimSpace(fm.SubmittedBy),
		Title:       strings.TrimSpace(fm.Title),
		TrustLevel:  strings.TrimSpace(fm.TrustLevel),
	}
	return encodeFrontmatterBlock(&norm)
}

func encodeFrontmatterBlock(v any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("---\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode frontmatter: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close yaml encoder: %w", err)
	}
	buf.WriteString("---\n")
	return buf.Bytes(), nil
}

func sortUniqueTrimmed(in []string, lower bool) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, item := range in {
		s := strings.TrimSpace(item)
		if lower {
			s = strings.ToLower(s)
		}
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
