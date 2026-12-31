package schema

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var validDirNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Policy captures machine-readable Tier 1 validation rules and Tier A/B/C thresholds.
type Policy struct {
	ApprovedWikiDirs      []string `yaml:"approved_wiki_dirs"`
	MaxPageLinesWarn      int      `yaml:"max_page_lines_warn"`
	MaxPageLinesHard      int      `yaml:"max_page_lines_hard"`
	SizeExemptTypes       []string `yaml:"size_exempt_types"`
	TierAMaxPagesModified int      `yaml:"tier_a_max_pages_modified"`
	TierAMaxDeletionRatio float64  `yaml:"tier_a_max_deletion_ratio"`
	TierCDeletionRatio    float64  `yaml:"tier_c_deletion_ratio"`
	SecretIgnorePaths     []string `yaml:"secret_ignore_paths,omitempty"`
}

// DefaultPolicy parses and returns the embedded default policy.
func DefaultPolicy() *Policy {
	p, err := ParsePolicy(defaultPolicyYAML)
	if err != nil {
		panic(fmt.Sprintf("invalid embedded policy.yaml: %v", err))
	}
	return p
}

// ParsePolicy strictly parses YAML policy bytes, rejecting unknown fields.
func ParsePolicy(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy yaml: %w", err)
	}
	// Reject trailing YAML documents.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("policy yaml must contain a single document")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadPolicy reads and strictly parses policy.yaml from disk, rejecting symbolic links.
func LoadPolicy(path string) (*Policy, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("policy file %s must be a regular non-symlink file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	return ParsePolicy(data)
}

// LoadRepoPolicy loads <repoRoot>/schema/policy.yaml strictly beneath repoRoot via os.OpenRoot,
// rejecting symlinked schema/ directories or policy.yaml files. It falls back to DefaultPolicy()
// only when schema/ or schema/policy.yaml does not exist.
func LoadRepoPolicy(repoRoot string) (*Policy, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repository root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	dirInfo, derr := root.Lstat("schema")
	if errors.Is(derr, os.ErrNotExist) {
		return DefaultPolicy(), nil
	}
	if derr != nil {
		return nil, fmt.Errorf("stat schema directory: %w", derr)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errors.New("T1-PATH: schema must be a regular non-symlink directory")
	}

	fi, ferr := root.Lstat("schema/policy.yaml")
	if errors.Is(ferr, os.ErrNotExist) {
		return DefaultPolicy(), nil
	}
	if ferr != nil {
		return nil, fmt.Errorf("stat policy file schema/policy.yaml: %w", ferr)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("T1-PATH: policy file schema/policy.yaml must be a regular non-symlink file")
	}
	data, err := root.ReadFile("schema/policy.yaml")
	if err != nil {
		return nil, fmt.Errorf("read policy file schema/policy.yaml: %w", err)
	}
	return ParsePolicy(data)
}

// LoadRepoPolicyOrDefault loads <repoRoot>/schema/policy.yaml or falls back to DefaultPolicy() on any error.
func LoadRepoPolicyOrDefault(repoRoot string) *Policy {
	pol, err := LoadRepoPolicy(repoRoot)
	if err != nil {
		return DefaultPolicy()
	}
	return pol
}

// Validate checks internal invariants of the policy.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("policy is nil")
	}
	if len(p.ApprovedWikiDirs) == 0 {
		return errors.New("approved_wiki_dirs must not be empty")
	}
	seen := make(map[string]struct{}, len(p.ApprovedWikiDirs))
	for _, d := range p.ApprovedWikiDirs {
		if !validDirNameRe.MatchString(d) {
			return fmt.Errorf("invalid approved_wiki_dirs entry %q", d)
		}
		if d == "indices" || d == "logs" {
			return fmt.Errorf("approved_wiki_dirs must not contain server-generated directory %q", d)
		}
		if _, dup := seen[d]; dup {
			return fmt.Errorf("duplicate approved_wiki_dirs entry %q", d)
		}
		seen[d] = struct{}{}
	}
	if p.MaxPageLinesWarn <= 0 || p.MaxPageLinesHard <= 0 {
		return errors.New("max_page_lines_warn and max_page_lines_hard must be positive")
	}
	if p.MaxPageLinesWarn > p.MaxPageLinesHard {
		return fmt.Errorf("max_page_lines_warn (%d) must be <= max_page_lines_hard (%d)", p.MaxPageLinesWarn, p.MaxPageLinesHard)
	}
	if p.TierAMaxPagesModified <= 0 {
		return errors.New("tier_a_max_pages_modified must be positive")
	}
	if p.TierAMaxDeletionRatio < 0 || p.TierAMaxDeletionRatio > 1 {
		return errors.New("tier_a_max_deletion_ratio must be in [0, 1]")
	}
	if p.TierCDeletionRatio < p.TierAMaxDeletionRatio || p.TierCDeletionRatio > 1 {
		return errors.New("tier_c_deletion_ratio must be in [tier_a_max_deletion_ratio, 1]")
	}
	ignoreSeen := make(map[string]struct{}, len(p.SecretIgnorePaths))
	for _, entry := range p.SecretIgnorePaths {
		if entry == "" || strings.HasPrefix(entry, "/") || strings.Contains(entry, `\`) || strings.Contains(entry, "..") || path.Clean(entry) != entry {
			return fmt.Errorf("invalid secret_ignore_paths entry %q: must be a clean relative path without '..'", entry)
		}
		if (!strings.HasPrefix(entry, "wiki/") && !strings.HasPrefix(entry, "raw/")) || !strings.HasSuffix(entry, ".md") {
			return fmt.Errorf("invalid secret_ignore_paths entry %q: must target a .md file under wiki/ or raw/", entry)
		}
		if _, dup := ignoreSeen[entry]; dup {
			return fmt.Errorf("duplicate secret_ignore_paths entry %q", entry)
		}
		ignoreSeen[entry] = struct{}{}
	}
	return nil
}

// IsApprovedWikiDir reports whether dir is listed in ApprovedWikiDirs.
func (p *Policy) IsApprovedWikiDir(dir string) bool {
	return slices.Contains(p.ApprovedWikiDirs, dir)
}

// IsSizeExemptType reports whether pageType bypasses the hard page line ceiling.
func (p *Policy) IsSizeExemptType(pageType string) bool {
	return slices.Contains(p.SizeExemptTypes, pageType)
}

// IsSecretIgnored reports whether relPath is explicitly exempted from T1-SECRET scanning.
func (p *Policy) IsSecretIgnored(relPath string) bool {
	return p != nil && slices.Contains(p.SecretIgnorePaths, relPath)
}
