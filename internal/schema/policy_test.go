package schema

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultPolicyAndSchema(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultPolicy().Validate() failed: %v", err)
	}
	for _, d := range []string{"entities", "concepts", "sources", "syntheses", "hubs"} {
		if !p.IsApprovedWikiDir(d) {
			t.Errorf("expected %q to be an approved wiki dir", d)
		}
	}
	if p.IsApprovedWikiDir("indices") || p.IsApprovedWikiDir("logs") {
		t.Errorf("server-generated directories must not be approved wiki dirs")
	}
	if !p.IsSizeExemptType("hub") || p.IsSizeExemptType("concept") {
		t.Errorf("unexpected size exemption rules")
	}

	md := DefaultSchemaMarkdown()
	if !strings.Contains(string(md), "wiki/hubs/") {
		t.Errorf("default SCHEMA.md should document wiki/hubs/")
	}
	// Mutating returned slice must not mutate embedded bytes.
	md[0] = 'X'
	if DefaultSchemaMarkdown()[0] == 'X' {
		t.Errorf("DefaultSchemaMarkdown must return a copy")
	}

	yml := DefaultPolicyYAML()
	yml[0] = 'X'
	if DefaultPolicyYAML()[0] == 'X' {
		t.Errorf("DefaultPolicyYAML must return a copy")
	}
}

func TestLoadPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, DefaultPolicyYAML(), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}
	if p.MaxPageLinesHard != 800 || p.MaxPageLinesWarn != 350 {
		t.Fatalf("unexpected limits: %+v", p)
	}
	if _, err := LoadPolicy(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatalf("expected error on missing policy file")
	}
	symPath := filepath.Join(dir, "sym-policy.yaml")
	if symErr := os.Symlink(path, symPath); symErr == nil {
		if _, err := LoadPolicy(symPath); err == nil {
			t.Fatalf("expected LoadPolicy to reject symlinked policy.yaml")
		}
	}

	// LoadRepoPolicy & LoadRepoPolicyOrDefault: missing file -> DefaultPolicy; custom -> parsed; malformed -> error vs DefaultPolicy fallback.
	emptyRepo := t.TempDir()
	defPol, err := LoadRepoPolicy(emptyRepo)
	if err != nil || defPol.MaxPageLinesHard != DefaultPolicy().MaxPageLinesHard {
		t.Fatalf("LoadRepoPolicy(emptyRepo) = %+v, %v", defPol, err)
	}
	_ = os.MkdirAll(filepath.Join(emptyRepo, "schema"), 0o755)
	customYAML := strings.Replace(string(DefaultPolicyYAML()), "max_page_lines_hard: 800", "max_page_lines_hard: 555", 1)
	_ = os.WriteFile(filepath.Join(emptyRepo, "schema", "policy.yaml"), []byte(customYAML), 0o644)
	custPol, err := LoadRepoPolicy(emptyRepo)
	if err != nil || custPol.MaxPageLinesHard != 555 {
		t.Fatalf("LoadRepoPolicy(custom) = %+v, %v", custPol, err)
	}
	if LoadRepoPolicyOrDefault(emptyRepo).MaxPageLinesHard != 555 {
		t.Fatal("LoadRepoPolicyOrDefault should return custom policy when valid")
	}
	_ = os.WriteFile(filepath.Join(emptyRepo, "schema", "policy.yaml"), []byte(": [\n"), 0o644)
	if _, err := LoadRepoPolicy(emptyRepo); err == nil {
		t.Fatal("expected LoadRepoPolicy error on malformed YAML")
	}
	if LoadRepoPolicyOrDefault(emptyRepo).MaxPageLinesHard != DefaultPolicy().MaxPageLinesHard {
		t.Fatal("LoadRepoPolicyOrDefault should fall back to DefaultPolicy on malformed YAML")
	}
}

func TestParsePolicyErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"unknown field", "unknown_key: 1\napproved_wiki_dirs: [entities]\nmax_page_lines_warn: 1\nmax_page_lines_hard: 2\ntier_a_max_pages_modified: 1\ntier_a_max_deletion_ratio: 0.1\ntier_c_deletion_ratio: 0.2\n"},
		{"multi doc", string(DefaultPolicyYAML()) + "---\napproved_wiki_dirs: [entities]\n"},
		{"invalid yaml", ": [\n"},
		{"empty dirs", "approved_wiki_dirs: []\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"invalid dir name", "approved_wiki_dirs: [Bad_Dir]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"generated dir", "approved_wiki_dirs: [logs]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"dup dir", "approved_wiki_dirs: [entities, entities]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"non-positive lines", "approved_wiki_dirs: [entities]\nmax_page_lines_warn: 0\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"warn gt hard", "approved_wiki_dirs: [entities]\nmax_page_lines_warn: 50\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"bad tier a pages", "approved_wiki_dirs: [entities]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 0\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"},
		{"bad tier a ratio", "approved_wiki_dirs: [entities]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 1.5\ntier_c_deletion_ratio: 0.3\n"},
		{"bad tier c ratio", "approved_wiki_dirs: [entities]\nmax_page_lines_warn: 10\nmax_page_lines_hard: 20\ntier_a_max_pages_modified: 5\ntier_a_max_deletion_ratio: 0.4\ntier_c_deletion_ratio: 0.3\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	var nilPol *Policy
	if err := nilPol.Validate(); err == nil {
		t.Fatalf("expected error validating nil policy")
	}
}

func TestV9Audit_LoadRepoPolicyRejectsSchemaDirSymlink(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "policy.yaml"), DefaultPolicyYAML(), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(repo, "schema")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := LoadRepoPolicy(repo); err == nil {
		t.Fatal("ADOPT-P0-1: expected LoadRepoPolicy to reject symlinked schema/ directory")
	}
}

func TestSecretIgnorePathsValidation(t *testing.T) {
	base := string(DefaultPolicyYAML())
	p, err := ParsePolicy([]byte(base + "\nsecret_ignore_paths:\n  - wiki/concepts/fixtures.md\n  - raw/2026/12/sample.md\n"))
	if err != nil {
		t.Fatalf("expected valid secret_ignore_paths, got %v", err)
	}
	if !p.IsSecretIgnored("wiki/concepts/fixtures.md") || p.IsSecretIgnored("wiki/concepts/other.md") {
		t.Fatalf("unexpected IsSecretIgnored result: %+v", p.SecretIgnorePaths)
	}
	var nilPol *Policy
	if nilPol.IsSecretIgnored("wiki/concepts/fixtures.md") {
		t.Fatal("nil policy must not ignore secrets")
	}

	for _, tc := range []struct {
		name string
		line string
	}{
		{"traversal", "  - wiki/../secret.md\n"},
		{"absolute", "  - /etc/passwd.md\n"},
		{"backslash", `  - wiki\concepts\a.md` + "\n"},
		{"outside prefix", "  - schema/policy.md\n"},
		{"non md", "  - wiki/concepts/a.txt\n"},
		{"duplicate", "  - wiki/concepts/a.md\n  - wiki/concepts/a.md\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(base + "\nsecret_ignore_paths:\n" + tc.line)); err == nil {
				t.Fatalf("expected error for secret_ignore_paths %s", tc.name)
			}
		})
	}
}
