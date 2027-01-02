package gitops

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultRemoteTimeout bounds git fetch/push network operations.
const DefaultRemoteTimeout = 15 * time.Second

// ErrDetachedHEAD is returned by CurrentBranch when HEAD resolves to a commit without an attached branch.
var ErrDetachedHEAD = errors.New("HEAD is detached")

// ErrBlobTooLarge is returned by ReadBlobAtCommitBounded when the target Git blob exceeds the caller limit.
var ErrBlobTooLarge = errors.New("git blob exceeds size limit")

var (
	hexCommitRe      = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	remoteHelperRe   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*::`)
	scpRemoteStyleRe = regexp.MustCompile(`^[^/@:\s]+@[^:/\s]+:.+$`)
)

// IsHexCommitSHA reports whether s is a syntactic 7–64 character hexadecimal Git commit SHA.
func IsHexCommitSHA(s string) bool {
	return hexCommitRe.MatchString(strings.TrimSpace(s))
}

// DiffEntry represents one entry from `git diff --name-status`.
type DiffEntry struct {
	Status string // "A", "M", "D"
	Path   string // canonical POSIX path
}

// Repo wraps Git CLI operations for a single canonical repository directory.
type Repo struct {
	Path          string
	Remote        string
	Branch        string
	AuthToken     string
	RemoteTimeout time.Duration
	AuthorName    string
	AuthorEmail   string
}

// NewRepo constructs a Repo handle targeting branch "main" on remote "origin".
func NewRepo(path string) *Repo {
	return &Repo{
		Path:          path,
		Remote:        "origin",
		Branch:        "main",
		RemoteTimeout: DefaultRemoteTimeout,
		AuthorName:    "Lectern",
		AuthorEmail:   "lectern@local",
	}
}

// IsRemoteURLSyntax reports whether raw looks like an explicit Git remote URL (scheme://...)
// or SCP-style remote (user@host:path) rather than a local filesystem path.
func IsRemoteURLSyntax(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.Contains(s, "://") || scpRemoteStyleRe.MatchString(s)
}

func protocolRestrictionArgs() []string {
	return []string{
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.http.allow=always",
		"-c", "protocol.ssh.allow=always",
		"-c", "protocol.file.allow=always",
	}
}

// AuditGitDirSafety inspects <repoRoot>/.git purely via filesystem checks before invoking git,
// rejecting symlinked/.git-file redirects, executable non-sample hooks, and command-executing config keys.
func AuditGitDirSafety(repoRoot string) error {
	gitDir := filepath.Join(repoRoot, ".git")
	fi, err := os.Lstat(gitDir)
	if err != nil {
		return fmt.Errorf("stat .git directory: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("T1-PATH: %s must be a regular non-symlink directory", gitDir)
	}
	return AuditGitConfigAndHooksDir(gitDir)
}

// AuditGitConfigAndHooksDir audits a Git directory's config and hooks/ purely in Go without executing git.
func AuditGitConfigAndHooksDir(gitDir string) error {
	cfgPath := filepath.Join(gitDir, "config")
	if fi, err := os.Lstat(cfgPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("T1-PATH: git config %s must be a regular non-symlink file", cfgPath)
		}
		data, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			return fmt.Errorf("read git config %s: %w", cfgPath, rerr)
		}
		if err := auditGitConfigBytes(data); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	hooksDir := filepath.Join(gitDir, "hooks")
	if fi, err := os.Lstat(hooksDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("T1-PATH: git hooks path %s must be a regular non-symlink directory", hooksDir)
		}
		entries, rerr := os.ReadDir(hooksDir)
		if rerr != nil {
			return fmt.Errorf("read git hooks dir %s: %w", hooksDir, rerr)
		}
		for _, ent := range entries {
			if ent.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("T1-PATH: symlink forbidden in git hooks: %s", ent.Name())
			}
			if ent.IsDir() || strings.HasSuffix(ent.Name(), ".sample") {
				continue
			}
			info, ierr := ent.Info()
			if ierr != nil {
				return ierr
			}
			if info.Mode()&0o111 != 0 {
				return fmt.Errorf("unsafe executable git hook detected: .git/hooks/%s", ent.Name())
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func auditGitConfigBytes(data []byte) error {
	section := ""
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inner := strings.TrimSpace(line[1 : len(line)-1])
			secName, _, _ := strings.Cut(inner, " ")
			section = strings.ToLower(strings.TrimSpace(secName))
			continue
		}
		key, _, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		switch section {
		case "core":
			switch k {
			case "fsmonitor", "sshcommand", "gitproxy", "hookspath", "askpass", "pager", "editor":
				return fmt.Errorf("unsafe git config directive rejected: core.%s", k)
			}
		case "credential":
			if k == "helper" {
				return errors.New("unsafe git config directive rejected: credential.helper")
			}
		case "filter":
			if k == "clean" || k == "smudge" || k == "process" {
				return fmt.Errorf("unsafe git config directive rejected: filter.*.%s", k)
			}
		case "diff":
			if k == "textconv" || k == "command" || k == "external" {
				return fmt.Errorf("unsafe git config directive rejected: diff.%s", k)
			}
		case "merge":
			if k == "driver" {
				return errors.New("unsafe git config directive rejected: merge.*.driver")
			}
		case "alias":
			return fmt.Errorf("unsafe git config directive rejected: alias.%s", k)
		}
	}
	return nil
}

// AuditTrackedIndexEntries inspects `git ls-files -s` and rejects tracked symbolic links (120000)
// and gitlinks/submodules (160000).
func (r *Repo) AuditTrackedIndexEntries(ctx context.Context) error {
	out, stderr, err := r.run(ctx, r.Path, "ls-files", "-s")
	if err != nil {
		return fmt.Errorf("git ls-files -s: %w (%s)", err, strings.TrimSpace(stderr))
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		meta, filePath, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "120000":
			return fmt.Errorf("T1-PATH: tracked symbolic link forbidden in repository: %s", filePath)
		case "160000":
			return fmt.Errorf("T1-PATH: tracked gitlink/submodule forbidden in repository: %s", filePath)
		}
	}
	return nil
}

// DiffNameStatusIn returns added, modified, and deleted paths between fromRef and toRef inside dir.
func (r *Repo) DiffNameStatusIn(ctx context.Context, dir, fromRef, toRef string) ([]DiffEntry, error) {
	f := strings.TrimSpace(fromRef)
	t := strings.TrimSpace(toRef)
	if f == "" || t == "" || strings.HasPrefix(f, "-") || strings.HasPrefix(t, "-") {
		return nil, fmt.Errorf("invalid diff refs %q..%q", fromRef, toRef)
	}
	out, stderr, err := r.run(ctx, dir, "diff", "--name-status", "--no-renames", "--end-of-options", f+".."+t)
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return parseNameStatusLines(out), nil
}

// ValidateRemoteURL rejects empty strings, leading flags, control characters, Git remote helper
// schemes (e.g. ext::, fd::), and embedded userinfo passwords so secrets cannot persist in .git/config.
func ValidateRemoteURL(raw string) error {
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("remote URL contains control characters")
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("remote URL must not be empty")
	}
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("remote URL must not start with '-': %q", s)
	}
	if remoteHelperRe.MatchString(s) {
		return fmt.Errorf("remote helper URL scheme is forbidden: %q", s)
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return fmt.Errorf("invalid remote URL: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https":
			if strings.TrimSpace(u.Host) == "" {
				return fmt.Errorf("remote %s URL requires a host", scheme)
			}
			if u.User != nil {
				return errors.New("remote URL must not embed credentials; pass --git-token / LECTERN_GITHUB_TOKEN instead")
			}
		case "ssh":
			if strings.TrimSpace(u.Host) == "" {
				return errors.New("remote ssh URL requires a host")
			}
			if u.User != nil {
				if _, hasPass := u.User.Password(); hasPass {
					return errors.New("remote ssh URL must not embed a password")
				}
			}
		case "file":
			return nil
		default:
			return fmt.Errorf("unsupported remote URL scheme %q", scheme)
		}
		return nil
	}
	if scpRemoteStyleRe.MatchString(s) {
		return nil
	}
	// Reject user:pass@host:path SCP-style credentials.
	if at := strings.IndexByte(s, '@'); at >= 0 {
		if colon := strings.IndexByte(s[:at], ':'); colon >= 0 && !strings.ContainsRune(s[:at], '/') {
			return errors.New("remote URL must not embed a password")
		}
	}
	return nil
}

// SanitizeRemoteURL strips any userinfo component from HTTP(S)/SSH URLs before display or logging.
func SanitizeRemoteURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if !strings.Contains(s, "://") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	u.User = nil
	return u.String()
}

func httpAuthOriginPrefix(rawURL string) (string, bool) {
	s := strings.TrimSpace(rawURL)
	if !strings.Contains(s, "://") {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host) + "/", true
}

func redactToken(s, token string) string {
	if token == "" || s == "" {
		return s
	}
	out := strings.ReplaceAll(s, token, "[REDACTED]")
	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return strings.ReplaceAll(out, basic, "[REDACTED]")
}

func (r *Repo) runWithEnv(ctx context.Context, dir string, extraEnv []string, stripGitConfigEnv bool, args ...string) (string, string, error) {
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "-c", "safe.directory=*")
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	baseEnv := os.Environ()
	env := make([]string, 0, len(baseEnv)+len(extraEnv)+5)
	for _, entry := range baseEnv {
		if stripGitConfigEnv {
			if strings.HasPrefix(entry, "GIT_CONFIG_COUNT=") ||
				strings.HasPrefix(entry, "GIT_CONFIG_KEY_") ||
				strings.HasPrefix(entry, "GIT_CONFIG_VALUE_") {
				continue
			}
		}
		env = append(env, entry)
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+r.AuthorName,
		"GIT_AUTHOR_EMAIL="+r.AuthorEmail,
		"GIT_COMMITTER_NAME="+r.AuthorName,
		"GIT_COMMITTER_EMAIL="+r.AuthorEmail,
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func (r *Repo) run(ctx context.Context, dir string, args ...string) (string, string, error) {
	return r.runWithEnv(ctx, dir, nil, false, args...)
}

func (r *Repo) runRemoteWithURL(ctx context.Context, dir, targetURL string, args ...string) (string, string, error) {
	if strings.ContainsAny(r.AuthToken, "\r\n\x00") {
		return "", "", errors.New("git auth token contains invalid control characters")
	}
	timeout := r.RemoteTimeout
	if timeout <= 0 {
		timeout = DefaultRemoteTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var extraEnv []string
	stripGitConfig := false
	if r.AuthToken != "" {
		if origin, ok := httpAuthOriginPrefix(targetURL); ok {
			stripGitConfig = true
			basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + r.AuthToken))
			extraEnv = []string{
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=http." + origin + ".extraHeader",
				"GIT_CONFIG_VALUE_0=Authorization: Basic " + basic,
			}
		}
	}
	fullArgs := append(protocolRestrictionArgs(), args...)
	stdout, stderr, err := r.runWithEnv(rctx, dir, extraEnv, stripGitConfig, fullArgs...)
	redactedStderr := redactToken(stderr, r.AuthToken)
	if err != nil && r.AuthToken != "" {
		err = errors.New(redactToken(err.Error(), r.AuthToken))
	}
	return stdout, redactedStderr, err
}

func (r *Repo) runRemote(ctx context.Context, dir string, args ...string) (string, string, error) {
	targetURL, _ := r.RemoteURL(ctx)
	return r.runRemoteWithURL(ctx, dir, targetURL, args...)
}

// Clone clones sourceURL (or a local repository path when isLocalPath is true) into destDir
// with full history on r.Branch. HTTPS AuthToken is injected solely via child-process GIT_CONFIG_*
// environment variables scoped to the target origin and never written to .git/config.
func (r *Repo) Clone(ctx context.Context, sourceURL, destDir string, isLocalPath bool) error {
	if err := ValidateRemoteURL(sourceURL); err != nil {
		return err
	}
	branch := strings.TrimSpace(r.Branch)
	if branch == "" || strings.HasPrefix(branch, "-") {
		return fmt.Errorf("invalid branch name %q", r.Branch)
	}
	if err := os.MkdirAll(filepath.Dir(destDir), 0o755); err != nil {
		return err
	}
	if isLocalPath {
		absSrc, err := filepath.Abs(sourceURL)
		if err != nil {
			return err
		}
		args := append(protocolRestrictionArgs(), "-c", "core.symlinks=false", "clone", "--no-local", "--branch", branch, "--", absSrc, destDir)
		if _, stderr, err := r.run(ctx, filepath.Dir(destDir), args...); err != nil {
			return fmt.Errorf("git clone %s (branch %s): %w (%s)", absSrc, branch, err, strings.TrimSpace(stderr))
		}
		return nil
	}
	if _, stderr, err := r.runRemoteWithURL(ctx, filepath.Dir(destDir), sourceURL, "-c", "core.symlinks=false", "clone", "--branch", branch, "--", sourceURL, destDir); err != nil {
		return fmt.Errorf("git clone %s (branch %s): %w (%s)", SanitizeRemoteURL(sourceURL), branch, err, strings.TrimSpace(stderr))
	}
	return nil
}

// CurrentBranch returns the short name of the branch attached to HEAD.
// It returns ErrDetachedHEAD if HEAD points directly to a commit, or an error if the repo has no commits yet.
func (r *Repo) CurrentBranch(ctx context.Context) (string, error) {
	out, _, err := r.run(ctx, r.Path, "symbolic-ref", "--short", "-q", "HEAD")
	if err == nil {
		return strings.TrimSpace(out), nil
	}
	if _, herr := r.HeadSHA(ctx); herr != nil {
		return "", herr
	}
	return "", ErrDetachedHEAD
}

// RemoteURL returns the configured URL for r.Remote, or "" if the remote is not configured.
func (r *Repo) RemoteURL(ctx context.Context) (string, error) {
	rem := strings.TrimSpace(r.Remote)
	if rem == "" || strings.HasPrefix(rem, "-") {
		return "", nil
	}
	out, _, err := r.run(ctx, r.Path, "remote", "get-url", rem)
	if err != nil {
		return "", nil
	}
	return strings.TrimSpace(out), nil
}

// SetRemoteURL sets or adds r.Remote pointing to rawURL after validating it.
func (r *Repo) SetRemoteURL(ctx context.Context, rawURL string) error {
	if err := ValidateRemoteURL(rawURL); err != nil {
		return err
	}
	rem := strings.TrimSpace(r.Remote)
	if rem == "" || strings.HasPrefix(rem, "-") {
		return fmt.Errorf("invalid remote name %q", r.Remote)
	}
	clean := strings.TrimSpace(rawURL)
	action := "add"
	if r.HasRemoteConfigured(ctx) {
		action = "set-url"
	}
	if _, stderr, err := r.run(ctx, r.Path, "remote", action, rem, "--", clean); err != nil {
		return fmt.Errorf("git remote %s %s: %w (%s)", action, rem, err, strings.TrimSpace(stderr))
	}
	return nil
}

// RemoveRemote deletes r.Remote if it is configured.
func (r *Repo) RemoveRemote(ctx context.Context) error {
	if !r.HasRemoteConfigured(ctx) {
		return nil
	}
	rem := strings.TrimSpace(r.Remote)
	if _, stderr, err := r.run(ctx, r.Path, "remote", "remove", rem); err != nil {
		return fmt.Errorf("git remote remove %s: %w (%s)", rem, err, strings.TrimSpace(stderr))
	}
	return nil
}

// InitRepo initializes a git repository with branch main if .git does not already exist.
func (r *Repo) InitRepo(ctx context.Context) error {
	if err := os.MkdirAll(r.Path, 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(r.Path, ".git")); err == nil {
		return nil
	}
	if _, stderr, err := r.run(ctx, r.Path, "init", "-b", r.Branch); err != nil {
		return fmt.Errorf("git init: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// HeadSHA returns the full SHA of HEAD.
func (r *Repo) HeadSHA(ctx context.Context) (string, error) {
	return r.HeadSHAIn(ctx, r.Path)
}

// HeadSHAIn returns the full SHA of HEAD inside dir.
func (r *Repo) HeadSHAIn(ctx context.Context, dir string) (string, error) {
	out, stderr, err := r.run(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out), nil
}

// ResolveCommitSHA strictly validates rev as a 7–64 character hexadecimal SHA (rejecting CLI flags
// and arbitrary revspecs) and verifies that the commit object exists in the repository, returning
// its canonical 40-character lowercase SHA.
func (r *Repo) ResolveCommitSHA(ctx context.Context, rev string) (string, error) {
	trimmed := strings.TrimSpace(rev)
	if !hexCommitRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid commit SHA %q: must be 7-64 hexadecimal characters", rev)
	}
	out, stderr, err := r.run(ctx, r.Path, "rev-parse", "--verify", "--quiet", "--end-of-options", trimmed+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("commit %q not found: %w (%s)", trimmed, err, strings.TrimSpace(stderr))
	}
	return strings.ToLower(strings.TrimSpace(out)), nil
}

// RefSHA returns the full SHA of ref (e.g. "origin/main"), or "" if missing.
func (r *Repo) RefSHA(ctx context.Context, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", nil
	}
	out, _, err := r.run(ctx, r.Path, "rev-parse", "--verify", "--quiet", "--end-of-options", trimmed)
	if err != nil {
		return "", nil
	}
	return strings.TrimSpace(out), nil
}

// IsAncestor reports whether ancestorSHA is an ancestor of descendantSHA.
func (r *Repo) IsAncestor(ctx context.Context, ancestorSHA, descendantSHA string) bool {
	if ancestorSHA == "" || descendantSHA == "" || strings.HasPrefix(ancestorSHA, "-") || strings.HasPrefix(descendantSHA, "-") {
		return false
	}
	_, _, err := r.run(ctx, r.Path, "merge-base", "--is-ancestor", "--end-of-options", ancestorSHA, descendantSHA)
	return err == nil
}

// RevListCount returns `git rev-list --count --end-of-options <revRange>` inside dir.
func (r *Repo) RevListCount(ctx context.Context, dir, revRange string) (int, error) {
	if strings.HasPrefix(strings.TrimSpace(revRange), "-") {
		return 0, fmt.Errorf("invalid revision range %q", revRange)
	}
	out, stderr, err := r.run(ctx, dir, "rev-list", "--count", "--end-of-options", revRange)
	if err != nil {
		return 0, fmt.Errorf("git rev-list --count %s: %w (%s)", revRange, err, strings.TrimSpace(stderr))
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &n); err != nil {
		return 0, fmt.Errorf("parse rev-list count %q: %w", out, err)
	}
	return n, nil
}

// DiffNameStatus returns added, modified, and deleted paths between fromSHA and toSHA.
// Renames are normalized to delete old + add new using --no-renames.
func (r *Repo) DiffNameStatus(ctx context.Context, fromSHA, toSHA string) ([]DiffEntry, error) {
	if !hexCommitRe.MatchString(fromSHA) || !hexCommitRe.MatchString(toSHA) {
		return nil, fmt.Errorf("invalid diff commit SHAs %q..%q", fromSHA, toSHA)
	}
	out, stderr, err := r.run(ctx, r.Path, "diff", "--name-status", "--no-renames", "--end-of-options", fromSHA+".."+toSHA)
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return parseNameStatusLines(out), nil
}

// DiffNameStatusExcluding returns added, modified, and deleted paths across commits in
// fromSHA..toSHA whose trailing trailer block does not match any "Key: Value" entry in excludeTrailers.
func (r *Repo) DiffNameStatusExcluding(ctx context.Context, fromSHA, toSHA string, excludeTrailers []string) ([]DiffEntry, error) {
	if len(excludeTrailers) == 0 {
		return r.DiffNameStatus(ctx, fromSHA, toSHA)
	}
	if !hexCommitRe.MatchString(fromSHA) || !hexCommitRe.MatchString(toSHA) {
		return nil, fmt.Errorf("invalid diff commit SHAs %q..%q", fromSHA, toSHA)
	}
	out, stderr, err := r.run(ctx, r.Path, "log", "--no-renames", "--name-status", "--format=%x1e%B%x1f", "--end-of-options", fromSHA+".."+toSHA)
	if err != nil {
		return nil, fmt.Errorf("git log --name-status: %w (%s)", err, strings.TrimSpace(stderr))
	}
	var pairs [][2]string
	for _, raw := range excludeTrailers {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok {
			continue
		}
		pairs = append(pairs, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	var entries []DiffEntry
	for _, rec := range strings.Split(out, "\x1e") {
		if strings.TrimSpace(rec) == "" {
			continue
		}
		msg, filesPart, ok := strings.Cut(rec, "\x1f")
		if !ok {
			continue
		}
		excluded := false
		for _, kv := range pairs {
			if HasCommitTrailer(msg, kv[0], kv[1]) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		entries = append(entries, parseNameStatusLines(filesPart)...)
	}
	return entries, nil
}

// HasCommitTrailer reports whether commitMsg ends with a blank-line-separated trailer block
// containing an exact "key: value" line. Single-paragraph messages never match.
func HasCommitTrailer(commitMsg, key, value string) bool {
	wantKey := strings.TrimSpace(key)
	wantVal := strings.TrimSpace(value)
	if wantKey == "" {
		return false
	}
	norm := strings.ReplaceAll(commitMsg, "\r\n", "\n")
	norm = strings.TrimRight(norm, "\n")
	blocks := strings.Split(norm, "\n\n")
	if len(blocks) < 2 {
		return false
	}
	last := blocks[len(blocks)-1]
	for _, line := range strings.Split(last, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), wantKey) && strings.TrimSpace(v) == wantVal {
			return true
		}
	}
	return false
}

func parseNameStatusLines(out string) []DiffEntry {
	var entries []DiffEntry
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		entries = append(entries, DiffEntry{
			Status: parts[0][:1],
			Path:   filepath.ToSlash(strings.TrimSpace(parts[1])),
		})
	}
	return entries
}

// ReadBlobAtCommit returns raw file bytes at commit:canonicalPath.
func (r *Repo) ReadBlobAtCommit(ctx context.Context, commit, canonicalPath string) ([]byte, error) {
	return r.ReadBlobAtCommitBounded(ctx, commit, canonicalPath, 0)
}

// ReadBlobAtCommitBounded checks blob size via `git cat-file -s` before streaming up to maxBytes
// (`maxBytes <= 0` disables the cap). Returns ErrBlobTooLarge if the blob exceeds maxBytes.
func (r *Repo) ReadBlobAtCommitBounded(ctx context.Context, commit, canonicalPath string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(commit)
	if !hexCommitRe.MatchString(trimmed) {
		return nil, fmt.Errorf("invalid commit SHA %q", commit)
	}
	spec := trimmed + ":" + canonicalPath
	if maxBytes > 0 {
		sizeCmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "cat-file", "-s", "--end-of-options", spec)
		sizeCmd.Dir = r.Path
		var sOut, sErr bytes.Buffer
		sizeCmd.Stdout = &sOut
		sizeCmd.Stderr = &sErr
		if err := sizeCmd.Run(); err != nil {
			errMsg := strings.TrimSpace(sErr.String())
			if strings.Contains(errMsg, "does not exist") || strings.Contains(errMsg, "Not a valid object") {
				return nil, fmt.Errorf("git cat-file -s %s: %w (%s)", spec, os.ErrNotExist, errMsg)
			}
			return nil, fmt.Errorf("git cat-file -s %s: %w (%s)", spec, err, errMsg)
		}
		sz, perr := strconv.ParseInt(strings.TrimSpace(sOut.String()), 10, 64)
		if perr != nil {
			return nil, fmt.Errorf("parse git blob size for %s: %w", spec, perr)
		}
		if sz > maxBytes {
			return nil, fmt.Errorf("%w: %s is %d bytes (limit %d)", ErrBlobTooLarge, canonicalPath, sz, maxBytes)
		}
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "cat-file", "blob", "--end-of-options", spec)
	cmd.Dir = r.Path
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("git cat-file pipe %s: %w", spec, err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file start %s: %w", spec, err)
	}
	var data []byte
	var readErr error
	if maxBytes > 0 {
		data, readErr = io.ReadAll(io.LimitReader(stdout, maxBytes+1))
		if int64(len(data)) > maxBytes {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			return nil, fmt.Errorf("%w: %s exceeds limit %d bytes", ErrBlobTooLarge, canonicalPath, maxBytes)
		}
	} else {
		data, readErr = io.ReadAll(stdout)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("git cat-file read %s: %w", spec, readErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git cat-file %s: %w (%s)", spec, waitErr, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

// MergeFile3Way runs `git merge-file -p` over base, ours, and theirs bytes.
// It returns merged bytes, conflict=true when exit code > 0, and err on I/O or execution errors.
func MergeFile3Way(ctx context.Context, base, ours, theirs []byte) (merged []byte, conflict bool, err error) {
	tmpDir, err := os.MkdirTemp("", "lectern-merge-*")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(tmpDir)

	writeTmp := func(name string, data []byte) (string, error) {
		p := filepath.Join(tmpDir, name)
		return p, os.WriteFile(p, data, 0o600)
	}
	oursPath, err := writeTmp("ours.md", ours)
	if err != nil {
		return nil, false, err
	}
	basePath, err := writeTmp("base.md", base)
	if err != nil {
		return nil, false, err
	}
	theirsPath, err := writeTmp("theirs.md", theirs)
	if err != nil {
		return nil, false, err
	}

	cmd := exec.CommandContext(ctx, "git", "merge-file", "-p", oursPath, basePath, theirsPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if runErr == nil {
		return stdout.Bytes(), false, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() > 0 && exitErr.ExitCode() < 128 {
		return stdout.Bytes(), true, nil
	}
	return nil, false, fmt.Errorf("git merge-file: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
}

// CreateWorktree creates a linked worktree at worktreePath on a fresh branch branchName at baseCommit.
func (r *Repo) CreateWorktree(ctx context.Context, worktreePath, branchName, baseCommit string) error {
	if err := os.MkdirAll(filepath.Dir(worktreePath), 0o755); err != nil {
		return err
	}
	// Clean any pre-existing directory/branch with the same name first.
	_, _, _ = r.run(ctx, r.Path, "worktree", "remove", "--force", worktreePath)
	_, _, _ = r.run(ctx, r.Path, "branch", "-D", branchName)
	_, stderr, err := r.run(ctx, r.Path, "worktree", "add", "-b", branchName, worktreePath, baseCommit)
	if err != nil {
		return fmt.Errorf("git worktree add: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// CheckoutBranchInWorktree creates or resets branchName inside an existing linked worktree directory.
func (r *Repo) CheckoutBranchInWorktree(ctx context.Context, worktreePath, branchName string) error {
	_, stderr, err := r.run(ctx, worktreePath, "checkout", "-B", branchName)
	if err != nil {
		return fmt.Errorf("git checkout -B %s: %w (%s)", branchName, err, strings.TrimSpace(stderr))
	}
	return nil
}

// RemoveWorktree removes a linked worktree and optionally deletes its temporary branch.
func (r *Repo) RemoveWorktree(ctx context.Context, worktreePath, branchName string) error {
	_, stderr, err := r.run(ctx, r.Path, "worktree", "remove", "--force", worktreePath)
	if err != nil {
		_ = os.RemoveAll(worktreePath)
		if serr := r.PruneWorktrees(ctx); serr != nil {
			return fmt.Errorf("git worktree remove: %w (%s); prune: %v", err, strings.TrimSpace(stderr), serr)
		}
	}
	if branchName != "" {
		_ = r.DeleteBranch(ctx, branchName)
	}
	return nil
}

// PruneWorktrees prunes stale linked worktree metadata.
func (r *Repo) PruneWorktrees(ctx context.Context) error {
	_, stderr, err := r.run(ctx, r.Path, "worktree", "prune")
	if err != nil {
		return fmt.Errorf("git worktree prune: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// ListBranches returns local branch short names matching pattern (e.g. "job/*").
func (r *Repo) ListBranches(ctx context.Context, pattern string) ([]string, error) {
	refPattern := "refs/heads/" + strings.TrimLeft(pattern, "/")
	out, stderr, err := r.run(ctx, r.Path, "for-each-ref", "--format=%(refname:short)", refPattern)
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref %s: %w (%s)", refPattern, err, strings.TrimSpace(stderr))
	}
	var branches []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			branches = append(branches, s)
		}
	}
	return branches, nil
}

// DeleteBranch force-deletes a local branch if it exists.
func (r *Repo) DeleteBranch(ctx context.Context, branchName string) error {
	if strings.TrimSpace(branchName) == "" || strings.HasPrefix(branchName, "-") {
		return nil
	}
	_, _, err := r.run(ctx, r.Path, "branch", "-D", branchName)
	return err
}

// PushBranch pushes local branchName to remote refs/heads/branchName (with optional --force for review/* updates).
func (r *Repo) PushBranch(ctx context.Context, branchName string, force bool) error {
	b := strings.TrimSpace(branchName)
	if b == "" || strings.HasPrefix(b, "-") {
		return fmt.Errorf("invalid branch name %q", branchName)
	}
	args := []string{"push"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, r.Remote, "refs/heads/"+b+":refs/heads/"+b)
	if _, stderr, err := r.runRemote(ctx, r.Path, args...); err != nil {
		return fmt.Errorf("git push %s: %w (%s)", b, err, strings.TrimSpace(stderr))
	}
	return nil
}

// FetchBranch fetches refs/heads/remoteBranch from origin into local refs/heads/localBranch.
func (r *Repo) FetchBranch(ctx context.Context, remoteBranch, localBranch string) error {
	rb := strings.TrimSpace(remoteBranch)
	lb := strings.TrimSpace(localBranch)
	if rb == "" || lb == "" || strings.HasPrefix(rb, "-") || strings.HasPrefix(lb, "-") {
		return fmt.Errorf("invalid branch names %q -> %q", remoteBranch, localBranch)
	}
	if _, stderr, err := r.runRemote(ctx, r.Path, "fetch", "--force", r.Remote, "refs/heads/"+rb+":refs/heads/"+lb); err != nil {
		return fmt.Errorf("git fetch %s: %w (%s)", rb, err, strings.TrimSpace(stderr))
	}
	return nil
}

// DeleteRemoteBranch deletes refs/heads/branchName on origin.
func (r *Repo) DeleteRemoteBranch(ctx context.Context, branchName string) error {
	b := strings.TrimSpace(branchName)
	if b == "" || strings.HasPrefix(b, "-") {
		return fmt.Errorf("invalid branch name %q", branchName)
	}
	if _, stderr, err := r.runRemote(ctx, r.Path, "push", r.Remote, "--delete", b); err != nil {
		return fmt.Errorf("git push --delete %s: %w (%s)", b, err, strings.TrimSpace(stderr))
	}
	return nil
}

// MergeBase computes the common ancestor SHA between refA and refB.
func (r *Repo) MergeBase(ctx context.Context, refA, refB string) (string, error) {
	a, b := strings.TrimSpace(refA), strings.TrimSpace(refB)
	if a == "" || b == "" || strings.HasPrefix(a, "-") || strings.HasPrefix(b, "-") {
		return "", fmt.Errorf("invalid merge-base refs %q, %q", refA, refB)
	}
	out, stderr, err := r.run(ctx, r.Path, "merge-base", "--end-of-options", a, b)
	if err != nil {
		return "", fmt.Errorf("git merge-base %s %s: %w (%s)", a, b, err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out), nil
}

// DiffBranches returns the unified diff from the merge-base of baseRef and headRef (`baseRef...headRef`).
func (r *Repo) DiffBranches(ctx context.Context, baseRef, headRef string) (string, error) {
	out, _, err := r.DiffBranchesBounded(ctx, baseRef, headRef, 0)
	return out, err
}

// DiffBranchesBounded streams `git diff --no-renames --no-color --no-ext-diff baseRef...headRef`
// capped at maxBytes (`maxBytes <= 0` disables capping). When truncated, it terminates git cleanly
// and appends a truncation notice on a UTF-8/newline boundary.
func (r *Repo) DiffBranchesBounded(ctx context.Context, baseRef, headRef string, maxBytes int64) (string, bool, error) {
	base, head := strings.TrimSpace(baseRef), strings.TrimSpace(headRef)
	if base == "" || head == "" || strings.HasPrefix(base, "-") || strings.HasPrefix(head, "-") {
		return "", false, fmt.Errorf("invalid diff refs %q...%q", baseRef, headRef)
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "diff", "--no-renames", "--no-color", "--no-ext-diff", "--end-of-options", base+"..."+head)
	cmd.Dir = r.Path
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", false, fmt.Errorf("git diff pipe %s...%s: %w", base, head, err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", false, fmt.Errorf("git diff start %s...%s: %w", base, head, err)
	}
	var data []byte
	var readErr error
	truncated := false
	if maxBytes > 0 {
		data, readErr = io.ReadAll(io.LimitReader(stdout, maxBytes+1))
		if int64(len(data)) > maxBytes {
			truncated = true
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			data = data[:maxBytes]
			if nl := bytes.LastIndexByte(data, '\n'); nl > 0 {
				data = data[:nl+1]
			} else {
				for len(data) > 0 && !utf8.Valid(data) {
					data = data[:len(data)-1]
				}
			}
			return string(data) + "\n... [unified diff truncated at size limit] ...\n", true, nil
		}
	} else {
		data, readErr = io.ReadAll(stdout)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return "", false, fmt.Errorf("git diff read %s...%s: %w", base, head, readErr)
	}
	if waitErr != nil {
		return "", false, fmt.Errorf("git diff %s...%s: %w (%s)", base, head, waitErr, strings.TrimSpace(stderr.String()))
	}
	return string(data), truncated, nil
}

// CommitMessage returns the full commit message (subject + body + trailers) for rev.
func (r *Repo) CommitMessage(ctx context.Context, rev string) (string, error) {
	v := strings.TrimSpace(rev)
	if v == "" || strings.HasPrefix(v, "-") {
		return "", fmt.Errorf("invalid commit revision %q", rev)
	}
	out, stderr, err := r.run(ctx, r.Path, "log", "-1", "--format=%B", "--end-of-options", v)
	if err != nil {
		return "", fmt.Errorf("git log -1 %s: %w (%s)", v, err, strings.TrimSpace(stderr))
	}
	return out, nil
}

// StatusPorcelain returns `git status --porcelain` inside dir.
func (r *Repo) StatusPorcelain(ctx context.Context, dir string) (string, error) {
	out, stderr, err := r.run(ctx, dir, "status", "--porcelain")
	if err != nil {
		return "", fmt.Errorf("git status: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out), nil
}

// CommitAll stages all changes in dir and commits with message (subject + trailers).
// Returns ("", nil) when dir has no uncommitted changes.
func (r *Repo) CommitAll(ctx context.Context, dir, message string) (string, error) {
	status, serr := r.StatusPorcelain(ctx, dir)
	if serr != nil || status == "" {
		return "", serr
	}
	if _, stderr, err := r.run(ctx, dir, "add", "-A"); err != nil {
		return "", fmt.Errorf("git add -A: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := r.run(ctx, dir, "commit", "-m", message); err != nil {
		return "", fmt.Errorf("git commit: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return r.HeadSHAIn(ctx, dir)
}

// HasRemoteConfigured reports whether r.Remote (default "origin") has a configured remote URL in r.Path.
func (r *Repo) HasRemoteConfigured(ctx context.Context) bool {
	rem := strings.TrimSpace(r.Remote)
	if rem == "" || strings.HasPrefix(rem, "-") {
		return false
	}
	out, _, err := r.run(ctx, r.Path, "remote", "get-url", rem)
	return err == nil && strings.TrimSpace(out) != ""
}

// TryRebaseInWorktree attempts to rebase worktreePath onto targetRef.
// If any conflict occurs, it aborts the rebase cleanly and returns false, leaving worktreePath at its original commit.
func (r *Repo) TryRebaseInWorktree(ctx context.Context, worktreePath, targetRef string) bool {
	ref := strings.TrimSpace(targetRef)
	if ref == "" || strings.HasPrefix(ref, "-") {
		return false
	}
	if _, _, err := r.run(ctx, worktreePath, "rebase", ref); err != nil {
		_, _, _ = r.run(ctx, worktreePath, "rebase", "--abort")
		return false
	}
	return true
}

// SquashOntoInWorktree soft-resets worktreePath onto baseRef and creates a single squashed commit with message.
// Returns ErrNoChanges if the squashed tree has zero net changes relative to baseRef.
func (r *Repo) SquashOntoInWorktree(ctx context.Context, worktreePath, baseRef, message string) error {
	base := strings.TrimSpace(baseRef)
	if base == "" || strings.HasPrefix(base, "-") {
		return fmt.Errorf("invalid squash base ref %q", baseRef)
	}
	if _, stderr, err := r.run(ctx, worktreePath, "reset", "--soft", base); err != nil {
		return fmt.Errorf("git reset --soft %s: %w (%s)", base, err, strings.TrimSpace(stderr))
	}
	status, serr := r.StatusPorcelain(ctx, worktreePath)
	if serr != nil {
		return serr
	}
	if status == "" {
		return ErrNoChanges
	}
	if _, stderr, err := r.run(ctx, worktreePath, "commit", "-m", message); err != nil {
		return fmt.Errorf("git squash commit: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// SanitizeCommitLine strips ASCII control characters (< 0x20, 0x7f) and collapses whitespace
// onto a single line so untrusted strings cannot inject forged Git trailers.
func SanitizeCommitLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// FormatCommitMessage formats a single-line subject followed by sanitized structured Git trailers.
func FormatCommitMessage(subject string, trailers map[string]string, order []string) string {
	var b strings.Builder
	b.WriteString(SanitizeCommitLine(subject))
	b.WriteString("\n\n")
	for _, k := range order {
		if v, ok := trailers[k]; ok {
			sk := SanitizeCommitLine(k)
			sv := SanitizeCommitLine(v)
			if sk != "" && sv != "" {
				fmt.Fprintf(&b, "%s: %s\n", sk, sv)
			}
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}
