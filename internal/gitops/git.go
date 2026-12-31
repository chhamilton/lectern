package gitops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultRemoteTimeout bounds git fetch/push network operations.
const DefaultRemoteTimeout = 15 * time.Second

var hexCommitRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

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

func (r *Repo) run(ctx context.Context, dir string, args ...string) (string, string, error) {
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "-c", "safe.directory=*")
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME="+r.AuthorName,
		"GIT_AUTHOR_EMAIL="+r.AuthorEmail,
		"GIT_COMMITTER_NAME="+r.AuthorName,
		"GIT_COMMITTER_EMAIL="+r.AuthorEmail,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func (r *Repo) runRemote(ctx context.Context, dir string, args ...string) (string, string, error) {
	timeout := r.RemoteTimeout
	if timeout <= 0 {
		timeout = DefaultRemoteTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.run(rctx, dir, args...)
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
	if !hexCommitRe.MatchString(strings.TrimSpace(commit)) {
		return nil, fmt.Errorf("invalid commit SHA %q", commit)
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "cat-file", "blob", "--end-of-options", strings.TrimSpace(commit)+":"+canonicalPath)
	cmd.Dir = r.Path
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git cat-file %s:%s: %w (%s)", commit, canonicalPath, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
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
	base, head := strings.TrimSpace(baseRef), strings.TrimSpace(headRef)
	if base == "" || head == "" || strings.HasPrefix(base, "-") || strings.HasPrefix(head, "-") {
		return "", fmt.Errorf("invalid diff refs %q...%q", baseRef, headRef)
	}
	out, stderr, err := r.run(ctx, r.Path, "diff", "--no-renames", "--end-of-options", base+"..."+head)
	if err != nil {
		return "", fmt.Errorf("git diff %s...%s: %w (%s)", base, head, err, strings.TrimSpace(stderr))
	}
	return out, nil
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
