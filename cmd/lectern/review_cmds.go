package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
)

func cmdReview(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: lectern review <list|diff|revise|approve|reject> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		return cmdReviewList(rest, stdout)
	case "diff":
		return cmdReviewDiff(rest, stdout)
	case "revise":
		return cmdReviewRevise(rest, stdout)
	case "approve":
		return cmdReviewApprove(rest, stdout)
	case "reject":
		return cmdReviewReject(rest, stdout)
	default:
		return fmt.Errorf("unknown review subcommand %q (expected list, diff, revise, approve, or reject)", sub)
	}
}

type reviewTargetFlags struct {
	fs              *flag.FlagSet
	dataDir         *string
	serverURL       *string
	token           *string
	hasRemote       *bool
	hasRemoteEnvSet bool
	gitBranch       *string
	gitBranchEnvSet bool
	gitToken        *string
	ghRepo          *string
	ghToken         *string
	ghAPIURL        *string
	jsonOutput      *bool
}

func bindReviewTargetFlags(fs *flag.FlagSet) reviewTargetFlags {
	defaultHasRemote, envSet := envBool("LECTERN_HAS_REMOTE", false)
	envBranch := strings.TrimSpace(os.Getenv("LECTERN_GIT_BRANCH"))
	return reviewTargetFlags{
		fs:              fs,
		dataDir:         fs.String("data-dir", envOrDefault("LECTERN_DATA_DIR", "."), "Lectern data directory (used in local mode when --server is unset)"),
		serverURL:       fs.String("server", envOrDefault("LECTERN_SERVER_URL", ""), "optional Lectern public server URL (requires --token with wiki:admin)"),
		token:           fs.String("token", envOrDefault("LECTERN_TOKEN", ""), "wiki:admin bearer token when --server is set"),
		hasRemote:       fs.Bool("has-remote", defaultHasRemote, "fetch/push origin when operating directly on --data-dir (auto-detected if unset)"),
		hasRemoteEnvSet: envSet,
		gitBranch:       fs.String("git-branch", envBranch, "target Git branch in local mode (auto-detected from HEAD if unset)"),
		gitBranchEnvSet: envBranch != "",
		gitToken:        fs.String("git-token", envOrDefault("LECTERN_GIT_TOKEN", ""), "optional HTTPS Git token in local mode (falls back to --github-token)"),
		ghRepo:          fs.String("github-repo", envOrDefault("LECTERN_GITHUB_REPO", ""), "optional GitHub <owner>/<repo> in local mode"),
		ghToken:         fs.String("github-token", envOrDefault("LECTERN_GITHUB_TOKEN", ""), "optional GitHub token in local mode"),
		ghAPIURL:        fs.String("github-api-url", envOrDefault("LECTERN_GITHUB_API_URL", ""), "optional GitHub REST API base URL in local mode"),
		jsonOutput:      fs.Bool("json", false, "output as JSON"),
	}
}

func cmdReviewList(args []string, stdout io.Writer) error {
	fs := newFlagSet("review list")
	tf := bindReviewTargetFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	var reviews []server.ReviewSummary
	if strings.TrimSpace(*tf.serverURL) != "" {
		var wrapper struct {
			Reviews []server.ReviewSummary `json:"reviews"`
		}
		if err := callAdminAPIJSON(ctx, *tf.serverURL, *tf.token, http.MethodGet, "/api/v1/reviews", nil, &wrapper); err != nil {
			return err
		}
		reviews = wrapper.Reviews
	} else {
		coord, cleanup, err := openLocalReviewCoordinator(ctx, tf)
		if err != nil {
			return err
		}
		defer cleanup()
		reviews, err = coord.ListReviews(ctx)
		if err != nil {
			return err
		}
	}

	if *tf.jsonOutput {
		return writePrettyJSON(stdout, reviews)
	}
	if len(reviews) == 0 {
		_, _ = fmt.Fprintln(stdout, "no Tier C changes awaiting human review")
		return nil
	}
	for _, rv := range reviews {
		prTag := rv.PRBranch
		if rv.PRURL != "" {
			prTag = rv.PRURL
		}
		_, _ = fmt.Fprintf(stdout, "%s  [%s]  trust=%s  revs=%d  %s  (%s)\n",
			rv.ChangeID, rv.Status, rv.EffectiveTrust, rv.PRRevisionCount, rv.Summary, prTag)
	}
	return nil
}

func cmdReviewDiff(args []string, stdout io.Writer) error {
	fs := newFlagSet("review diff")
	tf := bindReviewTargetFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: lectern review diff [flags] <change-id>")
	}
	jobID := strings.TrimSpace(fs.Arg(0))
	ctx := context.Background()

	var diff *server.ReviewDiff
	if strings.TrimSpace(*tf.serverURL) != "" {
		var out server.ReviewDiff
		if err := callAdminAPIJSON(ctx, *tf.serverURL, *tf.token, http.MethodGet, "/api/v1/reviews/"+url.PathEscape(jobID)+"/diff", nil, &out); err != nil {
			return err
		}
		diff = &out
	} else {
		coord, cleanup, err := openLocalReviewCoordinator(ctx, tf)
		if err != nil {
			return err
		}
		defer cleanup()
		diff, err = coord.GetReviewDiff(ctx, jobID)
		if err != nil {
			return err
		}
	}

	if *tf.jsonOutput {
		return writePrettyJSON(stdout, diff)
	}
	_, _ = fmt.Fprintf(stdout, "Change-Id: %s\nStatus:    %s\nTrust:     %s\nBranch:    %s (%s..%s)\nSummary:   %s\n",
		diff.ChangeID, diff.Status, diff.EffectiveTrust, diff.PRBranch, diff.BaseCommit, diff.ReviewCommit, diff.Summary)
	if diff.PRURL != "" {
		_, _ = fmt.Fprintf(stdout, "PR:        %s\n", diff.PRURL)
	}
	if diff.ReviewNotes != "" {
		_, _ = fmt.Fprintf(stdout, "Notes:     %s\n", diff.ReviewNotes)
	}
	for _, d := range diff.T1Diagnostics {
		_, _ = fmt.Fprintf(stdout, "T1 [%s/%s] %s: %s\n", d.Severity, d.RuleID, d.Path, d.Message)
	}
	for _, cm := range diff.PRComments {
		loc := cm.Path
		if loc != "" && cm.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, cm.Line)
		}
		if loc != "" {
			_, _ = fmt.Fprintf(stdout, "Comment [%s] %s: %s\n", cm.Kind, loc, cm.Body)
		} else {
			_, _ = fmt.Fprintf(stdout, "Comment [%s]: %s\n", cm.Kind, cm.Body)
		}
	}
	_, _ = fmt.Fprintf(stdout, "\n%s", diff.UnifiedDiff)
	return nil
}

func cmdReviewRevise(args []string, stdout io.Writer) error {
	fs := newFlagSet("review revise")
	tf := bindReviewTargetFlags(fs)
	comment := fs.String("comment", "", "revision instructions for the worker")
	fs.StringVar(comment, "m", "", "shorthand for --comment")
	commentFile := fs.String("comment-file", "", "read revision instructions from a regular UTF-8 file")
	commentsFile := fs.String("comments-file", "", "read batched inline comments JSON array ([{path,line,comment}]) from a regular UTF-8 file")
	expectCommit := fs.String("expect-commit", "", "require review branch tip SHA to match before queuing revision")
	targetPath := fs.String("path", "", "optional wiki/ target path for the revision instruction")
	line := fs.Int("line", 0, "optional line number (requires --path)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: lectern review revise [flags] <change-id>")
	}
	var commentSet, commentFileSet, commentsFileSet, pathSet, lineSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "comment", "m":
			commentSet = true
		case "comment-file":
			commentFileSet = true
		case "comments-file":
			commentsFileSet = true
		case "path":
			pathSet = true
		case "line":
			lineSet = true
		}
	})
	if commentSet && commentFileSet {
		return errors.New("--comment/-m and --comment-file are mutually exclusive")
	}
	if commentsFileSet && (pathSet || lineSet) {
		return errors.New("--comments-file cannot be combined with --path or --line")
	}
	text := *comment
	if commentFileSet {
		raw, err := readBoundedRegularFile(*commentFile, server.MaxReviewCommentBytes)
		if err != nil {
			return err
		}
		text = string(raw)
	}
	var batchComments []server.ReviseCommentItem
	if commentsFileSet {
		raw, err := readBoundedRegularFile(*commentsFile, server.MaxReviewCommentBytes*2)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &batchComments); err != nil {
			return fmt.Errorf("parse --comments-file JSON: %w", err)
		}
		if len(batchComments) == 0 {
			return errors.New("--comments-file must contain at least one comment object")
		}
	}
	if len(batchComments) == 0 && (!utf8.ValidString(text) || strings.TrimSpace(text) == "") {
		return errors.New("revision comment is required (pass --comment/-m, --comment-file, or --comments-file)")
	}
	if len(text) > server.MaxReviewCommentBytes {
		return fmt.Errorf("revision comment exceeds %d byte limit", server.MaxReviewCommentBytes)
	}
	req := server.ReviseReviewRequest{
		Comment:              text,
		Path:                 *targetPath,
		Line:                 *line,
		Comments:             batchComments,
		ExpectedReviewCommit: strings.TrimSpace(*expectCommit),
	}
	jobID := strings.TrimSpace(fs.Arg(0))
	ctx := context.Background()

	var res *server.ReviewActionResult
	if strings.TrimSpace(*tf.serverURL) != "" {
		var out server.ReviewActionResult
		if err := callAdminAPIJSON(ctx, *tf.serverURL, *tf.token, http.MethodPost, "/api/v1/reviews/"+url.PathEscape(jobID)+"/revise", req, &out); err != nil {
			return err
		}
		res = &out
	} else {
		coord, cleanup, err := openLocalReviewCoordinator(ctx, tf)
		if err != nil {
			return err
		}
		defer cleanup()
		res, err = coord.ReviseReviewJob(ctx, jobID, "cli:owner", req)
		if err != nil {
			return err
		}
	}

	if *tf.jsonOutput {
		return writePrettyJSON(stdout, res)
	}
	_, _ = fmt.Fprintf(stdout, "queued revision for %s (%s)\n", res.ChangeID, res.Status)
	return nil
}

func cmdReviewApprove(args []string, stdout io.Writer) error {
	fs := newFlagSet("review approve")
	tf := bindReviewTargetFlags(fs)
	expectCommit := fs.String("expect-commit", "", "require review branch tip SHA to match before approving")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: lectern review approve [flags] <change-id>")
	}
	jobID := strings.TrimSpace(fs.Arg(0))
	ctx := context.Background()
	exp := strings.TrimSpace(*expectCommit)

	var res *server.ReviewActionResult
	if strings.TrimSpace(*tf.serverURL) != "" {
		var out server.ReviewActionResult
		var body any
		if exp != "" {
			body = server.ApproveReviewRequest{ExpectedReviewCommit: exp}
		}
		if err := callAdminAPIJSON(ctx, *tf.serverURL, *tf.token, http.MethodPost, "/api/v1/reviews/"+url.PathEscape(jobID)+"/approve", body, &out); err != nil {
			return err
		}
		res = &out
	} else {
		coord, cleanup, err := openLocalReviewCoordinator(ctx, tf)
		if err != nil {
			return err
		}
		defer cleanup()
		res, err = coord.ApproveReviewJob(ctx, jobID, "cli:owner", exp)
		if err != nil {
			return err
		}
	}

	if *tf.jsonOutput {
		return writePrettyJSON(stdout, res)
	}
	_, _ = fmt.Fprintf(stdout, "approved and merged %s -> %s\n", res.ChangeID, res.ResultCommit)
	return nil
}

func cmdReviewReject(args []string, stdout io.Writer) error {
	fs := newFlagSet("review reject")
	tf := bindReviewTargetFlags(fs)
	reason := fs.String("reason", "rejected via lectern review CLI", "rejection reason recorded in audit log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: lectern review reject [flags] <change-id>")
	}
	jobID := strings.TrimSpace(fs.Arg(0))
	ctx := context.Background()

	var res *server.ReviewActionResult
	if strings.TrimSpace(*tf.serverURL) != "" {
		var out server.ReviewActionResult
		if err := callAdminAPIJSON(ctx, *tf.serverURL, *tf.token, http.MethodPost, "/api/v1/reviews/"+url.PathEscape(jobID)+"/reject", server.RejectReviewRequest{Reason: *reason}, &out); err != nil {
			return err
		}
		res = &out
	} else {
		coord, cleanup, err := openLocalReviewCoordinator(ctx, tf)
		if err != nil {
			return err
		}
		defer cleanup()
		res, err = coord.RejectReviewJob(ctx, jobID, "cli:owner", *reason)
		if err != nil {
			return err
		}
	}

	if *tf.jsonOutput {
		return writePrettyJSON(stdout, res)
	}
	_, _ = fmt.Fprintf(stdout, "rejected %s (%s)\n", res.ChangeID, res.Status)
	return nil
}

func openLocalReviewCoordinator(ctx context.Context, tf reviewTargetFlags) (*server.Coordinator, func(), error) {
	dataDir := *tf.dataDir
	repoRoot := filepath.Join(dataDir, "repo")
	blobsRoot := filepath.Join(dataDir, "blobs")
	worktreesRoot := filepath.Join(dataDir, "worktrees")
	indexDBPath := filepath.Join(dataDir, "db", "index.db")
	stateDBPath := filepath.Join(dataDir, "db", "state.db")

	blobStore, err := blobs.NewStore(blobs.Opts{Root: blobsRoot})
	if err != nil {
		return nil, nil, err
	}
	indexDB, err := index.Open(ctx, indexDBPath)
	if err != nil {
		return nil, nil, err
	}
	stateDB, err := state.Open(ctx, stateDBPath)
	if err != nil {
		_ = indexDB.Close()
		return nil, nil, err
	}

	repo := gitops.NewRepo(repoRoot)
	gitBranchExplicit := tf.gitBranchEnvSet
	if tf.fs != nil {
		tf.fs.Visit(func(f *flag.Flag) {
			if f.Name == "git-branch" {
				gitBranchExplicit = true
			}
		})
	}
	if _, serr := os.Lstat(filepath.Join(repoRoot, ".git")); serr == nil {
		if err := gitops.AuditGitDirSafety(repoRoot); err != nil {
			_ = stateDB.Close()
			_ = indexDB.Close()
			return nil, nil, err
		}
		curBranch, berr := repo.CurrentBranch(ctx)
		if !gitBranchExplicit && berr == nil && curBranch != "" {
			repo.Branch = curBranch
		} else if gitBranchExplicit {
			wantBranch := strings.TrimSpace(*tf.gitBranch)
			if wantBranch != "" {
				repo.Branch = wantBranch
			}
			if berr == nil && curBranch != "" && curBranch != repo.Branch {
				_ = stateDB.Close()
				_ = indexDB.Close()
				return nil, nil, fmt.Errorf("repository is on branch %q, expected %q (pass --git-branch %s)", curBranch, repo.Branch, curBranch)
			}
		}
	} else if wantBranch := strings.TrimSpace(*tf.gitBranch); wantBranch != "" {
		repo.Branch = wantBranch
	}
	if gitTok := strings.TrimSpace(*tf.gitToken); gitTok != "" {
		repo.AuthToken = gitTok
	} else {
		repo.AuthToken = strings.TrimSpace(*tf.ghToken)
	}

	var ghClient *github.Client
	if strings.TrimSpace(*tf.ghRepo) != "" || strings.TrimSpace(*tf.ghToken) != "" {
		ghClient, err = github.NewClient(github.Config{
			BaseURL:    *tf.ghAPIURL,
			Repo:       *tf.ghRepo,
			Token:      *tf.ghToken,
			BaseBranch: repo.Branch,
		})
		if err != nil {
			_ = stateDB.Close()
			_ = indexDB.Close()
			return nil, nil, err
		}
	}
	hasRemoteExplicit := tf.hasRemoteEnvSet
	if tf.fs != nil {
		tf.fs.Visit(func(f *flag.Flag) {
			if f.Name == "has-remote" {
				hasRemoteExplicit = true
			}
		})
	}
	useRemote := *tf.hasRemote
	if !hasRemoteExplicit && repo.HasRemoteConfigured(ctx) {
		useRemote = true
	}

	coord := server.NewCoordinator(server.CoordinatorOpts{
		RepoRoot:      repoRoot,
		WorktreesRoot: worktreesRoot,
		HasRemote:     useRemote,
		Repo:          repo,
		IndexDB:       indexDB,
		StateDB:       stateDB,
		BlobStore:     blobStore,
		GitHub:        ghClient,
	})
	cleanup := func() {
		_ = stateDB.Close()
		_ = indexDB.Close()
	}
	return coord, cleanup, nil
}

func callAdminAPIJSON(ctx context.Context, serverURL, token, method, path string, reqBody any, respDst any) error {
	base := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	tok := strings.TrimSpace(token)
	if tok == "" {
		return errors.New("--token (wiki:admin) is required when --server is set")
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if rerr != nil {
		return rerr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("admin API %s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if respDst != nil && len(data) > 0 {
		return json.Unmarshal(data, respDst)
	}
	return nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("%s changed or is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("revision comment exceeds %d byte limit", maxBytes)
	}
	return raw, nil
}
