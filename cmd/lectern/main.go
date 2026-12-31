package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
)

var version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "version":
		_, _ = fmt.Fprintf(stdout, "lectern %s\n", version)
		return 0
	case "init":
		err = cmdInit(rest, stdout)
	case "adopt":
		err = cmdAdopt(rest, stdout)
	case "validate":
		err = cmdValidate(rest, stdout)
	case "reindex":
		err = cmdReindex(rest, stdout)
	case "search":
		err = cmdSearch(rest, stdout)
	case "rename":
		err = cmdRename(rest, stdout)
	case "token":
		err = cmdToken(rest, stdout)
	case "oauth-client":
		err = cmdOAuthClient(rest, stdout)
	case "ingest":
		err = cmdIngest(rest, stdout)
	case "serve":
		err = cmdServe(rest, stdout)
	case "worker":
		err = cmdWorker(rest, stdout)
	case "review":
		err = cmdReview(rest, stdout)
	case "consolidate":
		err = cmdConsolidate(rest, stdout)
	case "gc-blobs":
		err = cmdGCBlobs(rest, stdout)
	case "backup":
		err = cmdBackup(rest, stdout)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n", cmd)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				_, _ = fmt.Fprintln(stderr, exitErr.msg)
			}
			return exitErr.code
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage: lectern <command> [flags]

Commands:
  serve     Start public MCP/blobs (:8080) and TLS worker control/MCP (:8081) servers
  worker    Run isolated worker loop polling :8081 and spawning sandboxed CLI harnesses
  ingest    Stream optional archival blob and submit Markdown/text source via MCP
  token         Create, list, or revoke scoped personal access tokens (PATs)
  oauth-client  Add, list, or remove pre-registered OAuth 2.1 clients
  review        List, diff, revise, approve, or reject Tier C human-review changes
  consolidate   Trigger incremental wiki consolidation or list recent batches
  gc-blobs      Sweep unreferenced archival blobs older than grace period
  backup        Create a verified online SQLite snapshot of state.db
  init      Initialize a Lectern wiki repository layout and schema files
  adopt     Adopt an existing Lectern Git repository into a data directory
  validate  Run Tier 1 deterministic validation against a wiki repository
  reindex   Rebuild or incrementally update the SQLite FTS5/graph index
  search    Query the wiki index with sanitized tiered BM25 search
  rename    Move a wiki page and rewrite inbound/outbound relative links
  version   Print version information
`)
}

func cmdInit(args []string, stdout io.Writer) error {
	fs := newFlagSet("init")
	repoPath := fs.String("repo", ".", "path to wiki repository")
	branch := fs.String("branch", envOrDefault("LECTERN_GIT_BRANCH", "main"), "initial Git branch")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := index.BootstrapRepoWithBranch(context.Background(), *repoPath, *branch, false); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "initialized lectern repository at %s (branch=%s)\n", *repoPath, *branch)
	return nil
}

func cmdValidate(args []string, stdout io.Writer) error {
	fs := newFlagSet("validate")
	repoPath := fs.String("repo", ".", "path to wiki repository")
	blobsPath := fs.String("blobs", "", "optional path to blobs/ root")
	jsonOut := fs.Bool("json", false, "output diagnostics as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := schema.LoadRepoPolicy(*repoPath)
	if err != nil {
		return err
	}
	diags, err := markdown.ValidateRepo(*repoPath, *blobsPath, policy)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := writePrettyJSON(stdout, diags); err != nil {
			return err
		}
	} else {
		for _, d := range diags {
			_, _ = fmt.Fprintf(stdout, "%s [%s] %s: %s\n", strings.ToUpper(string(d.Severity)), d.RuleID, d.Path, d.Message)
		}
		if len(diags) == 0 {
			_, _ = fmt.Fprintln(stdout, "validation passed: 0 diagnostics")
		}
	}
	if markdown.HasErrors(diags) {
		return &exitCodeError{code: 1, msg: ""}
	}
	return nil
}

func cmdReindex(args []string, stdout io.Writer) error {
	fs := newFlagSet("reindex")
	repoPath := fs.String("repo", ".", "path to wiki repository")
	dbPath := fs.String("db", "index.db", "path to SQLite index database")
	full := fs.Bool("full", false, "force a full rebuild")
	genIndices := fs.Bool("generate-indices", false, "regenerate wiki/index.md and wiki/indices/*.md on disk")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	db, err := index.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	if *genIndices {
		if _, err := index.GenerateIndices(*repoPath); err != nil {
			return err
		}
	}

	mode, count, headSHA, err := db.Reconcile(ctx, nil, *repoPath, *full)
	if err != nil {
		return err
	}
	switch mode {
	case index.ReconcileUpToDate:
		_, _ = fmt.Fprintf(stdout, "index already up to date at %s\n", headSHA)
	case index.ReconcileIncremental:
		_, _ = fmt.Fprintf(stdout, "incrementally indexed %d changes -> %s\n", count, headSHA)
	default:
		_, _ = fmt.Fprintf(stdout, "rebuilt full index at %s\n", headSHA)
	}
	return nil
}

func cmdSearch(args []string, stdout io.Writer) error {
	fs := newFlagSet("search")
	dbPath := fs.String("db", "index.db", "path to SQLite index database")
	pageType := fs.String("type", "", "filter by page type")
	tag := fs.String("tag", "", "filter by tag")
	limit := fs.Int("limit", 10, "maximum hits")
	jsonOut := fs.Bool("json", false, "output results as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("search requires a query string")
	}
	query := strings.Join(fs.Args(), " ")

	ctx := context.Background()
	db, err := index.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	var tags []string
	if *tag != "" {
		tags = []string{*tag}
	}
	hits, err := db.Search(ctx, index.SearchOpts{
		Query:    query,
		PageType: *pageType,
		Tags:     tags,
		Limit:    *limit,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writePrettyJSON(stdout, hits)
	}
	for _, h := range hits {
		_, _ = fmt.Fprintf(stdout, "[%s] %s (%s) — %s\n  %s\n", h.MatchTier, h.Path, h.Title, h.Summary, h.Snippet)
	}
	return nil
}

func cmdRename(args []string, stdout io.Writer) error {
	fs := newFlagSet("rename")
	repoPath := fs.String("repo", ".", "path to wiki repository")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: lectern rename --repo <dir> <old-path> <new-path>")
	}
	policy, err := schema.LoadRepoPolicy(*repoPath)
	if err != nil {
		return err
	}
	res, err := markdown.RenamePage(*repoPath, fs.Arg(0), fs.Arg(1), policy)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "renamed %s -> %s (%d refs rewritten across %d files)\n",
		res.OldPath, res.NewPath, res.RewrittenRefs, len(res.UpdatedFiles))
	return nil
}
