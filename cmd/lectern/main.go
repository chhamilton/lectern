package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/gitops"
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
	case "ingest":
		err = cmdIngest(rest, stdout)
	case "serve":
		err = cmdServe(rest, stdout)
	case "worker":
		err = cmdWorker(rest, stdout)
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
  token     Create, list, or revoke scoped personal access tokens (PATs)
  init      Initialize a Lectern wiki repository layout and schema files
  validate  Run Tier 1 deterministic validation against a wiki repository
  reindex   Rebuild or incrementally update the SQLite FTS5/graph index
  search    Query the wiki index with sanitized tiered BM25 search
  rename    Move a wiki page and rewrite inbound/outbound relative links
  version   Print version information
`)
}

func cmdInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repoPath := fs.String("repo", ".", "path to wiki repository")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy := schema.DefaultPolicy()
	dirs := []string{
		"schema",
		"raw",
		"wiki/indices",
		"wiki/logs",
	}
	for _, d := range policy.ApprovedWikiDirs {
		dirs = append(dirs, filepath.Join("wiki", d))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(*repoPath, d), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}

	writeIfAbsent := func(rel string, content []byte) error {
		abs := filepath.Join(*repoPath, rel)
		if _, err := os.Stat(abs); err == nil {
			return nil
		}
		return os.WriteFile(abs, content, 0o644)
	}
	if err := writeIfAbsent("schema/SCHEMA.md", schema.DefaultSchemaMarkdown()); err != nil {
		return err
	}
	if err := writeIfAbsent("schema/policy.yaml", schema.DefaultPolicyYAML()); err != nil {
		return err
	}
	if _, err := index.GenerateIndices(*repoPath); err != nil {
		return err
	}

	repo := gitops.NewRepo(*repoPath)
	if err := repo.InitRepo(context.Background()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "initialized lectern repository at %s\n", *repoPath)
	return nil
}

func cmdValidate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repoPath := fs.String("repo", ".", "path to wiki repository")
	blobsPath := fs.String("blobs", "", "optional path to blobs/ root")
	jsonOut := fs.Bool("json", false, "output diagnostics as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyOrDefault(*repoPath)
	if err != nil {
		return err
	}
	diags, err := markdown.ValidateRepo(*repoPath, *blobsPath, policy)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(diags); err != nil {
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
	fs := flag.NewFlagSet("reindex", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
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

	repo := gitops.NewRepo(*repoPath)
	headSHA, _ := repo.HeadSHA(ctx)

	if *genIndices {
		if _, err := index.GenerateIndices(*repoPath); err != nil {
			return err
		}
	}

	indexedSHA, err := db.GetIndexedCommitSHA(ctx)
	if err != nil {
		return err
	}
	if !*full && indexedSHA != "" && headSHA != "" && indexedSHA == headSHA {
		_, _ = fmt.Fprintf(stdout, "index already up to date at %s\n", headSHA)
		return nil
	}
	if !*full && indexedSHA != "" && headSHA != "" && repo.IsAncestor(ctx, indexedSHA, headSHA) {
		diffEntries, derr := repo.DiffNameStatus(ctx, indexedSHA, headSHA)
		if derr == nil {
			changes := make([]index.FileChange, len(diffEntries))
			for i, e := range diffEntries {
				changes[i] = index.FileChange{Status: e.Status, Path: e.Path}
			}
			if err := db.ApplyIncremental(ctx, *repoPath, headSHA, changes); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(stdout, "incrementally indexed %d changes -> %s\n", len(changes), headSHA)
			return nil
		}
	}

	if err := db.RebuildFull(ctx, *repoPath, headSHA); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "rebuilt full index at %s\n", headSHA)
	return nil
}

func cmdSearch(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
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
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(hits)
	}
	for _, h := range hits {
		_, _ = fmt.Fprintf(stdout, "[%s] %s (%s) — %s\n  %s\n", h.MatchTier, h.Path, h.Title, h.Summary, h.Snippet)
	}
	return nil
}

func cmdRename(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("rename", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repoPath := fs.String("repo", ".", "path to wiki repository")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: lectern rename --repo <dir> <old-path> <new-path>")
	}
	policy, err := loadPolicyOrDefault(*repoPath)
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

func loadPolicyOrDefault(repoPath string) (*schema.Policy, error) {
	p := filepath.Join(repoPath, "schema", "policy.yaml")
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return schema.DefaultPolicy(), nil
	}
	return schema.LoadPolicy(p)
}
