package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/chhamilton/lectern/internal/adopt"
)

func cmdAdopt(args []string, stdout io.Writer) error {
	fs := newFlagSet("adopt")
	dataDir := fs.String("data-dir", envOrDefault("LECTERN_DATA_DIR", "."), "Lectern data directory")
	from := fs.String("from", "", "remote Git URL or local path to an existing Lectern repository")
	inPlace := fs.Bool("in-place", false, "adopt repository already present at <data-dir>/repo")
	format := fs.String("format", string(adopt.FormatLectern), "source wiki format (lectern)")
	branch := fs.String("branch", envOrDefault("LECTERN_GIT_BRANCH", "main"), "target Git branch")
	remoteURL := fs.String("remote-url", "", "optional explicit origin remote URL")
	gitToken := fs.String("git-token", envOrDefault("LECTERN_GIT_TOKEN", envOrDefault("LECTERN_GITHUB_TOKEN", "")), "optional HTTPS Git token (never written to .git/config)")
	blobsFrom := fs.String("blobs-from", "", "optional directory of existing content-addressed archival blobs")
	consBaseline := fs.String("consolidation-baseline", adopt.BaselineHead, "initial consolidation baseline: head or full")
	timeout := fs.Duration("timeout", adopt.DefaultRemoteTimeout, "timeout for remote Git clone and push operations")
	scaffoldMissing := fs.Bool("scaffold-missing", false, "write missing default schema files and regenerate stale indices in a single local commit")
	push := fs.Bool("push", false, "push scaffold commit to origin (requires --scaffold-missing)")
	allowT1Errors := fs.Bool("allow-t1-errors", false, "finalize index.db and state.db even if Tier 1 validation errors exist")
	jsonOut := fs.Bool("json", false, "output structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	consBaselineExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "consolidation-baseline" {
			consBaselineExplicit = true
		}
	})
	baselineVal := ""
	if consBaselineExplicit {
		baselineVal = *consBaseline
	}

	rep, err := adopt.Run(context.Background(), adopt.Options{
		DataDir:                       *dataDir,
		From:                          *from,
		InPlace:                       *inPlace,
		Format:                        adopt.SourceFormat(strings.TrimSpace(*format)),
		Branch:                        *branch,
		RemoteURL:                     *remoteURL,
		AuthToken:                     *gitToken,
		BlobsFrom:                     *blobsFrom,
		ConsolidationBaseline:         baselineVal,
		ConsolidationBaselineExplicit: consBaselineExplicit,
		RemoteTimeout:                 *timeout,
		ScaffoldMissing:               *scaffoldMissing,
		Push:                          *push,
		AllowT1Errors:                 *allowT1Errors,
	})
	if rep != nil {
		if *jsonOut {
			if jerr := writePrettyJSON(stdout, rep); jerr != nil {
				return jerr
			}
		} else {
			writeAdoptReport(stdout, rep)
		}
	}
	if err != nil {
		if errors.Is(err, adopt.ErrValidationFailed) {
			return &exitCodeError{code: 1, msg: fmt.Sprintf("adoption halted: %d Tier 1 validation error(s) (re-run with --in-place after fixing, or pass --allow-t1-errors)", rep.Validation.ErrorCount)}
		}
		return err
	}
	return nil
}

func writeAdoptReport(w io.Writer, rep *adopt.Report) {
	_, _ = fmt.Fprintf(w, "adopted lectern repository (%s)\n", rep.RepoRoot)
	_, _ = fmt.Fprintf(w, "  source:   %s\n", rep.Source)
	if rep.RemoteURL != "" {
		_, _ = fmt.Fprintf(w, "  remote:   %s\n", rep.RemoteURL)
	}
	_, _ = fmt.Fprintf(w, "  branch:   %s @ %s\n", rep.Branch, rep.HeadSHA)
	if len(rep.MissingSchemaFiles) > 0 {
		_, _ = fmt.Fprintf(w, "  missing schema: %s\n", strings.Join(rep.MissingSchemaFiles, ", "))
	}
	if len(rep.StaleGeneratedIndices) > 0 {
		_, _ = fmt.Fprintf(w, "  stale indices:  %s\n", strings.Join(rep.StaleGeneratedIndices, ", "))
	}
	if rep.ScaffoldCommitSHA != "" {
		_, _ = fmt.Fprintf(w, "  scaffold commit: %s (pushed=%v)\n", rep.ScaffoldCommitSHA, rep.Pushed)
	}
	_, _ = fmt.Fprintf(w, "  blobs:    referenced=%d present=%d imported=%d already_present=%d corrupt=%d missing=%d\n",
		rep.Blobs.Referenced, rep.Blobs.Present, rep.Blobs.Imported, rep.Blobs.AlreadyPresent, rep.Blobs.Corrupt, len(rep.Blobs.Missing))
	_, _ = fmt.Fprintf(w, "  tier 1:   errors=%d warnings=%d\n", rep.Validation.ErrorCount, rep.Validation.WarnCount)
	for _, d := range rep.Validation.Diagnostics {
		_, _ = fmt.Fprintf(w, "    %s [%s] %s: %s\n", strings.ToUpper(string(d.Severity)), d.RuleID, d.Path, d.Message)
	}
	if rep.Index.Finalized {
		_, _ = fmt.Fprintf(w, "  index.db: pages=%d raw=%d skipped=%d redlinks=%d\n",
			rep.Index.IndexedPages, rep.Index.RawFiles, rep.Index.SkippedPages, rep.Index.UnresolvedRedLinks)
	}
	if rep.State.Finalized {
		_, _ = fmt.Fprintf(w, "  state.db: existing=%v last_origin_sha=%s last_consolidation_sha=%s (baseline=%s)\n",
			rep.State.ExistingStateDB, rep.State.LastOriginSHA, rep.State.LastConsolidationSHA, rep.State.ConsolidationBaseline)
	}
	for _, warn := range rep.Warnings {
		_, _ = fmt.Fprintf(w, "  WARNING: %s\n", warn)
	}
	if rep.Index.Finalized && rep.State.Finalized {
		next := fmt.Sprintf("lectern serve --data-dir %s", rep.DataDir)
		if rep.Branch != "main" {
			next += " --git-branch " + rep.Branch
		}
		if rep.RemoteURL != "" {
			next += " --has-remote"
		}
		_, _ = fmt.Fprintf(w, "  next:     %s\n", next)
	}
}
