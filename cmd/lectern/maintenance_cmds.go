package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/sqliteutil"
	"github.com/chhamilton/lectern/internal/state"
)

func cmdGCBlobs(args []string, stdout io.Writer) error {
	defaultDataDir := envOrDefault("LECTERN_DATA_DIR", ".")
	fs := newFlagSet("gc-blobs")
	dataDir := fs.String("data-dir", defaultDataDir, "Lectern data directory (used when --server is unset)")
	repoOverride := fs.String("repo", "", "override repo directory (defaults to <data-dir>/repo)")
	blobsOverride := fs.String("blobs-dir", "", "override blobs directory (defaults to <data-dir>/blobs)")
	stateDBOverride := fs.String("state-db", envOrDefault("LECTERN_STATE_DB", ""), "override state.db path (defaults to <data-dir>/db/state.db)")
	serverURL := fs.String("server", envOrDefault("LECTERN_SERVER_URL", ""), "optional Lectern public server URL (requires --token with wiki:admin)")
	token := fs.String("token", envOrDefault("LECTERN_TOKEN", envOrDefault("LECTERN_PAT", "")), "wiki:admin bearer token when --server is set")
	grace := fs.Duration("grace", blobs.DefaultBlobGCGracePeriod, "minimum age of unreferenced blobs before deletion (0s deletes immediately)")
	dryRun := fs.Bool("dry-run", false, "report blobs eligible for deletion without modifying disk")
	jsonOut := fs.Bool("json", false, "output GC summary as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *grace < 0 {
		return errors.New("--grace must be >= 0")
	}

	ctx := context.Background()
	var res *blobs.GCResult
	if strings.TrimSpace(*serverURL) != "" {
		var remoteRes blobs.GCResult
		if err := callAdminAPIJSON(ctx, *serverURL, *token, http.MethodPost, "/api/v1/admin/gc-blobs", map[string]any{
			"grace":   grace.String(),
			"dry_run": *dryRun,
		}, &remoteRes); err != nil {
			return err
		}
		res = &remoteRes
	} else {
		repoRoot := strings.TrimSpace(*repoOverride)
		if repoRoot == "" {
			repoRoot = filepath.Join(*dataDir, "repo")
		}
		blobsRoot := strings.TrimSpace(*blobsOverride)
		if blobsRoot == "" {
			blobsRoot = filepath.Join(*dataDir, "blobs")
		}
		stateDBPath := strings.TrimSpace(*stateDBOverride)
		if stateDBPath == "" {
			stateDBPath = filepath.Join(*dataDir, "db", "state.db")
		}
		store, err := blobs.NewStore(blobs.Opts{Root: blobsRoot})
		if err != nil {
			return err
		}
		// Query active jobs BEFORE scanning committed raw/** to prevent concurrent-commit TOCTOU unlink races.
		stDB, err := state.Open(ctx, stateDBPath)
		if err != nil {
			return err
		}
		defer func() { _ = stDB.Close() }()
		jobRefs, err := stDB.ListActiveJobBlobHashes(ctx)
		if err != nil {
			return err
		}
		refs, err := blobs.CollectRepoRawBlobHashes(repoRoot)
		if err != nil {
			return err
		}
		for h := range jobRefs {
			refs[h] = struct{}{}
		}
		res, err = store.Sweep(ctx, blobs.GCOpts{
			Referenced:     refs,
			GracePeriod:    *grace,
			ForceZeroGrace: *grace == 0,
			DryRun:         *dryRun,
		})
		if err != nil {
			return err
		}
	}

	if *jsonOut {
		return writePrettyJSON(stdout, res)
	}
	mode := "live"
	if res.DryRun {
		mode = "dry-run"
	}
	_, _ = fmt.Fprintf(stdout, "gc-blobs (%s): scanned=%d kept_referenced=%d kept_within_grace=%d deleted=%d reclaimed_bytes=%d\n",
		mode, res.Scanned, res.KeptReferenced, res.KeptWithinGrace, res.DeletedCount, res.ReclaimedBytes)
	return nil
}

func cmdConsolidate(args []string, stdout io.Writer) error {
	defaultDataDir := envOrDefault("LECTERN_DATA_DIR", ".")
	fs := newFlagSet("consolidate")
	dataDir := fs.String("data-dir", defaultDataDir, "Lectern data directory (used when --server is unset)")
	serverURL := fs.String("server", envOrDefault("LECTERN_SERVER_URL", ""), "optional Lectern public server URL (requires --token with wiki:admin)")
	token := fs.String("token", envOrDefault("LECTERN_TOKEN", envOrDefault("LECTERN_PAT", "")), "wiki:admin bearer token when --server is set")
	force := fs.Bool("force", false, "force a full-wiki consolidation scan even if last_consolidation_sha == HEAD")
	listOnly := fs.Bool("list", false, "list recent consolidation batches and quarantined targets instead of triggering a run")
	unquarantine := fs.String("unquarantine", "", "clear quarantine state for a target_key (or \"all\" to clear all targets)")
	maxBatchRetries := fs.Int("max-batch-retries", consolidate.DefaultMaxBatchRetries, "quarantine threshold for repeatedly failing consolidation targets")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	if rawKey := strings.TrimSpace(*unquarantine); rawKey != "" {
		targetKey := rawKey
		if strings.EqualFold(targetKey, "all") {
			targetKey = ""
		}
		var cleared int64
		if strings.TrimSpace(*serverURL) != "" {
			var doc struct {
				Cleared int64 `json:"cleared"`
			}
			if err := callAdminAPIJSON(ctx, *serverURL, *token, http.MethodPost, "/api/v1/consolidate/unquarantine", map[string]any{
				"target_key": targetKey,
			}, &doc); err != nil {
				return err
			}
			cleared = doc.Cleared
		} else {
			stDB, err := state.Open(ctx, filepath.Join(*dataDir, "db", "state.db"))
			if err != nil {
				return err
			}
			defer func() { _ = stDB.Close() }()
			cleared, err = stDB.ClearConsolidationQuarantine(ctx, targetKey)
			if err != nil {
				return err
			}
		}
		if *jsonOut {
			return writePrettyJSON(stdout, map[string]any{"cleared": cleared, "target_key": rawKey})
		}
		_, _ = fmt.Fprintf(stdout, "unquarantined %d consolidation target(s) (%s)\n", cleared, rawKey)
		return nil
	}

	if *listOnly {
		var (
			batches     []state.ConsolidationBatch
			quarantined []state.ConsolidationTargetFailure
		)
		if strings.TrimSpace(*serverURL) != "" {
			var doc struct {
				Batches     []state.ConsolidationBatch         `json:"batches"`
				Quarantined []state.ConsolidationTargetFailure `json:"quarantined"`
			}
			if err := callAdminAPIJSON(ctx, *serverURL, *token, http.MethodGet, "/api/v1/consolidate/batches", nil, &doc); err != nil {
				return err
			}
			batches = doc.Batches
			quarantined = doc.Quarantined
		} else {
			stDB, err := state.Open(ctx, filepath.Join(*dataDir, "db", "state.db"))
			if err != nil {
				return err
			}
			defer func() { _ = stDB.Close() }()
			batches, err = stDB.ListConsolidationBatches(ctx, 20)
			if err != nil {
				return err
			}
			quarantined, err = stDB.ListQuarantinedTargets(ctx)
			if err != nil {
				return err
			}
		}
		if batches == nil {
			batches = []state.ConsolidationBatch{}
		}
		if quarantined == nil {
			quarantined = []state.ConsolidationTargetFailure{}
		}
		if *jsonOut {
			return writePrettyJSON(stdout, map[string]any{"batches": batches, "quarantined": quarantined})
		}
		for _, b := range batches {
			_, _ = fmt.Fprintf(stdout, "%s  [%s]  %s..%s  created=%s", b.ID, b.Status, b.BaseSHA, b.TargetSHA, b.CreatedAt)
			if b.CompletedAt != "" {
				_, _ = fmt.Fprintf(stdout, "  completed=%s", b.CompletedAt)
			}
			_, _ = fmt.Fprintln(stdout)
		}
		for _, q := range quarantined {
			_, _ = fmt.Fprintf(stdout, "QUARANTINED  %s  failures=%d  at=%s  err=%s\n", q.TargetKey, q.FailureCount, q.QuarantinedAt, q.LastError)
		}
		return nil
	}

	var res *consolidate.PlanResult
	if strings.TrimSpace(*serverURL) != "" {
		var remoteRes consolidate.PlanResult
		if err := callAdminAPIJSON(ctx, *serverURL, *token, http.MethodPost, "/api/v1/consolidate", map[string]any{
			"force": *force,
		}, &remoteRes); err != nil {
			return err
		}
		res = &remoteRes
	} else {
		repoRoot := filepath.Join(*dataDir, "repo")
		repo := gitops.NewRepo(repoRoot)
		idxDB, err := index.Open(ctx, filepath.Join(*dataDir, "db", "index.db"))
		if err != nil {
			return err
		}
		defer func() { _ = idxDB.Close() }()
		if _, _, _, err := idxDB.Reconcile(ctx, repo, repoRoot, false); err != nil {
			return err
		}
		stDB, err := state.Open(ctx, filepath.Join(*dataDir, "db", "state.db"))
		if err != nil {
			return err
		}
		defer func() { _ = stDB.Close() }()
		planner, err := consolidate.NewPlanner(consolidate.Config{
			RepoRoot:        repoRoot,
			Repo:            repo,
			IndexDB:         idxDB,
			StateDB:         stDB,
			MaxBatchRetries: *maxBatchRetries,
		})
		if err != nil {
			return err
		}
		res, err = planner.Run(ctx, *force)
		if err != nil {
			return err
		}
	}

	if *jsonOut {
		return writePrettyJSON(stdout, res)
	}
	batchID := "-"
	if res.Batch != nil {
		batchID = res.Batch.ID
	}
	_, _ = fmt.Fprintf(stdout, "consolidate: status=%s batch=%s spawned=%d deduplicated=%d quarantined=%d cursor=%s\n",
		res.Status, batchID, len(res.SpawnedJobIDs), res.DeduplicatedCount, len(res.QuarantinedKeys), res.AdvancedCursorTo)
	return nil
}

func cmdBackup(args []string, stdout io.Writer) error {
	defaultDB := filepath.Join(envOrDefault("LECTERN_DATA_DIR", "."), "db", "state.db")
	defaultDB = envOrDefault("LECTERN_STATE_DB", defaultDB)

	fs := newFlagSet("backup")
	dataDir := fs.String("data-dir", "", "optional Lectern data directory (defaults --state-db to <data-dir>/db/state.db)")
	stateDBOverride := fs.String("state-db", "", "path to source state.db")
	outPath := fs.String("out", "", "destination snapshot path (required)")
	jsonOut := fs.Bool("json", false, "output snapshot metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		return errors.New("usage: lectern backup [--data-dir <dir> | --state-db <path>] --out <snapshot-path>")
	}
	src := strings.TrimSpace(*stateDBOverride)
	if src == "" {
		if strings.TrimSpace(*dataDir) != "" {
			src = filepath.Join(*dataDir, "db", "state.db")
		} else {
			src = defaultDB
		}
	}

	if err := sqliteutil.BackupFile(context.Background(), src, dest); err != nil {
		return err
	}
	fi, err := os.Stat(dest)
	if err != nil {
		return err
	}
	f, err := os.Open(dest)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return err
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if *jsonOut {
		return writePrettyJSON(stdout, map[string]any{
			"source":       src,
			"destination":  dest,
			"bytes":        fi.Size(),
			"sha256":       sum,
			"integrity_ok": true,
		})
	}
	_, _ = fmt.Fprintf(stdout, "backup verified: %s -> %s (%d bytes, sha256=%s, integrity_ok=true)\n",
		src, dest, fi.Size(), sum)
	return nil
}
