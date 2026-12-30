package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

// Config configures a full Lectern server instance (:8080 public + :8081 TLS worker).
type Config struct {
	DataDir             string
	RepoRoot            string // defaults to <DataDir>/repo
	BlobsRoot           string // defaults to <DataDir>/blobs
	WorktreesRoot       string // defaults to <DataDir>/worktrees
	IndexDBPath         string // defaults to <DataDir>/db/index.db
	StateDBPath         string // defaults to <DataDir>/db/state.db
	PublicAddr          string // defaults to ":8080"
	WorkerAddr          string // defaults to ":8081"
	PublicBaseURL       string // e.g. "https://wiki.example.com"
	AllowedOrigins      []string
	WorkerSecret        string
	WorkerAllowIPs      []string
	TLSCertPath         string
	TLSKeyPath          string
	AutoGenerateSelfTLS bool
	TLSSANHosts         []string
	HasRemote           bool
	MaxMutators         int
	MaxReviewers        int
	MaxT1Retries        int
	LeaseDuration       time.Duration
	MaintenanceInterval time.Duration
}

// Instance holds an initialized Lectern server's databases, coordinator, and HTTP handlers.
type Instance struct {
	Config        Config
	IndexDB       *index.DB
	StateDB       *state.DB
	BlobStore     *blobs.Store
	Coordinator   *Coordinator
	CertLoader    *auth.HotReloadCertLoader
	PublicHandler http.Handler
	WorkerHandler http.Handler
}

// New initializes directories, repo skeleton (if empty), SQLite pools, index catch-up,
// startup lease/commit_ready reconciliation, and public + worker HTTP handlers.
func New(ctx context.Context, cfg Config) (*Instance, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = "."
	}
	if cfg.RepoRoot == "" {
		cfg.RepoRoot = filepath.Join(cfg.DataDir, "repo")
	}
	if cfg.BlobsRoot == "" {
		cfg.BlobsRoot = filepath.Join(cfg.DataDir, "blobs")
	}
	if cfg.WorktreesRoot == "" {
		cfg.WorktreesRoot = filepath.Join(cfg.DataDir, "worktrees")
	}
	if cfg.IndexDBPath == "" {
		cfg.IndexDBPath = filepath.Join(cfg.DataDir, "db", "index.db")
	}
	if cfg.StateDBPath == "" {
		cfg.StateDBPath = filepath.Join(cfg.DataDir, "db", "state.db")
	}
	if cfg.PublicAddr == "" {
		cfg.PublicAddr = ":8080"
	}
	if cfg.WorkerAddr == "" {
		cfg.WorkerAddr = ":8081"
	}
	if cfg.MaintenanceInterval <= 0 {
		cfg.MaintenanceInterval = 15 * time.Second
	}
	if strings.TrimSpace(cfg.WorkerSecret) == "" {
		return nil, errors.New("worker secret (LECTERN_WORKER_SECRET) is required")
	}

	prefixes, err := auth.ParseAllowlistPrefixes(cfg.WorkerAllowIPs)
	if err != nil {
		return nil, err
	}

	if err := ensureInitializedRepo(ctx, cfg.RepoRoot); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.WorktreesRoot, 0o755); err != nil {
		return nil, err
	}

	blobStore, err := blobs.NewStore(blobs.Opts{Root: cfg.BlobsRoot})
	if err != nil {
		return nil, err
	}
	indexDB, err := index.Open(ctx, cfg.IndexDBPath)
	if err != nil {
		return nil, err
	}
	stateDB, err := state.Open(ctx, cfg.StateDBPath)
	if err != nil {
		_ = indexDB.Close()
		return nil, err
	}

	repo := gitops.NewRepo(cfg.RepoRoot)
	if err := reconcileIndexOnStartup(ctx, repo, indexDB, cfg.RepoRoot); err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}

	var certLoader *auth.HotReloadCertLoader
	if cfg.TLSCertPath != "" || cfg.TLSKeyPath != "" || cfg.AutoGenerateSelfTLS {
		if cfg.TLSCertPath == "" {
			cfg.TLSCertPath = filepath.Join(cfg.DataDir, "config", "worker-tls.crt")
		}
		if cfg.TLSKeyPath == "" {
			cfg.TLSKeyPath = filepath.Join(cfg.DataDir, "config", "worker-tls.key")
		}
		if cfg.AutoGenerateSelfTLS {
			if _, serr := os.Stat(cfg.TLSCertPath); os.IsNotExist(serr) {
				if err := auth.GenerateSelfSignedCertFiles(cfg.TLSCertPath, cfg.TLSKeyPath, cfg.TLSSANHosts...); err != nil {
					_ = stateDB.Close()
					_ = indexDB.Close()
					return nil, err
				}
			}
		}
		certLoader, err = auth.NewHotReloadCertLoader(cfg.TLSCertPath, cfg.TLSKeyPath)
		if err != nil {
			_ = stateDB.Close()
			_ = indexDB.Close()
			return nil, err
		}
	}

	coord := NewCoordinator(CoordinatorOpts{
		RepoRoot:      cfg.RepoRoot,
		WorktreesRoot: cfg.WorktreesRoot,
		HasRemote:     cfg.HasRemote,
		MaxT1Retries:  cfg.MaxT1Retries,
		LeaseDuration: cfg.LeaseDuration,
		MaxMutators:   cfg.MaxMutators,
		MaxReviewers:  cfg.MaxReviewers,
		Repo:          repo,
		IndexDB:       indexDB,
		StateDB:       stateDB,
		BlobStore:     blobStore,
	})

	// Startup lease & commit_ready reconciliation.
	_, _ = coord.ReapExpiredLeases(ctx, time.Now().UTC())
	_, _ = coord.RetryCommitReadyJobs(ctx)

	pubHandler := buildPublicMux(cfg, indexDB, stateDB, blobStore, coord)
	wrkHandler := buildWorkerMux(cfg, prefixes, indexDB, stateDB, coord)

	return &Instance{
		Config:        cfg,
		IndexDB:       indexDB,
		StateDB:       stateDB,
		BlobStore:     blobStore,
		Coordinator:   coord,
		CertLoader:    certLoader,
		PublicHandler: pubHandler,
		WorkerHandler: wrkHandler,
	}, nil
}

// Close releases SQLite database connection pools.
func (inst *Instance) Close() error {
	var firstErr error
	if inst.IndexDB != nil {
		if err := inst.IndexDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if inst.StateDB != nil {
		if err := inst.StateDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Serve starts the public HTTP listener (:8080), the hot-reloaded TLS worker listener (:8081),
// and the background maintenance loop until ctx is canceled.
func (inst *Instance) Serve(ctx context.Context) error {
	if inst.CertLoader == nil {
		return errors.New("worker TLS certificate loader is required for Serve()")
	}

	pubLn, err := net.Listen("tcp", inst.Config.PublicAddr)
	if err != nil {
		return fmt.Errorf("listen public %s: %w", inst.Config.PublicAddr, err)
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: inst.CertLoader.GetCertificate,
	}
	rawWrkLn, err := net.Listen("tcp", inst.Config.WorkerAddr)
	if err != nil {
		_ = pubLn.Close()
		return fmt.Errorf("listen worker %s: %w", inst.Config.WorkerAddr, err)
	}
	wrkLn := tls.NewListener(rawWrkLn, tlsCfg)

	pubSrv := &http.Server{
		Handler:           inst.PublicHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	wrkSrv := &http.Server{
		Handler:           inst.WorkerHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if serr := pubSrv.Serve(pubLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", serr)
		}
	}()
	go func() {
		if serr := wrkSrv.Serve(wrkLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("worker tls server: %w", serr)
		}
	}()

	ticker := time.NewTicker(inst.Config.MaintenanceInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = pubSrv.Shutdown(shutCtx)
			_ = wrkSrv.Shutdown(shutCtx)
			return nil
		case serr := <-errCh:
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = pubSrv.Shutdown(shutCtx)
			_ = wrkSrv.Shutdown(shutCtx)
			return serr
		case <-ticker.C:
			_, _ = inst.Coordinator.ReapExpiredLeases(ctx, time.Now().UTC())
			_, _ = inst.Coordinator.RetryCommitReadyJobs(ctx)
		}
	}
}

func buildPublicMux(cfg Config, indexDB *index.DB, stateDB *state.DB, blobStore *blobs.Store, coord *Coordinator) http.Handler {
	mux := http.NewServeMux()
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	metaURL := ""
	if base != "" {
		metaURL = base + "/.well-known/oauth-protected-resource"
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.Handle("/.well-known/oauth-protected-resource", public.ProtectedResourceMetadataHandler(cfg.PublicBaseURL))

	blobHandler := auth.OriginGuard(cfg.AllowedOrigins,
		auth.BearerHTTPGuard(stateDB, metaURL, auth.ScopeIngest, blobs.NewUploadHandler(blobStore)))
	mux.Handle("/api/v1/blobs", blobHandler)

	mcpHandler := public.NewHandler(public.Config{
		RepoRoot:       cfg.RepoRoot,
		PublicBaseURL:  cfg.PublicBaseURL,
		AllowedOrigins: cfg.AllowedOrigins,
		IndexDB:        indexDB,
		StateDB:        stateDB,
		Verifier:       stateDB,
		Coordinator:    coord,
	})
	mux.Handle("/mcp", mcpHandler)
	return mux
}

func buildWorkerMux(cfg Config, prefixes []netip.Prefix, indexDB *index.DB, stateDB *state.DB, coord *Coordinator) http.Handler {
	mux := http.NewServeMux()
	ctrl := auth.WorkerControlGuard(cfg.WorkerSecret, prefixes, coord.NewWorkerControlHandler())
	mux.Handle("/internal/jobs/", ctrl)

	wMCP := worker.NewHandler(worker.Config{
		BlobsRoot:       coord.blobsRootPath(),
		AllowedPrefixes: prefixes,
		AllowedOrigins:  cfg.AllowedOrigins,
		IndexDB:         indexDB,
		StateDB:         stateDB,
		Sessions:        coord.Sessions,
		Deletions:       coord.Deletions,
	})
	mux.Handle("/worker/mcp", wMCP)
	return mux
}

func ensureInitializedRepo(ctx context.Context, repoRoot string) error {
	pol := schema.DefaultPolicy()
	dirs := []string{"schema", "raw", "wiki/indices", "wiki/logs"}
	for _, d := range pol.ApprovedWikiDirs {
		dirs = append(dirs, filepath.Join("wiki", d))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(repoRoot, d), 0o755); err != nil {
			return err
		}
	}
	writeIfAbsent := func(rel string, data []byte) error {
		abs := filepath.Join(repoRoot, rel)
		if _, err := os.Lstat(abs); err == nil {
			return nil
		}
		return os.WriteFile(abs, data, 0o644)
	}
	if err := writeIfAbsent("schema/SCHEMA.md", schema.DefaultSchemaMarkdown()); err != nil {
		return err
	}
	if err := writeIfAbsent("schema/policy.yaml", schema.DefaultPolicyYAML()); err != nil {
		return err
	}

	repo := gitops.NewRepo(repoRoot)
	if err := repo.InitRepo(ctx); err != nil {
		return err
	}
	if head, err := repo.HeadSHA(ctx); err != nil || head == "" {
		if _, err := index.GenerateIndices(repoRoot); err != nil {
			return err
		}
		if _, err := repo.CommitAll(ctx, repoRoot, "wiki: initialize repository"); err != nil {
			return err
		}
	}
	return nil
}

func reconcileIndexOnStartup(ctx context.Context, repo *gitops.Repo, indexDB *index.DB, repoRoot string) error {
	headSHA, err := repo.HeadSHA(ctx)
	if err != nil || headSHA == "" {
		return indexDB.RebuildFull(ctx, repoRoot, "")
	}
	indexedSHA, err := indexDB.GetIndexedCommitSHA(ctx)
	if err != nil {
		return err
	}
	if indexedSHA == headSHA {
		return nil
	}
	if indexedSHA != "" && repo.IsAncestor(ctx, indexedSHA, headSHA) {
		diffs, derr := repo.DiffNameStatus(ctx, indexedSHA, headSHA)
		if derr == nil {
			changes := make([]index.FileChange, len(diffs))
			for i, d := range diffs {
				changes[i] = index.FileChange{Status: d.Status, Path: d.Path}
			}
			return indexDB.ApplyIncremental(ctx, repoRoot, headSHA, changes)
		}
	}
	return indexDB.RebuildFull(ctx, repoRoot, headSHA)
}
