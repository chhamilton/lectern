package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/github"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/mcp/worker"
	"github.com/chhamilton/lectern/internal/oauth"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/web"
)

// Config configures a full Lectern server instance (:8080 public + :8081 TLS worker).
type Config struct {
	DataDir               string
	RepoRoot              string // defaults to <DataDir>/repo
	BlobsRoot             string // defaults to <DataDir>/blobs
	WorktreesRoot         string // defaults to <DataDir>/worktrees
	IndexDBPath           string // defaults to <DataDir>/db/index.db
	StateDBPath           string // defaults to <DataDir>/db/state.db
	CookieKeyPath         string // defaults to <DataDir>/config/cookie_secret.key
	OAuthSigningKeyPath   string // defaults to <DataDir>/config/oauth_signing_key.pem
	PublicAddr            string // defaults to ":8080"
	WorkerAddr            string // defaults to ":8081"
	PublicBaseURL         string // e.g. "https://wiki.example.com"
	AllowedOrigins        []string
	TrustedProxies        []string
	OIDCIssuerURL         string
	OIDCClientID          string
	OIDCClientSecret      string
	OIDCAllowedSub        string
	OIDCAllowedEmail      string
	OIDCHTTPClient        *http.Client
	CIMDAllowPatterns     []string
	CIMDHTTPClient        *http.Client
	DCRMode               string
	DCRAllowRedirectHosts []string
	AuthGCInterval        time.Duration
	WorkerSecret          string
	WorkerAllowIPs        []string
	TLSCertPath           string
	TLSKeyPath            string
	AutoGenerateSelfTLS   bool
	TLSSANHosts           []string
	HasRemote             bool
	GitBranch             string // defaults to "main"
	GitToken              string // optional HTTPS Git token (falls back to GitHubToken)
	GitHubRepo            string
	GitHubToken           string
	GitHubAPIURL          string
	GitHubOwnerID         int64
	GitHubPollInterval    time.Duration
	MaxPRRevisions        int
	MaxMutators           int
	MaxReviewers          int
	MaxT1Retries          int
	LeaseDuration         time.Duration
	MaintenanceInterval   time.Duration
	ConsolidationInterval time.Duration
	MaxBatchRetries       int
	BlobGCInterval        time.Duration
	BlobGCGracePeriod     time.Duration
	MCPGrantRateLimit     auth.GrantRateLimitConfig
	Now                   func() time.Time
}

// Instance holds an initialized Lectern server's databases, coordinator, OAuth/OIDC planes, and HTTP handlers.
type Instance struct {
	Config        Config
	IndexDB       *index.DB
	StateDB       *state.DB
	BlobStore     *blobs.Store
	Coordinator   *Coordinator
	Planner       *consolidate.Planner
	GrantLimiter  *auth.GrantRateLimiter
	OIDC          *auth.OIDCHandler
	OAuth         *oauth.Server
	CertLoader    *auth.HotReloadCertLoader
	PublicHandler http.Handler
	WorkerHandler http.Handler
}

// New initializes directories, repo skeleton (if empty), SQLite pools, index catch-up,
// startup lease/commit_ready/worktree reconciliation, and public + worker HTTP handlers.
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
	if cfg.CookieKeyPath == "" {
		cfg.CookieKeyPath = filepath.Join(cfg.DataDir, "config", "cookie_secret.key")
	}
	if cfg.OAuthSigningKeyPath == "" {
		cfg.OAuthSigningKeyPath = filepath.Join(cfg.DataDir, "config", "oauth_signing_key.pem")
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
	if cfg.GitHubPollInterval <= 0 {
		cfg.GitHubPollInterval = 60 * time.Second
	}
	if cfg.AuthGCInterval <= 0 {
		cfg.AuthGCInterval = 1 * time.Hour
	}
	if cfg.ConsolidationInterval <= 0 {
		cfg.ConsolidationInterval = 24 * time.Hour
	}
	if cfg.MaxBatchRetries <= 0 {
		cfg.MaxBatchRetries = consolidate.DefaultMaxBatchRetries
	}
	if cfg.BlobGCInterval <= 0 {
		cfg.BlobGCInterval = 24 * time.Hour
	}
	if cfg.BlobGCGracePeriod <= 0 {
		cfg.BlobGCGracePeriod = blobs.DefaultBlobGCGracePeriod
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if strings.TrimSpace(cfg.WorkerSecret) == "" {
		return nil, errors.New("worker secret (LECTERN_WORKER_SECRET) is required")
	}

	if strings.TrimSpace(cfg.GitBranch) == "" {
		cfg.GitBranch = "main"
	}
	if cfg.GitHubOwnerID < 0 {
		return nil, fmt.Errorf("invalid negative GitHubOwnerID %d", cfg.GitHubOwnerID)
	}
	var ghClient *github.Client
	if strings.TrimSpace(cfg.GitHubRepo) != "" || strings.TrimSpace(cfg.GitHubToken) != "" {
		var ghErr error
		ghClient, ghErr = github.NewClient(github.Config{
			BaseURL:     cfg.GitHubAPIURL,
			Repo:        cfg.GitHubRepo,
			Token:       cfg.GitHubToken,
			OwnerUserID: cfg.GitHubOwnerID,
			BaseBranch:  cfg.GitBranch,
		})
		if ghErr != nil {
			return nil, ghErr
		}
		if cfg.GitHubOwnerID == 0 {
			log.Printf("WARN: GitHub PR sync configured for %s with LECTERN_GITHUB_OWNER_ID=0; all PR review comments will be ignored (fail-closed)", cfg.GitHubRepo)
		}
	}

	prefixes, err := auth.ParseAllowlistPrefixes(cfg.WorkerAllowIPs)
	if err != nil {
		return nil, err
	}
	var trustedProxies []netip.Prefix
	if len(cfg.TrustedProxies) > 0 {
		trustedProxies, err = auth.ParseAllowlistPrefixes(cfg.TrustedProxies)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxies: %w", err)
		}
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.PublicBaseURL)), "https://") {
		log.Printf("WARNING: PublicBaseURL %q uses HTTPS without TrustedProxies configured; reverse-proxied callers will share a single per-IP rate-limit bucket until LECTERN_TRUSTED_PROXIES is set", cfg.PublicBaseURL)
	}
	if pubOrigin := auth.CanonicalOrigin(cfg.PublicBaseURL); pubOrigin != "" {
		hasOrigin := false
		for _, existing := range cfg.AllowedOrigins {
			if auth.CanonicalOrigin(existing) == pubOrigin {
				hasOrigin = true
				break
			}
		}
		if !hasOrigin {
			cfg.AllowedOrigins = append(slices.Clone(cfg.AllowedOrigins), pubOrigin)
		}
	}

	existingRepo := false
	if _, serr := os.Lstat(filepath.Join(cfg.RepoRoot, ".git")); serr == nil {
		if err := gitops.AuditGitDirSafety(cfg.RepoRoot); err != nil {
			return nil, err
		}
		probe := gitops.NewRepo(cfg.RepoRoot)
		if head, herr := probe.HeadSHA(ctx); herr == nil && head != "" {
			existingRepo = true
		}
	}
	repo, err := index.BootstrapRepoWithBranch(ctx, cfg.RepoRoot, cfg.GitBranch, true)
	if err != nil {
		return nil, err
	}
	repo.Branch = cfg.GitBranch
	if gitTok := strings.TrimSpace(cfg.GitToken); gitTok != "" {
		repo.AuthToken = gitTok
	} else {
		repo.AuthToken = strings.TrimSpace(cfg.GitHubToken)
	}
	if existingRepo {
		if err := repo.AuditTrackedIndexEntries(ctx); err != nil {
			return nil, err
		}
		status, serr := repo.StatusPorcelain(ctx, cfg.RepoRoot)
		if serr != nil {
			return nil, serr
		}
		if status != "" {
			return nil, fmt.Errorf("repository working tree is dirty; commit or clean changes before starting server:\n%s", status)
		}
		curBranch, berr := repo.CurrentBranch(ctx)
		if berr != nil {
			if errors.Is(berr, gitops.ErrDetachedHEAD) {
				return nil, fmt.Errorf("repository HEAD is detached; check out branch %q before starting server", cfg.GitBranch)
			}
			return nil, berr
		}
		if curBranch != cfg.GitBranch {
			return nil, fmt.Errorf("repository is on branch %q, expected %q (pass --git-branch %s to serve it)", curBranch, cfg.GitBranch, curBranch)
		}
		if cfg.HasRemote && !repo.HasRemoteConfigured(ctx) {
			log.Printf("WARNING: HasRemote is enabled for %s, but no 'origin' remote is configured; remote fetch/push will fail until origin is added", cfg.RepoRoot)
		}
		pol := schema.LoadRepoPolicyOrDefault(cfg.RepoRoot)
		if diags, verr := markdown.ValidateRepo(cfg.RepoRoot, cfg.BlobsRoot, pol); verr == nil && markdown.HasErrors(diags) {
			log.Printf("WARNING: repository %s has Tier 1 validation errors at startup (%s); future wiki commits will fail until resolved", cfg.RepoRoot, formatTier1Errors(diags))
		}
	} else if cfg.HasRemote {
		log.Printf("WARNING: initialized brand-new empty local repository at %s with HasRemote=true; use `lectern adopt` if adopting an existing remote wiki", cfg.RepoRoot)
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
	stateDB.Now = cfg.Now
	if existingRepo {
		if cur, gerr := stateDB.GetSyncState(ctx, state.SyncKeyLastOriginSHA); gerr == nil && cur == "" {
			if headSHA, herr := repo.HeadSHA(ctx); herr == nil && headSHA != "" {
				_ = stateDB.SetSyncState(ctx, state.SyncKeyLastOriginSHA, headSHA)
			}
		}
	}

	if _, _, _, err := indexDB.Reconcile(ctx, repo, cfg.RepoRoot, false); err != nil {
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
		RepoRoot:       cfg.RepoRoot,
		WorktreesRoot:  cfg.WorktreesRoot,
		HasRemote:      cfg.HasRemote,
		MaxT1Retries:   cfg.MaxT1Retries,
		MaxPRRevisions: cfg.MaxPRRevisions,
		LeaseDuration:  cfg.LeaseDuration,
		MaxMutators:    cfg.MaxMutators,
		MaxReviewers:   cfg.MaxReviewers,
		Now:            cfg.Now,
		Repo:           repo,
		IndexDB:        indexDB,
		StateDB:        stateDB,
		BlobStore:      blobStore,
		GitHub:         ghClient,
	})

	if err := coord.RecoverStartupState(ctx); err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}

	cookieKey, err := auth.LoadOrGenerateCookieKey(cfg.CookieKeyPath)
	if err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}
	sealer, err := auth.NewAEADSealer(cookieKey)
	if err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}
	oidcHandler, err := auth.NewOIDCHandler(auth.OIDCConfig{
		PublicBaseURL:  cfg.PublicBaseURL,
		AllowedOrigins: cfg.AllowedOrigins,
		IssuerURL:      cfg.OIDCIssuerURL,
		ClientID:       cfg.OIDCClientID,
		ClientSecret:   cfg.OIDCClientSecret,
		AllowedSub:     cfg.OIDCAllowedSub,
		AllowedEmail:   cfg.OIDCAllowedEmail,
		Store:          &stateOIDCStoreAdapter{db: stateDB},
		Sealer:         sealer,
		HTTPClient:     cfg.OIDCHTTPClient,
		Now:            cfg.Now,
	})
	if err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}

	oauthServer, err := oauth.NewServer(ctx, oauth.Config{
		PublicBaseURL:         cfg.PublicBaseURL,
		AllowedOrigins:        cfg.AllowedOrigins,
		SigningKeyPath:        cfg.OAuthSigningKeyPath,
		Sealer:                sealer,
		StateDB:               stateDB,
		SessionAuth:           oidcHandler,
		CIMDAllowPatterns:     cfg.CIMDAllowPatterns,
		CIMDHTTPClient:        cfg.CIMDHTTPClient,
		DCRMode:               cfg.DCRMode,
		DCRAllowRedirectHosts: cfg.DCRAllowRedirectHosts,
		Now:                   cfg.Now,
	})
	if err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}

	_, _ = stateDB.PurgeExpiredAuthState(ctx, cfg.Now())

	preAuthLimiter := auth.NewPreAuthRateLimiter(auth.RateLimitConfig{
		TrustedProxies: trustedProxies,
		Now:            cfg.Now,
	})
	failedAuthLimiter := auth.NewFailedAuthLimiter(auth.RateLimitConfig{
		TrustedProxies: trustedProxies,
		Now:            cfg.Now,
	})
	grantCfg := cfg.MCPGrantRateLimit
	if grantCfg.Now == nil {
		grantCfg.Now = cfg.Now
	}
	grantLimiter := auth.NewGrantRateLimiter(grantCfg)

	planner, err := consolidate.NewPlanner(consolidate.Config{
		RepoRoot:        cfg.RepoRoot,
		Repo:            repo,
		IndexDB:         indexDB,
		StateDB:         stateDB,
		MaxBatchRetries: cfg.MaxBatchRetries,
		OnJobsEnqueued:  coord.notifyJobAvailable,
		Now:             cfg.Now,
	})
	if err != nil {
		_ = stateDB.Close()
		_ = indexDB.Close()
		return nil, err
	}

	pubHandler := buildPublicMux(cfg, indexDB, stateDB, blobStore, coord, planner, oidcHandler, oauthServer, preAuthLimiter, failedAuthLimiter, grantLimiter)
	wrkHandler := buildWorkerMux(cfg, prefixes, indexDB, stateDB, coord)

	return &Instance{
		Config:        cfg,
		IndexDB:       indexDB,
		StateDB:       stateDB,
		BlobStore:     blobStore,
		Coordinator:   coord,
		Planner:       planner,
		GrantLimiter:  grantLimiter,
		OIDC:          oidcHandler,
		OAuth:         oauthServer,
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

// Serve binds PublicAddr and WorkerAddr TCP listeners and runs ServeListeners until ctx is canceled.
func (inst *Instance) Serve(ctx context.Context) error {
	if inst.CertLoader == nil {
		return errors.New("worker TLS certificate loader is required for Serve()")
	}
	pubLn, err := net.Listen("tcp", inst.Config.PublicAddr)
	if err != nil {
		return fmt.Errorf("listen public %s: %w", inst.Config.PublicAddr, err)
	}
	rawWrkLn, err := net.Listen("tcp", inst.Config.WorkerAddr)
	if err != nil {
		_ = pubLn.Close()
		return fmt.Errorf("listen worker %s: %w", inst.Config.WorkerAddr, err)
	}
	return inst.ServeListeners(ctx, pubLn, rawWrkLn)
}

// ServeListeners serves the public HTTP plane on pubLn, wraps rawWrkLn in TLS 1.3 with hot-reloaded
// certificates for the worker plane, and runs periodic lease/commit_ready maintenance until ctx is canceled.
func (inst *Instance) ServeListeners(ctx context.Context, pubLn, rawWrkLn net.Listener) error {
	if inst.CertLoader == nil {
		_ = pubLn.Close()
		_ = rawWrkLn.Close()
		return errors.New("worker TLS certificate loader is required for ServeListeners()")
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: inst.CertLoader.GetCertificate,
	}
	wrkLn := tls.NewListener(rawWrkLn, tlsCfg)

	pubSrv := &http.Server{
		Handler:           inst.PublicHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	wrkSrv := &http.Server{
		Handler:           inst.WorkerHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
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

	ghTicker := time.NewTicker(inst.Config.GitHubPollInterval)
	defer ghTicker.Stop()

	gcTicker := time.NewTicker(inst.Config.AuthGCInterval)
	defer gcTicker.Stop()

	consolidateTicker := time.NewTicker(inst.Config.ConsolidationInterval)
	defer consolidateTicker.Stop()

	blobGCTicker := time.NewTicker(inst.Config.BlobGCInterval)
	defer blobGCTicker.Stop()

	// Catch up overdue daily tasks across restarts (M5-P2-3).
	inst.runDueDailyMaintenance(ctx)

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
			_, _ = inst.Coordinator.ReapExpiredLeases(ctx, inst.Coordinator.nowUTC())
			_, _ = inst.Coordinator.RetryCommitReadyJobs(ctx)
			if inst.Planner != nil {
				_, _, _, _ = inst.Planner.EvaluateRunningBatches(ctx)
			}
			if inst.OAuth != nil {
				_ = inst.OAuth.SyncRevocations(ctx)
			}
			inst.runDueDailyMaintenance(ctx)
		case <-ghTicker.C:
			if inst.Coordinator.GitHub != nil || inst.Coordinator.HasRemote {
				_, _ = inst.Coordinator.SyncGitHubPRs(ctx)
			}
		case <-gcTicker.C:
			now := inst.Coordinator.nowUTC()
			_, _ = inst.StateDB.PurgeExpiredAuthState(ctx, now)
			if inst.OAuth != nil {
				inst.OAuth.Revocations.PruneExpiredJTIs(now)
			}
		case <-consolidateTicker.C:
			inst.runDueDailyMaintenance(ctx)
		case <-blobGCTicker.C:
			inst.runDueDailyMaintenance(ctx)
		}
	}
}

func buildPublicMux(
	cfg Config,
	indexDB *index.DB,
	stateDB *state.DB,
	blobStore *blobs.Store,
	coord *Coordinator,
	planner *consolidate.Planner,
	oidcHandler *auth.OIDCHandler,
	oauthServer *oauth.Server,
	preAuthLimiter *auth.PreAuthRateLimiter,
	failedAuthLimiter *auth.FailedAuthLimiter,
	grantLimiter *auth.GrantRateLimiter,
) http.Handler {
	mux := http.NewServeMux()
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	metaURL := ""
	if base != "" {
		metaURL = base + "/.well-known/oauth-protected-resource"
	}

	bearerVerifier := auth.NewMultiVerifier(stateDB, oauthServer)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.Handle("/.well-known/oauth-protected-resource", public.ProtectedResourceMetadataHandler(cfg.PublicBaseURL))
	mux.HandleFunc("/.well-known/oauth-authorization-server", oauthServer.HandleMetadata)
	mux.HandleFunc("/.well-known/jwks.json", oauthServer.HandleJWKS)

	mux.Handle("/oauth/authorize", preAuthLimiter.Wrap(http.HandlerFunc(oauthServer.HandleAuthorize)))
	mux.Handle("/oauth/consent", preAuthLimiter.Wrap(http.HandlerFunc(oauthServer.HandleConsent)))
	mux.Handle("/oauth/token", preAuthLimiter.Wrap(http.HandlerFunc(oauthServer.HandleToken)))
	mux.Handle("/oauth/register", preAuthLimiter.Wrap(http.HandlerFunc(oauthServer.HandleRegister)))

	mux.Handle("GET /auth/oidc/login", preAuthLimiter.Wrap(http.HandlerFunc(oidcHandler.HandleLogin)))
	mux.Handle("GET /auth/oidc/callback", preAuthLimiter.Wrap(http.HandlerFunc(oidcHandler.HandleCallback)))
	mux.Handle("POST /auth/logout", preAuthLimiter.Wrap(http.HandlerFunc(oidcHandler.HandleLogout)))

	blobHandler := auth.OriginGuard(cfg.AllowedOrigins,
		failedAuthLimiter.Wrap(auth.BearerHTTPGuard(bearerVerifier, metaURL, auth.ScopeIngest, grantLimiter.Wrap(blobs.NewUploadHandler(blobStore)))))
	mux.Handle("/api/v1/blobs", blobHandler)

	adminReviewHandler := auth.OriginGuard(cfg.AllowedOrigins,
		failedAuthLimiter.Wrap(auth.BearerHTTPGuard(bearerVerifier, metaURL, auth.ScopeAdmin, coord.NewAdminReviewHandler())))
	mux.Handle("/api/v1/reviews", adminReviewHandler)
	mux.Handle("/api/v1/reviews/", adminReviewHandler)

	adminMaintHandler := auth.OriginGuard(cfg.AllowedOrigins,
		failedAuthLimiter.Wrap(auth.BearerHTTPGuard(bearerVerifier, metaURL, auth.ScopeAdmin, buildAdminMaintenanceHandler(cfg, stateDB, coord, planner))))
	mux.Handle("/api/v1/consolidate", adminMaintHandler)
	mux.Handle("/api/v1/consolidate/", adminMaintHandler)
	mux.Handle("/api/v1/admin/gc-blobs", adminMaintHandler)
	mux.Handle("/api/v1/admin/jobs/", adminMaintHandler)

	adminOAuthClientsHandler := auth.OriginGuard(cfg.AllowedOrigins,
		failedAuthLimiter.Wrap(auth.BearerHTTPGuard(bearerVerifier, metaURL, auth.ScopeAdmin, oauthServer.NewAdminClientsHandler())))
	mux.Handle("/api/v1/oauth/clients", adminOAuthClientsHandler)
	mux.Handle("/api/v1/oauth/clients/", adminOAuthClientsHandler)

	mcpHandler := failedAuthLimiter.Wrap(public.NewHandler(public.Config{
		RepoRoot:       cfg.RepoRoot,
		PublicBaseURL:  cfg.PublicBaseURL,
		AllowedOrigins: cfg.AllowedOrigins,
		IndexDB:        indexDB,
		StateDB:        stateDB,
		Verifier:       bearerVerifier,
		Coordinator:    coord,
		GrantLimiter:   grantLimiter,
	}))
	mux.Handle("/mcp", mcpHandler)

	webHandler := web.NewHandler(web.Config{
		RepoRoot:       cfg.RepoRoot,
		PublicBaseURL:  cfg.PublicBaseURL,
		AllowedOrigins: cfg.AllowedOrigins,
		IndexDB:        indexDB,
		StateDB:        stateDB,
		BlobStore:      blobStore,
		OAuthServer:    oauthServer,
		Reviews:        &webReviewAdapter{coord: coord},
		Consolidation:  &webConsolidationAdapter{planner: planner, db: stateDB, nowFn: cfg.Now},
		JobAdmin:       &webJobAdminAdapter{coord: coord},
		Sessions:       oidcHandler,
	})
	oauthServer.SetRenderConsent(webHandler.RenderConsent)
	mux.Handle("GET /login", preAuthLimiter.Wrap(webHandler))
	mux.Handle("/", webHandler)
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
