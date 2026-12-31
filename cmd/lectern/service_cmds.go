package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/consolidate"
	"github.com/chhamilton/lectern/internal/ingest"
	"github.com/chhamilton/lectern/internal/server"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/worker"
)

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) (bool, bool) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, false
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback, false
	}
	return parsed, true
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		s := strings.TrimSpace(p)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func cmdToken(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: lectern token <create|list|revoke> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	defaultDB := filepath.Join(envOrDefault("LECTERN_DATA_DIR", "."), "db", "state.db")
	defaultDB = envOrDefault("LECTERN_STATE_DB", defaultDB)

	switch sub {
	case "create":
		fs := newFlagSet("token create")
		dbPath := fs.String("state-db", defaultDB, "path to state.db")
		label := fs.String("label", "", "unique PAT label")
		scopes := fs.String("scopes", "wiki:read,wiki:propose,wiki:ingest", "comma-separated scopes")
		trust := fs.String("trust", auth.TrustExternalUntrusted, "trust level (owner_trusted or external_untrusted)")
		ttlStr := fs.String("ttl", "", "optional token TTL (e.g. 2160h)")
		jsonOut := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		var ttl time.Duration
		if strings.TrimSpace(*ttlStr) != "" {
			var err error
			ttl, err = time.ParseDuration(strings.TrimSpace(*ttlStr))
			if err != nil {
				return fmt.Errorf("invalid --ttl %q: %w", *ttlStr, err)
			}
		}

		ctx := context.Background()
		db, err := state.Open(ctx, *dbPath)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()

		rawTok, rec, err := db.CreatePAT(ctx, state.CreatePATOpts{
			Label:      *label,
			Scopes:     splitCSV(*scopes),
			TrustLevel: strings.TrimSpace(*trust),
			TTL:        ttl,
		})
		if err != nil {
			return err
		}
		if *jsonOut {
			return writePrettyJSON(stdout, map[string]any{
				"token":  rawTok,
				"record": rec,
			})
		}
		_, _ = fmt.Fprintf(stdout, "token: %s\nid: %s\nlabel: %s\ntrust_level: %s\nscopes: %s\n",
			rawTok, rec.ID, rec.Label, rec.TrustLevel, strings.Join(rec.Scopes, ","))
		return nil

	case "list":
		fs := newFlagSet("token list")
		dbPath := fs.String("state-db", defaultDB, "path to state.db")
		jsonOut := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		ctx := context.Background()
		db, err := state.Open(ctx, *dbPath)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()

		pats, err := db.ListPATs(ctx)
		if err != nil {
			return err
		}
		if pats == nil {
			pats = []state.PATRecord{}
		}
		if *jsonOut {
			return writePrettyJSON(stdout, pats)
		}
		for _, p := range pats {
			status := "active"
			if p.RevokedAt != "" {
				status = "revoked"
			}
			_, _ = fmt.Fprintf(stdout, "%s  %s  %s  [%s]  %s\n",
				p.ID, p.Label, p.TrustLevel, strings.Join(p.Scopes, ","), status)
		}
		return nil

	case "revoke":
		fs := newFlagSet("token revoke")
		dbPath := fs.String("state-db", defaultDB, "path to state.db")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: lectern token revoke [--state-db <path>] <id-or-label>")
		}
		ctx := context.Background()
		db, err := state.Open(ctx, *dbPath)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()

		if err := db.RevokePAT(ctx, fs.Arg(0)); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "revoked token %s\n", fs.Arg(0))
		return nil

	default:
		return fmt.Errorf("unknown token subcommand %q (expected create, list, or revoke)", sub)
	}
}

func cmdIngest(args []string, stdout io.Writer) error {
	fs := newFlagSet("ingest")
	serverURL := fs.String("server", envOrDefault("LECTERN_SERVER_URL", "http://127.0.0.1:8080"), "Lectern public server base URL")
	token := fs.String("token", envOrDefault("LECTERN_PAT", ""), "Personal access token with wiki:ingest scope")
	title := fs.String("title", "", "source title (defaults to filename stem)")
	sourceURI := fs.String("uri", "", "canonical upstream source URI")
	blobPath := fs.String("blob", "", "optional path to archival binary streamed via POST /api/v1/blobs")
	blobMime := fs.String("blob-mime", "", "optional MIME override for --blob")
	selfAuthored := fs.Bool("self-authored", false, "mark source as owner self-authored (ignored if --uri is set)")
	notes := fs.String("notes", "", "optional compilation notes")
	idemKey := fs.String("idempotency-key", "", "optional idempotency key")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: lectern ingest [flags] <markdown-or-text-path>")
	}

	res, err := ingest.Run(context.Background(), ingest.Options{
		ServerURL:      *serverURL,
		BearerToken:    *token,
		MarkdownPath:   fs.Arg(0),
		BlobPath:       *blobPath,
		BlobMime:       *blobMime,
		Title:          *title,
		SourceURI:      *sourceURI,
		SelfAuthored:   *selfAuthored,
		Notes:          *notes,
		IdempotencyKey: *idemKey,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writePrettyJSON(stdout, res)
	}
	_, _ = fmt.Fprintf(stdout, "queued change %s (%s, trust=%s, raw=%s)\n",
		res.ChangeID, res.Status, res.EffectiveTrust, res.RawPath)
	return nil
}

func cmdServe(args []string, stdout io.Writer) error {
	fs := newFlagSet("serve")
	dataDir := fs.String("data-dir", envOrDefault("LECTERN_DATA_DIR", "."), "Lectern data directory")
	pubAddr := fs.String("public-addr", envOrDefault("LECTERN_PUBLIC_ADDR", ":8080"), "public MCP/blobs listen address")
	wrkAddr := fs.String("worker-addr", envOrDefault("LECTERN_WORKER_ADDR", ":8081"), "TLS worker API/MCP listen address")
	pubURL := fs.String("public-url", envOrDefault("LECTERN_PUBLIC_URL", "http://localhost:8080"), "canonical public base URL")
	origins := fs.String("allowed-origins", envOrDefault("LECTERN_ALLOWED_ORIGINS", ""), "comma-separated allowed HTTP Origin values")
	trustedProxies := fs.String("trusted-proxies", envOrDefault("LECTERN_TRUSTED_PROXIES", ""), "comma-separated reverse-proxy IPs/CIDRs trusted for X-Forwarded-For rate limiting")
	oidcIssuer := fs.String("oidc-issuer", envOrDefault("LECTERN_OIDC_ISSUER", ""), "upstream OpenID Connect issuer URL for Web UI & OAuth consent login")
	oidcClientID := fs.String("oidc-client-id", envOrDefault("LECTERN_OIDC_CLIENT_ID", ""), "upstream OIDC client ID")
	oidcClientSecret := fs.String("oidc-client-secret", envOrDefault("LECTERN_OIDC_CLIENT_SECRET", ""), "upstream OIDC client secret")
	oidcAllowedSub := fs.String("oidc-allowed-sub", envOrDefault("LECTERN_OIDC_ALLOWED_SUB", ""), "immutable upstream OIDC sub claim allowlisted as wiki owner")
	oidcAllowedEmail := fs.String("oidc-allowed-email", envOrDefault("LECTERN_OIDC_ALLOWED_EMAIL", ""), "verified email allowlisted as wiki owner")
	cimdAllow := fs.String("cimd-allow-patterns", envOrDefault("LECTERN_CIMD_ALLOW_PATTERNS", "https://claude.ai/*,https://chatgpt.com/*"), "comma-separated HTTPS URL patterns permitted for Client ID Metadata Documents")
	dcrMode := fs.String("dcr-mode", envOrDefault("LECTERN_OAUTH_DCR_MODE", "disabled"), "OAuth 2.1 Dynamic Client Registration mode: disabled, allowlist_redirects, or enabled")
	dcrHosts := fs.String("dcr-allow-redirect-hosts", envOrDefault("LECTERN_OAUTH_DCR_REDIRECT_HOSTS", ""), "comma-separated allowed redirect URI hosts when --dcr-mode=allowlist_redirects")
	oauthSignKey := fs.String("oauth-signing-key", envOrDefault("LECTERN_OAUTH_SIGNING_KEY", ""), "path to Ed25519/P-256 PEM signing key (auto-generated 0600 if unset)")
	cookieKey := fs.String("cookie-key", envOrDefault("LECTERN_COOKIE_KEY", ""), "path to 32-byte AEAD cookie secret key (auto-generated 0600 if unset)")
	wrkSecret := fs.String("worker-secret", envOrDefault("LECTERN_WORKER_SECRET", ""), "shared worker control-plane secret")
	wrkAllowIPs := fs.String("worker-allow-ips", envOrDefault("LECTERN_WORKER_ALLOW_IPS", ""), "comma-separated worker source IPs/CIDRs")
	tlsCert := fs.String("tls-cert", envOrDefault("LECTERN_TLS_CERT", ""), "TLS certificate path for :8081")
	tlsKey := fs.String("tls-key", envOrDefault("LECTERN_TLS_KEY", ""), "TLS private key path for :8081")
	selfTLS := fs.Bool("tls-self-signed", false, "auto-generate self-signed ECDSA TLS keypair for :8081 if absent")
	sanHosts := fs.String("tls-san-hosts", envOrDefault("LECTERN_TLS_SAN_HOSTS", ""), "comma-separated extra SAN DNS/IPs when generating self-signed TLS")
	defaultHasRemote, _ := envBool("LECTERN_HAS_REMOTE", false)
	hasRemote := fs.Bool("has-remote", defaultHasRemote, "fetch and push origin/<branch> during 4-step Git transactions")
	gitBranch := fs.String("git-branch", envOrDefault("LECTERN_GIT_BRANCH", "main"), "target Git branch for wiki commits and remote sync")
	gitToken := fs.String("git-token", envOrDefault("LECTERN_GIT_TOKEN", ""), "optional HTTPS Git token for remote sync (falls back to LECTERN_GITHUB_TOKEN)")
	ghRepo := fs.String("github-repo", envOrDefault("LECTERN_GITHUB_REPO", ""), "optional GitHub <owner>/<repo> for Tier C PR sync")
	ghToken := fs.String("github-token", envOrDefault("LECTERN_GITHUB_TOKEN", ""), "optional GitHub token for Tier C PR sync")
	ghAPIURL := fs.String("github-api-url", envOrDefault("LECTERN_GITHUB_API_URL", ""), "optional GitHub REST API base URL override")
	ghOwnerIDStr := fs.String("github-owner-id", envOrDefault("LECTERN_GITHUB_OWNER_ID", "0"), "immutable numeric GitHub user.id allowed to trigger PR revisions")
	ghPollDur := fs.Duration("github-poll-interval", 60*time.Second, "outbound GitHub PR polling interval")
	maxPRRevs := fs.Int("max-pr-revisions", server.DefaultMaxPRRevisions, "maximum automated PR revisions per Tier C PR")
	defaultConsInterval, _ := time.ParseDuration(envOrDefault("LECTERN_CONSOLIDATION_INTERVAL", "24h"))
	consInterval := fs.Duration("consolidation-interval", defaultConsInterval, "interval for automated incremental consolidation planning")
	defaultMaxBatchRetries, _ := strconv.Atoi(envOrDefault("LECTERN_MAX_BATCH_RETRIES", strconv.Itoa(consolidate.DefaultMaxBatchRetries)))
	maxBatchRetries := fs.Int("max-batch-retries", defaultMaxBatchRetries, "quarantine threshold for repeatedly failing consolidation targets")
	defaultBlobGCInterval, _ := time.ParseDuration(envOrDefault("LECTERN_BLOB_GC_INTERVAL", "24h"))
	blobGCInterval := fs.Duration("blob-gc-interval", defaultBlobGCInterval, "interval for automated reference-counted blob GC sweeps")
	defaultBlobGCGrace, _ := time.ParseDuration(envOrDefault("LECTERN_BLOB_GC_GRACE", blobs.DefaultBlobGCGracePeriod.String()))
	blobGCGrace := fs.Duration("blob-gc-grace", defaultBlobGCGrace, "grace period before unreferenced blobs are eligible for GC deletion")
	defaultGrantRPS, _ := strconv.ParseFloat(envOrDefault("LECTERN_MCP_GRANT_RPS", "10"), 64)
	mcpGrantRPS := fs.Float64("mcp-grant-rps", defaultGrantRPS, "per-grant sustained request rate limit on /mcp and /api/v1/blobs")
	defaultGrantBurst, _ := strconv.Atoi(envOrDefault("LECTERN_MCP_GRANT_BURST", "30"))
	mcpGrantBurst := fs.Int("mcp-grant-burst", defaultGrantBurst, "per-grant burst token bucket capacity on /mcp and /api/v1/blobs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var ghOwnerID int64
	if strings.TrimSpace(*ghOwnerIDStr) != "" {
		parsedID, perr := strconv.ParseInt(strings.TrimSpace(*ghOwnerIDStr), 10, 64)
		if perr != nil {
			return fmt.Errorf("invalid --github-owner-id %q: %w", *ghOwnerIDStr, perr)
		}
		ghOwnerID = parsedID
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	inst, err := server.New(ctx, server.Config{
		DataDir:               *dataDir,
		CookieKeyPath:         *cookieKey,
		OAuthSigningKeyPath:   *oauthSignKey,
		PublicAddr:            *pubAddr,
		WorkerAddr:            *wrkAddr,
		PublicBaseURL:         *pubURL,
		AllowedOrigins:        splitCSV(*origins),
		TrustedProxies:        splitCSV(*trustedProxies),
		OIDCIssuerURL:         *oidcIssuer,
		OIDCClientID:          *oidcClientID,
		OIDCClientSecret:      *oidcClientSecret,
		OIDCAllowedSub:        *oidcAllowedSub,
		OIDCAllowedEmail:      *oidcAllowedEmail,
		CIMDAllowPatterns:     splitCSV(*cimdAllow),
		DCRMode:               *dcrMode,
		DCRAllowRedirectHosts: splitCSV(*dcrHosts),
		WorkerSecret:          *wrkSecret,
		WorkerAllowIPs:        splitCSV(*wrkAllowIPs),
		TLSCertPath:           *tlsCert,
		TLSKeyPath:            *tlsKey,
		AutoGenerateSelfTLS:   *selfTLS,
		TLSSANHosts:           splitCSV(*sanHosts),
		HasRemote:             *hasRemote,
		GitBranch:             *gitBranch,
		GitToken:              *gitToken,
		GitHubRepo:            *ghRepo,
		GitHubToken:           *ghToken,
		GitHubAPIURL:          *ghAPIURL,
		GitHubOwnerID:         ghOwnerID,
		GitHubPollInterval:    *ghPollDur,
		MaxPRRevisions:        *maxPRRevs,
		ConsolidationInterval: *consInterval,
		MaxBatchRetries:       *maxBatchRetries,
		BlobGCInterval:        *blobGCInterval,
		BlobGCGracePeriod:     *blobGCGrace,
		MCPGrantRateLimit: auth.GrantRateLimitConfig{
			PerGrantRPS:   *mcpGrantRPS,
			PerGrantBurst: *mcpGrantBurst,
		},
	})
	if err != nil {
		return err
	}
	defer func() { _ = inst.Close() }()

	_, _ = fmt.Fprintf(stdout, "lectern serving public=%s worker-tls=%s data=%s\n", *pubAddr, *wrkAddr, *dataDir)
	return inst.Serve(ctx)
}

func cmdWorker(args []string, stdout io.Writer) error {
	fs := newFlagSet("worker")
	serverURL := fs.String("server", envOrDefault("LECTERN_WORKER_API_URL", "https://127.0.0.1:8081"), "worker TLS base URL")
	workerID := fs.String("worker-id", envOrDefault("LECTERN_WORKER_ID", ""), "worker identifier")
	wrkSecret := fs.String("worker-secret", envOrDefault("LECTERN_WORKER_SECRET", ""), "shared worker control-plane secret")
	tlsCA := fs.String("tls-ca", envOrDefault("LECTERN_TLS_CA", ""), "PEM CA certificate file for :8081 TLS verification")
	roles := fs.String("roles", envOrDefault("LECTERN_WORKER_ROLES", "compile,review"), "comma-separated worker roles")
	harness := fs.String("harness", envOrDefault("LECTERN_HARNESS", worker.HarnessCustom), "harness preset: custom or agy")
	harnessCmd := fs.String("harness-cmd", envOrDefault("LECTERN_HARNESS_CMD", ""), "sandboxed CLI harness command string (when --harness=custom)")
	agyBin := fs.String("agy-bin", envOrDefault("LECTERN_AGY_BIN", "agy"), "agy CLI executable path (when --harness=agy)")
	agyAuthDir := fs.String("agy-auth-dir", envOrDefault("LECTERN_AGY_AUTH_DIR", ""), "optional directory of minimal .gemini auth credential files")
	agyModel := fs.String("agy-model", envOrDefault("LECTERN_AGY_MODEL", ""), "optional --model flag passed to agy")
	agyEffort := fs.String("agy-effort", envOrDefault("LECTERN_AGY_EFFORT", ""), "optional --effort flag passed to agy")
	workerModel := fs.String("worker-model", envOrDefault("LECTERN_WORKER_MODEL", "cli-harness"), "Worker-Model Git trailer value")
	passEnv := fs.String("passthrough-env", envOrDefault("LECTERN_PASSTHROUGH_ENV", ""), "comma-separated host env var names exposed to harness")
	once := fs.Bool("once", false, "claim and process at most one currently queued job then exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	exec := &worker.CommandExecutor{
		Harness:        *harness,
		Command:        *harnessCmd,
		AgyBinary:      *agyBin,
		AgyAuthDir:     *agyAuthDir,
		AgyModel:       *agyModel,
		AgyEffort:      *agyEffort,
		WorkerModel:    *workerModel,
		PassthroughEnv: splitCSV(*passEnv),
		TLSCAPath:      *tlsCA,
	}
	runner, err := worker.NewRunner(worker.RunnerConfig{
		ServerBaseURL: *serverURL,
		WorkerID:      *workerID,
		WorkerSecret:  *wrkSecret,
		Roles:         splitCSV(*roles),
		TLSCAPath:     *tlsCA,
		Executor:      exec,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		handled, err := runner.RunOnce(ctx)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "worker once completed (handled=%v)\n", handled)
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "lectern worker polling %s\n", *serverURL)
	return runner.Run(ctx)
}
