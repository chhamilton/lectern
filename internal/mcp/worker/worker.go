package worker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// JSONRPCForbiddenCode (-32003) is returned when a read-only reviewer calls a mutating tool.
const JSONRPCForbiddenCode = -32003

// Config configures the internal /worker/mcp Streamable HTTP handler.
type Config struct {
	BlobsRoot       string
	AllowedPrefixes []netip.Prefix
	AllowedOrigins  []string
	IndexDB         *index.DB
	StateDB         *state.DB
	Sessions        *auth.JobSessionStore
	Deletions       *DeletionTracker
}

type sessionGuardFn func(ctx context.Context, req *mcp.CallToolRequest, mutate bool) (*auth.JobSession, *schema.Policy, error)

// NewHandler constructs the stateless Streamable HTTP /worker/mcp handler gated by
// worker IP allowlist and ephemeral lectern_job_* bearer authentication.
func NewHandler(cfg Config) http.Handler {
	if cfg.Deletions == nil {
		cfg.Deletions = NewDeletionTracker()
	}
	srv := buildWorkerMCPServer(cfg)

	streamHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return srv
	}, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: true,
		MaxRequestBodyBytes:        4 << 20,
		StreamKeepAlive:            25 * time.Second,
	})

	authed := auth.NewWorkerMCPMiddleware(cfg.Sessions)(streamHandler)
	ipGuarded := auth.WorkerSourceIPGuard(cfg.AllowedPrefixes, authed)
	return auth.OriginGuard(cfg.AllowedOrigins, ipGuarded)
}

func buildWorkerMCPServer(cfg Config) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "lectern-worker-mcp",
		Version: "0.2.0",
	}, nil)

	requireSession := func(ctx context.Context, req *mcp.CallToolRequest, mutate bool) (*auth.JobSession, *schema.Policy, error) {
		sess := auth.JobSessionFromTokenInfo(ctx, req.Extra.TokenInfo)
		if sess == nil {
			return nil, nil, errors.New("unauthorized: missing worker job session")
		}
		if mutate && !sess.CanMutate() {
			return nil, nil, &jsonrpc.Error{
				Code:    JSONRPCForbiddenCode,
				Message: fmt.Sprintf("forbidden: role %q is strictly read-only", sess.Role),
			}
		}
		if _, err := sess.ConsumeToolCall(); err != nil {
			return nil, nil, err
		}
		pol := loadWorktreePolicy(sess.WorktreePath)
		return sess, pol, nil
	}

	registerReadTools(srv, cfg, requireSession)
	registerWriteTools(srv, cfg, requireSession)
	return srv
}

func loadWorktreePolicy(worktreePath string) *schema.Policy {
	pol, err := schema.LoadPolicy(filepath.Join(worktreePath, "schema", "policy.yaml"))
	if err != nil {
		return schema.DefaultPolicy()
	}
	return pol
}
