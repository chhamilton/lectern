package public

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ProtectedResourceMetadataHandler serves RFC 9728 /.well-known/oauth-protected-resource JSON.
func ProtectedResourceMetadataHandler(publicBaseURL string) http.Handler {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	doc := map[string]any{
		"resource":                 base + "/mcp",
		"authorization_servers":    []string{base},
		"scopes_supported":         []string{auth.ScopeRead, auth.ScopePropose, auth.ScopeIngest, "offline_access"},
		"bearer_methods_supported": []string{"header"},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
}

// NewHandler constructs the stateless Streamable HTTP /mcp handler wrapped in OriginGuard
// and RFC 9728 Bearer authentication middleware.
func NewHandler(cfg Config) http.Handler {
	repo := gitops.NewRepo(cfg.RepoRoot)
	srv := buildMCPServer(cfg, repo)

	streamHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return srv
	}, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: true,
		MaxRequestBodyBytes:        MaxPublicMCPRequestBytes,
		StreamKeepAlive:            25 * time.Second,
	})

	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	metaURL := ""
	if base != "" {
		metaURL = base + "/.well-known/oauth-protected-resource"
	}
	limited := cfg.GrantLimiter.Wrap(streamHandler)
	authed := auth.NewMCPBearerMiddleware(cfg.Verifier, metaURL)(limited)
	return auth.OriginGuard(cfg.AllowedOrigins, authed)
}

func buildMCPServer(cfg Config, repo *gitops.Repo) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "lectern",
		Version: "0.2.0",
	}, nil)

	requirePrincipalScope := func(ctx context.Context, req *mcp.CallToolRequest, scope string) (*auth.Principal, error) {
		p := auth.PrincipalFromTokenInfo(ctx, req.Extra.TokenInfo)
		if p == nil {
			return nil, errors.New("unauthorized: missing principal")
		}
		if !p.HasScope(scope) {
			return nil, fmt.Errorf("forbidden: tool requires scope %s", scope)
		}
		return p, nil
	}

	requireResourceRead := func(ctx context.Context, req *mcp.ReadResourceRequest) error {
		p := auth.PrincipalFromTokenInfo(ctx, req.Extra.TokenInfo)
		if p == nil || !p.HasScope(auth.ScopeRead) {
			return errors.New("forbidden: requires wiki:read")
		}
		return nil
	}

	// Resources: wiki://schema, wiki://index, wiki://page/{+path}
	srv.AddResource(&mcp.Resource{
		URI:         "wiki://schema",
		Name:        "Wiki Schema",
		Description: "Authoritative taxonomy, frontmatter conventions, and synthesis rules (schema/SCHEMA.md)",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if err := requireResourceRead(ctx, req); err != nil {
			return nil, err
		}
		text, err := readSchemaMarkdown(cfg.RepoRoot)
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/markdown", Text: text}},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:         "wiki://index",
		Name:        "Wiki Index",
		Description: "Bounded top-level wiki topic directory (wiki/index.md)",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if err := requireResourceRead(ctx, req); err != nil {
			return nil, err
		}
		text, err := readOrComputeIndexMarkdown(cfg.RepoRoot)
		if err != nil {
			if strings.Contains(err.Error(), "T1-PATH") {
				return nil, err
			}
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/markdown", Text: text}},
		}, nil
	})

	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "wiki://page/{+path}",
		Name:        "Wiki Page",
		Description: "Read a compiled wiki page by canonical path (e.g. wiki://page/wiki/entities/postgres.md)",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if err := requireResourceRead(ctx, req); err != nil {
			return nil, err
		}
		rawSub := strings.TrimPrefix(req.Params.URI, "wiki://page/")
		clean := markdown.CleanCanonicalPath(rawSub)
		if !strings.HasPrefix(clean, "wiki/") {
			clean = markdown.CleanCanonicalPath("wiki/" + clean)
		}
		if !strings.HasPrefix(clean, "wiki/") || !strings.HasSuffix(clean, ".md") {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		data, err := markdown.ReadRegularFileUnder(cfg.RepoRoot, clean)
		if err != nil {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/markdown", Text: string(data)}},
		}, nil
	})

	// 1. wiki_get_index
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_get_index",
		Description: "Read the bounded top-level wiki/index.md directory, head commit SHA, total page count, and red-link count.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, GetIndexOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, GetIndexOutput{}, err
		}
		text, err := readOrComputeIndexMarkdown(cfg.RepoRoot)
		if err != nil {
			return nil, GetIndexOutput{}, err
		}
		headSHA, _ := repo.HeadSHA(ctx)
		totalPages, err := cfg.IndexDB.CountPages(ctx)
		if err != nil {
			return nil, GetIndexOutput{}, err
		}
		redCount, err := cfg.IndexDB.CountUnresolvedRedLinks(ctx)
		if err != nil {
			return nil, GetIndexOutput{}, err
		}
		return nil, GetIndexOutput{
			Markdown:           text,
			HeadCommit:         headSHA,
			TotalPages:         totalPages,
			UnresolvedRedLinks: redCount,
		}, nil
	})

	// 2. wiki_get_schema
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_get_schema",
		Description: "Read schema/SCHEMA.md and allowed wiki directories, page types, and statuses.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ EmptyInput) (*mcp.CallToolResult, GetSchemaOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, GetSchemaOutput{}, err
		}
		text, err := readSchemaMarkdown(cfg.RepoRoot)
		if err != nil {
			return nil, GetSchemaOutput{}, err
		}
		pol := schema.LoadRepoPolicyOrDefault(cfg.RepoRoot)
		return nil, GetSchemaOutput{
			SchemaMarkdown:   text,
			ApprovedWikiDirs: pol.ApprovedWikiDirs,
			ValidTypes:       []string{"entity", "concept", "source", "synthesis", "hub"},
			ValidStatuses:    []string{"active", "stub", "deprecated", "disputed"},
		}, nil
	})

	// 3. wiki_search
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_search",
		Description: "Search compiled wiki pages via sanitized tiered FTS5 BM25 search with optional active pending-job awareness.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SearchInput) (*mcp.CallToolResult, SearchOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, SearchOutput{}, err
		}
		hits, err := cfg.IndexDB.Search(ctx, index.SearchOpts{
			Query:    in.Query,
			PageType: in.PageType,
			Tags:     in.Tags,
			Limit:    in.Limit,
		})
		if err != nil {
			return nil, SearchOutput{}, err
		}
		if hits == nil {
			hits = []index.SearchHit{}
		}
		incPending := in.IncludePending == nil || *in.IncludePending
		var pending []PendingChange
		if incPending && cfg.StateDB != nil {
			pending, _ = matchPendingJobs(ctx, cfg.StateDB, in.Query, "")
		}
		return nil, SearchOutput{
			Hits:           hits,
			PendingChanges: pending,
		}, nil
	})

	// 4. wiki_get_page
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_get_page",
		Description: "Read a compiled wiki page by canonical path or alias, including file_sha256, head_commit, links, backlinks, and pending jobs.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetPageInput) (*mcp.CallToolResult, GetPageOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, GetPageOutput{}, err
		}
		rec, err := cfg.IndexDB.GetPageByPathOrAlias(ctx, strings.TrimSpace(in.PathOrAlias))
		if err != nil {
			return nil, GetPageOutput{}, err
		}
		data, err := markdown.ReadRegularFileUnder(cfg.RepoRoot, rec.Path)
		if err != nil {
			return nil, GetPageOutput{}, err
		}
		fmRaw, _, _, err := markdown.SplitFrontmatter(data)
		if err != nil {
			return nil, GetPageOutput{}, err
		}
		fm, _, err := markdown.DecodeWikiFrontmatter(fmRaw)
		if err != nil {
			return nil, GetPageOutput{}, err
		}
		headSHA, _ := repo.HeadSHA(ctx)

		outgoing, err := cfg.IndexDB.GetOutgoingLinks(ctx, rec.Path)
		if err != nil {
			return nil, GetPageOutput{}, err
		}

		incBack := in.IncludeBacklinks == nil || *in.IncludeBacklinks
		var backlinks []index.LinkEdge
		if incBack {
			backlinks, _ = cfg.IndexDB.GetBacklinks(ctx, rec.Path)
		}
		var pending []PendingChange
		if cfg.StateDB != nil {
			pending, _ = matchPendingJobs(ctx, cfg.StateDB, "", rec.Path)
		}
		return nil, GetPageOutput{
			Path:           rec.Path,
			HeadCommit:     headSHA,
			FileSHA256:     markdown.SHA256Hex(data),
			Frontmatter:    fm,
			Markdown:       string(data),
			OutgoingLinks:  outgoing,
			Backlinks:      backlinks,
			PendingChanges: pending,
		}, nil
	})

	// 5. wiki_get_neighbors
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_get_neighbors",
		Description: "Traverse the bounded N-hop link graph around a wiki page (depth <= 2, node cap 40).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetNeighborsInput) (*mcp.CallToolResult, GetNeighborsOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, GetNeighborsOutput{}, err
		}
		clean := markdown.CleanCanonicalPath(in.Path)
		nodes, err := cfg.IndexDB.GetNeighbors(ctx, clean, in.Depth, in.Direction)
		if err != nil {
			return nil, GetNeighborsOutput{}, err
		}
		if nodes == nil {
			nodes = []index.NeighborNode{}
		}
		return nil, GetNeighborsOutput{
			Path:      clean,
			Neighbors: nodes,
		}, nil
	})

	// 6. wiki_get_change_status
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_get_change_status",
		Description: "Inspect the status, phase, review tier, commit SHA, PR URL, and sanitized audit events of a submitted change.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetChangeStatusInput) (*mcp.CallToolResult, GetChangeStatusOutput, error) {
		if _, err := requirePrincipalScope(ctx, req, auth.ScopeRead); err != nil {
			return nil, GetChangeStatusOutput{}, err
		}
		job, events, err := cfg.StateDB.GetJob(ctx, strings.TrimSpace(in.ChangeID))
		if err != nil {
			return nil, GetChangeStatusOutput{}, err
		}
		return nil, GetChangeStatusOutput{
			ChangeID:     job.ID,
			JobType:      job.JobType,
			Phase:        job.Phase,
			Status:       job.Status,
			TrustLevel:   job.TrustLevel,
			ReviewTier:   job.ReviewTier,
			BaseCommit:   job.BaseCommit,
			ResultCommit: job.ResultCommit,
			PRURL:        job.PRURL,
			TargetPaths:  job.TargetPaths,
			LastError:    sanitizePublicError(job.LastError),
			Events:       sanitizePublicEvents(events),
		}, nil
	})

	// 7. wiki_submit_source
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_submit_source",
		Description: "Submit UTF-8 Markdown/text source material (and optional pre-uploaded blob_sha256) for immutable raw/ archival and wiki compilation.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SubmitSourceInput) (*mcp.CallToolResult, EnqueueOutput, error) {
		p, err := requirePrincipalScope(ctx, req, auth.ScopeIngest)
		if err != nil {
			return nil, EnqueueOutput{}, err
		}
		out, err := cfg.Coordinator.SubmitSource(ctx, p, in)
		if err != nil {
			return nil, EnqueueOutput{}, err
		}
		return nil, *out, nil
	})

	// 8. wiki_propose_knowledge
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_propose_knowledge",
		Description: "Propose structured facts, synthesis notes, or knowledge updates for asynchronous wiki compilation.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ProposeKnowledgeInput) (*mcp.CallToolResult, EnqueueOutput, error) {
		p, err := requirePrincipalScope(ctx, req, auth.ScopePropose)
		if err != nil {
			return nil, EnqueueOutput{}, err
		}
		out, err := cfg.Coordinator.ProposeKnowledge(ctx, p, in)
		if err != nil {
			return nil, EnqueueOutput{}, err
		}
		return nil, *out, nil
	})

	// 9. wiki_propose_patch
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "wiki_propose_patch",
		Description: "Propose a full-file Markdown patch with optimistic file_sha256 concurrency check (commits synchronously for clean owner_trusted patches).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ProposePatchInput) (*mcp.CallToolResult, PatchOutput, error) {
		p, err := requirePrincipalScope(ctx, req, auth.ScopePropose)
		if err != nil {
			return nil, PatchOutput{}, err
		}
		out, err := cfg.Coordinator.ProposePatch(ctx, p, in)
		if err != nil {
			return nil, PatchOutput{}, err
		}
		return nil, *out, nil
	})

	return srv
}

func readOrComputeIndexMarkdown(repoRoot string) (string, error) {
	data, err := markdown.ReadRegularFileUnder(repoRoot, "wiki/index.md")
	if err == nil {
		return string(data), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	computed, cerr := index.ComputeIndices(repoRoot)
	if cerr != nil {
		return "", cerr
	}
	return string(computed["wiki/index.md"]), nil
}

func readSchemaMarkdown(repoRoot string) (string, error) {
	p := filepath.Join(repoRoot, "schema", "SCHEMA.md")
	data, err := markdown.ReadRegularFile(p, "schema/SCHEMA.md")
	if err != nil {
		return string(schema.DefaultSchemaMarkdown()), nil
	}
	return string(data), nil
}
