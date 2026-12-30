package public

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// MaxPublicMCPRequestBytes bounds incoming JSON-RPC request bodies on /mcp (4 MiB).
const MaxPublicMCPRequestBytes int64 = 4 << 20

var absHostPathRe = regexp.MustCompile(`(?:^|[\s"'(:=])(/(?:tmp|var|srv|data|home|etc|usr|opt|root|private)/[^\s"'):]+)`)

// SubmitSourceInput defines arguments for wiki_submit_source.
type SubmitSourceInput struct {
	Title           string `json:"title" jsonschema:"Human-readable title of the submitted source"`
	ContentMarkdown string `json:"content_markdown" jsonschema:"Required UTF-8 Markdown or plain text content (<= 2 MiB)"`
	SourceURI       string `json:"source_uri,omitempty" jsonschema:"Canonical upstream URL or identifier if external"`
	BlobSHA256      string `json:"blob_sha256,omitempty" jsonschema:"Optional 64-char hex SHA-256 of archival binary uploaded to POST /api/v1/blobs"`
	BlobMime        string `json:"blob_mime,omitempty" jsonschema:"Optional MIME type accompanying blob_sha256"`
	SelfAuthored    bool   `json:"self_authored,omitempty" jsonschema:"True only when authored directly by the owner with no external source_uri"`
	Notes           string `json:"notes,omitempty" jsonschema:"Optional compilation notes or context for the worker"`
	IdempotencyKey  string `json:"idempotency_key,omitempty" jsonschema:"Optional caller-supplied idempotency key"`
}

// ProposeKnowledgeInput defines arguments for wiki_propose_knowledge.
type ProposeKnowledgeInput struct {
	Summary        string   `json:"summary" jsonschema:"Concise summary of the proposed facts or synthesis"`
	ClaimsMarkdown string   `json:"claims_markdown" jsonschema:"Required UTF-8 Markdown claims to compile into the wiki (<= 2 MiB)"`
	SourceRefs     []string `json:"source_refs,omitempty" jsonschema:"Optional canonical raw/ paths supporting the claims"`
	HintedPaths    []string `json:"hinted_paths,omitempty" jsonschema:"Optional candidate wiki/ paths likely affected"`
	SelfAuthored   bool     `json:"self_authored,omitempty" jsonschema:"True only when authored directly by the owner without untrusted sources"`
	IdempotencyKey string   `json:"idempotency_key,omitempty" jsonschema:"Optional caller-supplied idempotency key"`
}

// ProposePatchInput defines arguments for wiki_propose_patch.
type ProposePatchInput struct {
	Path            string `json:"path" jsonschema:"Canonical wiki/<dir>/<slug>.md path to update"`
	BaseCommit      string `json:"base_commit" jsonschema:"Git commit SHA from which base_file_sha256 was read"`
	BaseFileSHA256  string `json:"base_file_sha256" jsonschema:"Full-file SHA-256 of the page at base_commit (empty only when creating a new page)"`
	UpdatedMarkdown string `json:"updated_markdown" jsonschema:"Complete updated Markdown file bytes including canonical YAML frontmatter"`
	Reason          string `json:"reason" jsonschema:"Concise rationale for the patch"`
	IdempotencyKey  string `json:"idempotency_key,omitempty" jsonschema:"Optional caller-supplied idempotency key"`
}

// EnqueueOutput is returned by wiki_submit_source and wiki_propose_knowledge.
type EnqueueOutput struct {
	ChangeID       string `json:"change_id"`
	Status         string `json:"status"`
	EffectiveTrust string `json:"effective_trust"`
	RawPath        string `json:"raw_path"`
	Deduplicated   bool   `json:"deduplicated,omitempty"`
}

// PatchOutput is returned by wiki_propose_patch.
type PatchOutput struct {
	ChangeID     string `json:"change_id"`
	Status       string `json:"status"`
	ReviewTier   string `json:"review_tier,omitempty"`
	ResultCommit string `json:"result_commit,omitempty"`
	Deduplicated bool   `json:"deduplicated,omitempty"`
}

// WriteCoordinator executes synchronous pre-flight validation, deterministic raw/ preparation,
// in-process owner_trusted fast-path patches, and state.db job enqueueing.
type WriteCoordinator interface {
	SubmitSource(ctx context.Context, p *auth.Principal, in SubmitSourceInput) (*EnqueueOutput, error)
	ProposeKnowledge(ctx context.Context, p *auth.Principal, in ProposeKnowledgeInput) (*EnqueueOutput, error)
	ProposePatch(ctx context.Context, p *auth.Principal, in ProposePatchInput) (*PatchOutput, error)
}

// PendingChange summarizes an active non-terminal job surfaced in wiki_search and wiki_get_page.
type PendingChange struct {
	ChangeID    string   `json:"change_id"`
	JobType     string   `json:"job_type"`
	Phase       string   `json:"phase"`
	Status      string   `json:"status"`
	TargetPaths []string `json:"target_paths,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	CreatedAt   string   `json:"created_at"`
}

// EmptyInput represents a zero-parameter MCP tool request.
type EmptyInput struct{}

// GetIndexOutput is returned by wiki_get_index.
type GetIndexOutput struct {
	Markdown           string `json:"markdown"`
	HeadCommit         string `json:"head_commit"`
	TotalPages         int    `json:"total_pages"`
	UnresolvedRedLinks int    `json:"unresolved_red_links"`
}

// GetSchemaOutput is returned by wiki_get_schema.
type GetSchemaOutput struct {
	SchemaMarkdown   string   `json:"schema_markdown"`
	ApprovedWikiDirs []string `json:"approved_wiki_dirs"`
	ValidTypes       []string `json:"valid_types"`
	ValidStatuses    []string `json:"valid_statuses"`
}

// SearchInput defines arguments for wiki_search.
type SearchInput struct {
	Query          string   `json:"query" jsonschema:"Search query string (keywords, title, or alias)"`
	PageType       string   `json:"page_type,omitempty" jsonschema:"Optional page type filter (entity, concept, source, synthesis, hub)"`
	Tags           []string `json:"tags,omitempty" jsonschema:"Optional lowercase kebab-case tags that results must contain"`
	Limit          int      `json:"limit,omitempty" jsonschema:"Maximum search hits to return (1-100, default 10)"`
	IncludePending *bool    `json:"include_pending,omitempty" jsonschema:"Include matching active queued/in-flight jobs (default true)"`
}

// SearchOutput is returned by wiki_search.
type SearchOutput struct {
	Hits           []index.SearchHit `json:"hits"`
	PendingChanges []PendingChange   `json:"pending_changes,omitempty"`
}

// GetPageInput defines arguments for wiki_get_page.
type GetPageInput struct {
	PathOrAlias      string `json:"path_or_alias" jsonschema:"Canonical wiki/ path or page title/alias"`
	IncludeBacklinks *bool  `json:"include_backlinks,omitempty" jsonschema:"Include inbound backlinks (default true)"`
}

// GetPageOutput is returned by wiki_get_page.
type GetPageOutput struct {
	Path           string                    `json:"path"`
	HeadCommit     string                    `json:"head_commit"`
	FileSHA256     string                    `json:"file_sha256"`
	Frontmatter    *markdown.WikiFrontmatter `json:"frontmatter"`
	Markdown       string                    `json:"markdown"`
	OutgoingLinks  []index.LinkEdge          `json:"outgoing_links,omitempty"`
	Backlinks      []index.LinkEdge          `json:"backlinks,omitempty"`
	PendingChanges []PendingChange           `json:"pending_changes,omitempty"`
}

// GetNeighborsInput defines arguments for wiki_get_neighbors.
type GetNeighborsInput struct {
	Path      string `json:"path" jsonschema:"Canonical wiki/ path of the starting page"`
	Depth     int    `json:"depth,omitempty" jsonschema:"Hop depth (1 or 2, default 1)"`
	Direction string `json:"direction,omitempty" jsonschema:"Traversal direction: out, in, or both (default both)"`
}

// GetNeighborsOutput is returned by wiki_get_neighbors.
type GetNeighborsOutput struct {
	Path      string               `json:"path"`
	Neighbors []index.NeighborNode `json:"neighbors"`
}

// GetChangeStatusInput defines arguments for wiki_get_change_status.
type GetChangeStatusInput struct {
	ChangeID string `json:"change_id" jsonschema:"UUIDv7 change_id returned when the job was submitted"`
}

// GetChangeStatusOutput is returned by wiki_get_change_status.
type GetChangeStatusOutput struct {
	ChangeID     string           `json:"change_id"`
	JobType      string           `json:"job_type"`
	Phase        string           `json:"phase"`
	Status       string           `json:"status"`
	TrustLevel   string           `json:"trust_level"`
	ReviewTier   string           `json:"review_tier,omitempty"`
	BaseCommit   string           `json:"base_commit,omitempty"`
	ResultCommit string           `json:"result_commit,omitempty"`
	PRURL        string           `json:"pr_url,omitempty"`
	TargetPaths  []string         `json:"target_paths,omitempty"`
	LastError    string           `json:"last_error,omitempty"`
	Events       []state.JobEvent `json:"events,omitempty"`
}

// Config configures the public Streamable HTTP MCP handler.
type Config struct {
	RepoRoot       string
	PublicBaseURL  string // e.g. "https://wiki.example.com"
	AllowedOrigins []string
	IndexDB        *index.DB
	StateDB        *state.DB
	Verifier       auth.Verifier
	Coordinator    WriteCoordinator
}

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
	authed := auth.NewMCPBearerMiddleware(cfg.Verifier, metaURL)(streamHandler)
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

	// Resources: wiki://schema, wiki://index, wiki://page/{+path}
	srv.AddResource(&mcp.Resource{
		URI:         "wiki://schema",
		Name:        "Wiki Schema",
		Description: "Authoritative taxonomy, frontmatter conventions, and synthesis rules (schema/SCHEMA.md)",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		p := auth.PrincipalFromTokenInfo(ctx, req.Extra.TokenInfo)
		if p == nil || !p.HasScope(auth.ScopeRead) {
			return nil, errors.New("forbidden: requires wiki:read")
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
		p := auth.PrincipalFromTokenInfo(ctx, req.Extra.TokenInfo)
		if p == nil || !p.HasScope(auth.ScopeRead) {
			return nil, errors.New("forbidden: requires wiki:read")
		}
		data, err := markdown.ReadRegularFile(filepath.Join(cfg.RepoRoot, "wiki", "index.md"), "wiki/index.md")
		if err != nil {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: "text/markdown", Text: string(data)}},
		}, nil
	})

	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "wiki://page/{+path}",
		Name:        "Wiki Page",
		Description: "Read a compiled wiki page by canonical path (e.g. wiki://page/wiki/entities/postgres.md)",
		MIMEType:    "text/markdown",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		p := auth.PrincipalFromTokenInfo(ctx, req.Extra.TokenInfo)
		if p == nil || !p.HasScope(auth.ScopeRead) {
			return nil, errors.New("forbidden: requires wiki:read")
		}
		rawSub := strings.TrimPrefix(req.Params.URI, "wiki://page/")
		clean := markdown.CleanCanonicalPath(rawSub)
		if !strings.HasPrefix(clean, "wiki/") {
			clean = markdown.CleanCanonicalPath("wiki/" + clean)
		}
		if !strings.HasPrefix(clean, "wiki/") || !strings.HasSuffix(clean, ".md") {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		data, err := markdown.ReadRegularFile(filepath.Join(cfg.RepoRoot, filepath.FromSlash(clean)), clean)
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
		data, err := markdown.ReadRegularFile(filepath.Join(cfg.RepoRoot, "wiki", "index.md"), "wiki/index.md")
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
			Markdown:           string(data),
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
		pol := loadRepoPolicy(cfg.RepoRoot)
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
		abs := filepath.Join(cfg.RepoRoot, filepath.FromSlash(rec.Path))
		data, err := markdown.ReadRegularFile(abs, rec.Path)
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

func readSchemaMarkdown(repoRoot string) (string, error) {
	p := filepath.Join(repoRoot, "schema", "SCHEMA.md")
	data, err := markdown.ReadRegularFile(p, "schema/SCHEMA.md")
	if err != nil {
		return string(schema.DefaultSchemaMarkdown()), nil
	}
	return string(data), nil
}

func loadRepoPolicy(repoRoot string) *schema.Policy {
	p := filepath.Join(repoRoot, "schema", "policy.yaml")
	pol, err := schema.LoadPolicy(p)
	if err != nil {
		return schema.DefaultPolicy()
	}
	return pol
}

// matchPendingJobs queries lightweight PendingJobSummary rows via idx_jobs_status
// without reading or unmarshaling multi-megabyte payload_json columns.
func matchPendingJobs(ctx context.Context, stateDB *state.DB, query, targetPath string) ([]PendingChange, error) {
	active, err := stateDB.ListActivePendingSummaries(ctx)
	if err != nil {
		return nil, err
	}
	tokens := index.SanitizeFTSTokens(query)
	var out []PendingChange
	for _, j := range active {
		if targetPath != "" {
			if !slices.Contains(j.TargetPaths, targetPath) {
				continue
			}
		} else if len(tokens) > 0 {
			hay := strings.ToLower(j.Summary + " " + strings.Join(j.TargetPaths, " "))
			matched := false
			for _, tok := range tokens {
				if strings.Contains(hay, tok) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, PendingChange{
			ChangeID:    j.ID,
			JobType:     j.JobType,
			Phase:       j.Phase,
			Status:      j.Status,
			TargetPaths: j.TargetPaths,
			Summary:     j.Summary,
			CreatedAt:   j.CreatedAt,
		})
	}
	return out, nil
}

func sanitizePublicError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "harness failed") || strings.Contains(lower, "(stderr:") {
		return "worker execution failed"
	}
	if strings.Contains(lower, "git push") || strings.Contains(lower, "git fetch") {
		return "transient remote git synchronization failure"
	}
	s = absHostPathRe.ReplaceAllStringFunc(s, func(match string) string {
		prefix := match[:len(match)-len(strings.TrimLeft(match, " \t\"'(:="))]
		return prefix + "[redacted-path]"
	})
	if idx := strings.Index(s, "\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func sanitizePublicActor(actor string) string {
	switch {
	case actor == "server" || actor == "lease-reaper" || actor == "startup-recovery":
		return "system"
	case strings.HasPrefix(actor, "pat:") || strings.HasPrefix(actor, "oauth:") || strings.HasPrefix(actor, "session:"):
		return "submitter"
	default:
		return "worker"
	}
}

func sanitizePublicEvents(events []state.JobEvent) []state.JobEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]state.JobEvent, 0, len(events))
	for _, ev := range events {
		cleanDetail := "{}"
		trimmed := strings.TrimSpace(ev.Detail)
		if strings.HasPrefix(trimmed, "[") && json.Valid([]byte(trimmed)) {
			// Tier 1 Diagnostics array in retry_t1 events (canonical relative paths & rule IDs only).
			var diags []markdown.Diagnostic
			if err := json.Unmarshal([]byte(trimmed), &diags); err == nil {
				for i := range diags {
					diags[i].Message = sanitizePublicError(diags[i].Message)
				}
				if b, merr := json.Marshal(diags); merr == nil {
					cleanDetail = string(b)
				}
			}
		} else if strings.HasPrefix(trimmed, "{") {
			var obj map[string]any
			if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
				safe := make(map[string]any, len(obj))
				for _, k := range []string{"job_type", "review_tier", "result_commit", "new_base_commit", "reason"} {
					if v, ok := obj[k]; ok {
						if vs, isStr := v.(string); isStr {
							safe[k] = sanitizePublicError(vs)
						} else {
							safe[k] = v
						}
					}
				}
				if errVal, ok := obj["error"].(string); ok && errVal != "" {
					safe["error"] = sanitizePublicError(errVal)
				}
				if b, merr := json.Marshal(safe); merr == nil {
					cleanDetail = string(b)
				}
			}
		}
		out = append(out, state.JobEvent{
			ID:        ev.ID,
			JobID:     ev.JobID,
			EventType: ev.EventType,
			Actor:     sanitizePublicActor(ev.Actor),
			Detail:    cleanDetail,
			CreatedAt: ev.CreatedAt,
		})
	}
	return out
}
