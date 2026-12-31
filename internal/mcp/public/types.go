package public

import (
	"context"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/state"
)

// MaxPublicMCPRequestBytes bounds incoming JSON-RPC request bodies on /mcp (4 MiB).
const MaxPublicMCPRequestBytes int64 = 4 << 20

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
	GrantLimiter   *auth.GrantRateLimiter
	Coordinator    WriteCoordinator
}
