package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/oauth"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

// ReviewItem mirrors a Tier C human-review summary without coupling internal/web to internal/server.
type ReviewItem struct {
	ChangeID        string
	JobType         string
	Status          string
	SubmittedBy     string
	Provider        string
	EffectiveTrust  string
	Summary         string
	ReviewNotes     string
	PRNumber        int
	PRBranch        string
	PRURL           string
	PRRevisionCount int
	TargetPaths     []string
}

// ReviewFileSnapshot captures base and proposed UTF-8 file contents for one changed file in a Tier C review.
type ReviewFileSnapshot struct {
	Path        string
	OldPath     string
	ChangeType  string
	BaseRaw     string
	ProposedRaw string
	Oversized   bool
	Binary      bool
}

// ReviewCommentInput represents one anchored inline comment submitted in a Tier C revision batch.
type ReviewCommentInput struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Comment string `json:"comment"`
}

// ReviewDetail carries full unified diff, per-file snapshots, and Tier B/Tier 1 metadata for a Tier C review item.
type ReviewDetail struct {
	ReviewItem
	BaseCommit       string
	ReviewCommit     string
	ReviewerSummary  string
	ReviewerFindings []workerapi.ReviewerFinding
	T1Diagnostics    []markdown.Diagnostic
	PRComments       []workerapi.PRCommentView
	UnifiedDiff      string
	Files            []ReviewFileSnapshot
}

// ErrReviewInvalidInput indicates a bad review revision submission (mapped to HTTP 400).
var ErrReviewInvalidInput = errors.New("invalid review input")

// ErrReviewConflict indicates a review state conflict (mapped to HTTP 409).
var ErrReviewConflict = errors.New("review state conflict")

// ErrReviewUnprocessable indicates a post-rebase Tier 1 validation failure (mapped to HTTP 422).
var ErrReviewUnprocessable = errors.New("review validation failed")

// ErrJobConflict indicates a job state conflict (mapped to HTTP 409).
var ErrJobConflict = errors.New("job state conflict")

// JobAdminBackend provides owner-initiated job queue actions to the Web UI.
type JobAdminBackend interface {
	RequeueFailedJob(ctx context.Context, jobID, actor string) error
}

// ReviewBackend provides Tier C review operations to the Web UI.
type ReviewBackend interface {
	ListReviews(ctx context.Context) ([]ReviewItem, error)
	GetReviewDiff(ctx context.Context, jobID string) (*ReviewDetail, error)
	ApproveReview(ctx context.Context, jobID, actor, expectedReviewCommit string) error
	RejectReview(ctx context.Context, jobID, actor, reason string) error
	ReviseReview(ctx context.Context, jobID, actor, comment, path string, line int, expectedReviewCommit string) error
}

// BatchReviewBackend extends ReviewBackend to submit multiple anchored inline comments in one revision request.
type BatchReviewBackend interface {
	ReviseReviewBatch(ctx context.Context, jobID, actor, comment, path string, line int, items []ReviewCommentInput, expectedReviewCommit string) error
}

// ConsolidationBackend provides incremental consolidation triggers, batch listing, and quarantine reset to the Web UI.
type ConsolidationBackend interface {
	EvaluateRunningBatches(ctx context.Context)
	TriggerConsolidation(ctx context.Context, force bool) (string, int, error)
	ListConsolidationBatches(ctx context.Context, limit int) ([]state.ConsolidationBatch, error)
	ListQuarantinedTargets(ctx context.Context) ([]state.ConsolidationTargetFailure, error)
	UnquarantineTarget(ctx context.Context, targetKey string) error
}

// SessionAuthenticator verifies browser session cookies and reports whether upstream OIDC is enabled.
type SessionAuthenticator interface {
	Configured() bool
	AuthenticateRequest(r *http.Request) (*auth.SessionView, *auth.Principal)
}

// Config configures the server-rendered Web UI handler.
type Config struct {
	RepoRoot       string
	PublicBaseURL  string
	AllowedOrigins []string
	IndexDB        *index.DB
	StateDB        *state.DB
	BlobStore      *blobs.Store
	OAuthServer    *oauth.Server
	Reviews        ReviewBackend
	Consolidation  ConsolidationBackend
	JobAdmin       JobAdminBackend
	Sessions       SessionAuthenticator
}

type navView struct {
	CSRFToken   string
	OpenReviews int
	SearchQuery string
}

var knownJobTypes = []string{
	state.JobTypeIngestSource,
	state.JobTypeProposeKnowledge,
	state.JobTypePatchPage,
	state.JobTypePRRevision,
	state.JobTypeConsolidateContradictions,
	state.JobTypeConsolidateSplit,
	state.JobTypeConsolidateRedlinks,
	state.JobTypeConsolidateOrphans,
}

var knownJobStatuses = []string{
	state.StatusQueued,
	state.StatusLeased,
	state.StatusReviewQueued,
	state.StatusReviewLeased,
	state.StatusCommitReady,
	state.StatusCommitted,
	state.StatusAwaitingHuman,
	state.StatusRevisionNeeded,
	state.StatusMerged,
	state.StatusRejected,
	state.StatusFailed,
}

// Handler serves Lectern's hardened server-rendered Web UI (wiki browser, search, Tier C reviews, PAT & OAuth admin).
type Handler struct {
	cfg      Config
	renderer *MarkdownRenderer
	tmpls    *template.Template
	mux      *http.ServeMux
}

// NewHandler constructs the hardened Web UI HTTP handler.
func NewHandler(cfg Config) *Handler {
	h := &Handler{
		cfg:      cfg,
		renderer: NewMarkdownRenderer(),
		tmpls:    parseWebTemplates(),
		mux:      http.NewServeMux(),
	}
	h.registerRoutes()
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	SetSecurityHeaders(w)
	h.mux.ServeHTTP(w, r)
}

func serveHardenedSVG(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(data)
}

func (h *Handler) registerRoutes() {
	h.mux.HandleFunc("GET /static/app.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(staticAppCSS)
	})
	h.mux.HandleFunc("GET /static/prefs.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(staticPrefsJS)
	})
	h.mux.HandleFunc("GET /static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(staticAppJS)
	})
	h.mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(staticFaviconICO)
	})
	h.mux.HandleFunc("GET /static/favicon.svg", func(w http.ResponseWriter, _ *http.Request) {
		serveHardenedSVG(w, staticFaviconSVG)
	})
	h.mux.HandleFunc("GET /static/logo.svg", func(w http.ResponseWriter, _ *http.Request) {
		serveHardenedSVG(w, staticLogoSVG)
	})
	h.mux.HandleFunc("GET /static/apple-touch-icon.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(staticAppleTouchPNG)
	})

	h.mux.HandleFunc("GET /login", h.handleLoginView)
	h.mux.HandleFunc("GET /{$}", h.requireOwnerGET(h.handleDashboard))
	h.mux.HandleFunc("GET /pages", h.requireOwnerGET(h.handlePagesExplorer("/pages")))
	h.mux.HandleFunc("GET /search", h.requireOwnerGET(h.handlePagesExplorer("/search")))
	h.mux.HandleFunc("GET /wiki/{path...}", h.requireOwnerGET(h.handleRepoDoc("wiki")))
	h.mux.HandleFunc("GET /raw", h.requireOwnerGET(h.handleRawExplorer))
	h.mux.HandleFunc("GET /raw/{$}", h.requireOwnerGET(h.handleRawExplorer))
	h.mux.HandleFunc("GET /raw/{path...}", h.requireOwnerGET(h.handleRepoDoc("raw")))
	h.mux.HandleFunc("GET /schema/{path...}", h.requireOwnerGET(h.handleRepoDoc("schema")))
	h.mux.HandleFunc("GET /blobs/sha256/{hash}", h.requireOwnerGET(h.handleBlobImage))
	h.mux.HandleFunc("GET /agents", h.requireOwnerGET(h.handleAgentsView))
	h.mux.HandleFunc("GET /agents/skill.md", h.requireOwnerGET(h.handleAgentsSkillDownload))

	h.mux.HandleFunc("GET /reviews", h.requireOwnerGET(h.handleReviewsList))
	h.mux.HandleFunc("GET /reviews/{id}", h.requireOwnerGET(h.handleReviewDetail))
	h.mux.HandleFunc("POST /reviews/{id}/approve", h.requireOwnerPOST(h.handleReviewApprove))
	h.mux.HandleFunc("POST /reviews/{id}/reject", h.requireOwnerPOST(h.handleReviewReject))
	h.mux.HandleFunc("POST /reviews/{id}/revise", h.requireOwnerPOST(h.handleReviewRevise))

	h.mux.HandleFunc("GET /admin/jobs", h.requireOwnerGET(h.handleJobsList))
	h.mux.HandleFunc("GET /admin/jobs/{id}", h.requireOwnerGET(h.handleJobDetail))
	h.mux.HandleFunc("POST /admin/jobs/{id}/requeue", h.requireOwnerPOST(h.handleRequeueJob))
	h.mux.HandleFunc("POST /admin/consolidate", h.requireOwnerPOST(h.handleRunConsolidation))
	h.mux.HandleFunc("POST /admin/consolidate/unquarantine", h.requireOwnerPOST(h.handleUnquarantineConsolidation))
	h.mux.HandleFunc("GET /admin/tokens", h.requireOwnerGET(h.handleTokensView("")))
	h.mux.HandleFunc("POST /admin/tokens", h.requireOwnerPOST(h.handleCreateToken))
	h.mux.HandleFunc("POST /admin/tokens/{id}/revoke", h.requireOwnerPOST(h.handleRevokeToken))

	h.mux.HandleFunc("GET /admin/clients", h.requireOwnerGET(h.handleClientsView("")))
	h.mux.HandleFunc("POST /admin/clients", h.requireOwnerPOST(h.handleCreateClient))
	h.mux.HandleFunc("POST /admin/clients/trust", h.requireOwnerPOST(h.handleUpdateClientTrust))
	h.mux.HandleFunc("POST /admin/clients/revoke", h.requireOwnerPOST(h.handleRevokeClient))
}

// RenderConsent renders the OAuth 2.1 authorization consent screen using Web UI templates and strict CSP headers.
func (h *Handler) RenderConsent(w http.ResponseWriter, _ *http.Request, data oauth.ConsentData) {
	SetSecurityHeaders(w)
	h.renderHTML(w, http.StatusOK, "consent", data)
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, p *auth.Principal)

func (h *Handler) requireOwnerGET(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.cfg.Sessions == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		sv, p := h.cfg.Sessions.AuthenticateRequest(r)
		if sv == nil || p == nil || !p.HasScope(auth.ScopeAdmin) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r, sv, p)
	}
}

func (h *Handler) requireOwnerPOST(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := auth.ValidateBrowserMutationOrigin(r, h.cfg.PublicBaseURL, h.cfg.AllowedOrigins); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if h.cfg.Sessions == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sv, p := h.cfg.Sessions.AuthenticateRequest(r)
		if sv == nil || p == nil || !p.HasScope(auth.ScopeAdmin) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "malformed form submission", http.StatusBadRequest)
			return
		}
		csrf := r.PostFormValue("csrf_token")
		if csrf == "" {
			csrf = r.Header.Get("X-CSRF-Token")
		}
		if !auth.VerifyCSRF(sv.CSRFToken, csrf) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r, sv, p)
	}
}

func (h *Handler) buildNav(ctx context.Context, sv *auth.SessionView, query string) navView {
	openRev := 0
	if h.cfg.StateDB != nil {
		if cnt, err := h.cfg.StateDB.CountHumanReviewJobs(ctx); err == nil {
			openRev = cnt
		}
	} else if h.cfg.Reviews != nil {
		if list, err := h.cfg.Reviews.ListReviews(ctx); err == nil {
			openRev = len(list)
		}
	}
	return navView{
		CSRFToken:   sv.CSRFToken,
		OpenReviews: openRev,
		SearchQuery: query,
	}
}

func (h *Handler) renderHTML(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = h.tmpls.ExecuteTemplate(w, name, data)
}

const maxMarkdownBoxBytes = 256 << 10

func truncatePreviewBytes(data []byte, limit int) []byte {
	if limit <= 0 || len(data) <= limit {
		return data
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return append(append([]byte(nil), data[:cut]...), []byte("\n\n[preview truncated at 256 KiB]\n")...)
}

func redactSecretLines(relPath, raw string) string {
	if raw == "" || len(markdown.ScanSecrets(relPath, []byte(raw))) == 0 {
		return raw
	}
	lines := strings.Split(raw, "\n")
	for i, ln := range lines {
		if len(markdown.ScanSecrets(relPath, []byte(ln))) > 0 {
			lines[i] = "[REDACTED BY T1-SECRET QUARANTINE]"
		}
	}
	return strings.Join(lines, "\n")
}

func (h *Handler) makeMarkdownBox(id, title, subtitle, renderPath string, rawData []byte, stripFMForHTML, compact bool) MarkdownBox {
	capped := truncatePreviewBytes(rawData, maxMarkdownBoxBytes)
	body := capped
	if stripFMForHTML {
		if _, rbody, _, serr := markdown.SplitFrontmatter(capped); serr == nil {
			body = rbody
		}
	}
	return MarkdownBox{
		ID:          id,
		Title:       title,
		Subtitle:    subtitle,
		Formatted:   h.renderer.Render(renderPath, body),
		RawMarkdown: string(capped),
		Compact:     compact,
	}
}

func (h *Handler) handleLoginView(w http.ResponseWriter, r *http.Request) {
	if h.cfg.Sessions != nil {
		if sv, p := h.cfg.Sessions.AuthenticateRequest(r); sv != nil && p != nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
	}
	oidcEnabled := h.cfg.Sessions != nil && h.cfg.Sessions.Configured()
	h.renderHTML(w, http.StatusOK, "login", map[string]any{
		"OIDCEnabled": oidcEnabled,
	})
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	indexBytes, err := markdown.ReadRegularFile(filepath.Join(h.cfg.RepoRoot, "wiki", "index.md"), "wiki/index.md")
	if err != nil {
		indexBytes = []byte("# Wiki Index\n\nNo index generated yet.\n")
	}
	var (
		pageCount, rawCount, pendingCount int
		dirs                              []index.FacetCount
		recent                            []index.PageBrowseItem
	)
	if h.cfg.IndexDB != nil {
		pageCount, _ = h.cfg.IndexDB.CountPages(ctx)
		rawCount, _ = h.cfg.IndexDB.CountRawSources(ctx)
		if browse, berr := h.cfg.IndexDB.BrowsePages(ctx, index.BrowsePagesOpts{Sort: "updated_desc", Page: 1, PerPage: 10}); berr == nil && browse != nil {
			dirs = browse.Dirs
			recent = browse.Items
		}
	}
	if h.cfg.StateDB != nil {
		if cnt, perr := h.cfg.StateDB.CountActivePendingJobs(ctx); perr == nil {
			pendingCount = cnt
		}
	}
	h.renderHTML(w, http.StatusOK, "dashboard", map[string]any{
		"Nav":          h.buildNav(ctx, sv, ""),
		"PageCount":    pageCount,
		"RawCount":     rawCount,
		"PendingCount": pendingCount,
		"OwnerEmail":   sv.Email,
		"Dirs":         dirs,
		"RecentPages":  recent,
		"IndexBox":     h.makeMarkdownBox("dashboard-index", "wiki/index.md", "", "wiki/index.md", indexBytes, false, true),
	})
}

func (h *Handler) handlePagesExplorer(basePath string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
		ctx := r.Context()
		qv := r.URL.Query()
		query := strings.TrimSpace(qv.Get("q"))
		dir := strings.Trim(strings.TrimSpace(qv.Get("dir")), "/")
		pageType := strings.TrimSpace(qv.Get("type"))
		status := strings.TrimSpace(qv.Get("status"))
		tag := strings.TrimSpace(qv.Get("tag"))
		sortKey := strings.TrimSpace(qv.Get("sort"))
		if sortKey == "" {
			if query != "" {
				sortKey = "relevance"
			} else {
				sortKey = "updated_desc"
			}
		}
		page, perPage := parsePageParams(qv)

		res := &index.BrowsePagesResult{Page: page, PerPage: perPage, TotalPages: 1}
		if h.cfg.IndexDB != nil {
			if got, err := h.cfg.IndexDB.BrowsePages(ctx, index.BrowsePagesOpts{
				Query:    query,
				Dir:      dir,
				PageType: pageType,
				Status:   status,
				Tag:      tag,
				Sort:     sortKey,
				Page:     page,
				PerPage:  perPage,
			}); err == nil && got != nil {
				res = got
			}
		}
		h.renderHTML(w, http.StatusOK, "pages", map[string]any{
			"Nav":        h.buildNav(ctx, sv, query),
			"Query":      query,
			"Dir":        dir,
			"PageType":   pageType,
			"Status":     status,
			"Tag":        tag,
			"Sort":       sortKey,
			"Result":     res,
			"Pagination": buildPaginationView(basePath, qv, res.Total, res.Page, res.PerPage),
		})
	}
}

func (h *Handler) handleRawExplorer(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	qv := r.URL.Query()
	query := strings.TrimSpace(qv.Get("q"))
	month := strings.TrimSpace(qv.Get("month"))
	trust := strings.TrimSpace(qv.Get("trust"))
	hasBlob := strings.TrimSpace(qv.Get("has_blob"))
	sortKey := strings.TrimSpace(qv.Get("sort"))
	if sortKey == "" {
		if query != "" {
			sortKey = "relevance"
		} else {
			sortKey = "ingested_desc"
		}
	}
	page, perPage := parsePageParams(qv)

	res := &index.BrowseRawResult{Page: page, PerPage: perPage, TotalPages: 1}
	if h.cfg.IndexDB != nil {
		if got, err := h.cfg.IndexDB.BrowseRawSources(ctx, index.BrowseRawOpts{
			Query:      query,
			Month:      month,
			TrustLevel: trust,
			HasBlob:    hasBlob,
			Sort:       sortKey,
			Page:       page,
			PerPage:    perPage,
		}); err == nil && got != nil {
			res = got
		}
	}
	h.renderHTML(w, http.StatusOK, "raw_list", map[string]any{
		"Nav":        h.buildNav(ctx, sv, ""),
		"Query":      query,
		"Month":      month,
		"Trust":      trust,
		"HasBlob":    hasBlob,
		"Sort":       sortKey,
		"Result":     res,
		"Pagination": buildPaginationView("/raw", qv, res.Total, res.Page, res.PerPage),
	})
}

func (h *Handler) handleRepoDoc(prefix string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
		rawSub := strings.TrimSpace(r.PathValue("path"))
		cleanRel := path.Clean(prefix + "/" + rawSub)
		if !strings.HasPrefix(cleanRel, prefix+"/") || strings.Contains(cleanRel, "..") || !strings.HasSuffix(cleanRel, ".md") {
			http.NotFound(w, r)
			return
		}
		absPath := filepath.Join(h.cfg.RepoRoot, filepath.FromSlash(cleanRel))
		data, err := markdown.ReadRegularFile(absPath, cleanRel)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		title := cleanRel
		bodyBytes := data
		explorerDir := ""
		var (
			hasFM                 bool
			pageType, status, upd string
			tags, sources         []string
			backlinks             []index.LinkEdge
			matchingPending       []state.PendingJobSummary
		)
		if prefix == "wiki" && strings.HasPrefix(cleanRel, "wiki/indices/") && strings.HasSuffix(cleanRel, ".md") {
			explorerDir = strings.TrimSuffix(strings.TrimPrefix(cleanRel, "wiki/indices/"), ".md")
		}
		if prefix == "wiki" && !markdown.IsGeneratedPath(cleanRel) {
			if pg, perr := markdown.ParseWikiPage(cleanRel, data); perr == nil {
				hasFM = true
				title = pg.FM.Title
				pageType = pg.FM.Type
				status = pg.FM.Status
				upd = pg.FM.Updated
				tags = pg.FM.Tags
				bodyBytes = pg.Body
				for _, sr := range pg.FM.Sources {
					if res, lerr := markdown.ClassifyAndResolveLink(cleanRel, sr); lerr == nil && res.CanonicalPath != "" {
						sources = append(sources, res.CanonicalPath)
					}
				}
			}
		} else if prefix == "raw" {
			if fmRaw, rbody, _, serr := markdown.SplitFrontmatter(data); serr == nil {
				bodyBytes = rbody
				if rfm, derr := markdown.DecodeRawFrontmatter(fmRaw); derr == nil && rfm != nil && rfm.Title != "" {
					title = rfm.Title
				}
			}
		}

		ctx := r.Context()
		if h.cfg.IndexDB != nil && prefix == "wiki" {
			backlinks, _ = h.cfg.IndexDB.GetBacklinks(ctx, cleanRel)
		}
		if h.cfg.StateDB != nil {
			if pending, perr := h.cfg.StateDB.ListActivePendingForTarget(ctx, cleanRel); perr == nil {
				matchingPending = pending
			}
		}

		docBox := MarkdownBox{
			ID:          "doc-content",
			Formatted:   h.renderer.Render(cleanRel, bodyBytes),
			RawMarkdown: string(data),
		}
		h.renderHTML(w, http.StatusOK, "page", map[string]any{
			"Nav":            h.buildNav(ctx, sv, ""),
			"RelPath":        cleanRel,
			"Title":          title,
			"ExplorerDir":    explorerDir,
			"HasFrontmatter": hasFM,
			"PageType":       pageType,
			"Status":         status,
			"Updated":        upd,
			"Tags":           tags,
			"Sources":        sources,
			"Backlinks":      backlinks,
			"Pending":        matchingPending,
			"DocBox":         docBox,
		})
	}
}

func (h *Handler) handleReviewsList(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	qv := r.URL.Query()
	status := strings.TrimSpace(qv.Get("status"))
	trust := strings.TrimSpace(qv.Get("trust"))
	jobType := strings.TrimSpace(qv.Get("job_type"))
	query := strings.TrimSpace(qv.Get("q"))
	page, perPage := parsePageParams(qv)

	var (
		list       []ReviewItem
		total      int
		outPage    = page
		outPerPage = perPage
	)
	if h.cfg.StateDB != nil {
		if res, err := h.cfg.StateDB.ListHumanReviewJobsPage(ctx, state.ReviewListFilter{
			Status:     status,
			TrustLevel: trust,
			JobType:    jobType,
			Query:      query,
			Page:       page,
			PerPage:    perPage,
		}); err == nil && res != nil {
			total = res.Total
			outPage = res.Page
			outPerPage = res.PerPage
			list = make([]ReviewItem, 0, len(res.Items))
			for i := range res.Items {
				j := &res.Items[i]
				br := strings.TrimSpace(j.PRBranch)
				if br == "" {
					br = "review/" + j.ID
				}
				list = append(list, ReviewItem{
					ChangeID:        j.ID,
					JobType:         j.JobType,
					Status:          j.Status,
					SubmittedBy:     j.SubmittedBy,
					Provider:        j.Provider,
					EffectiveTrust:  j.TrustLevel,
					Summary:         j.Summary,
					ReviewNotes:     j.ReviewNotes,
					PRNumber:        j.PRNumber,
					PRBranch:        br,
					PRURL:           j.PRURL,
					PRRevisionCount: j.PRRevisionCount,
					TargetPaths:     j.TargetPaths,
				})
			}
		}
	}
	if total == 0 && h.cfg.Reviews != nil && status == "" && trust == "" && jobType == "" && query == "" {
		if stubList, err := h.cfg.Reviews.ListReviews(ctx); err == nil && len(stubList) > 0 {
			list = stubList
			total = len(stubList)
		}
	}
	h.renderHTML(w, http.StatusOK, "reviews", map[string]any{
		"Nav":        h.buildNav(ctx, sv, ""),
		"Reviews":    list,
		"Total":      total,
		"Status":     status,
		"Trust":      trust,
		"JobType":    jobType,
		"JobTypes":   knownJobTypes,
		"Query":      query,
		"PerPage":    outPerPage,
		"Pagination": buildPaginationView("/reviews", qv, total, outPage, outPerPage),
	})
}

func (h *Handler) handleReviewDetail(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	diff, err := h.cfg.Reviews.GetReviewDiff(ctx, r.PathValue("id"))
	if errors.Is(err, state.ErrNotFound) || diff == nil {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, ErrReviewConflict) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "failed to load review diff", http.StatusBadRequest)
		return
	}
	var revSummaryBox *MarkdownBox
	if strings.TrimSpace(diff.ReviewerSummary) != "" {
		b := h.makeMarkdownBox("reviewer-summary", "Tier B Reviewer Summary", "", "wiki/index.md", []byte(diff.ReviewerSummary), false, true)
		revSummaryBox = &b
	}
	commentBoxes := make([]MarkdownBox, 0, len(diff.PRComments))
	for i, cm := range diff.PRComments {
		sub := cm.Kind
		if cm.Path != "" {
			sub += " · " + cm.Path
			if cm.Line > 0 {
				sub += fmt.Sprintf(":%d", cm.Line)
			}
		}
		commentBoxes = append(commentBoxes, h.makeMarkdownBox(fmt.Sprintf("pr-comment-%d", i), "", sub, "wiki/index.md", []byte(cm.Body), false, true))
	}
	fullParam := strings.TrimSpace(r.URL.Query().Get("full"))
	pol := schema.LoadRepoPolicyOrDefault(h.cfg.RepoRoot)
	fileDiffs := buildReviewFileViews(h.renderer, diff, fullParam, pol)

	h.renderHTML(w, http.StatusOK, "review_detail", map[string]any{
		"Nav":                h.buildNav(ctx, sv, ""),
		"Diff":               diff,
		"ReviewerSummaryBox": revSummaryBox,
		"PRCommentBoxes":     commentBoxes,
		"FileDiffs":          fileDiffs,
		"FullParam":          fullParam,
		"HasFiles":           len(fileDiffs) > 0,
	})
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func writeReviewError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, status)
}

func writeReviewActionErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrReviewInvalidInput):
		writeReviewError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, state.ErrNotFound):
		writeReviewError(w, r, http.StatusNotFound, "review job not found")
	case errors.Is(err, ErrReviewConflict):
		writeReviewError(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, ErrReviewUnprocessable):
		writeReviewError(w, r, http.StatusUnprocessableEntity, err.Error())
	default:
		writeReviewError(w, r, http.StatusInternalServerError, err.Error())
	}
}

func (h *Handler) handleReviewApprove(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	expectedCommit := strings.TrimSpace(r.PostFormValue("expected_review_commit"))
	if expectedCommit == "" {
		writeReviewError(w, r, http.StatusBadRequest, "expected_review_commit is required")
		return
	}
	if err := h.cfg.Reviews.ApproveReview(r.Context(), r.PathValue("id"), p.ActorID, expectedCommit); err != nil {
		writeReviewActionErr(w, r, err)
		return
	}
	http.Redirect(w, r, "/reviews", http.StatusSeeOther)
}

func (h *Handler) handleReviewReject(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.cfg.Reviews.RejectReview(r.Context(), r.PathValue("id"), p.ActorID, r.PostFormValue("reason")); err != nil {
		writeReviewActionErr(w, r, err)
		return
	}
	http.Redirect(w, r, "/reviews", http.StatusSeeOther)
}

func (h *Handler) handleReviewRevise(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	expectedCommit := strings.TrimSpace(r.PostFormValue("expected_review_commit"))
	if expectedCommit == "" {
		writeReviewError(w, r, http.StatusBadRequest, "expected_review_commit is required")
		return
	}
	line := 0
	if rawLine := strings.TrimSpace(r.PostFormValue("line")); rawLine != "" {
		parsed, err := strconv.Atoi(rawLine)
		if err != nil || parsed < 0 {
			writeReviewError(w, r, http.StatusBadRequest, "line must be a non-negative integer")
			return
		}
		line = parsed
	}
	var items []ReviewCommentInput
	if rawJSON := strings.TrimSpace(r.PostFormValue("comments_json")); rawJSON != "" {
		if err := json.Unmarshal([]byte(rawJSON), &items); err != nil {
			writeReviewError(w, r, http.StatusBadRequest, "invalid comments_json payload")
			return
		}
		for _, it := range items {
			if it.Line < 0 {
				writeReviewError(w, r, http.StatusBadRequest, "comment line must be a non-negative integer")
				return
			}
		}
	}
	jobID := strings.TrimSpace(r.PathValue("id"))
	topComment := r.PostFormValue("comment")
	topPath := r.PostFormValue("path")
	totalCount := len(items)
	if strings.TrimSpace(topComment) != "" || strings.TrimSpace(topPath) != "" || line != 0 {
		totalCount++
	}
	if totalCount > 50 {
		writeReviewError(w, r, http.StatusBadRequest, "too many staged review comments (max 50)")
		return
	}
	var err error
	if brb, ok := h.cfg.Reviews.(BatchReviewBackend); ok {
		err = brb.ReviseReviewBatch(r.Context(), jobID, p.ActorID, topComment, topPath, line, items, expectedCommit)
	} else if len(items) > 0 && strings.TrimSpace(topComment) == "" {
		err = h.cfg.Reviews.ReviseReview(r.Context(), jobID, p.ActorID, items[0].Comment, items[0].Path, items[0].Line, expectedCommit)
	} else {
		err = h.cfg.Reviews.ReviseReview(r.Context(), jobID, p.ActorID, topComment, topPath, line, expectedCommit)
	}
	if err != nil {
		writeReviewActionErr(w, r, err)
		return
	}
	dest := "/admin/jobs/" + url.PathEscape(jobID)
	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect": dest})
		return
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (h *Handler) handleBlobImage(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	if h.cfg.BlobStore == nil {
		http.NotFound(w, r)
		return
	}
	hash := strings.ToLower(strings.TrimSpace(r.PathValue("hash")))
	absPath, err := h.cfg.BlobStore.PathFor(hash)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	lfi, err := os.Lstat(absPath)
	if err != nil || !lfi.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(absPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		http.NotFound(w, r)
		return
	}
	var head [512]byte
	n, rerr := f.Read(head[:])
	if rerr != nil && rerr != io.EOF {
		http.Error(w, "failed to inspect blob", http.StatusInternalServerError)
		return
	}
	sniff := http.DetectContentType(head[:n])
	switch sniff {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
	default:
		http.Error(w, "blob is not a renderable raster image", http.StatusUnsupportedMediaType)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "failed to read blob", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=86400, immutable")
	w.Header().Set("Content-Type", sniff)
	w.Header().Set("ETag", `"`+hash+`"`)
	http.ServeContent(w, r, hash, ffi.ModTime(), f)
}

func (h *Handler) handleJobsList(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	qv := r.URL.Query()
	tab := strings.ToLower(strings.TrimSpace(qv.Get("tab")))
	if tab != "batches" && tab != "quarantined" {
		tab = "jobs"
	}
	status := strings.TrimSpace(qv.Get("status"))
	jobType := strings.TrimSpace(qv.Get("job_type"))
	phase := strings.TrimSpace(qv.Get("phase"))
	query := strings.TrimSpace(qv.Get("q"))
	page, perPage := parsePageParams(qv)

	var (
		jobs            []state.PendingJobSummary
		batches         []state.ConsolidationBatch
		quarantined     []state.ConsolidationTargetFailure
		jobTotal        int
		batchTotal      int
		quarantineTotal int
		activeTotal     int
		activePage      = page
		activePerPage   = perPage
	)

	if h.cfg.Consolidation != nil {
		h.cfg.Consolidation.EvaluateRunningBatches(ctx)
	}

	if h.cfg.StateDB != nil {
		jobTotal, _ = h.cfg.StateDB.CountJobs(ctx)
		batchTotal, _ = h.cfg.StateDB.CountConsolidationBatches(ctx)
		quarantineTotal, _ = h.cfg.StateDB.CountQuarantinedTargets(ctx)
		switch tab {
		case "batches":
			if bRes, berr := h.cfg.StateDB.ListConsolidationBatchesPage(ctx, status, page, perPage); berr == nil && bRes != nil {
				batches = bRes.Items
				activeTotal = bRes.Total
				activePage = bRes.Page
				activePerPage = bRes.PerPage
			}
		case "quarantined":
			if qRes, qerr := h.cfg.StateDB.ListQuarantinedTargetsPage(ctx, query, page, perPage); qerr == nil && qRes != nil {
				quarantined = qRes.Items
				activeTotal = qRes.Total
				activePage = qRes.Page
				activePerPage = qRes.PerPage
			}
		default:
			if jRes, err := h.cfg.StateDB.ListJobsPage(ctx, state.JobListFilter{
				Status:  status,
				JobType: jobType,
				Phase:   phase,
				Query:   query,
				Page:    page,
				PerPage: perPage,
			}); err == nil && jRes != nil {
				jobs = jRes.Items
				activeTotal = jRes.Total
				activePage = jRes.Page
				activePerPage = jRes.PerPage
			}
		}
	}
	if h.cfg.Consolidation != nil {
		if batchTotal == 0 {
			if stubBatches, err := h.cfg.Consolidation.ListConsolidationBatches(ctx, perPage); err == nil && len(stubBatches) > 0 {
				batchTotal = len(stubBatches)
				if tab == "batches" {
					batches = stubBatches
					activeTotal = len(stubBatches)
				}
			}
		}
		if quarantineTotal == 0 {
			if stubQ, err := h.cfg.Consolidation.ListQuarantinedTargets(ctx); err == nil && len(stubQ) > 0 {
				quarantineTotal = len(stubQ)
				if tab == "quarantined" {
					quarantined = stubQ
					activeTotal = len(stubQ)
				}
			}
		}
	}

	h.renderHTML(w, http.StatusOK, "jobs", map[string]any{
		"Nav":             h.buildNav(ctx, sv, ""),
		"Tab":             tab,
		"Status":          status,
		"JobType":         jobType,
		"Phase":           phase,
		"Query":           query,
		"PerPage":         activePerPage,
		"Statuses":        knownJobStatuses,
		"JobTypes":        knownJobTypes,
		"Jobs":            jobs,
		"Batches":         batches,
		"Quarantined":     quarantined,
		"JobTotal":        jobTotal,
		"BatchTotal":      batchTotal,
		"QuarantineTotal": quarantineTotal,
		"CanConsolidate":  h.cfg.Consolidation != nil,
		"Pagination":      buildPaginationView("/admin/jobs", qv, activeTotal, activePage, activePerPage),
	})
}

func (h *Handler) handleUnquarantineConsolidation(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	if h.cfg.Consolidation == nil {
		http.Error(w, "consolidation planner unavailable", http.StatusServiceUnavailable)
		return
	}
	key := strings.TrimSpace(r.PostFormValue("target_key"))
	if err := h.cfg.Consolidation.UnquarantineTarget(r.Context(), key); err != nil {
		http.Error(w, "unquarantine failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/jobs?tab=quarantined", http.StatusSeeOther)
}

func (h *Handler) handleRunConsolidation(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	if h.cfg.Consolidation == nil {
		http.Error(w, "consolidation planner unavailable", http.StatusServiceUnavailable)
		return
	}
	force := strings.EqualFold(strings.TrimSpace(r.PostFormValue("force")), "true")
	if _, _, err := h.cfg.Consolidation.TriggerConsolidation(r.Context(), force); err != nil {
		http.Error(w, "consolidation trigger failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/jobs", http.StatusSeeOther)
}

func (h *Handler) handleJobDetail(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	if h.cfg.StateDB == nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	jobID := strings.TrimSpace(r.PathValue("id"))
	job, events, err := h.cfg.StateDB.GetJob(ctx, jobID)
	if err != nil || job == nil {
		http.NotFound(w, r)
		return
	}
	quarantined := strings.Contains(job.LastError, "T1-SECRET quarantine")
	for _, ev := range events {
		if ev.EventType == "t1_secret_quarantined" {
			quarantined = true
			break
		}
	}
	scrub := func(rel, s string) string {
		if !quarantined {
			return s
		}
		return redactSecretLines(rel, s)
	}

	var payloadBoxes []MarkdownBox
	var pl struct {
		RawPath         string                    `json:"raw_path"`
		RawMarkdown     string                    `json:"raw_markdown"`
		UpdatedMarkdown string                    `json:"updated_markdown"`
		ClaimsMarkdown  string                    `json:"claims_markdown"`
		Notes           string                    `json:"notes"`
		ReviewerSummary string                    `json:"reviewer_summary"`
		PRComments      []workerapi.PRCommentView `json:"pr_comments"`
	}
	if err := json.Unmarshal([]byte(job.PayloadJSON), &pl); err == nil {
		if strings.TrimSpace(pl.RawMarkdown) != "" {
			renderPath := pl.RawPath
			if renderPath == "" {
				renderPath = "raw/submission.md"
			}
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox("job-raw-md", "Submitted Raw Markdown", pl.RawPath, renderPath, []byte(scrub(renderPath, pl.RawMarkdown)), true, false))
		}
		if strings.TrimSpace(pl.ClaimsMarkdown) != "" {
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox("job-claims-md", "Proposed Claims Markdown", "", "wiki/index.md", []byte(scrub("wiki/index.md", pl.ClaimsMarkdown)), false, false))
		}
		if strings.TrimSpace(pl.UpdatedMarkdown) != "" {
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox("job-updated-md", "Proposed Patch Markdown", "", "wiki/index.md", []byte(scrub("wiki/index.md", pl.UpdatedMarkdown)), true, false))
		}
		if strings.TrimSpace(pl.Notes) != "" {
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox("job-notes-md", "Submission Notes", "", "wiki/index.md", []byte(scrub("wiki/index.md", pl.Notes)), false, true))
		}
		if strings.TrimSpace(pl.ReviewerSummary) != "" {
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox("job-rev-summary-md", "Tier B Reviewer Summary", "", "wiki/index.md", []byte(scrub("wiki/index.md", pl.ReviewerSummary)), false, true))
		}
		for i, cm := range pl.PRComments {
			if strings.TrimSpace(cm.Body) == "" {
				continue
			}
			sub := cm.Kind
			if cm.Path != "" {
				sub += " · " + cm.Path
				if cm.Line > 0 {
					sub += fmt.Sprintf(":%d", cm.Line)
				}
			}
			payloadBoxes = append(payloadBoxes, h.makeMarkdownBox(fmt.Sprintf("job-pr-comment-%d", i), "Revision Comment", sub, "wiki/index.md", []byte(scrub("wiki/index.md", cm.Body)), false, true))
		}
	}
	h.renderHTML(w, http.StatusOK, "job_detail", map[string]any{
		"Nav":          h.buildNav(ctx, sv, ""),
		"Job":          job,
		"Events":       events,
		"PayloadBoxes": payloadBoxes,
		"Quarantined":  quarantined,
	})
}

func (h *Handler) handleAgentsView(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	sysRaw := renderGuide(embeddedAgentSystemPrompt, h.cfg.PublicBaseURL)
	skillRaw := renderGuide(embeddedSkillMD, h.cfg.PublicBaseURL)
	distillRaw := renderGuide(embeddedChatDistillPrompt, h.cfg.PublicBaseURL)
	skillBox := h.makeMarkdownBox("guide-skill-md", "Skill File (SKILL.md)", "Save as skills/lectern-wiki/SKILL.md in your agent configuration directory.", "wiki/index.md", []byte(skillRaw), true, false)
	skillBox.ExtraLink = "/agents/skill.md"
	skillBox.ExtraLabel = "Download SKILL.md"
	h.renderHTML(w, http.StatusOK, "agents", map[string]any{
		"Nav":             h.buildNav(r.Context(), sv, ""),
		"MCPURL":          resolvePublicMCPURL(h.cfg.PublicBaseURL),
		"SystemPromptBox": h.makeMarkdownBox("guide-system-prompt", "Agent System Prompt", "Paste into custom instructions, project prompts, or local agent rules.", "wiki/index.md", []byte(sysRaw), false, false),
		"SkillBox":        skillBox,
		"DistillBox":      h.makeMarkdownBox("guide-distill-prompt", "Chat Context Distillation Prompt", "Run inside an existing chat thread to distill durable knowledge into the wiki.", "wiki/index.md", []byte(distillRaw), false, false),
	})
}

func (h *Handler) handleAgentsSkillDownload(w http.ResponseWriter, _ *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="SKILL.md"`)
	_, _ = io.WriteString(w, renderGuide(embeddedSkillMD, h.cfg.PublicBaseURL))
}

func (h *Handler) handleRequeueJob(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	jobID := strings.TrimSpace(r.PathValue("id"))
	if h.cfg.JobAdmin == nil {
		http.Error(w, "job queue unavailable", http.StatusServiceUnavailable)
		return
	}
	err := h.cfg.JobAdmin.RequeueFailedJob(r.Context(), jobID, p.ActorID)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrNotFound):
			http.NotFound(w, r)
		case errors.Is(err, ErrJobConflict), errors.Is(err, state.ErrLeaseConflict):
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	if r.PostFormValue("return_to") == "list" {
		http.Redirect(w, r, "/admin/jobs", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/jobs/"+url.PathEscape(jobID), http.StatusSeeOther)
}

func (h *Handler) handleTokensView(createdRaw string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
		ctx := r.Context()
		qv := r.URL.Query()
		status := strings.ToLower(strings.TrimSpace(qv.Get("status")))
		if status == "" {
			status = "active"
		}
		trust := strings.TrimSpace(qv.Get("trust"))
		query := strings.TrimSpace(qv.Get("q"))
		page, perPage := parsePageParams(qv)

		var (
			pats       []state.PATRecord
			total      int
			outPage    = page
			outPerPage = perPage
		)
		if h.cfg.StateDB != nil {
			if res, err := h.cfg.StateDB.ListPATsPage(ctx, state.PATListFilter{
				Status:     status,
				TrustLevel: trust,
				Query:      query,
				Page:       page,
				PerPage:    perPage,
			}); err == nil && res != nil {
				pats = res.Items
				total = res.Total
				outPage = res.Page
				outPerPage = res.PerPage
			}
		}
		h.renderHTML(w, http.StatusOK, "tokens", map[string]any{
			"Nav":          h.buildNav(ctx, sv, ""),
			"Tokens":       pats,
			"Total":        total,
			"Status":       status,
			"Trust":        trust,
			"Query":        query,
			"CreatedToken": createdRaw,
			"Pagination":   buildPaginationView("/admin/tokens", qv, total, outPage, outPerPage),
		})
	}
}

func (h *Handler) handleCreateToken(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, p *auth.Principal) {
	if h.cfg.StateDB == nil {
		http.Error(w, "state DB unavailable", http.StatusServiceUnavailable)
		return
	}
	var ttl time.Duration
	if rawTTL := strings.TrimSpace(r.PostFormValue("ttl")); rawTTL != "" {
		parsed, err := time.ParseDuration(rawTTL)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid PAT ttl duration", http.StatusBadRequest)
			return
		}
		ttl = parsed
	}
	scopes := splitCSVTrim(r.PostFormValue("scopes"))
	rawTok, _, err := h.cfg.StateDB.CreatePAT(r.Context(), state.CreatePATOpts{
		Label:      r.PostFormValue("label"),
		Scopes:     scopes,
		TrustLevel: r.PostFormValue("trust_level"),
		TTL:        ttl,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.handleTokensView(rawTok)(w, r, sv, p)
}

func (h *Handler) handleRevokeToken(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	if h.cfg.StateDB != nil {
		_ = h.cfg.StateDB.RevokePAT(r.Context(), r.PathValue("id"))
	}
	http.Redirect(w, r, "/admin/tokens", http.StatusSeeOther)
}

func (h *Handler) handleClientsView(createdSecret string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
		ctx := r.Context()
		qv := r.URL.Query()
		status := strings.ToLower(strings.TrimSpace(qv.Get("status")))
		if status == "" {
			status = "active"
		}
		kind := strings.TrimSpace(qv.Get("kind"))
		trust := strings.TrimSpace(qv.Get("trust"))
		query := strings.TrimSpace(qv.Get("q"))
		page, perPage := parsePageParams(qv)

		var (
			clients    []state.OAuthClient
			total      int
			outPage    = page
			outPerPage = perPage
		)
		if h.cfg.StateDB != nil {
			if res, err := h.cfg.StateDB.ListOAuthClientsPage(ctx, state.OAuthClientListFilter{
				Status:     status,
				TrustLevel: trust,
				Kind:       kind,
				Query:      query,
				Page:       page,
				PerPage:    perPage,
			}); err == nil && res != nil {
				clients = res.Items
				total = res.Total
				outPage = res.Page
				outPerPage = res.PerPage
			}
		}
		h.renderHTML(w, http.StatusOK, "clients", map[string]any{
			"Nav":           h.buildNav(ctx, sv, ""),
			"Clients":       clients,
			"Total":         total,
			"Status":        status,
			"Kind":          kind,
			"Trust":         trust,
			"Query":         query,
			"CreatedSecret": createdSecret,
			"Pagination":    buildPaginationView("/admin/clients", qv, total, outPage, outPerPage),
		})
	}
}

func (h *Handler) handleCreateClient(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, p *auth.Principal) {
	if h.cfg.StateDB == nil {
		http.Error(w, "state DB unavailable", http.StatusServiceUnavailable)
		return
	}
	genSecret := strings.EqualFold(strings.TrimSpace(r.PostFormValue("confidential")), "true")
	trust := strings.TrimSpace(r.PostFormValue("trust_level"))
	if trust == "" {
		trust = auth.TrustExternalUntrusted
	}
	opts := state.UpsertOAuthClientOpts{
		ClientID:       r.PostFormValue("client_id"),
		ClientName:     r.PostFormValue("client_name"),
		ClientKind:     state.ClientKindStatic,
		GenerateSecret: genSecret,
		RedirectURIs:   splitCSVTrim(r.PostFormValue("redirect_uris")),
		AllowedScopes:  splitCSVTrim(r.PostFormValue("scopes")),
		TrustLevel:     trust,
	}
	var (
		rawSecret string
		err       error
	)
	if h.cfg.OAuthServer != nil {
		_, rawSecret, err = h.cfg.OAuthServer.UpsertStaticClient(r.Context(), opts)
	} else {
		_, rawSecret, err = h.cfg.StateDB.UpsertOAuthClient(r.Context(), opts)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.handleClientsView(rawSecret)(w, r, sv, p)
}

func (h *Handler) handleUpdateClientTrust(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	if h.cfg.StateDB == nil {
		http.Error(w, "state DB unavailable", http.StatusServiceUnavailable)
		return
	}
	cid := strings.TrimSpace(r.PostFormValue("client_id"))
	trust := strings.TrimSpace(r.PostFormValue("trust_level"))
	if err := h.cfg.StateDB.UpdateOAuthClientTrust(r.Context(), cid, trust); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
}

func (h *Handler) handleRevokeClient(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	cid := strings.TrimSpace(r.PostFormValue("client_id"))
	if cid != "" {
		if h.cfg.OAuthServer != nil {
			_ = h.cfg.OAuthServer.RevokeClient(r.Context(), cid)
		} else if h.cfg.StateDB != nil {
			_, _ = h.cfg.StateDB.RevokeOAuthClient(r.Context(), cid)
		}
	}
	http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
}

func splitCSVTrim(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}
