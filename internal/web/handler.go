package web

import (
	"context"
	"errors"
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

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/oauth"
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

// ReviewDetail carries full unified diff and Tier B/Tier 1 metadata for a Tier C review item.
type ReviewDetail struct {
	ReviewItem
	BaseCommit       string
	ReviewCommit     string
	ReviewerSummary  string
	ReviewerFindings []workerapi.ReviewerFinding
	T1Diagnostics    []markdown.Diagnostic
	PRComments       []workerapi.PRCommentView
	UnifiedDiff      string
}

// ErrReviewInvalidInput indicates a bad review revision submission (mapped to HTTP 400).
var ErrReviewInvalidInput = errors.New("invalid review input")

// ErrReviewConflict indicates a review state conflict (mapped to HTTP 409).
var ErrReviewConflict = errors.New("review state conflict")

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
	ApproveReview(ctx context.Context, jobID, actor string) error
	RejectReview(ctx context.Context, jobID, actor, reason string) error
	ReviseReview(ctx context.Context, jobID, actor, comment, path string, line int) error
}

// ConsolidationBackend provides incremental consolidation triggers, batch listing, and quarantine reset to the Web UI.
type ConsolidationBackend interface {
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

	h.mux.HandleFunc("GET /login", h.handleLoginView)
	h.mux.HandleFunc("GET /{$}", h.requireOwnerGET(h.handleDashboard))
	h.mux.HandleFunc("GET /wiki/{path...}", h.requireOwnerGET(h.handleRepoDoc("wiki")))
	h.mux.HandleFunc("GET /raw/{path...}", h.requireOwnerGET(h.handleRepoDoc("raw")))
	h.mux.HandleFunc("GET /schema/{path...}", h.requireOwnerGET(h.handleRepoDoc("schema")))
	h.mux.HandleFunc("GET /blobs/sha256/{hash}", h.requireOwnerGET(h.handleBlobImage))
	h.mux.HandleFunc("GET /search", h.requireOwnerGET(h.handleSearch))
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
	if h.cfg.Reviews != nil {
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
	w.WriteHeader(status)
	_ = h.tmpls.ExecuteTemplate(w, name, data)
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
	var pageCount int
	if h.cfg.IndexDB != nil {
		pageCount, _ = h.cfg.IndexDB.CountPages(ctx)
	}
	var pendingCount int
	if h.cfg.StateDB != nil {
		if pending, perr := h.cfg.StateDB.ListActivePendingSummaries(ctx); perr == nil {
			pendingCount = len(pending)
		}
	}
	h.renderHTML(w, http.StatusOK, "dashboard", map[string]any{
		"Nav":          h.buildNav(ctx, sv, ""),
		"PageCount":    pageCount,
		"PendingCount": pendingCount,
		"OwnerEmail":   sv.Email,
		"IndexHTML":    h.renderer.Render("wiki/index.md", indexBytes),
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
		var (
			hasFM                 bool
			pageType, status, upd string
			tags, sources         []string
			backlinks             []index.LinkEdge
			matchingPending       []state.PendingJobSummary
		)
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
			if pending, perr := h.cfg.StateDB.ListActivePendingSummaries(ctx); perr == nil {
				for _, pj := range pending {
					for _, tp := range pj.TargetPaths {
						if tp == cleanRel {
							matchingPending = append(matchingPending, pj)
							break
						}
					}
				}
			}
		}

		h.renderHTML(w, http.StatusOK, "page", map[string]any{
			"Nav":            h.buildNav(ctx, sv, ""),
			"RelPath":        cleanRel,
			"Title":          title,
			"HasFrontmatter": hasFM,
			"PageType":       pageType,
			"Status":         status,
			"Updated":        upd,
			"Tags":           tags,
			"Sources":        sources,
			"Backlinks":      backlinks,
			"Pending":        matchingPending,
			"BodyHTML":       h.renderer.Render(cleanRel, bodyBytes),
		})
	}
}

func (h *Handler) handleSearch(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var hits []index.SearchHit
	if q != "" && h.cfg.IndexDB != nil {
		hits, _ = h.cfg.IndexDB.Search(ctx, index.SearchOpts{Query: q, Limit: 25})
	}
	h.renderHTML(w, http.StatusOK, "search", map[string]any{
		"Nav":  h.buildNav(ctx, sv, q),
		"Hits": hits,
	})
}

func (h *Handler) handleReviewsList(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	ctx := r.Context()
	var list []ReviewItem
	if h.cfg.Reviews != nil {
		list, _ = h.cfg.Reviews.ListReviews(ctx)
	}
	h.renderHTML(w, http.StatusOK, "reviews", map[string]any{
		"Nav":     h.buildNav(ctx, sv, ""),
		"Reviews": list,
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
	if err != nil {
		http.Error(w, "failed to load review diff", http.StatusBadRequest)
		return
	}
	h.renderHTML(w, http.StatusOK, "review_detail", map[string]any{
		"Nav":  h.buildNav(ctx, sv, ""),
		"Diff": diff,
	})
}

func (h *Handler) handleReviewApprove(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.cfg.Reviews.ApproveReview(r.Context(), r.PathValue("id"), p.ActorID); err != nil {
		http.Error(w, "approve failed", http.StatusConflict)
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
		http.Error(w, "reject failed", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/reviews", http.StatusSeeOther)
}

func (h *Handler) handleReviewRevise(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	if h.cfg.Reviews == nil {
		http.NotFound(w, r)
		return
	}
	line := 0
	if rawLine := strings.TrimSpace(r.PostFormValue("line")); rawLine != "" {
		parsed, err := strconv.Atoi(rawLine)
		if err != nil || parsed < 0 {
			http.Error(w, "line must be a non-negative integer", http.StatusBadRequest)
			return
		}
		line = parsed
	}
	jobID := strings.TrimSpace(r.PathValue("id"))
	err := h.cfg.Reviews.ReviseReview(r.Context(), jobID, p.ActorID, r.PostFormValue("comment"), r.PostFormValue("path"), line)
	if err != nil {
		switch {
		case errors.Is(err, ErrReviewInvalidInput):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, state.ErrNotFound):
			http.NotFound(w, r)
		case errors.Is(err, ErrReviewConflict):
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	http.Redirect(w, r, "/admin/jobs/"+url.PathEscape(jobID), http.StatusSeeOther)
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
	var (
		jobs        []state.PendingJobSummary
		batches     []state.ConsolidationBatch
		quarantined []state.ConsolidationTargetFailure
	)
	if h.cfg.StateDB != nil {
		jobs, _ = h.cfg.StateDB.ListRecentJobSummaries(ctx, 50)
	}
	if h.cfg.Consolidation != nil {
		batches, _ = h.cfg.Consolidation.ListConsolidationBatches(ctx, 20)
		quarantined, _ = h.cfg.Consolidation.ListQuarantinedTargets(ctx)
	} else if h.cfg.StateDB != nil {
		batches, _ = h.cfg.StateDB.ListConsolidationBatches(ctx, 20)
		quarantined, _ = h.cfg.StateDB.ListQuarantinedTargets(ctx)
	}
	h.renderHTML(w, http.StatusOK, "jobs", map[string]any{
		"Nav":            h.buildNav(ctx, sv, ""),
		"Jobs":           jobs,
		"Batches":        batches,
		"Quarantined":    quarantined,
		"CanConsolidate": h.cfg.Consolidation != nil,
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
	http.Redirect(w, r, "/admin/jobs", http.StatusSeeOther)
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
	h.renderHTML(w, http.StatusOK, "job_detail", map[string]any{
		"Nav":    h.buildNav(ctx, sv, ""),
		"Job":    job,
		"Events": events,
	})
}

func (h *Handler) handleAgentsView(w http.ResponseWriter, r *http.Request, sv *auth.SessionView, _ *auth.Principal) {
	h.renderHTML(w, http.StatusOK, "agents", map[string]any{
		"Nav":           h.buildNav(r.Context(), sv, ""),
		"MCPURL":        resolvePublicMCPURL(h.cfg.PublicBaseURL),
		"SystemPrompt":  renderGuide(embeddedAgentSystemPrompt, h.cfg.PublicBaseURL),
		"SkillMarkdown": renderGuide(embeddedSkillMD, h.cfg.PublicBaseURL),
		"DistillPrompt": renderGuide(embeddedChatDistillPrompt, h.cfg.PublicBaseURL),
	})
}

func (h *Handler) handleAgentsSkillDownload(w http.ResponseWriter, _ *http.Request, _ *auth.SessionView, _ *auth.Principal) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="SKILL.md"`)
	_, _ = io.WriteString(w, renderGuide(embeddedSkillMD, h.cfg.PublicBaseURL))
}

func (h *Handler) handleRequeueJob(w http.ResponseWriter, r *http.Request, _ *auth.SessionView, p *auth.Principal) {
	jobID := strings.TrimSpace(r.PathValue("id"))
	var err error
	if h.cfg.JobAdmin != nil {
		err = h.cfg.JobAdmin.RequeueFailedJob(r.Context(), jobID, p.ActorID)
	} else if h.cfg.StateDB != nil {
		_, err = h.cfg.StateDB.RequeueFailedJob(r.Context(), jobID, p.ActorID)
	} else {
		http.Error(w, "job queue unavailable", http.StatusServiceUnavailable)
		return
	}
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
		var pats []state.PATRecord
		if h.cfg.StateDB != nil {
			pats, _ = h.cfg.StateDB.ListPATs(ctx)
		}
		h.renderHTML(w, http.StatusOK, "tokens", map[string]any{
			"Nav":          h.buildNav(ctx, sv, ""),
			"Tokens":       pats,
			"CreatedToken": createdRaw,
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
		var clients []state.OAuthClient
		if h.cfg.StateDB != nil {
			clients, _ = h.cfg.StateDB.ListOAuthClients(ctx)
		}
		h.renderHTML(w, http.StatusOK, "clients", map[string]any{
			"Nav":           h.buildNav(ctx, sv, ""),
			"Clients":       clients,
			"CreatedSecret": createdSecret,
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
