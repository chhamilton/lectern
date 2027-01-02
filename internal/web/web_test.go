package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/oauth"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

type stubWebSession struct {
	configured bool
	sess       *auth.SessionView
}

func (s *stubWebSession) Configured() bool { return s.configured }
func (s *stubWebSession) AuthenticateRequest(_ *http.Request) (*auth.SessionView, *auth.Principal) {
	if s.sess == nil {
		return nil, nil
	}
	return s.sess, &auth.Principal{
		ActorID:    "oidc:" + s.sess.Email,
		Provider:   "oidc-owner",
		AuthMethod: "session",
		TrustLevel: auth.TrustOwnerTrusted,
		Scopes:     auth.ValidScopes,
		GrantID:    "session:" + s.sess.Subject,
	}
}

type stubReviews struct {
	items     []ReviewItem
	detail    *ReviewDetail
	approved  []string
	rejected  []string
	revised   []string
	reviseErr error
}

func (sr *stubReviews) ListReviews(_ context.Context) ([]ReviewItem, error) {
	return sr.items, nil
}

func (sr *stubReviews) GetReviewDiff(_ context.Context, jobID string) (*ReviewDetail, error) {
	if sr.detail != nil && sr.detail.ChangeID == jobID {
		return sr.detail, nil
	}
	return nil, state.ErrNotFound
}

func (sr *stubReviews) ApproveReview(_ context.Context, jobID, _, _ string) error {
	if sr.detail == nil || sr.detail.ChangeID != jobID {
		return state.ErrNotFound
	}
	sr.approved = append(sr.approved, jobID)
	return nil
}

func (sr *stubReviews) RejectReview(_ context.Context, jobID, _, _ string) error {
	if sr.detail == nil || sr.detail.ChangeID != jobID {
		return state.ErrNotFound
	}
	sr.rejected = append(sr.rejected, jobID)
	return nil
}

func (sr *stubReviews) ReviseReview(_ context.Context, jobID, _, comment, path string, _ int, _ string) error {
	if sr.reviseErr != nil {
		return sr.reviseErr
	}
	if strings.TrimSpace(comment) == "" {
		return ErrReviewInvalidInput
	}
	if sr.detail == nil || sr.detail.ChangeID != jobID {
		return state.ErrNotFound
	}
	sr.revised = append(sr.revised, jobID+":"+path+":"+comment)
	return nil
}

func TestMarkdownRendererXSSBluemondayExternalImageStripAndRelativeLinkRewrite(t *testing.T) {
	r := NewMarkdownRenderer()
	src := strings.Join([]string{
		"# Storage Engine",
		"",
		`<script>alert("xss")</script>`,
		"",
		`<img src="x" onerror="alert(1)">`,
		"",
		`<svg onload="alert(2)"></svg>`,
		"",
		`[BadJS](javascript:alert(3)) and [BadData](data:text/html,<script>alert(4)</script>)`,
		"",
		`![ExternalBeacon](https://attacker.example/leak.png)`,
		"",
		`![ProtoRelBeacon](//attacker.example/leak2.png)`,
		"",
		`![TraversalImg](../../../etc/passwd)`,
		"",
		`![UnroutedDiagram](../../blobs/arch.png)`,
		"",
		`![LocalDiagram](../../blobs/sha256/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789)`,
		"",
		`See [PostgreSQL](../entities/postgres.md#mvcc), [Anchor](#top), and [Docs](https://www.postgresql.org/docs/).`,
		"",
		"| Col A | Col B |",
		"| :--- | :--- |",
		"| 1 | 2 |",
	}, "\n")

	htmlOut := string(r.Render("wiki/concepts/storage.md", []byte(src)))

	for _, forbidden := range []string{
		"<script",
		"onerror",
		"onload",
		"<svg",
		"javascript:",
		"data:text/html",
		"attacker.example",
		"/etc/passwd",
	} {
		if strings.Contains(strings.ToLower(htmlOut), forbidden) {
			t.Fatalf("XSS or external image bypass %q survived sanitization:\n%s", forbidden, htmlOut)
		}
	}
	if strings.Contains(htmlOut, `/blobs/arch.png`) {
		t.Fatalf("expected non-content-addressed /blobs/arch.png stripped, got:\n%s", htmlOut)
	}
	if !strings.Contains(htmlOut, `src="/blobs/sha256/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"`) {
		t.Fatalf("expected content-addressed blob image rewritten, got:\n%s", htmlOut)
	}
	if !strings.Contains(htmlOut, `href="/wiki/entities/postgres.md#mvcc"`) {
		t.Fatalf("expected relative internal link rewritten to /wiki/entities/postgres.md#mvcc, got:\n%s", htmlOut)
	}
	if !strings.Contains(htmlOut, "https://www.postgresql.org/docs/") || !strings.Contains(htmlOut, "<table>") {
		t.Fatalf("expected external link and GFM table preserved:\n%s", htmlOut)
	}
}

func TestWebUIHandlersCSPAuthCSRFWikiSearchReviewsTokensAndOAuthClients(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	if _, err := index.BootstrapRepo(ctx, repoDir, true); err != nil {
		t.Fatal(err)
	}

	// Seed a raw source and two linked wiki pages, then index.
	rawRel := "raw/2026/12/pg-notes--a1b2c3d4.md"
	rawHdr, _ := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		IngestedAt: "2026-12-31T00:00:00Z", SubmittedBy: "pat:owner", Title: "PG Notes", TrustLevel: auth.TrustOwnerTrusted,
	})
	_ = markdown.WriteFileAtomic(filepath.Join(repoDir, filepath.FromSlash(rawRel)), append(rawHdr, []byte("Raw source body.\n")...))

	mvccHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"mvcc"}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "MVCC concurrency overview.", Tags: []string{"db"}, Title: "MVCC", Type: "concept", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(repoDir, "wiki/concepts/mvcc.md"),
		append(mvccHdr, []byte("# MVCC\n\nSnapshot isolation in [Postgres](../entities/postgres.md).\n")...))

	pgHdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
		Aliases: []string{"postgres"}, Created: "2026-12-31", Sources: []string{"../../" + rawRel},
		Status: "active", Summary: "PostgreSQL database.", Tags: []string{"db"}, Title: "Postgres", Type: "entity", Updated: "2026-12-31",
	})
	_ = markdown.WriteFileAtomic(filepath.Join(repoDir, "wiki/entities/postgres.md"),
		append(pgHdr, []byte("# Postgres\n\nImplements [MVCC](../concepts/mvcc.md).\n")...))

	_, _ = index.GenerateIndices(repoDir)

	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if err := idxDB.RebuildFull(ctx, repoDir, "sha-init"); err != nil {
		t.Fatal(err)
	}

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()
	_, _, _ = stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat:owner",
		AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, Summary: "Pending MVCC note",
		PayloadJSON: `{}`, TargetPaths: []string{"wiki/concepts/mvcc.md"},
	})

	oauthAS, err := oauth.NewServer(ctx, oauth.Config{
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
	})
	if err != nil {
		t.Fatal(err)
	}

	sessStub := &stubWebSession{configured: true}
	revStub := &stubReviews{
		items: []ReviewItem{{
			ChangeID: "rev-job-1", Status: state.StatusAwaitingHuman, EffectiveTrust: auth.TrustExternalUntrusted,
			Summary: "Review MVCC", PRBranch: "review/rev-job-1", PRNumber: 12, PRURL: "https://github.com/acme/wiki/pull/12",
		}},
		detail: &ReviewDetail{
			ReviewItem: ReviewItem{
				ChangeID: "rev-job-1", Status: state.StatusAwaitingHuman, EffectiveTrust: auth.TrustExternalUntrusted,
				SubmittedBy: "pat:ext", Provider: "pat:ext", Summary: "Review MVCC", PRBranch: "review/rev-job-1",
				PRURL: "https://github.com/acme/wiki/pull/12", ReviewNotes: "Escalated",
			},
			BaseCommit: "sha0", ReviewCommit: "sha1", ReviewerSummary: "Check citations",
			ReviewerFindings: []workerapi.ReviewerFinding{{Severity: "warn", Path: "wiki/concepts/mvcc.md", Issue: "Verify ref"}},
			UnifiedDiff:      "+added line\n",
		},
	}

	webH := NewHandler(Config{
		RepoRoot:      repoDir,
		PublicBaseURL: "https://wiki.example.com",
		IndexDB:       idxDB,
		StateDB:       stDB,
		OAuthServer:   oauthAS,
		Reviews:       revStub,
		Sessions:      sessStub,
	})

	// 1. Static assets & unauthenticated redirect + CSP verification.
	for _, asset := range []string{"/static/app.css", "/static/app.js", "/login"} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+asset, nil)
		webH.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") != StrictCSPHeader {
			t.Fatalf("GET %s = %d csp=%q", asset, rec.Code, rec.Header().Get("Content-Security-Policy"))
		}
	}
	unauthRoot := httptest.NewRecorder()
	reqRoot, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/", nil)
	webH.ServeHTTP(unauthRoot, reqRoot)
	if unauthRoot.Code != http.StatusFound || unauthRoot.Header().Get("Location") != "/login" {
		t.Fatalf("expected unauthenticated GET / -> 302 /login, got %d %s", unauthRoot.Code, unauthRoot.Header().Get("Location"))
	}

	// 2. Sign in as owner and verify GET routes: /, /login (redirects to /), /wiki/..., /raw/..., /schema/..., /search, /reviews, /admin/jobs.
	sessStub.sess = &auth.SessionView{
		Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-web-tok", ExpiresAt: time.Now().Add(time.Hour),
	}
	loginWhenAuthed := httptest.NewRecorder()
	reqLogin, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/login", nil)
	webH.ServeHTTP(loginWhenAuthed, reqLogin)
	if loginWhenAuthed.Code != http.StatusFound || loginWhenAuthed.Header().Get("Location") != "/" {
		t.Fatalf("expected authenticated /login -> 302 /, got %d", loginWhenAuthed.Code)
	}

	for _, tc := range []struct {
		path       string
		wantSubstr string
	}{
		{"/", "owner@example.com"},
		{"/wiki/concepts/mvcc.md", "Pending MVCC note"},
		{"/" + rawRel, "Raw source body."},
		{"/schema/SCHEMA.md", "Schema"},
		{"/search?q=mvcc", "MVCC concurrency overview."},
		{"/reviews", "rev-job-1"},
		{"/reviews/rev-job-1", "added line"},
		{"/admin/jobs", "Pending MVCC note"},
		{"/admin/tokens", "Mint Personal Access Token"},
		{"/admin/clients", "Register Static OAuth 2.1 Client"},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+tc.path, nil)
		webH.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.wantSubstr) {
			t.Fatalf("GET %s = %d (want %q), body:\n%s", tc.path, rec.Code, tc.wantSubstr, rec.Body.String())
		}
		if rec.Header().Get("Content-Security-Policy") != StrictCSPHeader {
			t.Fatalf("missing StrictCSPHeader on %s", tc.path)
		}
	}

	// Non-existent / non-.md wiki path returns 404.
	for _, badPath := range []string{"/wiki/concepts/missing.md", "/wiki/concepts/file.txt", "/reviews/missing-id"} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+badPath, nil)
		webH.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", badPath, rec.Code)
		}
	}

	// 3. CSRF & cross-site POST enforcement, then valid POSTs for PAT create/revoke, OAuth client create/revoke, and Review approve/reject!
	doPost := func(target string, form url.Values, csrf, secFetch string) *httptest.ResponseRecorder {
		if csrf != "" {
			form.Set("csrf_token", csrf)
		}
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com"+target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		if secFetch != "" {
			req.Header.Set("Sec-Fetch-Site", secFetch)
		}
		webH.ServeHTTP(rec, req)
		return rec
	}

	if r := doPost("/admin/tokens", url.Values{"label": {"bad-csrf"}}, "wrong-csrf", ""); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong CSRF, got %d", r.Code)
	}
	if r := doPost("/admin/tokens", url.Values{"label": {"cross"}}, "csrf-web-tok", "cross-site"); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", r.Code)
	}

	// Mint PAT via Web UI -> displays lectern_pat_* once -> revoke PAT via Web UI!
	patCreateRec := doPost("/admin/tokens", url.Values{
		"label":       {"webui-pat"},
		"scopes":      {"wiki:read,wiki:propose"},
		"trust_level": {auth.TrustExternalUntrusted},
	}, "csrf-web-tok", "same-origin")
	if patCreateRec.Code != http.StatusOK || !strings.Contains(patCreateRec.Body.String(), "lectern_pat_") {
		t.Fatalf("POST /admin/tokens = %d %s", patCreateRec.Code, patCreateRec.Body.String())
	}
	pats, _ := stDB.ListPATs(ctx)
	if len(pats) != 1 {
		t.Fatalf("expected 1 PAT in state.db, got %d", len(pats))
	}
	patRevRec := doPost("/admin/tokens/"+pats[0].ID+"/revoke", url.Values{}, "csrf-web-tok", "same-origin")
	if patRevRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/tokens/{id}/revoke = %d", patRevRec.Code)
	}

	// Register confidential static OAuth client via Web UI -> displays lectern_cs_* secret -> revoke client via Web UI!
	clCreateRec := doPost("/admin/clients", url.Values{
		"client_id":     {"webui-connector"},
		"client_name":   {"WebUI Connector"},
		"redirect_uris": {"https://connector.example.com/cb"},
		"scopes":        {"wiki:read,wiki:propose,offline_access"},
		"confidential":  {"true"},
	}, "csrf-web-tok", "same-origin")
	if clCreateRec.Code != http.StatusOK || !strings.Contains(clCreateRec.Body.String(), "lectern_cs_") {
		t.Fatalf("POST /admin/clients = %d %s", clCreateRec.Code, clCreateRec.Body.String())
	}
	clRevRec := doPost("/admin/clients/revoke", url.Values{"client_id": {"webui-connector"}}, "csrf-web-tok", "same-origin")
	if clRevRec.Code != http.StatusSeeOther || !oauthAS.Revocations.IsRevoked(time.Now(), "", "", "webui-connector") {
		t.Fatalf("expected webui-connector immediately revoked in OAuth RevocationCache: code=%d", clRevRec.Code)
	}

	// Approve, Reject & Revise Tier C review via Web UI.
	revStub.detail.T1Diagnostics = []markdown.Diagnostic{{RuleID: "T1-LINKS", Path: "wiki/concepts/mvcc.md", Severity: markdown.SeverityWarn, Message: "unresolved red link"}}
	revStub.detail.PRComments = []workerapi.PRCommentView{{Kind: "owner_review", ID: 1, Path: "wiki/concepts/mvcc.md", Line: 4, Body: "Tighten wording"}}
	revDetailRec := httptest.NewRecorder()
	revDetailReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/reviews/rev-job-1", nil)
	webH.ServeHTTP(revDetailRec, revDetailReq)
	detailHTML := revDetailRec.Body.String()
	for _, want := range []string{"Tier 1 Diagnostics", "unresolved red link", "Revision Instructions", "Tighten wording", "Request Worker Revision", `action="/reviews/rev-job-1/revise"`} {
		if revDetailRec.Code != http.StatusOK || !strings.Contains(detailHTML, want) {
			t.Fatalf("GET /reviews/rev-job-1 missing %q (code=%d)", want, revDetailRec.Code)
		}
	}
	if strings.Contains(detailHTML, "style=") {
		t.Fatalf("review_detail template must not emit inline styles")
	}
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"Please revise"}, "expected_review_commit": {"aaa111"}}, "bad-csrf", "same-origin"); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad CSRF for revise, got %d", r.Code)
	}
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"ok"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing expected_review_commit for revise, got %d", r.Code)
	}
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"ok"}, "line": {"-1"}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative line for revise, got %d", r.Code)
	}
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {" "}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty comment for revise, got %d", r.Code)
	}
	if r := doPost("/reviews/missing/revise", url.Values{"comment": {"ok"}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing review revise, got %d", r.Code)
	}
	revStub.reviseErr = ErrReviewConflict
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"ok"}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 on conflict review revise, got %d", r.Code)
	}
	revStub.reviseErr = errors.New("unexpected backend error")
	if r := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"ok"}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusInternalServerError {
		t.Fatalf("R10-P1-2: expected 500 on unexpected review revise error, got %d", r.Code)
	}
	revStub.reviseErr = nil
	revPostRec := doPost("/reviews/rev-job-1/revise", url.Values{"comment": {"Please expand"}, "path": {"wiki/concepts/mvcc.md"}, "line": {"2"}, "expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin")
	if revPostRec.Code != http.StatusSeeOther || revPostRec.Header().Get("Location") != "/admin/jobs/rev-job-1" || len(revStub.revised) != 1 {
		t.Fatalf("POST /reviews/rev-job-1/revise = %d loc=%q revised=%v", revPostRec.Code, revPostRec.Header().Get("Location"), revStub.revised)
	}

	if r := doPost("/reviews/rev-job-1/approve", url.Values{}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing expected_review_commit for approve, got %d", r.Code)
	}
	appRec := doPost("/reviews/rev-job-1/approve", url.Values{"expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin")
	if appRec.Code != http.StatusSeeOther || len(revStub.approved) != 1 {
		t.Fatalf("POST /reviews/rev-job-1/approve = %d approved=%v", appRec.Code, revStub.approved)
	}
	rejRec := doPost("/reviews/rev-job-1/reject", url.Values{"reason": {"outdated"}}, "csrf-web-tok", "same-origin")
	if rejRec.Code != http.StatusSeeOther || len(revStub.rejected) != 1 {
		t.Fatalf("POST /reviews/rev-job-1/reject = %d rejected=%v", rejRec.Code, revStub.rejected)
	}

	// Error & validation branches on POST mutations (bad PAT label, bad client redirect_uri, unknown review approve/reject, unauthenticated POST).
	if r := doPost("/admin/tokens", url.Values{"label": {""}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty PAT label, got %d", r.Code)
	}
	if r := doPost("/admin/clients", url.Values{"client_id": {"x"}, "redirect_uris": {"http://bad.example/cb"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid OAuth redirect_uri, got %d", r.Code)
	}
	if r := doPost("/reviews/missing/approve", url.Values{"expected_review_commit": {"aaa111"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing review approve, got %d", r.Code)
	}
	if r := doPost("/reviews/missing/reject", url.Values{}, "csrf-web-tok", "same-origin"); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing review reject, got %d", r.Code)
	}
	sessStub.sess = nil
	if r := doPost("/admin/tokens", url.Values{"label": {"x"}}, "csrf-web-tok", "same-origin"); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST, got %d", r.Code)
	}

	// Nil-dependency handler guard branches.
	bareH := NewHandler(Config{RepoRoot: t.TempDir(), PublicBaseURL: "https://wiki.example.com"})
	bareRec := httptest.NewRecorder()
	bareReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/", nil)
	bareH.ServeHTTP(bareRec, bareReq)
	if bareRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from bare handler GET /, got %d", bareRec.Code)
	}
	barePostRec := httptest.NewRecorder()
	barePostReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/tokens", nil)
	barePostReq.Header.Set("Origin", "https://wiki.example.com")
	bareH.ServeHTTP(barePostRec, barePostReq)
	if barePostRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from bare handler POST, got %d", barePostRec.Code)
	}
	_ = os.RemoveAll(repoDir)
}

func TestM4WebAuditRegressions(t *testing.T) {
	ctx := context.Background()

	// 1. M4-P1-6: Strip ?query before path.Clean in resolveRepoHref, strip unrouted /blobs/arch.png,
	//    and allow content-addressed /blobs/sha256/<64-hex> image embeds.
	r := NewMarkdownRenderer()
	const pngSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	md := strings.Join([]string{
		`[QueryLink](../entities/postgres.md?q=/../../raw/2026/12/secret.md#sec)`,
		"",
		`![Unrouted](../../blobs/arch.png)`,
		"",
		`![ContentAddressed](../../blobs/sha256/` + pngSHA + `)`,
	}, "\n")
	out := string(r.Render("wiki/concepts/storage.md", []byte(md)))
	if !strings.Contains(out, `href="/wiki/entities/postgres.md#sec"`) {
		t.Fatalf("M4-P1-6: expected ?query traversal stripped before path.Clean, got:\n%s", out)
	}
	if strings.Contains(out, `/blobs/arch.png`) {
		t.Fatalf("M4-P1-6: expected unrouted /blobs/arch.png stripped, got:\n%s", out)
	}
	if !strings.Contains(out, `src="/blobs/sha256/`+pngSHA+`"`) {
		t.Fatalf("M4-P1-6: expected content-addressed blob image rewritten, got:\n%s", out)
	}

	// 2. Authenticated GET /blobs/sha256/{hash}, client trust_level + static re-add, PAT ttl, and /admin/jobs/{id} events view!
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	blobStore, err := blobs.NewStore(blobs.Opts{
		Root:         t.TempDir(),
		AllowedMIMEs: []string{"image/png", "application/pdf"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Minimal valid 1x1 PNG header + data so http.DetectContentType returns image/png.
	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde")
	pngRes, err := blobStore.PutStream(ctx, strings.NewReader(string(pngBytes)), "image/png")
	if err != nil {
		t.Fatal(err)
	}
	pdfRes, err := blobStore.PutStream(ctx, strings.NewReader("%PDF-1.7 test"), "application/pdf")
	if err != nil {
		t.Fatal(err)
	}

	sessStub := &stubWebSession{
		configured: true,
		sess:       &auth.SessionView{Subject: "owner-1", Email: "owner@example.com", CSRFToken: "csrf-reg"},
	}
	oauthAS, err := oauth.NewServer(ctx, oauth.Config{
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		BlobStore:     blobStore,
		OAuthServer:   oauthAS,
		Sessions:      sessStub,
	})

	// PNG blob serves 200 with sandbox CSP + ETag, honors If-None-Match (304); PDF blob returns 415 on inline image route; missing blob returns 404.
	pngRec := httptest.NewRecorder()
	pngReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/blobs/sha256/"+pngRes.BlobSHA256, nil)
	h.ServeHTTP(pngRec, pngReq)
	wantETag := `"` + pngRes.BlobSHA256 + `"`
	if pngRec.Code != http.StatusOK || pngRec.Header().Get("Content-Type") != "image/png" || !strings.Contains(pngRec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("GET /blobs/sha256/<png> = %d ct=%q csp=%q", pngRec.Code, pngRec.Header().Get("Content-Type"), pngRec.Header().Get("Content-Security-Policy"))
	}
	if pngRec.Header().Get("ETag") != wantETag {
		t.Fatalf("M5-P1-4: expected ETag %s, got %q", wantETag, pngRec.Header().Get("ETag"))
	}
	notModRec := httptest.NewRecorder()
	notModReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/blobs/sha256/"+pngRes.BlobSHA256, nil)
	notModReq.Header.Set("If-None-Match", wantETag)
	h.ServeHTTP(notModRec, notModReq)
	if notModRec.Code != http.StatusNotModified {
		t.Fatalf("M5-P1-4: expected 304 Not Modified for matching ETag, got %d", notModRec.Code)
	}
	pdfRec := httptest.NewRecorder()
	pdfReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/blobs/sha256/"+pdfRes.BlobSHA256, nil)
	h.ServeHTTP(pdfRec, pdfReq)
	if pdfRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for non-image PDF blob on /blobs/sha256/, got %d", pdfRec.Code)
	}
	missBlobRec := httptest.NewRecorder()
	missBlobReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/blobs/sha256/badhash", nil)
	h.ServeHTTP(missBlobRec, missBlobReq)
	if missBlobRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for invalid blob hash, got %d", missBlobRec.Code)
	}

	// PAT creation with optional TTL + invalid TTL check.
	postWeb := func(target string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf_token", "csrf-reg")
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com"+target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		h.ServeHTTP(rec, req)
		return rec
	}
	if rBadTTL := postWeb("/admin/tokens", url.Values{"label": {"ttl-bad"}, "scopes": {"wiki:read"}, "trust_level": {"external_untrusted"}, "ttl": {"not-a-dur"}}); rBadTTL.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid PAT ttl, got %d", rBadTTL.Code)
	}
	if rGoodTTL := postWeb("/admin/tokens", url.Values{"label": {"ttl-ok"}, "scopes": {"wiki:read"}, "trust_level": {"owner_trusted"}, "ttl": {"720h"}}); rGoodTTL.Code != http.StatusOK {
		t.Fatalf("expected 200 on PAT with ttl=720h, got %d %s", rGoodTTL.Code, rGoodTTL.Body.String())
	}

	// Static client create -> revoke -> re-add (M4-P1-1 clears RevocationCache) -> trust update (M4-P1-6).
	if rC1 := postWeb("/admin/clients", url.Values{"client_id": {"readd-ui"}, "client_name": {"UI C1"}, "redirect_uris": {"https://c.example/cb"}, "scopes": {"wiki:read"}, "trust_level": {"external_untrusted"}}); rC1.Code != http.StatusOK {
		t.Fatalf("POST /admin/clients = %d", rC1.Code)
	}
	if rRev := postWeb("/admin/clients/revoke", url.Values{"client_id": {"readd-ui"}}); rRev.Code != http.StatusSeeOther || !oauthAS.Revocations.IsRevoked(time.Now(), "", "", "readd-ui") {
		t.Fatalf("expected readd-ui revoked in RevocationCache")
	}
	if rReAdd := postWeb("/admin/clients", url.Values{"client_id": {"readd-ui"}, "client_name": {"UI C1 Re"}, "redirect_uris": {"https://c.example/cb"}, "scopes": {"wiki:read"}, "trust_level": {"external_untrusted"}}); rReAdd.Code != http.StatusOK || oauthAS.Revocations.IsRevoked(time.Now(), "", "", "readd-ui") {
		t.Fatalf("M4-P1-1: expected re-adding static client via Web UI to unrevoke RevocationCache, code=%d", rReAdd.Code)
	}
	if rTrust := postWeb("/admin/clients/trust", url.Values{"client_id": {"readd-ui"}, "trust_level": {"owner_trusted"}}); rTrust.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/clients/trust = %d %s", rTrust.Code, rTrust.Body.String())
	}
	clAfter, err := stDB.GetOAuthClient(ctx, "readd-ui")
	if err != nil || clAfter.TrustLevel != auth.TrustOwnerTrusted {
		t.Fatalf("expected trust elevated to owner_trusted, got %+v (%v)", clAfter, err)
	}

	// RenderConsent renders unified Web UI consent view with strict CSP and AEAD consent_token.
	consentRec := httptest.NewRecorder()
	h.RenderConsent(consentRec, nil, oauth.ConsentData{
		ClientID:     "readd-ui",
		ClientName:   "UI C1 Re",
		TrustLevel:   "owner_trusted",
		CSRFToken:    "csrf-reg",
		ConsentToken: "sealed-tok-123",
	})
	if consentRec.Code != http.StatusOK || consentRec.Header().Get("Content-Security-Policy") != StrictCSPHeader || consentRec.Header().Get("Referrer-Policy") != "same-origin" || !strings.Contains(consentRec.Body.String(), "sealed-tok-123") {
		t.Fatalf("RenderConsent = %d csp=%q rp=%q body=%s", consentRec.Code, consentRec.Header().Get("Content-Security-Policy"), consentRec.Header().Get("Referrer-Policy"), consentRec.Body.String())
	}

	// Enqueue job + check /admin/jobs/{id} renders job_events log (and missing job returns 404).
	jobRec, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType:     state.JobTypeProposeKnowledge,
		SubmittedBy: "owner",
		Provider:    "cli",
		AuthMethod:  "pat",
		TrustLevel:  auth.TrustOwnerTrusted,
		Summary:     "Event log detail test",
		PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := stDB.MarkJobAwaitingHuman(ctx, jobRec.ID, "server", "review/"+jobRec.ID, "https://github.com/acme/wiki/pull/1", 1, "blocker: contradictory claim"); err != nil {
		t.Fatal(err)
	}
	jobDetailRec := httptest.NewRecorder()
	jobDetailReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs/"+jobRec.ID, nil)
	h.ServeHTTP(jobDetailRec, jobDetailReq)
	if jobDetailRec.Code != http.StatusOK || !strings.Contains(jobDetailRec.Body.String(), "enqueued") || !strings.Contains(jobDetailRec.Body.String(), "Review Notes") || !strings.Contains(jobDetailRec.Body.String(), "blocker: contradictory claim") {
		t.Fatalf("M4-P1-6: expected /admin/jobs/{id} detail page with job_events and ReviewNotes, got %d:\n%s", jobDetailRec.Code, jobDetailRec.Body.String())
	}
	missJobRec := httptest.NewRecorder()
	missJobReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs/missing-id", nil)
	h.ServeHTTP(missJobRec, missJobReq)
	if missJobRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing /admin/jobs/{id}, got %d", missJobRec.Code)
	}
}

type stubConsolidation struct {
	batches       []state.ConsolidationBatch
	quarantined   []state.ConsolidationTargetFailure
	unquarantined []string
	calls         []bool
	err           error
}

func (sc *stubConsolidation) EvaluateRunningBatches(_ context.Context) {}

func (sc *stubConsolidation) TriggerConsolidation(_ context.Context, force bool) (string, int, error) {
	sc.calls = append(sc.calls, force)
	if sc.err != nil {
		return "", 0, sc.err
	}
	return "enqueued", 1, nil
}

func (sc *stubConsolidation) ListConsolidationBatches(_ context.Context, _ int) ([]state.ConsolidationBatch, error) {
	return sc.batches, nil
}

func (sc *stubConsolidation) ListQuarantinedTargets(_ context.Context) ([]state.ConsolidationTargetFailure, error) {
	return sc.quarantined, nil
}

func (sc *stubConsolidation) UnquarantineTarget(_ context.Context, targetKey string) error {
	if sc.err != nil {
		return sc.err
	}
	sc.unquarantined = append(sc.unquarantined, targetKey)
	return nil
}

func TestWebUIConsolidationTriggerAndBatchTable(t *testing.T) {
	ctx := context.Background()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	sess := &stubWebSession{
		configured: true,
		sess: &auth.SessionView{
			Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-cons", ExpiresAt: time.Now().Add(time.Hour),
		},
	}

	// Without Consolidation backend wired, POST /admin/consolidate returns 503.
	hNil := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Sessions:      sess,
	})
	rec503 := httptest.NewRecorder()
	req503, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate", strings.NewReader("csrf_token=csrf-cons"))
	req503.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req503.Header.Set("Origin", "https://wiki.example.com")
	hNil.ServeHTTP(rec503, req503)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without consolidation backend, got %d", rec503.Code)
	}

	consStub := &stubConsolidation{
		batches: []state.ConsolidationBatch{{
			ID: "batch-1", BaseSHA: "aaaa111", TargetSHA: "bbbb222", Status: state.ConsolidationBatchCompleted, CreatedAt: "2026-12-31T00:00:00Z", CompletedAt: "2026-12-31T00:01:00Z",
		}},
		quarantined: []state.ConsolidationTargetFailure{{
			TargetKey: "q-key-1", FailureCount: 3, QuarantinedAt: "2026-12-31T00:02:00Z", LastError: "boom",
		}},
	}
	h := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Consolidation: consStub,
		Sessions:      sess,
	})

	// GET /admin/jobs renders trigger form and sub-tabs with counts; batches/quarantined render under their tabs.
	jobsRec := httptest.NewRecorder()
	jobsReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs", nil)
	h.ServeHTTP(jobsRec, jobsReq)
	if jobsRec.Code != http.StatusOK || !strings.Contains(jobsRec.Body.String(), "Run Incremental Consolidation") || !strings.Contains(jobsRec.Body.String(), "Consolidation Batches (1)") || !strings.Contains(jobsRec.Body.String(), "Quarantined (1)") {
		t.Fatalf("GET /admin/jobs missing consolidation/quarantine tabs: %d\n%s", jobsRec.Code, jobsRec.Body.String())
	}
	batchRec := httptest.NewRecorder()
	batchReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs?tab=batches", nil)
	h.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusOK || !strings.Contains(batchRec.Body.String(), "batch-1") {
		t.Fatalf("GET /admin/jobs?tab=batches missing batch-1: %d", batchRec.Code)
	}
	qRec := httptest.NewRecorder()
	qReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs?tab=quarantined", nil)
	h.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusOK || !strings.Contains(qRec.Body.String(), "q-key-1") {
		t.Fatalf("GET /admin/jobs?tab=quarantined missing q-key-1: %d", qRec.Code)
	}

	// Missing CSRF token -> 403.
	badRec := httptest.NewRecorder()
	badReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate", strings.NewReader(""))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.Header.Set("Origin", "https://wiki.example.com")
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 missing CSRF, got %d", badRec.Code)
	}

	// Valid CSRF incremental and forced triggers -> 303 /admin/jobs.
	for _, tc := range []struct {
		body      string
		wantForce bool
	}{
		{"csrf_token=csrf-cons", false},
		{"csrf_token=csrf-cons&force=true", true},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/jobs" {
			t.Fatalf("POST /admin/consolidate (%s) = %d %s", tc.body, rec.Code, rec.Header().Get("Location"))
		}
		if consStub.calls[len(consStub.calls)-1] != tc.wantForce {
			t.Fatalf("expected force=%v, got %v", tc.wantForce, consStub.calls[len(consStub.calls)-1])
		}
	}

	// Planner error -> 500.
	consStub.err = context.DeadlineExceeded
	errRec := httptest.NewRecorder()
	errReq, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate", strings.NewReader("csrf_token=csrf-cons"))
	errReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	errReq.Header.Set("Origin", "https://wiki.example.com")
	h.ServeHTTP(errRec, errReq)
	if errRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on consolidation error, got %d", errRec.Code)
	}
	// Unquarantine POST: 503 nil backend, 403 missing CSRF, 303 valid, 500 error.
	uq503 := httptest.NewRecorder()
	uqReq503, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate/unquarantine", strings.NewReader("csrf_token=csrf-cons&target_key=q-key-1"))
	uqReq503.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	uqReq503.Header.Set("Origin", "https://wiki.example.com")
	hNil.ServeHTTP(uq503, uqReq503)
	if uq503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 unquarantine without backend, got %d", uq503.Code)
	}
	consStub.err = nil
	uqOK := httptest.NewRecorder()
	uqReqOK, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate/unquarantine", strings.NewReader("csrf_token=csrf-cons&target_key=q-key-1"))
	uqReqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	uqReqOK.Header.Set("Origin", "https://wiki.example.com")
	h.ServeHTTP(uqOK, uqReqOK)
	if uqOK.Code != http.StatusSeeOther || len(consStub.unquarantined) != 1 || consStub.unquarantined[0] != "q-key-1" {
		t.Fatalf("POST /admin/consolidate/unquarantine = %d unq=%v", uqOK.Code, consStub.unquarantined)
	}
	consStub.err = context.DeadlineExceeded
	uqErr := httptest.NewRecorder()
	uqReqErr, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/consolidate/unquarantine", strings.NewReader("csrf_token=csrf-cons&target_key=q-key-1"))
	uqReqErr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	uqReqErr.Header.Set("Origin", "https://wiki.example.com")
	h.ServeHTTP(uqErr, uqReqErr)
	if uqErr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on unquarantine error, got %d", uqErr.Code)
	}
}

type stubJobAdmin struct {
	calls []string
	err   error
}

func (s *stubJobAdmin) RequeueFailedJob(_ context.Context, jobID, actor string) error {
	s.calls = append(s.calls, jobID+":"+actor)
	return s.err
}

type stateDBJobAdmin struct {
	db *state.DB
}

func (a *stateDBJobAdmin) RequeueFailedJob(ctx context.Context, jobID, actor string) error {
	_, err := a.db.RequeueFailedJob(ctx, jobID, actor)
	return err
}

func TestWebUIPrefsAgentsGuidesParityAndRequeueFailedJob(t *testing.T) {
	ctx := context.Background()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	// 1. Byte-for-byte parity between embedded guides and canonical repo docs/skill.
	for embedded, repoRel := range map[string]string{
		embeddedSkillMD:           "../../skills/lectern-wiki/SKILL.md",
		embeddedAgentSystemPrompt: "../../docs/prompts/agent-system-prompt.md",
		embeddedChatDistillPrompt: "../../docs/prompts/chat-distillation-prompt.md",
	} {
		disk, rerr := os.ReadFile(repoRel)
		if rerr != nil {
			t.Fatalf("read %s: %v", repoRel, rerr)
		}
		if string(disk) != embedded {
			t.Fatalf("embedded guide out of sync with %s", repoRel)
		}
	}
	if got := renderGuide(guideHostPlaceholder+"/mcp", ""); got != guideHostPlaceholder+"/mcp" {
		t.Fatalf("renderGuide empty base = %q", got)
	}
	if got := resolvePublicMCPURL(""); got != guideHostPlaceholder+"/mcp" {
		t.Fatalf("resolvePublicMCPURL empty base = %q", got)
	}

	sess := &stubWebSession{
		configured: true,
		sess: &auth.SessionView{
			Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-feat", ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	h := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		JobAdmin:      &stateDBJobAdmin{db: stDB},
		Sessions:      sess,
	})

	// 2. /static/prefs.js served with strict CSP.
	prefsRec := httptest.NewRecorder()
	prefsReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/static/prefs.js", nil)
	h.ServeHTTP(prefsRec, prefsReq)
	if prefsRec.Code != http.StatusOK || prefsRec.Header().Get("Content-Security-Policy") != StrictCSPHeader || !strings.Contains(prefsRec.Body.String(), "LecternSettings") {
		t.Fatalf("GET /static/prefs.js = %d csp=%q", prefsRec.Code, prefsRec.Header().Get("Content-Security-Policy"))
	}

	// 3. /agents and /agents/skill.md interpolate PublicBaseURL with strict CSP and no inline CSS/JS.
	agentsRec := httptest.NewRecorder()
	agentsReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/agents", nil)
	h.ServeHTTP(agentsRec, agentsReq)
	agentsHTML := agentsRec.Body.String()
	for _, want := range []string{
		"https://wiki.example.com/mcp",
		`data-copy-target="guide-system-prompt-raw"`,
		`data-copy-target="guide-skill-md-raw"`,
		`data-copy-target="guide-distill-prompt-raw"`,
		`data-md-switch="formatted"`,
		`data-md-switch="raw"`,
		`href="/agents/skill.md"`,
		`data-theme-select`,
		`<script src="/static/prefs.js"></script>`,
	} {
		if agentsRec.Code != http.StatusOK || !strings.Contains(agentsHTML, want) {
			t.Fatalf("GET /agents missing %q (code=%d)", want, agentsRec.Code)
		}
	}
	if strings.Contains(agentsHTML, "style=") || strings.Contains(agentsHTML, "<script>") {
		t.Fatalf("GET /agents emitted inline style= or inline <script>")
	}
	if agentsRec.Header().Get("Content-Security-Policy") != StrictCSPHeader {
		t.Fatalf("GET /agents missing StrictCSPHeader")
	}

	skillRec := httptest.NewRecorder()
	skillReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/agents/skill.md", nil)
	h.ServeHTTP(skillRec, skillReq)
	if skillRec.Code != http.StatusOK ||
		skillRec.Header().Get("Content-Disposition") != `attachment; filename="SKILL.md"` ||
		!strings.Contains(skillRec.Body.String(), "https://wiki.example.com/mcp") {
		t.Fatalf("GET /agents/skill.md = %d cd=%q", skillRec.Code, skillRec.Header().Get("Content-Disposition"))
	}

	// 4. Create one failed job (enqueued + claimed + quarantined) and one queued job to verify Requeue UI visibility & POST behavior.
	jFailed, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Boom job", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w-fail", Roles: []string{"compile"}, LeaseDuration: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := stDB.MarkJobSecretQuarantined(ctx, jFailed.ID, "server", state.StatusFailed, "boom err", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	jQueued, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Still queued", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	jobsRec := httptest.NewRecorder()
	jobsReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs", nil)
	h.ServeHTTP(jobsRec, jobsReq)
	jobsHTML := jobsRec.Body.String()
	if !strings.Contains(jobsHTML, "/admin/jobs/"+jFailed.ID+"/requeue") || strings.Contains(jobsHTML, "/admin/jobs/"+jQueued.ID+"/requeue") {
		t.Fatalf("expected requeue form only for failed job on /admin/jobs:\n%s", jobsHTML)
	}

	failDetailRec := httptest.NewRecorder()
	failDetailReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/admin/jobs/"+jFailed.ID, nil)
	h.ServeHTTP(failDetailRec, failDetailReq)
	if !strings.Contains(failDetailRec.Body.String(), "Requeue Failed Job") || !strings.Contains(failDetailRec.Body.String(), `<script src="/static/prefs.js"></script>`) {
		t.Fatalf("expected Requeue Failed Job button & prefs.js on /admin/jobs/{id}")
	}

	// Verify prefs.js is included on /login, /, /search, and RenderConsent.
	for _, p := range []string{"/", "/search?q=x"} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+p, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<script src="/static/prefs.js"></script>`) {
			t.Fatalf("GET %s missing prefs.js script tag (code=%d)", p, rec.Code)
		}
	}
	sess.sess = nil
	loginRec := httptest.NewRecorder()
	loginReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/login", nil)
	h.ServeHTTP(loginRec, loginReq)
	if !strings.Contains(loginRec.Body.String(), `<script src="/static/prefs.js"></script>`) {
		t.Fatalf("/login missing prefs.js script tag")
	}
	consentRec := httptest.NewRecorder()
	h.RenderConsent(consentRec, nil, oauth.ConsentData{ClientID: "c1", CSRFToken: "tok", ConsentToken: "ct"})
	if !strings.Contains(consentRec.Body.String(), `<script src="/static/prefs.js"></script>`) {
		t.Fatalf("RenderConsent missing prefs.js script tag")
	}
	sess.sess = &auth.SessionView{
		Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-feat", ExpiresAt: time.Now().Add(time.Hour),
	}

	postRequeue := func(handler *Handler, id, csrf string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf_token", csrf)
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/jobs/"+id+"/requeue", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		handler.ServeHTTP(rec, req)
		return rec
	}

	// CSRF, 404, 409, success (detail redirect), and success (list redirect via StateDB fallback).
	if r := postRequeue(h, jFailed.ID, "bad", url.Values{}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 bad CSRF, got %d", r.Code)
	}
	if r := postRequeue(h, "missing-id", "csrf-feat", url.Values{}); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing job, got %d", r.Code)
	}
	if r := postRequeue(h, jQueued.ID, "csrf-feat", url.Values{}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 non-failed job, got %d", r.Code)
	}
	if r := postRequeue(h, jFailed.ID, "csrf-feat", url.Values{}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/jobs/"+jFailed.ID {
		t.Fatalf("expected 303 to detail page, got %d loc=%q", r.Code, r.Header().Get("Location"))
	}
	// Fail again directly in DB and verify return_to=list redirects to /admin/jobs.
	if _, err := stDB.Writer.ExecContext(ctx, `UPDATE jobs SET status = ?, last_error = 'boom 2' WHERE id = ?`, state.StatusFailed, jFailed.ID); err != nil {
		t.Fatal(err)
	}
	if r := postRequeue(h, jFailed.ID, "csrf-feat", url.Values{"return_to": {"list"}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/jobs" {
		t.Fatalf("expected 303 to /admin/jobs, got %d loc=%q", r.Code, r.Header().Get("Location"))
	}

	// 503 when neither JobAdmin nor StateDB is wired.
	hNil := NewHandler(Config{RepoRoot: t.TempDir(), PublicBaseURL: "https://wiki.example.com", Sessions: sess})
	if r := postRequeue(hNil, jFailed.ID, "csrf-feat", url.Values{}); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without queue backend, got %d", r.Code)
	}

	// Custom JobAdmin backend: conflict -> 409, unexpected error -> 500, ok -> 303.
	ja := &stubJobAdmin{err: ErrJobConflict}
	hJA := NewHandler(Config{RepoRoot: t.TempDir(), PublicBaseURL: "https://wiki.example.com", JobAdmin: ja, Sessions: sess})
	if r := postRequeue(hJA, "j-1", "csrf-feat", url.Values{}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 on ErrJobConflict, got %d", r.Code)
	}
	ja.err = errors.New("db down")
	if r := postRequeue(hJA, "j-1", "csrf-feat", url.Values{}); r.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on JobAdmin error, got %d", r.Code)
	}
	ja.err = nil
	if r := postRequeue(hJA, "j-1", "csrf-feat", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on JobAdmin success, got %d", r.Code)
	}
}

func TestR11P21AndP03_CacheControlAndNoStateDBFallback(t *testing.T) {
	ctx := context.Background()
	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	sess := &stubWebSession{
		configured: true,
		sess: &auth.SessionView{
			Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-r11", ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	h := NewHandler(Config{
		RepoRoot:      t.TempDir(),
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Sessions:      sess,
	})

	for _, p := range []string{"/", "/admin/tokens", "/agents", "/agents/skill.md"} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+p, nil)
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Fatalf("R11-P2-1: GET %s Cache-Control = %q, want %q (code=%d)", p, got, "private, no-store", rec.Code)
		}
	}
	sess.sess = nil
	loginRec := httptest.NewRecorder()
	loginReq, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/login", nil)
	h.ServeHTTP(loginRec, loginReq)
	if got := loginRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("R11-P2-1: GET /login Cache-Control = %q, want %q", got, "private, no-store")
	}
	consentRec := httptest.NewRecorder()
	h.RenderConsent(consentRec, nil, oauth.ConsentData{ClientID: "c1", CSRFToken: "tok", ConsentToken: "ct"})
	if got := consentRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("R11-P2-1: RenderConsent Cache-Control = %q, want %q", got, "private, no-store")
	}

	// JobAdmin == nil MUST return 503 even when StateDB is populated.
	sess.sess = &auth.SessionView{
		Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-r11", ExpiresAt: time.Now().Add(time.Hour),
	}
	jFailed, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "No bypass", PayloadJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stDB.ClaimNextJob(ctx, state.ClaimOpts{WorkerID: "w-1", Roles: []string{"compile"}, LeaseDuration: time.Minute})
	_ = stDB.MarkJobSecretQuarantined(ctx, jFailed.ID, "server", state.StatusFailed, "boom", map[string]any{})
	form := url.Values{"csrf_token": {"csrf-r11"}}
	req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/admin/jobs/"+jFailed.ID+"/requeue", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://wiki.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("R11-P0-3: expected 503 when JobAdmin is nil even with StateDB set, got %d", rec.Code)
	}
}
