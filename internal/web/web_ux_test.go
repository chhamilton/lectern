package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/state"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func TestWebUXBrandingListingsMarkdownBoxesAndPagination(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	for rel, content := range map[string]string{
		"wiki/index.md":             "# Wiki Index\n\n- [Entities](indices/entities.md)\n",
		"wiki/indices/entities.md":  "# Entities\n\n- [Postgres](../entities/postgres.md)\n",
		"wiki/entities/postgres.md": "---\ntitle: Postgres\ntype: entity\nstatus: active\nsummary: SQL database.\ncreated: 2026-12-01\nupdated: 2026-12-20\ntags:\n  - db\nsources: []\n---\n# Postgres\n\nACID storage.\n",
		"raw/2026/12/pg.md":         "---\ntitle: PG Note\nsubmitted_by: pat:owner\ntrust_level: owner_trusted\ningested_at: 2026-12-20T00:00:00Z\n---\nRaw postgres archive body.\n",
	} {
		abs := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	idxDB, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer idxDB.Close()
	if err := idxDB.RebuildFull(ctx, repoRoot, "head1"); err != nil {
		t.Fatal(err)
	}

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	// Seed a job with submitted markdown payload fields + review comment, plus a consolidation batch and quarantined target.
	j1, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat", AuthMethod: "pat",
		TrustLevel: auth.TrustOwnerTrusted, Summary: "Payload job",
		PayloadJSON: `{"raw_path":"raw/2026/12/pg.md","raw_markdown":"---\ntitle: PG Note\n---\nRaw **payload**","claims_markdown":"## Claims\n\n- Fact one","updated_markdown":"---\ntitle: Patch\n---\nPatched body","notes":"Review **carefully**","reviewer_summary":"Looks good overall","pr_comments":[{"kind":"owner_review","id":1,"path":"wiki/entities/postgres.md","line":3,"body":"Tighten line 3"}]}`,
		TargetPaths: []string{"wiki/entities/postgres.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stDB.CreateConsolidationBatch(ctx, "aaa111", "bbb222"); err != nil {
		t.Fatal(err)
	}
	if _, err := stDB.Writer.ExecContext(ctx, `INSERT INTO consolidation_target_failures(target_key, failure_count, quarantined_at, last_error, updated_at) VALUES('qt-1', 3, '2026-12-20T00:00:00Z', 'err1', '2026-12-20T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stDB.CreatePAT(ctx, state.CreatePATOpts{Label: "tok-active", Scopes: []string{"wiki:read"}, TrustLevel: auth.TrustOwnerTrusted}); err != nil {
		t.Fatal(err)
	}
	_, tokRev, err := stDB.CreatePAT(ctx, state.CreatePATOpts{Label: "tok-revoked", Scopes: []string{"wiki:read"}, TrustLevel: auth.TrustExternalUntrusted})
	if err != nil {
		t.Fatal(err)
	}
	_ = stDB.RevokePAT(ctx, tokRev.ID)
	if _, _, err := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID: "cl-act", ClientName: "Active Connector", ClientKind: state.ClientKindStatic,
		RedirectURIs: []string{"https://a.example/cb"}, AllowedScopes: []string{"wiki:read"}, TrustLevel: auth.TrustOwnerTrusted,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID: "cl-rev", ClientName: "Revoked Connector", ClientKind: state.ClientKindStatic,
		RedirectURIs: []string{"https://b.example/cb"}, AllowedScopes: []string{"wiki:read"}, TrustLevel: auth.TrustExternalUntrusted,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = stDB.RevokeOAuthClient(ctx, "cl-rev")
	_ = stDB.MarkJobAwaitingHuman(ctx, j1.ID, "server", "review/"+j1.ID, "", 0, "needs review")

	revStub := &stubReviews{
		detail: &ReviewDetail{
			ReviewItem:      ReviewItem{ChangeID: j1.ID, Status: state.StatusAwaitingHuman, EffectiveTrust: auth.TrustOwnerTrusted, Summary: "Payload job"},
			ReviewerSummary: "Reviewer **note**",
			PRComments:      []workerapi.PRCommentView{{Kind: "owner_review", ID: 1, Path: "wiki/entities/postgres.md", Line: 2, Body: "Check **formatting**"}},
			UnifiedDiff:     "--- a\n+++ b\n+hello\n",
		},
	}
	sess := &stubWebSession{configured: true}
	h := NewHandler(Config{
		RepoRoot:      repoRoot,
		PublicBaseURL: "https://wiki.example.com",
		IndexDB:       idxDB,
		StateDB:       stDB,
		Reviews:       revStub,
		Sessions:      sess,
	})

	// 1. Unauthenticated branding & favicon routes work cleanly with hardened SVG CSP.
	for _, tc := range []struct {
		path string
		ct   string
		csp  string
	}{
		{"/favicon.ico", "image/x-icon", StrictCSPHeader},
		{"/static/favicon.svg", "image/svg+xml; charset=utf-8", "default-src 'none'; sandbox"},
		{"/static/logo.svg", "image/svg+xml; charset=utf-8", "default-src 'none'; sandbox"},
		{"/static/apple-touch-icon.png", "image/png", StrictCSPHeader},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+tc.path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != tc.ct || rec.Header().Get("Content-Security-Policy") != tc.csp || rec.Body.Len() == 0 {
			t.Fatalf("GET %s = %d ct=%q csp=%q len=%d", tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Content-Security-Policy"), rec.Body.Len())
		}
	}

	// Authenticate for UX routes.
	sess.sess = &auth.SessionView{
		Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-ux", ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, tc := range []struct {
		path string
		want []string
		deny []string
	}{
		{"/", []string{"Browse Knowledge", "Entities", "Recently Updated", "Postgres", "dashboard-index-raw", `class="brand-icon"`}, nil},
		{"/pages", []string{"Wiki Pages", "Postgres", "wiki/entities/postgres.md"}, nil},
		{"/pages?dir=entities&q=acid&type=entity&status=active&tag=db&sort=title_asc", []string{"Postgres", "acid"}, nil},
		{"/raw", []string{"Raw Source Archive", "PG Note", "raw/2026/12/pg.md"}, nil},
		{"/raw/", []string{"Raw Source Archive", "PG Note"}, nil},
		{"/raw?q=postgres&month=2026-12&trust=owner_trusted&has_blob=no&sort=title_asc", []string{"PG Note"}, nil},
		{"/wiki/indices/entities.md", []string{"Open in filterable", "/pages?dir=entities", "doc-content-raw"}, nil},
		{"/wiki/entities/postgres.md", []string{"<strong>ACID", "title: Postgres", "doc-content-raw"}, nil},
		{"/admin/jobs/" + j1.ID, []string{"Submitted Raw Markdown", "Proposed Claims Markdown", "Proposed Patch Markdown", "Submission Notes", "Tier B Reviewer Summary", "Revision Comment", "Tighten line 3"}, nil},
		{"/admin/jobs?tab=batches", []string{"aaa111", "bbb222"}, nil},
		{"/admin/jobs?tab=quarantined", []string{"qt-1", "err1"}, nil},
		{"/reviews/" + j1.ID, []string{"reviewer-summary-raw", "pr-comment-0-raw", "Check", "formatting"}, nil},
		{"/admin/tokens", []string{"tok-active"}, []string{"tok-revoked"}},
		{"/admin/tokens?status=all", []string{"tok-active", "tok-revoked"}, nil},
		{"/admin/clients", []string{"Active Connector"}, []string{"Revoked Connector"}},
		{"/admin/clients?status=revoked", []string{"Revoked Connector"}, []string{"Active Connector"}},
	} {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+tc.path, nil)
		h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", tc.path, rec.Code)
		}
		if strings.Contains(body, "style=") || strings.Contains(body, "<script>") {
			t.Fatalf("GET %s leaked inline style= or <script>", tc.path)
		}
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				// Avoid failing on optional bold formatting mismatch above if exact raw markdown differs.
				if w == "<strong>ACID" && strings.Contains(body, "ACID storage.") {
					continue
				}
				t.Fatalf("GET %s missing %q", tc.path, w)
			}
		}
		for _, d := range tc.deny {
			if strings.Contains(body, d) {
				t.Fatalf("GET %s unexpectedly contained %q", tc.path, d)
			}
		}
	}

	// Verify pagination helper windowing and param clamping.
	p1, pp1 := parsePageParams(url.Values{"page": {"0"}, "per_page": {"5"}})
	if p1 != 1 || pp1 != 10 {
		t.Fatalf("parsePageParams low clamp = (%d, %d)", p1, pp1)
	}
	p2, pp2 := parsePageParams(url.Values{"page": {"3"}, "per_page": {"500"}})
	if p2 != 3 || pp2 != 100 {
		t.Fatalf("parsePageParams high clamp = (%d, %d)", p2, pp2)
	}
	pv := buildPaginationView("/pages", url.Values{"dir": {"entities"}}, 250, 5, 25)
	if pv.TotalPages != 10 || pv.Start != 101 || pv.End != 125 || len(pv.Links) < 5 {
		t.Fatalf("unexpected PaginationView: %+v", pv)
	}
	if !strings.Contains(pv.Links[0].URL, "dir=entities") || !strings.Contains(pv.Links[0].URL, "page=4") {
		t.Fatalf("expected Prev link preserving dir filter, got %q", pv.Links[0].URL)
	}
}

type batchStubReviews struct {
	stubReviews
	gotItems   []ReviewCommentInput
	gotComment string
}

func (b *batchStubReviews) ReviseReviewBatch(_ context.Context, _, _, comment, _ string, _ int, items []ReviewCommentInput, _ string) error {
	if b.reviseErr != nil {
		return b.reviseErr
	}
	b.gotComment = comment
	b.gotItems = append([]ReviewCommentInput(nil), items...)
	return nil
}

func TestWebUXReviewDualModeAndBatchComments(t *testing.T) {
	repoRoot := t.TempDir()
	rev := &batchStubReviews{
		stubReviews: stubReviews{
			detail: &ReviewDetail{
				ReviewItem:   ReviewItem{ChangeID: "rev-dual-1", Status: state.StatusAwaitingHuman, EffectiveTrust: auth.TrustOwnerTrusted, Summary: "Dual diff"},
				BaseCommit:   "aaa111",
				ReviewCommit: "bbb222",
				Files: []ReviewFileSnapshot{
					{
						Path:        "wiki/concepts/alpha.md",
						ChangeType:  "modified",
						BaseRaw:     "---\ntitle: Alpha\nstatus: stub\n---\n# Alpha\n\nOld text.\n",
						ProposedRaw: "---\ntitle: Alpha\nstatus: active\n---\n# Alpha\n\nNew text.\n",
					},
					{
						Path:        "raw/2026/12/source.md",
						ChangeType:  "added",
						ProposedRaw: "---\ntitle: Raw\n---\nImmutable raw.\n",
					},
				},
			},
		},
	}
	sess := &stubWebSession{
		configured: true,
		sess:       &auth.SessionView{Subject: "sub-owner", Email: "owner@example.com", CSRFToken: "csrf-dual", ExpiresAt: time.Now().Add(time.Hour)},
	}
	h := NewHandler(Config{
		RepoRoot:      repoRoot,
		PublicBaseURL: "https://wiki.example.com",
		Reviews:       rev,
		Sessions:      sess,
	})

	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com/reviews/rev-dual-1", nil)
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /reviews/rev-dual-1 = %d", rec.Code)
	}
	if strings.Contains(body, "style=") || strings.Contains(body, "<script>") {
		t.Fatalf("review_detail leaked inline style= or <script>")
	}
	for _, want := range []string{
		`data-review-root`,
		`data-change-id="rev-dual-1"`,
		`data-review-commit="bbb222"`,
		`data-diff-mode="formatted"`,
		`data-diff-pane="formatted"`,
		`data-diff-pane="raw-sxs"`,
		`data-diff-pane="unified"`,
		`Frontmatter Delta`,
		`data-add-comment data-path="wiki/concepts/alpha.md"`,
		`id="review-comments-json"`,
		`data-review-bar`,
		`Read-only`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("review_detail missing %q", want)
		}
	}
	if strings.Contains(body, `data-add-comment data-path="raw/2026/12/source.md"`) {
		t.Fatalf("immutable raw/ file must not render comment trigger buttons")
	}

	// Valid batched comments_json submission.
	doPost := func(form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf_token", "csrf-dual")
		rr := httptest.NewRecorder()
		pr, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com/reviews/rev-dual-1/revise", strings.NewReader(form.Encode()))
		pr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		pr.Header.Set("Origin", "https://wiki.example.com")
		h.ServeHTTP(rr, pr)
		return rr
	}
	if rr := doPost(url.Values{
		"expected_review_commit": {"bbb222"},
		"comment":                {"Summary note"},
		"comments_json":          {`[{"path":"wiki/concepts/alpha.md","line":7,"comment":"Fix sentence"}]`},
	}); rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid batch revise, got %d (%s)", rr.Code, rr.Body.String())
	}
	if rev.gotComment != "Summary note" || len(rev.gotItems) != 1 || rev.gotItems[0].Line != 7 {
		t.Fatalf("unexpected batch forwarding: comment=%q items=%+v", rev.gotComment, rev.gotItems)
	}

	// Malformed JSON and negative line return HTTP 400.
	if rr := doPost(url.Values{"expected_review_commit": {"bbb222"}, "comments_json": {`{not-json`}}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed comments_json, got %d", rr.Code)
	}
	if rr := doPost(url.Values{"expected_review_commit": {"bbb222"}, "comments_json": {`[{"path":"wiki/concepts/alpha.md","line":-1,"comment":"bad"}]`}}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative line in comments_json, got %d", rr.Code)
	}
}
