package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
	"golang.org/x/net/html/atom"
)

func TestR12P03_InReviewAnchorsPreserveFragmentsAndDeletedLinks(t *testing.T) {
	mr := NewMarkdownRenderer()
	baseA := "# Page A\n\nSee [PG](../entities/postgres.md#mvcc) and [New](../concepts/new-page.md#sec-a) and [Old](../concepts/gone.md).\n"
	propA := "# Page A\n\nSee [PG](../entities/postgres.md#wrong-heading) and [New](../concepts/new-page.md#sec-b) and [Old](../concepts/gone.md).\n"
	detail := &ReviewDetail{
		Files: []ReviewFileSnapshot{
			{Path: "wiki/concepts/page-a.md", ChangeType: "modified", BaseRaw: baseA, ProposedRaw: propA},
			{Path: "wiki/entities/postgres.md", ChangeType: "modified", BaseRaw: "# PG\n\nold\n", ProposedRaw: "# PG\n\nnew\n"},
			{Path: "wiki/concepts/new-page.md", ChangeType: "added", ProposedRaw: "# New\n\nhello\n"},
			{Path: "wiki/concepts/gone.md", ChangeType: "deleted", BaseRaw: "# Gone\n\nbye\n"},
		},
	}
	views := buildReviewFileViews(mr, detail, "", schema.DefaultPolicy())
	if len(views) == 0 {
		t.Fatal("expected views")
	}
	va := views[0]
	foundModified := false
	for _, row := range va.FormattedRows {
		if row.Kind == "replace" {
			foundModified = true
			rh := string(row.RightHTML)
			if !strings.Contains(rh, "href:") || !strings.Contains(rh, "#wrong-heading") {
				t.Fatalf("R12-P0-3: expected [href: ... #wrong-heading] badge on modified paragraph, got:\n%s", rh)
			}
			if !strings.Contains(rh, "#sec-b") {
				t.Fatalf("R12-P0-3: expected #sec-b fragment change badge for added page link, got:\n%s", rh)
			}
			if !strings.Contains(rh, `href="#review-file-wiki-concepts-new-page-md"`) {
				t.Fatalf("R12-P0-3: expected added page link rewritten to #review-file-wiki-concepts-new-page-md, got:\n%s", rh)
			}
			if strings.Contains(rh, `href="#review-file-wiki-concepts-gone-md"`) {
				t.Fatalf("R12-P0-3: deleted page link must NOT be rewritten to #review-file- anchor, got:\n%s", rh)
			}
			if strings.Contains(rh, `href="#review-file-wiki-entities-postgres-md"`) {
				t.Fatalf("R12-P0-3: modified existing page link must NOT be rewritten to #review-file- anchor, got:\n%s", rh)
			}
		}
	}
	if !foundModified {
		t.Fatalf("R12-P0-3: fragment edits between co-modified pages were concealed as equal/folded: %+v", va.FormattedRows)
	}
}

func TestR12P02_FrontmatterAliasCapAndCopyBufferOmission(t *testing.T) {
	// YAML alias bomb must not expand inside formatYAMLNode / splitForDiff.
	aliasFM := "---\na: &a [\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b]\nd: *c\n---\n# Body\n"
	fields, _, _, _, ok := splitForDiff(aliasFM)
	if !ok {
		t.Fatal("expected splitForDiff ok on alias frontmatter")
	}
	if got := fields["d"]; strings.Count(got, "x") > 4 {
		t.Fatalf("R12-P0-2: YAML alias expanded unexpectedly in formatYAMLNode: %q", got)
	}

	// Frontmatter > 64 KiB must skip YAML parsing.
	hugeFM := "---\ntitle: " + strings.Repeat("a", 70<<10) + "\n---\n# Body\n"
	fieldsHuge, _, _, _, _ := splitForDiff(hugeFM)
	if len(fieldsHuge) != 0 {
		t.Fatalf("R12-P0-2: expected >64KiB frontmatter skipped, got %d fields", len(fieldsHuge))
	}

	// Copy buffers > 256 KiB should be omitted from ReviewFileView.
	bigBody := strings.Repeat("line of text\n", 25000) // ~325 KiB
	mr := NewMarkdownRenderer()
	views := buildReviewFileViews(mr, &ReviewDetail{
		Files: []ReviewFileSnapshot{
			{Path: "wiki/concepts/big.md", ChangeType: "modified", BaseRaw: bigBody, ProposedRaw: bigBody + "tail\n"},
		},
	}, "", schema.DefaultPolicy())
	if views[0].ProposedRaw != "" || views[0].UnifiedPatch != "" {
		t.Fatalf("R12-P0-2: expected oversized copy buffers omitted, got proposed=%d patch=%d", len(views[0].ProposedRaw), len(views[0].UnifiedPatch))
	}
}

func TestR12P12_FormattedSxSAlignmentContextOrderedListAndInlineDiff(t *testing.T) {
	mr := NewMarkdownRenderer()

	baseMD := strings.Join([]string{
		"<!-- hidden html comment -->",
		"",
		"# *Important* [Title](https://example.com)",
		"",
		"Keep alpha beta gamma delta.",
		"",
		"5. Fifth item",
		"6. Sixth item",
		"",
		"```go",
		"```",
		"",
		"Changed line here.",
	}, "\n")
	propMD := strings.Join([]string{
		"<!-- hidden html comment -->",
		"",
		"# *Important* [Title](https://example.com)",
		"",
		"Keep alpha **new** beta gamma delta.",
		"",
		"5. Fifth item",
		"6. Sixth item",
		"",
		"```go",
		"```",
		"",
		"Changed line updated.",
	}, "\n")
	views := buildReviewFileViews(mr, &ReviewDetail{
		Files: []ReviewFileSnapshot{
			{Path: "wiki/concepts/align.md", ChangeType: "modified", BaseRaw: baseMD, ProposedRaw: propMD},
		},
	}, "", schema.DefaultPolicy())
	rows := views[0].FormattedRows
	foundOL := false
	foundPara := false
	foundChanged := false
	for _, r := range rows {
		lh := string(r.LeftHTML)
		rh := string(r.RightHTML)
		if strings.Contains(rh, `value="5"`) {
			foundOL = true
		}
		if strings.Contains(rh, "alpha") && r.Kind == "replace" {
			foundPara = true
			if r.AnchorLine != 5 {
				t.Fatalf("R12-P1-2: expected paragraph AnchorLine=5 after HTML comment, got %d", r.AnchorLine)
			}
			if !strings.Contains(r.SectionHeading, "Important") || !strings.Contains(r.SectionHeading, "Title") {
				t.Fatalf("R12-P1-2: expected full heading text in SectionHeading, got %q", r.SectionHeading)
			}
			if strings.Contains(lh, `<del class="diff-wdel">Keep alpha beta gamma delta.</del>`) {
				t.Fatalf("R12-P1-2: expected fine-grained token diff instead of whole-paragraph delete, got LeftHTML=%s", lh)
			}
		}
		if strings.Contains(rh, "updated") && r.Kind == "replace" {
			foundChanged = true
			if r.AnchorLine != 13 {
				t.Fatalf("R12-P1-2: expected trailing paragraph AnchorLine=13 (no drift from HTML comment/empty fence), got %d", r.AnchorLine)
			}
		}
	}
	if !foundOL {
		t.Fatalf("R12-P1-2: expected <ol start=\"5\"> to preserve value=\"5\" on first <li>")
	}
	if !foundPara || !foundChanged {
		t.Fatalf("R12-P1-2: missing expected rows (para=%v changed=%v)", foundPara, foundChanged)
	}

	// Edit at line 850 of a 900-line file must preserve fold divider before 847 and post-edit context (851..853).
	var bLines, pLines []string
	for i := 1; i <= 900; i++ {
		ln := fmt.Sprintf("Line %d content.", i)
		bLines = append(bLines, ln)
		if i == 850 {
			pLines = append(pLines, fmt.Sprintf("Line %d EDITED.", i))
		} else {
			pLines = append(pLines, ln)
		}
	}
	longViews := buildReviewFileViews(mr, &ReviewDetail{
		Files: []ReviewFileSnapshot{
			{Path: "wiki/concepts/long.md", ChangeType: "modified", BaseRaw: strings.Join(bLines, "\n"), ProposedRaw: strings.Join(pLines, "\n")},
		},
	}, "", schema.DefaultPolicy())
	lv := longViews[0]
	hasLine851 := false
	hasLine853 := false
	hasTruncDivider := false
	for _, r := range lv.RawRows {
		if r.RightLine == 851 {
			hasLine851 = true
		}
		if r.RightLine == 853 {
			hasLine853 = true
		}
		if r.Kind == "truncated" || r.Kind == "fold" {
			hasTruncDivider = true
		}
	}
	if !lv.Truncated || !hasTruncDivider || !hasLine851 || !hasLine853 {
		t.Fatalf("R12-P1-2: long raw diff lost divider or context past line 800 (truncated=%v div=%v l851=%v l853=%v)", lv.Truncated, hasTruncDivider, hasLine851, hasLine853)
	}
}

func TestR12_WebHandlersQuarantineBatchCapAndUIPolish(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	docPath := filepath.Join(repoRoot, "wiki/concepts/demo.md")
	_ = os.MkdirAll(filepath.Dir(docPath), 0o755)
	_ = os.WriteFile(docPath, []byte("---\ntitle: Demo Page\ntype: concept\nstatus: active\ncreated: 2026-12-01\nupdated: 2026-12-01\ntags: []\nsources: []\n---\nBody text.\n"), 0o644)

	stDB, err := state.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stDB.Close()

	dynSecret := "ghp_" + "Ab3dEf7hIj9kLm2nOp4qRs6tUv8wXy0z1234"
	qj, _, err := stDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		JobType: state.JobTypeProposeKnowledge, SubmittedBy: "pat:owner", Provider: "pat",
		AuthMethod: "pat", TrustLevel: auth.TrustOwnerTrusted, Summary: "Quarantined",
		PayloadJSON: fmt.Sprintf(`{"raw_markdown":"leaked %s here"}`, dynSecret),
		TargetPaths: []string{"wiki/concepts/demo.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stDB.Writer.ExecContext(ctx,
		`INSERT INTO job_events(job_id, event_type, actor, detail, created_at) VALUES(?, 't1_secret_quarantined', 'server', '{}', '2026-12-31T00:00:00Z')`, qj.ID)

	rev := &batchStubReviews{
		stubReviews: stubReviews{
			detail: &ReviewDetail{
				ReviewItem:   ReviewItem{ChangeID: "rev-r12", Status: state.StatusAwaitingHuman, EffectiveTrust: auth.TrustOwnerTrusted},
				ReviewCommit: "ccc333",
				Files: []ReviewFileSnapshot{
					{Path: "wiki/concepts/gone.md", ChangeType: "deleted", BaseRaw: "line 1\nline 2\n"},
				},
			},
		},
	}
	sess := &stubWebSession{
		configured: true,
		sess:       &auth.SessionView{Subject: "sub-1", Email: "owner@example.com", CSRFToken: "csrf-r12", ExpiresAt: time.Now().Add(time.Hour)},
	}
	h := NewHandler(Config{
		RepoRoot:      repoRoot,
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Reviews:       rev,
		Sessions:      sess,
	})
	get := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "https://wiki.example.com"+path, nil)
		h.ServeHTTP(rr, req)
		return rr
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf_token", "csrf-r12")
		rr := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		h.ServeHTTP(rr, req)
		return rr
	}

	// R12-P0-2: Quarantined job detail must redact secret and collapse payload inside <details>.
	jdRec := get("/admin/jobs/" + qj.ID)
	if jdRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/jobs/%s = %d", qj.ID, jdRec.Code)
	}
	if strings.Contains(jdRec.Body.String(), dynSecret) {
		t.Fatal("R12-P0-2: quarantined job detail leaked secret token")
	}
	if !strings.Contains(jdRec.Body.String(), "<details") {
		t.Fatal("R12-P0-2: expected quarantined job payload wrapped in collapsed <details>")
	}

	// R12-P1-3: 50 inline comments + non-empty top comment must return 400 in Web UI handler.
	var items []string
	for i := 0; i < 50; i++ {
		items = append(items, fmt.Sprintf(`{"path":"wiki/concepts/demo.md","line":1,"comment":"c%d"}`, i))
	}
	overRec := post("/reviews/rev-r12/revise", url.Values{
		"expected_review_commit": {"ccc333"},
		"comment":                {"Top comment makes 51"},
		"comments_json":          {"[" + strings.Join(items, ",") + "]"},
	})
	if overRec.Code != http.StatusBadRequest {
		t.Fatalf("R12-P1-3: expected 400 when 50 inline comments + top comment = 51, got %d", overRec.Code)
	}

	// R12-P1-3: deleted file card must not render line-level [data-add-comment] buttons (file-level data-line="0" only).
	rvRec := get("/reviews/rev-r12")
	if strings.Contains(rvRec.Body.String(), `data-add-comment data-path="wiki/concepts/gone.md" data-line="1"`) {
		t.Fatal("R12-P1-3: deleted file must not render line-level comment buttons")
	}

	// R12-P2-2: /wiki/* renders <h1>.
	wikiRec := get("/wiki/concepts/demo.md")
	if !strings.Contains(wikiRec.Body.String(), "<h1>Demo Page</h1>") {
		t.Fatalf("R12-P2-2: expected <h1>Demo Page</h1> on /wiki/concepts/demo.md")
	}

	// R12-P2-2: /login must not use hardcoded logo.svg <img>.
	sess.sess = nil
	loginRec := get("/login")
	if strings.Contains(loginRec.Body.String(), `/static/logo.svg`) {
		t.Fatal("R12-P2-2: expected /login to use theme-aware brand lockup instead of /static/logo.svg")
	}

	// R12-P2-2 & R12-P2-3: unquarantine redirect, update client trust, approve/reject error paths, YAML mapping/depth, addClass.
	sess.sess = &auth.SessionView{Subject: "sub-1", Email: "owner@example.com", CSRFToken: "csrf-r12", ExpiresAt: time.Now().Add(time.Hour)}
	consStub := &stubConsolidation{}
	h2 := NewHandler(Config{
		RepoRoot:      repoRoot,
		PublicBaseURL: "https://wiki.example.com",
		StateDB:       stDB,
		Reviews:       rev,
		Consolidation: consStub,
		Sessions:      sess,
	})
	post2 := func(path string, form url.Values, accept string) *httptest.ResponseRecorder {
		form.Set("csrf_token", "csrf-r12")
		rr := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodPost, "https://wiki.example.com"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://wiki.example.com")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		h2.ServeHTTP(rr, req)
		return rr
	}
	if uq := post2("/admin/consolidate/unquarantine", url.Values{"target_key": {"qt-1"}}, ""); uq.Code != http.StatusSeeOther || uq.Header().Get("Location") != "/admin/jobs?tab=quarantined" {
		t.Fatalf("R12-P2-2: expected unquarantine redirect to /admin/jobs?tab=quarantined, got %d %q", uq.Code, uq.Header().Get("Location"))
	}
	if _, _, err := stDB.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
		ClientID: "cl-trust", ClientName: "TrustTest", ClientKind: state.ClientKindStatic,
		RedirectURIs: []string{"https://t.example/cb"}, AllowedScopes: []string{"wiki:read"}, TrustLevel: auth.TrustExternalUntrusted,
	}); err != nil {
		t.Fatal(err)
	}
	if tr := post2("/admin/clients/trust", url.Values{"client_id": {"cl-trust"}, "trust_level": {auth.TrustOwnerTrusted}}, ""); tr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid client trust update, got %d", tr.Code)
	}
	if trBad := post2("/admin/clients/trust", url.Values{"client_id": {"cl-trust"}, "trust_level": {"invalid"}}, ""); trBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid client trust update, got %d", trBad.Code)
	}
	// Approve/Reject with Accept: application/json error mapping (400, 404, 409, 422, 500) + Revise JSON 200 redirect.
	if r := post2("/reviews/rev-r12/approve", url.Values{}, "application/json"); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), `"error"`) {
		t.Fatalf("expected 400 JSON on missing expected_review_commit, got %d %s", r.Code, r.Body.String())
	}
	if r := post2("/reviews/missing/approve", url.Values{"expected_review_commit": {"ccc333"}}, "application/json"); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing approve, got %d", r.Code)
	}
	if r := post2("/reviews/missing/reject", url.Values{}, ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing reject, got %d", r.Code)
	}
	if r := post2("/reviews/rev-r12/revise", url.Values{"expected_review_commit": {"ccc333"}, "comment": {"ok"}}, "application/json"); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"/admin/jobs/rev-r12"`) {
		t.Fatalf("expected 200 JSON redirect on revise, got %d %s", r.Code, r.Body.String())
	}
	rev.reviseErr = ErrReviewUnprocessable
	if r := post2("/reviews/rev-r12/revise", url.Values{"expected_review_commit": {"ccc333"}, "comment": {"ok"}}, "application/json"); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on ErrReviewUnprocessable, got %d", r.Code)
	}
	rev.reviseErr = nil

	// Exercise formatYAMLNodeDepth mapping + depth cap + addClass duplicate-token guard.
	deepFM := "---\nnested:\n  l1:\n    l2:\n      l3:\n        l4:\n          l5:\n            l6:\n              l7: deep\nempty_seq: []\nempty_map: {}\n---\nBody\n"
	df, _, _, _, _ := splitForDiff(deepFM)
	if !strings.Contains(df["nested"], "(nested)") || df["empty_seq"] != "[]" || df["empty_map"] != "{}" {
		t.Fatalf("unexpected formatYAMLNodeDepth output: %+v", df)
	}
	testNode := parseSingleElement(`<div class="existing">hi</div>`, atom.Div, "div")
	addClass(testNode, "existing")
	addClass(testNode, "added")
	if cls, _ := getAttr(testNode, "class"); cls != "existing added" {
		t.Fatalf("expected addClass to preserve existing class, got %q", cls)
	}
	// Verify long Markdown file preserves context past line 800 in Formatted SxS too.
	var bMD, pMD []string
	for i := 1; i <= 420; i++ {
		blk := fmt.Sprintf("Paragraph %d text.", i)
		bMD = append(bMD, blk, "")
		if i == 410 {
			pMD = append(pMD, fmt.Sprintf("Paragraph %d EDITED.", i), "")
		} else {
			pMD = append(pMD, blk, "")
		}
	}
	lfViews := buildReviewFileViews(NewMarkdownRenderer(), &ReviewDetail{
		Files: []ReviewFileSnapshot{{Path: "wiki/concepts/long-fmt.md", ChangeType: "modified", BaseRaw: strings.Join(bMD, "\n"), ProposedRaw: strings.Join(pMD, "\n")}},
	}, "", schema.DefaultPolicy())
	hasCtx := false
	hasFmtTrunc := false
	for _, r := range lfViews[0].FormattedRows {
		if r.Kind == "truncated" {
			hasFmtTrunc = true
		}
		if strings.Contains(string(r.RightHTML), "Paragraph 411 text.") {
			hasCtx = true
		}
	}
	if !hasFmtTrunc || !hasCtx {
		t.Fatalf("R12-P1-2: expected formatted SxS truncation divider and post-edit context block past line 800 (trunc=%v ctx=%v)", hasFmtTrunc, hasCtx)
	}
}
