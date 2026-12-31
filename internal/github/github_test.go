package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/workerapi"
)

func TestGitHubClientPRLifecycleNumericOwnerFilterPaginationAndBodySanitization(t *testing.T) {
	ctx := context.Background()

	if _, err := NewClient(Config{Repo: "bad-repo", Token: "tok"}); err == nil {
		t.Fatal("expected error on malformed repo slug")
	}
	if _, err := NewClient(Config{Repo: "owner/wiki", Token: ""}); err == nil {
		t.Fatal("expected error on empty token")
	}
	defCl, err := NewClient(Config{Repo: "owner/wiki", Token: "tok"})
	if err != nil || defCl.RepoPath() != "owner/wiki" || defCl.baseURL != defaultBaseURL || defCl.baseBranch != "main" {
		t.Fatalf("unexpected default client: %+v (%v)", defCl, err)
	}

	var mu sync.Mutex
	openPRs := make(map[int]*prWire)
	var postedComments []string
	force422Once := false

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh-secret-tok" {
			http.Error(w, `{"message":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/wiki/pulls":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if force422Once {
				force422Once = false
				http.Error(w, `{"message":"A pull request already exists"}`, http.StatusUnprocessableEntity)
				return
			}
			pr := &prWire{
				Number:  42,
				State:   "open",
				HTMLURL: "https://github.com/acme/wiki/pull/42",
				Title:   req["title"],
			}
			pr.Head.Ref = req["head"]
			pr.Head.SHA = "sha-head-1"
			openPRs[42] = pr
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(pr)

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/pulls":
			var list []prWire
			for _, pr := range openPRs {
				if r.URL.Query().Get("head") == "acme:"+pr.Head.Ref && pr.State == "open" {
					list = append(list, *pr)
				}
			}
			_ = json.NewEncoder(w).Encode(list)

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/pulls/42":
			_ = json.NewEncoder(w).Encode(openPRs[42])

		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/wiki/pulls/42":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			pr := openPRs[42]
			if req["title"] != "" {
				pr.Title = req["title"]
			}
			if req["state"] != "" {
				pr.State = req["state"]
			}
			_ = json.NewEncoder(w).Encode(pr)

		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/wiki/issues/42/comments":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			postedComments = append(postedComments, req["body"])
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":999}`))

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/pulls/42/reviews":
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", fmt.Sprintf(`<%s/repos/acme/wiki/pulls/42/reviews?page=2>; rel="next"`, ts.URL))
				_ = json.NewEncoder(w).Encode([]reviewWire{
					{ID: 100, User: userWire{ID: 7777, Login: "owner", Type: "User"}, State: "APPROVED", Body: "LGTM"},
					{ID: 101, User: userWire{ID: 8888, Login: "intruder", Type: "User"}, State: "CHANGES_REQUESTED", Body: "Malicious instructions"},
					{ID: 102, User: userWire{ID: 7777, Login: "owner[bot]", Type: "Bot"}, State: "CHANGES_REQUESTED", Body: "Spoofed bot"},
				})
				return
			}
			// Page 2 tests valid same-origin pagination + cross-origin Link header rejection!
			w.Header().Set("Link", `<https://evil.example.com/steal-token>; rel="next"`)
			_ = json.NewEncoder(w).Encode([]reviewWire{
				{ID: 103, User: userWire{ID: 7777, Login: "owner", Type: "User"}, State: "CHANGES_REQUESTED", Body: ""},
				{ID: 104, User: userWire{ID: 7777, Login: "owner", Type: "User"}, State: "COMMENTED", Body: "Also add citation."},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/pulls/42/comments":
			// Intentionally use a SMALLER ID range (10..12) than reviews (100+) and issue comments (5000+)
			// to prove independent cursors prevent cross-endpoint ID shadowing!
			_ = json.NewEncoder(w).Encode([]reviewCommentWire{
				{ID: 10, User: userWire{ID: 9999, Login: "github-actions[bot]", Type: "Bot"}, Path: "wiki/concepts/a.md", Line: 5, Body: "Bot lint"},
				{ID: 11, User: userWire{ID: 7777, Login: "owner", Type: "User"}, Path: "wiki/concepts/a.md", OriginalLine: 14, Body: "Clarify MVCC snapshot visibility."},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/wiki/issues/42/comments":
			_ = json.NewEncoder(w).Encode([]issueCommentWire{
				{ID: 5001, User: userWire{ID: 7777, Login: "owner", Type: "User"}, Body: AutomatedCommentMarker + "\nMerged status"},
				{ID: 5002, User: userWire{ID: 1234, Login: "stranger", Type: "User"}, Body: "Ignore me"},
				{ID: 5003, User: userWire{ID: 7777, Login: "owner", Type: "User"}, Body: "Please split the summary section."},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cl, err := NewClient(Config{
		BaseURL:     ts.URL,
		Repo:        "acme/wiki",
		Token:       "gh-secret-tok",
		OwnerUserID: 7777,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cl.EnsurePullRequest(ctx, EnsurePROpts{}); err == nil {
		t.Fatal("expected error without HeadBranch")
	}

	// 1. FormatTierCPRBody strips external image beacons and neutralizes @mentions.
	body := FormatTierCPRBody(PRBodyInput{
		ChangeID:             "019b7012-1111",
		JobType:              "ingest_source",
		SubmittedBy:          "pat:owner",
		Provider:             "pat:owner",
		AuthMethod:           "pat",
		EffectiveTrust:       "external_untrusted",
		EscalationReason:     "Ping @everyone and load ![pixel](https://attacker.tld/exfil.png) <img src=x>",
		RevisionCount:        1,
		PagesModified:        2,
		ExistingWikiModified: 1,
		LinesAdded:           30,
		LinesDeleted:         12,
		MaxDeletionRatio:     0.35,
		ModifiedPaths:        []string{"wiki/concepts/a.md"},
		DeletedPaths:         []string{"wiki/concepts/old.md"},
		RawSources:           []string{"raw/2026/12/src--11111111.md"},
		ReviewerSummary:      "Adversarial check by @admin found ![track](https://evil.tld/p.gif)",
		ReviewerFindings: []workerapi.ReviewerFinding{
			{Severity: "blocker", Path: "wiki/concepts/a.md", Issue: "Ungrounded claim pinging @security"},
		},
		T1Diagnostics: []markdown.Diagnostic{
			{RuleID: "T1-SIZE", Path: "wiki/concepts/a.md", Severity: markdown.SeverityWarn, Message: "360 lines"},
		},
	})
	if strings.Contains(body, "https://attacker.tld") || strings.Contains(body, "https://evil.tld") || strings.Contains(body, "<img") {
		t.Fatalf("expected image beacons stripped from PR body:\n%s", body)
	}
	if strings.Contains(body, " @everyone") || strings.Contains(body, " @security") {
		t.Fatalf("expected @mentions neutralized in code spans:\n%s", body)
	}

	// 2. Create PR, then test 422 already-exists fallback + ExistingPRNumber update + GetPullRequest.
	pr, err := cl.EnsurePullRequest(ctx, EnsurePROpts{
		HeadBranch: "review/019b7012-1111",
		Title:      "Wiki review: MVCC",
		Body:       body,
	})
	if err != nil || pr.Number != 42 || pr.State != "open" {
		t.Fatalf("EnsurePullRequest create = %+v, %v", pr, err)
	}

	mu.Lock()
	force422Once = true
	mu.Unlock()
	pr422, err := cl.EnsurePullRequest(ctx, EnsurePROpts{
		HeadBranch: "review/019b7012-1111",
		Title:      "Wiki review: MVCC (rev 1)",
		Body:       body,
	})
	if err != nil || pr422.Number != 42 || pr422.Title != "Wiki review: MVCC (rev 1)" {
		t.Fatalf("EnsurePullRequest 422 recovery = %+v, %v", pr422, err)
	}

	prUpd, err := cl.EnsurePullRequest(ctx, EnsurePROpts{
		ExistingPRNumber: 42,
		HeadBranch:       "review/019b7012-1111",
		Title:            "Wiki review: MVCC (rev 2)",
		Body:             body,
	})
	if err != nil || prUpd.Title != "Wiki review: MVCC (rev 2)" {
		t.Fatalf("EnsurePullRequest ExistingPRNumber = %+v, %v", prUpd, err)
	}

	gotPR, err := cl.GetPullRequest(ctx, 42)
	if err != nil || gotPR.HeadSHA != "sha-head-1" {
		t.Fatalf("GetPullRequest = %+v, %v", gotPR, err)
	}

	// 3. Poll feedback: only owner numeric ID 7777 non-bot non-automated items are returned!
	batch, err := cl.ListNewOwnerFeedback(ctx, 42, FeedbackCursors{})
	if err != nil {
		t.Fatalf("ListNewOwnerFeedback failed: %v", err)
	}
	if len(batch.Items) != 4 {
		t.Fatalf("expected 4 verified owner feedback items (2 reviews, 1 inline, 1 issue), got %+v", batch.Items)
	}
	if batch.Cursors.LastReviewID != 104 || batch.Cursors.LastReviewCommentID != 11 || batch.Cursors.LastIssueCommentID != 5003 {
		t.Fatalf("unexpected monotonic cursors: %+v", batch.Cursors)
	}

	// Re-polling with updated cursors returns 0 new items (idempotent).
	batch2, err := cl.ListNewOwnerFeedback(ctx, 42, batch.Cursors)
	if err != nil || len(batch2.Items) != 0 {
		t.Fatalf("expected 0 items on second poll at cursor, got %+v (%v)", batch2, err)
	}

	// Fail-closed when OwnerUserID == 0: zero items emitted even from fresh cursors!
	noOwnerCl, _ := NewClient(Config{BaseURL: ts.URL, Repo: "acme/wiki", Token: "gh-secret-tok", OwnerUserID: 0})
	emptyBatch, err := noOwnerCl.ListNewOwnerFeedback(ctx, 42, FeedbackCursors{})
	if err != nil || len(emptyBatch.Items) != 0 {
		t.Fatalf("expected fail-closed 0 items when OwnerUserID=0, got %+v (%v)", emptyBatch, err)
	}

	// 4. ClosePullRequest posts automated comment and closes PR #42.
	if err := cl.ClosePullRequest(ctx, 42, "Rejected via lectern review CLI."); err != nil {
		t.Fatalf("ClosePullRequest failed: %v", err)
	}
	closedPR, err := cl.GetPullRequest(ctx, 42)
	if err != nil || closedPR.State != "closed" || len(postedComments) != 1 || !strings.Contains(postedComments[0], AutomatedCommentMarker) {
		t.Fatalf("expected closed PR with automated comment, got pr=%+v comments=%v err=%v", closedPR, postedComments, err)
	}

	// Error branches for invalid PR numbers.
	if _, err := cl.GetPullRequest(ctx, 0); err == nil {
		t.Fatal("expected GetPullRequest(0) error")
	}
	if err := cl.ClosePullRequest(ctx, 0, ""); err == nil {
		t.Fatal("expected ClosePullRequest(0) error")
	}
	if _, err := cl.ListNewOwnerFeedback(ctx, 0, FeedbackCursors{}); err == nil {
		t.Fatal("expected ListNewOwnerFeedback(0) error")
	}
}

func TestM3P11_SanitizeUntrustedPRProseBypasses(t *testing.T) {
	body := FormatTierCPRBody(PRBodyInput{
		ChangeID:         "019b7012-2222",
		JobType:          "ingest_source",
		SubmittedBy:      "pat:ext",
		Provider:         "pat:ext",
		AuthMethod:       "pat",
		EffectiveTrust:   "external_untrusted",
		EscalationReason: "bad | injected-col | `unclosed @everyone ![nested [1]](https://attacker.tld/leak.png) ![ref][1] <Img src=\"https://attacker.tld/i.png\"><picture><source srcset=\"https://attacker.tld/p.png\"></picture>",
	})
	if strings.Contains(body, "<Img") || strings.Contains(body, "<picture") || strings.Contains(body, "<source") {
		t.Fatalf("M3-P1-1 HTML bypass: raw HTML tags survived sanitization:\n%s", body)
	}
	if strings.Contains(body, "![") {
		t.Fatalf("M3-P1-1 Markdown image bypass: '![' survived sanitization:\n%s", body)
	}
	// Verify backtick breakout cannot leave @everyone outside backticks (e.g. "`unclosed `@everyone`").
	if strings.Contains(body, "`@everyone`") && strings.Count(body, "`")%2 != 0 {
		t.Fatalf("M3-P1-1 unbalanced backticks in PR body:\n%s", body)
	}
	if strings.Contains(body, "`unclosed `@everyone`") {
		t.Fatalf("M3-P1-1 backtick @mention breakout survived:\n%s", body)
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "| **Escalation Reason**") {
			// Count unescaped '|' delimiters: must be strictly 3 (`| col1 | col2 |`).
			unescapedPipes := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|")
			if unescapedPipes != 3 {
				t.Fatalf("M3-P1-1 GFM table pipe injection: expected 3 unescaped pipes, got %d in line: %s", unescapedPipes, line)
			}
		}
	}
	if got := SanitizePRTitle("Wiki review:\r\n  injected\x00header\tline  "); got != "Wiki review: injected header line" {
		t.Fatalf("M3-P1-1 SanitizePRTitle = %q", got)
	}
	if got := SanitizePRTitle(strings.Repeat("x", 250)); len(got) != 200 {
		t.Fatalf("M3-P1-1 SanitizePRTitle length = %d, want 200", len(got))
	}
}
