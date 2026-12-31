package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	defaultBaseURL    = "https://api.github.com"
	defaultBaseBranch = "main"
	maxResponseBytes  = 4 << 20
	maxPagesPerPoll   = 10
)

var validRepoSlugRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var nextLinkRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Config configures the outbound GitHub REST v3 synchronization client.
type Config struct {
	BaseURL     string // defaults to https://api.github.com
	Repo        string // "<owner>/<repo>"
	Token       string // fine-grained PAT or GitHub App installation token (never logged)
	OwnerUserID int64  // immutable numeric GitHub user.id allowed to trigger pr_revision
	BaseBranch  string // defaults to "main"
	HTTPClient  *http.Client
}

// Client interacts with GitHub's Pull Request, Review, and Comment REST endpoints.
type Client struct {
	baseURL     string
	repoOwner   string
	repoName    string
	token       string
	ownerUserID int64
	baseBranch  string
	httpClient  *http.Client
}

// PullRequest represents the subset of GitHub PR state used by Lectern Tier C synchronization.
type PullRequest struct {
	Number         int    `json:"number"`
	State          string `json:"state"` // "open" | "closed"
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha,omitempty"`
	HTMLURL        string `json:"html_url"`
	Title          string `json:"title"`
	HeadBranch     string `json:"head_branch,omitempty"`
	HeadSHA        string `json:"head_sha,omitempty"`
}

// EnsurePROpts configures idempotent Tier C Pull Request creation or update.
type EnsurePROpts struct {
	ExistingPRNumber int
	HeadBranch       string
	Title            string
	Body             string
}

// FeedbackCursors holds monotonic integer IDs across GitHub's three PR feedback endpoints.
type FeedbackCursors struct {
	LastReviewID        int64
	LastIssueCommentID  int64
	LastReviewCommentID int64
}

// FeedbackItem represents one verified owner review or comment extracted from a GitHub PR.
type FeedbackItem struct {
	Kind  string `json:"kind"`            // "review" | "review_comment" | "issue_comment"
	ID    int64  `json:"id"`              // monotonic GitHub numeric ID
	State string `json:"state,omitempty"` // e.g. "CHANGES_REQUESTED", "COMMENTED"
	Path  string `json:"path,omitempty"`  // file path for inline diff review comments
	Line  int    `json:"line,omitempty"`  // line number for inline diff review comments
	Body  string `json:"body"`
}

// OwnerFeedbackBatch summarizes newly discovered owner feedback and updated monotonic cursors.
type OwnerFeedbackBatch struct {
	Items   []FeedbackItem
	Cursors FeedbackCursors
}

// AutomatedCommentMarker tags status comments posted by Lectern itself so polling never self-triggers.
const AutomatedCommentMarker = "<!-- lectern-automated -->"

// NewClient validates cfg and returns a configured GitHub REST client.
func NewClient(cfg Config) (*Client, error) {
	repo := strings.TrimSpace(cfg.Repo)
	if !validRepoSlugRe.MatchString(repo) {
		return nil, fmt.Errorf("invalid github repo %q: expected <owner>/<repo>", cfg.Repo)
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, errors.New("github token is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultBaseURL
	}
	baseBranch := strings.TrimSpace(cfg.BaseBranch)
	if baseBranch == "" {
		baseBranch = defaultBaseBranch
	}
	parts := strings.SplitN(repo, "/", 2)
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{
		baseURL:     base,
		repoOwner:   parts[0],
		repoName:    parts[1],
		token:       token,
		ownerUserID: cfg.OwnerUserID,
		baseBranch:  baseBranch,
		httpClient:  hc,
	}, nil
}

// RepoPath returns "<owner>/<repo>".
func (c *Client) RepoPath() string {
	return c.repoOwner + "/" + c.repoName
}

// EnsurePullRequest creates a Tier C Pull Request for HeadBranch, or updates it if already open.
func (c *Client) EnsurePullRequest(ctx context.Context, opts EnsurePROpts) (*PullRequest, error) {
	head := strings.TrimSpace(opts.HeadBranch)
	if head == "" {
		return nil, errors.New("head branch is required")
	}
	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = "Wiki review: " + head
	}

	if opts.ExistingPRNumber > 0 {
		return c.updatePullRequest(ctx, opts.ExistingPRNumber, title, opts.Body, "")
	}

	createBody := map[string]string{
		"title": title,
		"head":  head,
		"base":  c.baseBranch,
		"body":  opts.Body,
	}
	var wire prWire
	status, rawErr, err := c.doJSON(ctx, http.MethodPost, c.repoEndpoint("/pulls"), createBody, &wire)
	if err == nil {
		return wire.toPR(), nil
	}
	if status == http.StatusUnprocessableEntity {
		existing, ferr := c.findOpenPRByHead(ctx, head)
		if ferr == nil && existing != nil {
			return c.updatePullRequest(ctx, existing.Number, title, opts.Body, "")
		}
	}
	return nil, fmt.Errorf("create pull request (%d): %s", status, rawErr)
}

// GetPullRequest fetches current open/closed/merged state for prNumber.
func (c *Client) GetPullRequest(ctx context.Context, prNumber int) (*PullRequest, error) {
	if prNumber <= 0 {
		return nil, errors.New("prNumber must be positive")
	}
	var wire prWire
	status, rawErr, err := c.doJSON(ctx, http.MethodGet, c.repoEndpoint(fmt.Sprintf("/pulls/%d", prNumber)), nil, &wire)
	if err != nil {
		return nil, fmt.Errorf("get pull request #%d (%d): %s", prNumber, status, rawErr)
	}
	return wire.toPR(), nil
}

// ClosePullRequest optionally posts an automated status comment and closes prNumber if still open.
func (c *Client) ClosePullRequest(ctx context.Context, prNumber int, comment string) error {
	if prNumber <= 0 {
		return errors.New("prNumber must be positive")
	}
	if strings.TrimSpace(comment) != "" {
		body := AutomatedCommentMarker + "\n" + strings.TrimSpace(comment)
		_, _, _ = c.doJSON(ctx, http.MethodPost, c.repoEndpoint(fmt.Sprintf("/issues/%d/comments", prNumber)), map[string]string{"body": body}, nil)
	}
	_, err := c.updatePullRequest(ctx, prNumber, "", "", "closed")
	return err
}

// ListNewOwnerFeedback polls PR reviews, inline review comments, and top-level issue comments
// with monotonic integer cursors, keeping strictly items authored by OwnerUserID (never bots or other users).
func (c *Client) ListNewOwnerFeedback(ctx context.Context, prNumber int, cursors FeedbackCursors) (*OwnerFeedbackBatch, error) {
	if prNumber <= 0 {
		return nil, errors.New("prNumber must be positive")
	}
	next := cursors
	var items []FeedbackItem

	// 1. Pull Request Reviews (/pulls/{n}/reviews)
	reviews, err := getPaginated[reviewWire](ctx, c, c.repoEndpoint(fmt.Sprintf("/pulls/%d/reviews?per_page=100", prNumber)))
	if err != nil {
		return nil, err
	}
	for _, rv := range reviews {
		body, ok := c.acceptOwnerFeedback(rv.ID, cursors.LastReviewID, &next.LastReviewID, rv.User, rv.Body, true)
		if !ok {
			continue
		}
		stateUpper := strings.ToUpper(strings.TrimSpace(rv.State))
		// Trigger on explicit CHANGES_REQUESTED, or COMMENTED review carrying non-empty body.
		if stateUpper == "CHANGES_REQUESTED" || (stateUpper == "COMMENTED" && body != "") {
			if body == "" {
				body = "Owner requested changes on pull request."
			}
			items = append(items, FeedbackItem{
				Kind:  "review",
				ID:    rv.ID,
				State: stateUpper,
				Body:  body,
			})
		}
	}

	// 2. Inline Pull Request Review Comments (/pulls/{n}/comments)
	revComments, err := getPaginated[reviewCommentWire](ctx, c, c.repoEndpoint(fmt.Sprintf("/pulls/%d/comments?per_page=100", prNumber)))
	if err != nil {
		return nil, err
	}
	for _, rc := range revComments {
		body, ok := c.acceptOwnerFeedback(rc.ID, cursors.LastReviewCommentID, &next.LastReviewCommentID, rc.User, rc.Body, false)
		if !ok {
			continue
		}
		line := rc.Line
		if line == 0 {
			line = rc.OriginalLine
		}
		items = append(items, FeedbackItem{
			Kind: "review_comment",
			ID:   rc.ID,
			Path: rc.Path,
			Line: line,
			Body: body,
		})
	}

	// 3. Top-level PR Issue Comments (/issues/{n}/comments)
	issComments, err := getPaginated[issueCommentWire](ctx, c, c.repoEndpoint(fmt.Sprintf("/issues/%d/comments?per_page=100", prNumber)))
	if err != nil {
		return nil, err
	}
	for _, ic := range issComments {
		body, ok := c.acceptOwnerFeedback(ic.ID, cursors.LastIssueCommentID, &next.LastIssueCommentID, ic.User, ic.Body, false)
		if !ok {
			continue
		}
		items = append(items, FeedbackItem{
			Kind: "issue_comment",
			ID:   ic.ID,
			Body: body,
		})
	}

	return &OwnerFeedbackBatch{
		Items:   items,
		Cursors: next,
	}, nil
}

// acceptOwnerFeedback advances *nextCursor for any unseen item ID (> prevCursor) and returns ok=true
// strictly when the item was authored by the verified numeric OwnerUserID (never a bot or automated comment).
func (c *Client) acceptOwnerFeedback(id, prevCursor int64, nextCursor *int64, user userWire, rawBody string, allowEmptyBody bool) (string, bool) {
	if id <= prevCursor {
		return "", false
	}
	if id > *nextCursor {
		*nextCursor = id
	}
	if !c.isAllowedOwner(user) {
		return "", false
	}
	body := strings.TrimSpace(rawBody)
	if (!allowEmptyBody && body == "") || strings.Contains(body, AutomatedCommentMarker) {
		return "", false
	}
	return body, true
}

func (c *Client) isAllowedOwner(u userWire) bool {
	if c.ownerUserID <= 0 || u.ID <= 0 || u.ID != c.ownerUserID {
		return false
	}
	if strings.EqualFold(u.Type, "Bot") || strings.HasSuffix(strings.ToLower(u.Login), "[bot]") {
		return false
	}
	return true
}

func (c *Client) findOpenPRByHead(ctx context.Context, headBranch string) (*PullRequest, error) {
	q := url.Values{}
	q.Set("state", "open")
	q.Set("head", c.repoOwner+":"+headBranch)
	var list []prWire
	status, rawErr, err := c.doJSON(ctx, http.MethodGet, c.repoEndpoint("/pulls?"+q.Encode()), nil, &list)
	if err != nil {
		return nil, fmt.Errorf("list open PRs (%d): %s", status, rawErr)
	}
	if len(list) == 0 {
		return nil, nil
	}
	return list[0].toPR(), nil
}

func (c *Client) updatePullRequest(ctx context.Context, prNumber int, title, body, state string) (*PullRequest, error) {
	patch := make(map[string]string)
	if title != "" {
		patch["title"] = title
	}
	if body != "" {
		patch["body"] = body
	}
	if state != "" {
		patch["state"] = state
	}
	var wire prWire
	status, rawErr, err := c.doJSON(ctx, http.MethodPatch, c.repoEndpoint(fmt.Sprintf("/pulls/%d", prNumber)), patch, &wire)
	if err != nil {
		return nil, fmt.Errorf("update pull request #%d (%d): %s", prNumber, status, rawErr)
	}
	return wire.toPR(), nil
}

func (c *Client) repoEndpoint(subpath string) string {
	return fmt.Sprintf("%s/repos/%s/%s%s", c.baseURL, c.repoOwner, c.repoName, subpath)
}

func (c *Client) doJSON(ctx context.Context, method, fullURL string, reqBody any, respDst any) (int, string, error) {
	_, status, rawErr, err := c.doJSONWithLink(ctx, method, fullURL, reqBody, respDst)
	return status, rawErr, err
}

func (c *Client) doJSONWithLink(ctx context.Context, method, fullURL string, reqBody any, respDst any) (nextURL string, status int, rawErr string, err error) {
	var bodyReader io.Reader
	if reqBody != nil {
		b, merr := json.Marshal(reqBody)
		if merr != nil {
			return "", 0, "", merr
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err.Error(), err
	}
	defer func() { _ = resp.Body.Close() }()

	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if rerr != nil {
		return "", resp.StatusCode, rerr.Error(), rerr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return "", resp.StatusCode, msg, fmt.Errorf("github HTTP %d", resp.StatusCode)
	}
	if respDst != nil && len(data) > 0 {
		if uerr := json.Unmarshal(data, respDst); uerr != nil {
			return "", resp.StatusCode, uerr.Error(), uerr
		}
	}
	if linkHdr := resp.Header.Get("Link"); linkHdr != "" {
		if m := nextLinkRe.FindStringSubmatch(linkHdr); len(m) == 2 {
			nextURL = m[1]
		}
	}
	return nextURL, resp.StatusCode, "", nil
}

func getPaginated[T any](ctx context.Context, c *Client, startURL string) ([]T, error) {
	var all []T
	curURL := startURL
	for page := 0; page < maxPagesPerPoll && curURL != ""; page++ {
		var chunk []T
		nextURL, status, rawErr, err := c.doJSONWithLink(ctx, http.MethodGet, curURL, nil, &chunk)
		if err != nil {
			return nil, fmt.Errorf("github GET (%d): %s", status, rawErr)
		}
		all = append(all, chunk...)
		// Only follow pagination links sharing the configured API origin so a spoofed Link header cannot leak the Bearer token!
		if nextURL != "" && strings.HasPrefix(nextURL, c.baseURL+"/") {
			curURL = nextURL
		} else {
			curURL = ""
		}
	}
	return all, nil
}

type prWire struct {
	Number         int    `json:"number"`
	State          string `json:"state"`
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	HTMLURL        string `json:"html_url"`
	Title          string `json:"title"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
}

func (w *prWire) toPR() *PullRequest {
	return &PullRequest{
		Number:         w.Number,
		State:          w.State,
		Merged:         w.Merged,
		MergeCommitSHA: w.MergeCommitSHA,
		HTMLURL:        w.HTMLURL,
		Title:          w.Title,
		HeadBranch:     w.Head.Ref,
		HeadSHA:        w.Head.SHA,
	}
}

type userWire struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

type reviewWire struct {
	ID    int64    `json:"id"`
	User  userWire `json:"user"`
	Body  string   `json:"body"`
	State string   `json:"state"`
}

type reviewCommentWire struct {
	ID           int64    `json:"id"`
	User         userWire `json:"user"`
	Path         string   `json:"path"`
	Line         int      `json:"line"`
	OriginalLine int      `json:"original_line"`
	Body         string   `json:"body"`
}

type issueCommentWire struct {
	ID   int64    `json:"id"`
	User userWire `json:"user"`
	Body string   `json:"body"`
}
