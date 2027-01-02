package web

import "html/template"

func registerReviewTemplates(t *template.Template) {
	template.Must(t.New("reviews").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Tier C Human Reviews — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="guide-header">
      <h1>Tier C Human Review Queue</h1>
      <span class="muted">{{.Total}} pending reviews</span>
    </div>
    <form method="get" action="/reviews" class="filter-bar">
      <div class="filter-field grow">
        <label for="rev-q">Search</label>
        <input id="rev-q" type="search" name="q" placeholder="Change ID, summary, path, or submitter..." value="{{.Query}}">
      </div>
      <div class="filter-field">
        <label for="rev-status">Status</label>
        <select id="rev-status" name="status">
          <option value="">All open</option>
          <option value="awaiting_human"{{if eq .Status "awaiting_human"}} selected{{end}}>awaiting_human</option>
          <option value="revision_needed"{{if eq .Status "revision_needed"}} selected{{end}}>revision_needed</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="rev-trust">Trust</label>
        <select id="rev-trust" name="trust">
          <option value="">All trust levels</option>
          <option value="owner_trusted"{{if eq .Trust "owner_trusted"}} selected{{end}}>owner_trusted</option>
          <option value="external_untrusted"{{if eq .Trust "external_untrusted"}} selected{{end}}>external_untrusted</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="rev-type">Type</label>
        <select id="rev-type" name="job_type">
          <option value="">All types</option>
          {{range .JobTypes}}<option value="{{.}}"{{if eq $.JobType .}} selected{{end}}>{{.}}</option>{{end}}
        </select>
      </div>
      <div class="filter-field">
        <label for="rev-per-page">Per page</label>
        <select id="rev-per-page" name="per_page">
          <option value="25"{{if eq .PerPage 25}} selected{{end}}>25</option>
          <option value="50"{{if eq .PerPage 50}} selected{{end}}>50</option>
          <option value="100"{{if eq .PerPage 100}} selected{{end}}>100</option>
        </select>
      </div>
      <button type="submit" class="btn primary">Apply</button>
      <a class="btn" href="/reviews">Reset</a>
    </form>
    {{if .Reviews}}
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Change ID</th><th>Status</th><th>Trust</th><th>Summary</th><th>Branch / PR</th><th>Actions</th></tr></thead>
        <tbody>
        {{range .Reviews}}
          <tr>
            <td><a href="/reviews/{{.ChangeID}}"><code>{{.ChangeID}}</code></a></td>
            <td><span class="badge warn">{{.Status}}</span></td>
            <td><code>{{.EffectiveTrust}}</code></td>
            <td>{{.Summary}}<br><span class="muted">{{.ReviewNotes}}</span></td>
            <td><code>{{.PRBranch}}</code>{{if .PRURL}}<br><a href="{{.PRURL}}" rel="noopener noreferrer">GitHub PR #{{.PRNumber}}</a>{{end}}</td>
            <td><a class="btn sm" href="/reviews/{{.ChangeID}}">Inspect Diff</a></td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{template "pagination_nav" .Pagination}}
    {{else}}
      <p class="muted">No Tier C changes awaiting human review.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("review_detail").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Review {{.Diff.ChangeID}} — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container wide" data-review-root data-change-id="{{.Diff.ChangeID}}" data-review-commit="{{.Diff.ReviewCommit}}">
  <section class="card">
    <h1>Tier C Review: {{.Diff.Summary}}</h1>
    <dl class="meta-grid">
      <dt>Change ID</dt><dd><code>{{.Diff.ChangeID}}</code></dd>
      <dt>Status</dt><dd><span class="badge warn">{{.Diff.Status}}</span> (revisions: {{.Diff.PRRevisionCount}})</dd>
      <dt>Submitted By</dt><dd><code>{{.Diff.SubmittedBy}}</code> (provider: <code>{{.Diff.Provider}}</code>)</dd>
      <dt>Effective Trust</dt><dd><code>{{.Diff.EffectiveTrust}}</code></dd>
      <dt>Branch</dt><dd><code>{{.Diff.PRBranch}}</code> ({{.Diff.BaseCommit}}..{{.Diff.ReviewCommit}})</dd>
      {{if .Diff.PRURL}}<dt>GitHub PR</dt><dd><a href="{{.Diff.PRURL}}" rel="noopener noreferrer">{{.Diff.PRURL}}</a></dd>{{end}}
      {{if .Diff.ReviewNotes}}<dt>Escalation Notes</dt><dd>{{.Diff.ReviewNotes}}</dd>{{end}}
    </dl>
    {{if .Diff.T1Diagnostics}}
      <div class="alert warn">
        <strong>Tier 1 Diagnostics:</strong>
        <ul>{{range .Diff.T1Diagnostics}}<li><strong>[{{.Severity}} / {{.RuleID}}]</strong> <code>{{.Path}}</code>: {{.Message}}</li>{{end}}</ul>
      </div>
    {{end}}
    {{if .ReviewerSummaryBox}}
      <div class="alert warn">
        {{template "markdown_viewer" .ReviewerSummaryBox}}
        {{if .Diff.ReviewerFindings}}
        <ul>{{range .Diff.ReviewerFindings}}<li><strong>[{{.Severity}}]</strong> <code>{{.Path}}</code>: {{.Issue}}</li>{{end}}</ul>
        {{end}}
      </div>
    {{end}}
    {{if .PRCommentBoxes}}
      <div class="alert info">
        <strong>Revision Instructions:</strong>
        {{range .PRCommentBoxes}}
          {{template "markdown_viewer" .}}
        {{end}}
      </div>
    {{end}}
    <div class="actions-row">
      <form method="post" action="/reviews/{{.Diff.ChangeID}}/approve" class="inline-form" data-approve-form data-confirm="Approve and merge this Tier C change onto main?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <input type="hidden" name="expected_review_commit" value="{{.Diff.ReviewCommit}}">
        <button type="submit" class="btn primary">Approve &amp; Merge</button>
      </form>
      <form method="post" action="/reviews/{{.Diff.ChangeID}}/reject" class="inline-form" data-confirm="Reject this Tier C change and close any open PR?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <input type="text" name="reason" placeholder="Rejection reason..." value="rejected via Web UI">
        <button type="submit" class="btn danger">Reject</button>
      </form>
    </div>
  </section>

  {{if .HasFiles}}
  <section class="card diff-toolbar-card">
    <div class="guide-header">
      <h2>Changed Files ({{len .FileDiffs}})</h2>
      <div class="md-toolbar-controls">
        <div class="segmented" role="group" aria-label="Diff view mode">
          <button type="button" class="seg-btn" data-diff-mode="formatted" aria-pressed="true">Formatted SxS</button>
          <button type="button" class="seg-btn" data-diff-mode="raw-sxs" aria-pressed="false">Raw SxS</button>
          <button type="button" class="seg-btn" data-diff-mode="unified" aria-pressed="false">Raw Unified</button>
        </div>
        <button type="button" class="btn sm" data-expand-all-files>Expand all folds</button>
      </div>
    </div>
    <div class="diff-file-index">
      {{range .FileDiffs}}
        <a class="diff-jump-pill" href="#review-file-{{.Slug}}">
          <span class="badge {{if eq .ChangeType "added"}}ok{{else if eq .ChangeType "deleted"}}danger{{else}}accent{{end}}">{{.ChangeType}}</span>
          <code>{{.Path}}</code>
          <span class="diff-stat-add">+{{.AddedLines}}</span>
          <span class="diff-stat-del">-{{.DeletedLines}}</span>
        </a>
      {{end}}
    </div>
  </section>

  {{range .FileDiffs}}
  {{$file := .}}
  <section class="card diff-file-card" id="review-file-{{.Slug}}" data-diff-file data-file-path="{{.Path}}" data-can-comment="{{if .CanComment}}true{{else}}false{{end}}">
    <header class="diff-file-header">
      <div class="diff-file-title">
        <span class="badge {{if eq .ChangeType "added"}}ok{{else if eq .ChangeType "deleted"}}danger{{else}}accent{{end}}">{{.ChangeType}}</span>
        <code>{{.Path}}</code>
        <span class="diff-stat-add">+{{.AddedLines}}</span>
        <span class="diff-stat-del">-{{.DeletedLines}}</span>
        {{if not .CanComment}}<span class="badge" title="Workers cannot modify this path">Read-only</span>{{end}}
      </div>
      <div class="md-toolbar-controls">
        {{if not .FallbackOnly}}
        <div class="segmented" role="group" aria-label="View mode for {{.Path}}">
          {{if .IsMarkdown}}
          <button type="button" class="seg-btn" data-diff-mode="formatted" aria-pressed="{{if and .IsMarkdown (not .FallbackOnly)}}true{{else}}false{{end}}">Formatted SxS</button>
          {{end}}
          <button type="button" class="seg-btn" data-diff-mode="raw-sxs" aria-pressed="{{if and (not .IsMarkdown) (not .FallbackOnly)}}true{{else}}false{{end}}">Raw SxS</button>
          <button type="button" class="seg-btn" data-diff-mode="unified" aria-pressed="{{if .FallbackOnly}}true{{else}}false{{end}}">Raw Unified</button>
        </div>
        <button type="button" class="btn sm" data-fold-file>Expand file</button>
        {{end}}
        {{if .Truncated}}<a class="btn sm" href="{{.FullURL}}">Show whole file</a>{{end}}
        {{if .ProposedRaw}}<button type="button" class="btn sm" data-copy-target="file-{{.Index}}-proposed">Copy Proposed</button>{{end}}
        {{if .UnifiedPatch}}<button type="button" class="btn sm" data-copy-target="file-{{.Index}}-patch">Copy Patch</button>{{end}}
        {{if .CanComment}}
        <button type="button" class="btn sm" data-add-comment data-path="{{.Path}}" data-line="0" data-label="File comment">+ Comment on file</button>
        {{end}}
      </div>
    </header>
    {{if .ProposedRaw}}<pre id="file-{{.Index}}-proposed" hidden><code>{{.ProposedRaw}}</code></pre>{{end}}
    {{if .UnifiedPatch}}<pre id="file-{{.Index}}-patch" hidden><code>{{.UnifiedPatch}}</code></pre>{{end}}
    <div class="comment-slot" data-comment-slot data-path="{{.Path}}" data-line="0"></div>

    {{if .TruncatedNotice}}
      <div class="alert warn diff-notice">{{.TruncatedNotice}}{{if .Truncated}} <a href="{{.FullURL}}">Show whole file</a>{{end}}</div>
    {{end}}

    {{if or .Oversized .Binary}}
      <p class="muted">{{if .Binary}}Binary or non-UTF-8 file; inline diff omitted.{{else}}Inline diff preview skipped for oversized file. Use Unified Git Diff below or inspect locally.{{end}}</p>
    {{else}}
      {{if and .HasFrontmatter (or .HasFrontmatterDelta (ne .ChangeType "modified"))}}
      <div class="fm-delta-wrap">
        <div class="fm-delta-head">
          <strong>Frontmatter Delta</strong>
          {{if .CanCommentLines}}
          <button type="button" class="btn sm" data-add-comment data-path="{{.Path}}" data-line="1" data-side="right" data-label="Frontmatter">+ Comment on frontmatter</button>
          {{end}}
        </div>
        <div class="table-scroll">
          <table class="fm-delta-table">
            <thead><tr><th>Key</th><th>Base</th><th>Proposed</th></tr></thead>
            <tbody>
              {{range .Frontmatter}}
              <tr class="{{if eq .Status "added"}}diff-add{{else if eq .Status "deleted"}}diff-del{{else if eq .Status "modified"}}diff-mod{{end}}">
                <td><code>{{.Key}}</code></td>
                <td class="{{if or (eq .Status "deleted") (eq .Status "modified")}}diff-del{{end}}">{{.BaseVal}}</td>
                <td class="{{if or (eq .Status "added") (eq .Status "modified")}}diff-add{{end}}">{{.ProposedVal}}</td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        <div class="comment-slot" data-comment-slot data-path="{{.Path}}" data-line="1" data-side="right"></div>
      </div>
      {{end}}

      {{if and .IsMarkdown (not .FallbackOnly)}}
      <div class="diff-pane" data-diff-pane="formatted">
        {{if .FormattedRows}}
        <div class="table-scroll">
          <table class="diff-table diff-formatted-table">
            <thead><tr><th class="diff-gutter-head">Line</th><th>Base (main)</th><th>Proposed (review branch)</th><th class="diff-act-head"></th></tr></thead>
            <tbody>
              {{range .FormattedRows}}
                {{if eq .Kind "fold"}}
                <tr class="diff-fold-row" data-fold-row data-fold-group="{{.FoldGroup}}">
                  <td colspan="4">
                    <div class="diff-fold-inner">
                      <span class="muted" data-fold-remaining>{{.FoldCount}} unchanged blocks hidden</span>
                      {{if .SectionHeading}}<span class="badge">{{.SectionHeading}}</span>{{end}}
                      <button type="button" class="btn sm diff-fold-btn" data-fold-step="3" data-fold-group="{{.FoldGroup}}">Show 3 more blocks</button>
                      <button type="button" class="btn sm diff-fold-btn" data-fold-all data-fold-group="{{.FoldGroup}}">Expand all</button>
                    </div>
                  </td>
                </tr>
                {{else if eq .Kind "truncated"}}
                <tr class="diff-fold-row">
                  <td colspan="4">
                    <div class="diff-fold-inner">
                      <span class="muted">{{.FoldCount}} unchanged blocks omitted past line 800</span>
                      <a class="btn sm" href="{{$file.FullURL}}">Show whole file</a>
                    </div>
                  </td>
                </tr>
                {{else}}
                <tr class="diff-row diff-kind-{{.Kind}}"{{if .FoldGroup}} data-fold-item="{{.FoldGroup}}"{{end}}{{if .Hidden}} hidden{{end}}>
                  <td class="diff-gutter">{{.LineLabel}}</td>
                  <td class="diff-cell diff-prose prose{{if or (eq .Kind "delete") (eq .Kind "replace")}} diff-del{{end}}">{{.LeftHTML}}</td>
                  <td class="diff-cell diff-prose prose{{if or (eq .Kind "insert") (eq .Kind "replace")}} diff-add{{end}}">{{.RightHTML}}</td>
                  <td class="diff-act-cell">
                    {{if $file.CanCommentLines}}
                    <button type="button" class="comment-btn" title="Comment on {{.LineLabel}}" aria-label="Comment on {{$file.Path}} {{.LineLabel}}" data-add-comment data-path="{{$file.Path}}" data-line="{{.AnchorLine}}" data-side="{{.AnchorSide}}" data-label="{{.LineLabel}}">+</button>
                    {{end}}
                  </td>
                </tr>
                {{if $file.CanCommentLines}}
                <tr class="comment-slot-row" hidden data-comment-slot-row>
                  <td colspan="4"><div class="comment-slot" data-comment-slot data-path="{{$file.Path}}" data-line="{{.AnchorLine}}" data-side="{{.AnchorSide}}"></div></td>
                </tr>
                {{end}}
                {{end}}
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}
          <p class="muted">No Markdown body blocks to display.</p>
        {{end}}
      </div>
      {{end}}

      {{if not .FallbackOnly}}
      <div class="diff-pane" data-diff-pane="raw-sxs"{{if .IsMarkdown}} hidden{{end}}>
        {{if .RawRows}}
        <div class="table-scroll">
          <table class="diff-table diff-raw-table">
            <thead><tr><th class="diff-gutter-head">L</th><th>Base (main)</th><th class="diff-gutter-head">R</th><th>Proposed (review branch)</th><th class="diff-act-head"></th></tr></thead>
            <tbody>
              {{range .RawRows}}
                {{if eq .Kind "fold"}}
                <tr class="diff-fold-row" data-fold-row data-fold-group="{{.FoldGroup}}">
                  <td colspan="5">
                    <div class="diff-fold-inner">
                      <span class="muted" data-fold-remaining>{{.FoldCount}} unchanged lines hidden</span>
                      <button type="button" class="btn sm diff-fold-btn" data-fold-step="15" data-fold-group="{{.FoldGroup}}">Show 15 more lines</button>
                      <button type="button" class="btn sm diff-fold-btn" data-fold-all data-fold-group="{{.FoldGroup}}">Expand all</button>
                    </div>
                  </td>
                </tr>
                {{else if eq .Kind "truncated"}}
                <tr class="diff-fold-row">
                  <td colspan="5">
                    <div class="diff-fold-inner">
                      <span class="muted">{{.FoldCount}} unchanged lines omitted past line 800</span>
                      <a class="btn sm" href="{{$file.FullURL}}">Show whole file</a>
                    </div>
                  </td>
                </tr>
                {{else}}
                <tr class="diff-row diff-kind-{{.Kind}}"{{if .FoldGroup}} data-fold-item="{{.FoldGroup}}"{{end}}{{if .Hidden}} hidden{{end}}>
                  <td class="diff-gutter">{{if .LeftLine}}{{.LeftLine}}{{end}}</td>
                  <td class="diff-cell diff-code{{if or (eq .Kind "delete") (eq .Kind "replace")}} diff-del{{end}}"><code>{{.LeftHTML}}</code></td>
                  <td class="diff-gutter">{{if .RightLine}}{{.RightLine}}{{end}}</td>
                  <td class="diff-cell diff-code{{if or (eq .Kind "insert") (eq .Kind "replace")}} diff-add{{end}}"><code>{{.RightHTML}}</code></td>
                  <td class="diff-act-cell">
                    {{if $file.CanCommentLines}}
                    <button type="button" class="comment-btn" title="Comment on line {{.AnchorLine}}" aria-label="Comment on {{$file.Path}} line {{.AnchorLine}}" data-add-comment data-path="{{$file.Path}}" data-line="{{.AnchorLine}}" data-side="{{.AnchorSide}}" data-label="L{{.AnchorLine}}">+</button>
                    {{end}}
                  </td>
                </tr>
                {{if $file.CanCommentLines}}
                <tr class="comment-slot-row" hidden data-comment-slot-row>
                  <td colspan="5"><div class="comment-slot" data-comment-slot data-path="{{$file.Path}}" data-line="{{.AnchorLine}}" data-side="{{.AnchorSide}}"></div></td>
                </tr>
                {{end}}
                {{end}}
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}
          <p class="muted">No raw line differences.</p>
        {{end}}
      </div>
      {{end}}

      <div class="diff-pane" data-diff-pane="unified"{{if not .FallbackOnly}} hidden{{end}}>
        {{if .UnifiedRows}}
        <div class="table-scroll">
          <table class="diff-table diff-unified-table">
            <thead><tr><th class="diff-gutter-head">Old</th><th class="diff-gutter-head">New</th><th>Patch</th></tr></thead>
            <tbody>
              {{range .UnifiedRows}}
              <tr class="{{if eq .Kind "hunk"}}diff-hunk-row{{else if eq .Kind "add"}}diff-add{{else if eq .Kind "del"}}diff-del{{end}}">
                <td class="diff-gutter">{{if .OldLine}}{{.OldLine}}{{end}}</td>
                <td class="diff-gutter">{{if .NewLine}}{{.NewLine}}{{end}}</td>
                <td class="diff-cell diff-code"><code>{{.Prefix}}{{.Text}}</code></td>
              </tr>
              {{end}}
            </tbody>
          </table>
        </div>
        {{else}}
          <p class="muted">No unified diff lines.</p>
        {{end}}
      </div>
    {{end}}
  </section>
  {{end}}
  {{else}}
  <section class="card">
    <h2>Unified Git Diff</h2>
    <pre><code>{{.Diff.UnifiedDiff}}</code></pre>
  </section>
  {{end}}

  <section class="card">
    <h2>Request Worker Revision</h2>
    <form method="post" action="/reviews/{{.Diff.ChangeID}}/revise" id="review-revise-form" class="form-grid" data-revise-form>
      <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
      <input type="hidden" name="expected_review_commit" value="{{.Diff.ReviewCommit}}">
      <input type="hidden" name="comments_json" id="review-comments-json" value="">
      <div class="form-row"><label for="revise-comment">Overall Revision Comment (optional when inline comments are staged)</label><textarea id="revise-comment" name="comment" rows="4" placeholder="Describe the edits the worker should apply to this review branch..."></textarea></div>
      <div class="form-row"><label for="revise-path">Target Wiki Path (optional)</label><input id="revise-path" type="text" name="path" placeholder="wiki/concepts/example.md"></div>
      <div class="form-row"><label for="revise-line">Line Number (optional)</label><input id="revise-line" type="number" name="line" min="0" placeholder="0"></div>
      <div class="form-row"><button type="submit" class="btn primary">Queue Worker Revision</button></div>
    </form>
  </section>

  <div class="review-sticky-bar" data-review-bar hidden>
    <div class="review-sticky-info">
      <strong data-review-bar-count>0 staged comments</strong>
      <span class="muted" data-review-bar-summary></span>
    </div>
    <div class="alert warn" data-review-bar-error role="alert" hidden></div>
    <div class="review-sticky-actions">
      <button type="button" class="btn sm" data-clear-comments>Clear drafts</button>
      <button type="submit" form="review-revise-form" class="btn primary sm">Submit Revision</button>
    </div>
  </div>
</main>
</body>
</html>`))
}
