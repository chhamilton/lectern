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
<main class="container">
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
      <form method="post" action="/reviews/{{.Diff.ChangeID}}/approve" class="inline-form" data-confirm="Approve and merge this Tier C change onto main?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <button type="submit" class="btn primary">Approve &amp; Merge</button>
      </form>
      <form method="post" action="/reviews/{{.Diff.ChangeID}}/reject" class="inline-form" data-confirm="Reject this Tier C change and close any open PR?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <input type="text" name="reason" placeholder="Rejection reason..." value="rejected via Web UI">
        <button type="submit" class="btn danger">Reject</button>
      </form>
    </div>
  </section>
  <section class="card">
    <h2>Request Worker Revision</h2>
    <form method="post" action="/reviews/{{.Diff.ChangeID}}/revise" class="form-grid">
      <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
      <div class="form-row"><label>Revision Comment</label><textarea name="comment" rows="4" required placeholder="Describe the edits the worker should apply to this review branch..."></textarea></div>
      <div class="form-row"><label>Target Wiki Path (optional)</label><input type="text" name="path" placeholder="wiki/concepts/example.md"></div>
      <div class="form-row"><label>Line Number (optional)</label><input type="number" name="line" min="0" placeholder="0"></div>
      <div class="form-row"><button type="submit" class="btn primary">Queue Worker Revision</button></div>
    </form>
  </section>
  <section class="card">
    <h2>Unified Git Diff</h2>
    <pre><code>{{.Diff.UnifiedDiff}}</code></pre>
  </section>
</main>
</body>
</html>`))
}
