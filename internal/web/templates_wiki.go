package web

import "html/template"

func registerWikiTemplates(t *template.Template) {
	template.Must(t.New("dashboard").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Lectern Wiki</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <div class="stats-row">
    <div class="stat-box"><div class="stat-label">Indexed Pages</div><div class="stat-val">{{.PageCount}}</div></div>
    <div class="stat-box"><div class="stat-label">Raw Sources</div><div class="stat-val">{{.RawCount}}</div></div>
    <div class="stat-box"><div class="stat-label">Active Queue</div><div class="stat-val">{{.PendingCount}}</div></div>
    <div class="stat-box"><div class="stat-label">Tier C Reviews</div><div class="stat-val">{{.Nav.OpenReviews}}</div></div>
    <div class="stat-box"><div class="stat-label">Signed In</div><div class="stat-val">{{if .OwnerEmail}}{{.OwnerEmail}}{{else}}owner{{end}}</div></div>
  </div>
  <section class="card">
    <div class="guide-header">
      <h2>Browse Knowledge</h2>
      <div class="actions-row">
        <a class="btn sm primary" href="/pages">All Pages</a>
        <a class="btn sm" href="/raw">Raw Archive</a>
      </div>
    </div>
    {{if .Dirs}}
    <div class="facet-grid">
      {{range .Dirs}}
      <a class="facet-card" href="/pages?dir={{.Value}}">
        <span class="facet-title">{{.Label}}</span>
        <span class="facet-count">{{.Count}} pages</span>
      </a>
      {{end}}
    </div>
    {{else}}
    <p class="muted">No compiled wiki pages indexed yet.</p>
    {{end}}
  </section>
  {{if .RecentPages}}
  <section class="card">
    <div class="guide-header">
      <h2>Recently Updated</h2>
      <a class="btn sm" href="/pages?sort=updated_desc">View All</a>
    </div>
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Page</th><th>Type / Status</th><th>Updated</th><th>Summary</th></tr></thead>
        <tbody>
        {{range .RecentPages}}
          <tr>
            <td><a href="/{{.Path}}"><strong>{{.Title}}</strong></a><br><code class="muted">{{.Path}}</code></td>
            <td><span class="badge">{{.PageType}}</span><span class="badge ok">{{.Status}}</span></td>
            <td class="muted">{{.Updated}}</td>
            <td>{{.Summary}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
  </section>
  {{end}}
  <section class="card">
    <details>
      <summary class="section-summary">Repository Directory Index (<code>wiki/index.md</code>)</summary>
      {{template "markdown_viewer" .IndexBox}}
    </details>
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("pages").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Pages{{if .Query}}: {{.Query}}{{end}} — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="guide-header">
      <h1>Wiki Pages &amp; Search</h1>
      <span class="muted">{{.Result.Total}} matching pages</span>
    </div>
    <form method="get" action="/pages" class="filter-bar">
      <div class="filter-field grow">
        <label for="pages-q">Search</label>
        <input id="pages-q" type="search" name="q" placeholder="Title, alias, tag, or body..." value="{{.Query}}">
      </div>
      <div class="filter-field">
        <label for="pages-dir">Directory</label>
        <select id="pages-dir" name="dir">
          <option value="">All dirs</option>
          {{range .Result.Dirs}}<option value="{{.Value}}"{{if eq $.Dir .Value}} selected{{end}}>{{.Label}} ({{.Count}})</option>{{end}}
        </select>
      </div>
      <div class="filter-field">
        <label for="pages-type">Type</label>
        <select id="pages-type" name="type">
          <option value="">All types</option>
          {{range .Result.Types}}<option value="{{.Value}}"{{if eq $.PageType .Value}} selected{{end}}>{{.Label}} ({{.Count}})</option>{{end}}
        </select>
      </div>
      <div class="filter-field">
        <label for="pages-status">Status</label>
        <select id="pages-status" name="status">
          <option value="">All statuses</option>
          {{range .Result.Statuses}}<option value="{{.Value}}"{{if eq $.Status .Value}} selected{{end}}>{{.Label}} ({{.Count}})</option>{{end}}
        </select>
      </div>
      <div class="filter-field">
        <label for="pages-tag">Tag</label>
        <input id="pages-tag" type="text" name="tag" placeholder="tag" value="{{.Tag}}">
      </div>
      <div class="filter-field">
        <label for="pages-sort">Sort</label>
        <select id="pages-sort" name="sort">
          <option value="updated_desc"{{if eq .Sort "updated_desc"}} selected{{end}}>Updated (newest)</option>
          <option value="title_asc"{{if eq .Sort "title_asc"}} selected{{end}}>Title (A–Z)</option>
          <option value="lines_desc"{{if eq .Sort "lines_desc"}} selected{{end}}>Size (lines)</option>
          <option value="relevance"{{if eq .Sort "relevance"}} selected{{end}}>Relevance</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="pages-per-page">Per page</label>
        <select id="pages-per-page" name="per_page">
          <option value="25"{{if eq .Result.PerPage 25}} selected{{end}}>25</option>
          <option value="50"{{if eq .Result.PerPage 50}} selected{{end}}>50</option>
          <option value="100"{{if eq .Result.PerPage 100}} selected{{end}}>100</option>
        </select>
      </div>
      <button type="submit" class="btn primary">Apply</button>
      <a class="btn" href="/pages">Reset</a>
    </form>
    {{if .Result.Items}}
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Page</th><th>Type / Status</th><th>Updated</th><th>Lines</th><th>Summary / Snippet</th></tr></thead>
        <tbody>
        {{range .Result.Items}}
          <tr>
            <td><a href="/{{.Path}}"><strong>{{.Title}}</strong></a><br><code class="muted">{{.Path}}</code></td>
            <td><span class="badge">{{.PageType}}</span><span class="badge {{if eq .Status "disputed"}}warn{{else if eq .Status "active"}}ok{{end}}">{{.Status}}</span>{{if .MatchTier}}<br><span class="badge accent">{{.MatchTier}}</span>{{end}}</td>
            <td class="muted">{{.Updated}}</td>
            <td class="muted">{{.LineCount}}</td>
            <td>{{.Summary}}{{if .Snippet}}<br><span class="muted">{{.Snippet}}</span>{{end}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{template "pagination_nav" .Pagination}}
    {{else}}
    <p class="muted">No matching wiki pages found.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("raw_list").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Raw Sources{{if .Query}}: {{.Query}}{{end}} — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="guide-header">
      <h1>Raw Source Archive</h1>
      <span class="muted">{{.Result.Total}} archived sources</span>
    </div>
    <form method="get" action="/raw" class="filter-bar">
      <div class="filter-field grow">
        <label for="raw-q">Search</label>
        <input id="raw-q" type="search" name="q" placeholder="Title, URI, submitter, or source text..." value="{{.Query}}">
      </div>
      <div class="filter-field">
        <label for="raw-month">Month</label>
        <select id="raw-month" name="month">
          <option value="">All months</option>
          {{range .Result.Months}}<option value="{{.Value}}"{{if eq $.Month .Value}} selected{{end}}>{{.Label}} ({{.Count}})</option>{{end}}
        </select>
      </div>
      <div class="filter-field">
        <label for="raw-trust">Trust</label>
        <select id="raw-trust" name="trust">
          <option value="">All trust levels</option>
          <option value="owner_trusted"{{if eq .Trust "owner_trusted"}} selected{{end}}>owner_trusted</option>
          <option value="external_untrusted"{{if eq .Trust "external_untrusted"}} selected{{end}}>external_untrusted</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="raw-blob">Blob</label>
        <select id="raw-blob" name="has_blob">
          <option value="">Any</option>
          <option value="yes"{{if eq .HasBlob "yes"}} selected{{end}}>Has attachment</option>
          <option value="no"{{if eq .HasBlob "no"}} selected{{end}}>Markdown only</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="raw-sort">Sort</label>
        <select id="raw-sort" name="sort">
          <option value="ingested_desc"{{if eq .Sort "ingested_desc"}} selected{{end}}>Ingested (newest)</option>
          <option value="title_asc"{{if eq .Sort "title_asc"}} selected{{end}}>Title (A–Z)</option>
          <option value="relevance"{{if eq .Sort "relevance"}} selected{{end}}>Relevance</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="raw-per-page">Per page</label>
        <select id="raw-per-page" name="per_page">
          <option value="25"{{if eq .Result.PerPage 25}} selected{{end}}>25</option>
          <option value="50"{{if eq .Result.PerPage 50}} selected{{end}}>50</option>
          <option value="100"{{if eq .Result.PerPage 100}} selected{{end}}>100</option>
        </select>
      </div>
      <button type="submit" class="btn primary">Apply</button>
      <a class="btn" href="/raw">Reset</a>
    </form>
    {{if .Result.Items}}
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Source</th><th>Trust</th><th>Ingested</th><th>Submitted By</th><th>Blob</th><th>Snippet</th></tr></thead>
        <tbody>
        {{range .Result.Items}}
          <tr>
            <td><a href="/{{.Path}}"><strong>{{.Title}}</strong></a><br><code class="muted">{{.Path}}</code></td>
            <td><span class="badge {{if eq .TrustLevel "owner_trusted"}}ok{{else if .TrustLevel}}warn{{end}}">{{if .TrustLevel}}{{.TrustLevel}}{{else}}unspecified{{end}}</span></td>
            <td class="muted">{{.IngestedAt}}</td>
            <td><code>{{.SubmittedBy}}</code></td>
            <td>{{if .BlobSHA256}}<span class="badge accent">{{if .BlobMime}}{{.BlobMime}}{{else}}blob{{end}}</span>{{else}}<span class="muted">—</span>{{end}}</td>
            <td class="muted">{{if .Snippet}}{{.Snippet}}{{else if .SourceURI}}{{.SourceURI}}{{else}}{{.WordCount}} words{{end}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{template "pagination_nav" .Pagination}}
    {{else}}
    <p class="muted">No raw sources found.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>{{.Title}} — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="muted"><code>{{.RelPath}}</code></div>
    <h1>{{.Title}}</h1>
    {{if .ExplorerDir}}
    <div class="alert info">
      Static generated directory index. <a href="/pages?dir={{.ExplorerDir}}">Open in filterable &amp; paginated explorer →</a>
    </div>
    {{end}}
    {{if .HasFrontmatter}}
    <p>
      <span class="badge">{{.PageType}}</span>
      <span class="badge {{if eq .Status "disputed"}}warn{{else}}ok{{end}}">{{.Status}}</span>
      {{if .Updated}}<span class="badge">updated {{.Updated}}</span>{{end}}
      {{range .Tags}}<span class="badge">#{{.}}</span>{{end}}
    </p>
    {{end}}
    {{if .Pending}}
    <div class="alert warn">
      <strong>Active Pending Proposals ({{len .Pending}}):</strong>
      <ul>
        {{range .Pending}}<li><a href="/admin/jobs/{{.ID}}"><code>{{.ID}}</code></a> [{{.Status}}] — {{.Summary}}</li>{{end}}
      </ul>
    </div>
    {{end}}
    {{template "markdown_viewer" .DocBox}}
  </section>
  {{if or .Backlinks .Sources}}
  <section class="card">
    {{if .Sources}}
    <h3>Cited Raw Sources</h3>
    <ul>{{range .Sources}}<li><a href="/{{.}}"><code>{{.}}</code></a></li>{{end}}</ul>
    {{end}}
    {{if .Backlinks}}
    <h3>Backlinks</h3>
    <ul>{{range .Backlinks}}<li><a href="/{{.SourcePath}}">{{.SourcePath}}</a> ({{.LinkText}})</li>{{end}}</ul>
    {{end}}
  </section>
  {{end}}
</main>
</body>
</html>`))

	template.Must(t.New("agents").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Agent Prompts &amp; Skill — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <h1>Agent Prompts &amp; Skill</h1>
    <p class="muted">Ready-to-paste instructions for MCP endpoint <code>{{.MCPURL}}</code>. All files are also distributed in the Lectern repository under <code>skills/lectern-wiki/</code> and <code>docs/prompts/</code>.</p>
  </section>
  <section class="card">
    {{template "markdown_viewer" .SystemPromptBox}}
  </section>
  <section class="card">
    {{template "markdown_viewer" .SkillBox}}
  </section>
  <section class="card">
    {{template "markdown_viewer" .DistillBox}}
  </section>
</main>
</body>
</html>`))
}
