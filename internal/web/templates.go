package web

import "html/template"

func parseWebTemplates() *template.Template {
	t := template.New("root")

	template.Must(t.New("nav").Parse(`
<header class="topbar">
  <nav class="topbar-nav">
    <a class="brand" href="/">Lectern</a>
    <a href="/">Wiki</a>
    <a href="/reviews">Reviews{{if gt .OpenReviews 0}} ({{.OpenReviews}}){{end}}</a>
    <a href="/admin/jobs">Queue</a>
    <a href="/admin/tokens">Tokens</a>
    <a href="/admin/clients">OAuth Clients</a>
    <a href="/agents">Agents</a>
  </nav>
  <div class="topbar-nav">
    <form method="get" action="/search" class="search-inline">
      <input type="search" name="q" placeholder="Search wiki..." value="{{.SearchQuery}}">
      <button type="submit" class="btn">Search</button>
    </form>
    <select class="theme-select" data-theme-select aria-label="Color theme" title="Color theme">
      <option value="system">Theme: System</option>
      <option value="light">Theme: Light</option>
      <option value="dark">Theme: Dark</option>
    </select>
    {{if .CSRFToken}}
    <form method="post" action="/auth/logout" class="inline-form">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button type="submit" class="btn">Sign out</button>
    </form>
    {{end}}
  </div>
</header>`))

	template.Must(t.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign In — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
</head>
<body>
<main class="container narrow">
  <section class="card">
    <h1>Lectern Wiki Control Plane</h1>
    {{if .OIDCEnabled}}
      <p>Authenticate with your configured OpenID Connect provider to browse the wiki, review Tier C changes, and manage tokens and OAuth connectors.</p>
      <p><a class="btn primary" href="/auth/oidc/login">Sign in with SSO (OIDC)</a></p>
    {{else}}
      <div class="alert warn">Upstream OIDC login is not configured on this server (headless PAT/CLI mode active).</div>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("dashboard").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lectern Wiki</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <div class="stats-row">
    <div class="stat-box"><div class="stat-label">Indexed Pages</div><div class="stat-val">{{.PageCount}}</div></div>
    <div class="stat-box"><div class="stat-label">Active Queue</div><div class="stat-val">{{.PendingCount}}</div></div>
    <div class="stat-box"><div class="stat-label">Tier C Reviews</div><div class="stat-val">{{.Nav.OpenReviews}}</div></div>
    <div class="stat-box"><div class="stat-label">Signed In</div><div class="stat-val">{{if .OwnerEmail}}{{.OwnerEmail}}{{else}}owner{{end}}</div></div>
  </div>
  <section class="card prose">
    {{.IndexHTML}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="muted"><code>{{.RelPath}}</code></div>
    {{if .HasFrontmatter}}
    <p>
      <span class="badge">{{.PageType}}</span>
      <span class="badge ok">{{.Status}}</span>
      {{if .Updated}}<span class="badge">updated {{.Updated}}</span>{{end}}
      {{range .Tags}}<span class="badge">#{{.}}</span>{{end}}
    </p>
    {{end}}
    {{if .Pending}}
    <div class="alert warn">
      <strong>Active Pending Proposals ({{len .Pending}}):</strong>
      <ul>
        {{range .Pending}}<li><code>{{.ID}}</code> [{{.Status}}] — {{.Summary}}</li>{{end}}
      </ul>
    </div>
    {{end}}
    <article class="prose">{{.BodyHTML}}</article>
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

	template.Must(t.New("search").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Search: {{.Nav.SearchQuery}} — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <h1>Search Results{{if .Nav.SearchQuery}} for “{{.Nav.SearchQuery}}”{{end}}</h1>
    {{if .Hits}}
      <table class="data-table">
        <thead><tr><th>Tier</th><th>Page</th><th>Type</th><th>Summary / Snippet</th></tr></thead>
        <tbody>
        {{range .Hits}}
          <tr>
            <td><span class="badge">{{.MatchTier}}</span></td>
            <td><a href="/{{.Path}}"><strong>{{.Title}}</strong></a><br><code class="muted">{{.Path}}</code></td>
            <td><code>{{.PageType}}</code></td>
            <td>{{.Summary}}<br><span class="muted">{{.Snippet}}</span></td>
          </tr>
        {{end}}
        </tbody>
      </table>
    {{else}}
      <p class="muted">No matching wiki pages found.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("reviews").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tier C Human Reviews — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <h1>Tier C Human Review Queue</h1>
    {{if .Reviews}}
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
            <td><a class="btn" href="/reviews/{{.ChangeID}}">Inspect Diff</a></td>
          </tr>
        {{end}}
        </tbody>
      </table>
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
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review {{.Diff.ChangeID}} — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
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
    {{if .Diff.ReviewerSummary}}
      <div class="alert warn">
        <strong>Tier B Reviewer Summary:</strong> {{.Diff.ReviewerSummary}}
        {{if .Diff.ReviewerFindings}}
        <ul>{{range .Diff.ReviewerFindings}}<li><strong>[{{.Severity}}]</strong> <code>{{.Path}}</code>: {{.Issue}}</li>{{end}}</ul>
        {{end}}
      </div>
    {{end}}
    {{if .Diff.PRComments}}
      <div class="alert">
        <strong>Revision Instructions:</strong>
        <ul>{{range .Diff.PRComments}}<li><strong>[{{.Kind}}]</strong>{{if .Path}} <code>{{.Path}}{{if .Line}}:{{.Line}}{{end}}</code>:{{end}} {{.Body}}</li>{{end}}</ul>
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

	template.Must(t.New("tokens").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Personal Access Tokens — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  {{if .CreatedToken}}
  <div class="alert">
    <strong>New PAT Created (copy now — shown only once):</strong>
    <div class="actions-row">
      <code id="created-pat">{{.CreatedToken}}</code>
      <button type="button" class="btn" data-copy-target="created-pat">Copy</button>
    </div>
  </div>
  {{end}}
  <section class="card">
    <h1>Mint Personal Access Token</h1>
    <form method="post" action="/admin/tokens" class="form-grid">
      <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
      <div class="form-row"><label>Label</label><input type="text" name="label" required placeholder="laptop-cli"></div>
      <div class="form-row"><label>Scopes (comma-separated)</label><input type="text" name="scopes" value="wiki:read,wiki:propose,wiki:ingest"></div>
      <div class="form-row">
        <label>Actor Trust Level</label>
        <select name="trust_level">
          <option value="external_untrusted">external_untrusted (routes through Tier B review)</option>
          <option value="owner_trusted">owner_trusted (owner CLI / local trusted harness)</option>
        </select>
      </div>
      <div class="form-row"><label>Optional TTL (e.g. 2160h, empty = no expiry)</label><input type="text" name="ttl" placeholder="2160h"></div>
      <div><button type="submit" class="btn primary">Create Token</button></div>
    </form>
  </section>
  <section class="card">
    <h2>Registered PATs</h2>
    <table class="data-table">
      <thead><tr><th>Label</th><th>Prefix</th><th>Trust</th><th>Scopes</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead>
      <tbody>
      {{range .Tokens}}
        <tr>
          <td><strong>{{.Label}}</strong></td>
          <td><code>{{.TokenPrefix}}...</code></td>
          <td><code>{{.TrustLevel}}</code></td>
          <td>{{range .Scopes}}<span class="badge">{{.}}</span>{{end}}</td>
          <td class="muted">{{if .ExpiresAt}}{{.ExpiresAt}}{{else}}never{{end}}</td>
          <td>{{if .RevokedAt}}<span class="badge danger">revoked</span>{{else}}<span class="badge ok">active</span>{{end}}</td>
          <td>
            {{if not .RevokedAt}}
            <form method="post" action="/admin/tokens/{{.ID}}/revoke" class="inline-form" data-confirm="Revoke PAT {{.Label}}?">
              <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
              <button type="submit" class="btn danger">Revoke</button>
            </form>
            {{end}}
          </td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("clients").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OAuth 2.1 Clients — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  {{if .CreatedSecret}}
  <div class="alert">
    <strong>OAuth Client Secret Generated (copy now — shown only once):</strong>
    <div class="actions-row">
      <code id="created-client-secret">{{.CreatedSecret}}</code>
      <button type="button" class="btn" data-copy-target="created-client-secret">Copy</button>
    </div>
  </div>
  {{end}}
  <section class="card">
    <h1>Register Static OAuth 2.1 Client</h1>
    <form method="post" action="/admin/clients" class="form-grid">
      <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
      <div class="form-row"><label>Client ID</label><input type="text" name="client_id" required placeholder="custom-connector"></div>
      <div class="form-row"><label>Display Name</label><input type="text" name="client_name" required placeholder="Custom MCP Connector"></div>
      <div class="form-row"><label>Redirect URIs (comma-separated HTTPS or loopback)</label><input type="text" name="redirect_uris" required placeholder="https://connector.example.com/callback"></div>
      <div class="form-row"><label>Allowed Scopes</label><input type="text" name="scopes" value="wiki:read,wiki:propose,wiki:ingest,offline_access"></div>
      <div class="form-row">
        <label>Actor Trust Level</label>
        <select name="trust_level">
          <option value="external_untrusted">external_untrusted (default — enforces Tier B review)</option>
          <option value="owner_trusted">owner_trusted (elevated owner connector)</option>
        </select>
      </div>
      <div class="form-row">
        <label>Client Authentication</label>
        <select name="confidential">
          <option value="false">Public PKCE Client (none)</option>
          <option value="true">Confidential Client (generate client_secret)</option>
        </select>
      </div>
      <div><button type="submit" class="btn primary">Register Client</button></div>
    </form>
  </section>
  <section class="card">
    <h2>OAuth 2.1 Clients (Static / CIMD / DCR)</h2>
    <table class="data-table">
      <thead><tr><th>Name / ID</th><th>Kind</th><th>Trust</th><th>Redirect URIs</th><th>Status</th><th>Action</th></tr></thead>
      <tbody>
      {{range .Clients}}
        <tr>
          <td><strong>{{.ClientName}}</strong><br><code class="muted">{{.ClientID}}</code></td>
          <td><span class="badge">{{.ClientKind}}</span></td>
          <td><code>{{.TrustLevel}}</code></td>
          <td>{{range .RedirectURIs}}<code>{{.}}</code><br>{{end}}</td>
          <td>{{if .RevokedAt}}<span class="badge danger">revoked</span>{{else}}<span class="badge ok">active</span>{{end}}</td>
          <td>
            {{if not .RevokedAt}}
            <form method="post" action="/admin/clients/trust" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
              <input type="hidden" name="client_id" value="{{.ClientID}}">
              {{if eq .TrustLevel "owner_trusted"}}
                <input type="hidden" name="trust_level" value="external_untrusted">
                <button type="submit" class="btn">Set Untrusted</button>
              {{else}}
                <input type="hidden" name="trust_level" value="owner_trusted">
                <button type="submit" class="btn">Elevate Trust</button>
              {{end}}
            </form>
            <form method="post" action="/admin/clients/revoke" class="inline-form" data-confirm="Revoke client and immediately invalidate all live tokens?">
              <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
              <input type="hidden" name="client_id" value="{{.ClientID}}">
              <button type="submit" class="btn danger">Revoke</button>
            </form>
            {{end}}
          </td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("jobs").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Worker Queue — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <h1>Consolidation Batches</h1>
    {{if .CanConsolidate}}
    <div class="actions-row">
      <form method="post" action="/admin/consolidate" class="inline-form">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <button type="submit" class="btn primary">Run Incremental Consolidation</button>
      </form>
      <form method="post" action="/admin/consolidate" class="inline-form" data-confirm="Force a full-wiki consolidation scan across all indexed pages?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <input type="hidden" name="force" value="true">
        <button type="submit" class="btn">Force Full Scan</button>
      </form>
    </div>
    {{end}}
    {{if .Batches}}
      <table class="data-table">
        <thead><tr><th>Batch ID</th><th>Status</th><th>Range</th><th>Created</th><th>Completed</th></tr></thead>
        <tbody>
        {{range .Batches}}
          <tr>
            <td><code>{{.ID}}</code></td>
            <td><span class="badge">{{.Status}}</span></td>
            <td><code>{{.BaseSHA}}</code> → <code>{{.TargetSHA}}</code></td>
            <td class="muted">{{.CreatedAt}}</td>
            <td class="muted">{{if .CompletedAt}}{{.CompletedAt}}{{else}}—{{end}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    {{else}}
      <p class="muted">No consolidation batches recorded yet.</p>
    {{end}}
  </section>
  {{if .Quarantined}}
  <section class="card">
    <h2>Quarantined Consolidation Targets</h2>
    <table class="data-table">
      <thead><tr><th>Target Key</th><th>Failures</th><th>Quarantined</th><th>Last Error</th><th>Action</th></tr></thead>
      <tbody>
      {{range .Quarantined}}
        <tr>
          <td><code>{{.TargetKey}}</code></td>
          <td>{{.FailureCount}}</td>
          <td class="muted">{{.QuarantinedAt}}</td>
          <td>{{.LastError}}</td>
          <td>
            {{if $.CanConsolidate}}
            <form method="post" action="/admin/consolidate/unquarantine" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
              <input type="hidden" name="target_key" value="{{.TargetKey}}">
              <button type="submit" class="btn">Unquarantine</button>
            </form>
            {{end}}
          </td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </section>
  {{end}}
  <section class="card">
    <h1>Worker Queue &amp; Recent Jobs</h1>
    {{if .Jobs}}
      <table class="data-table">
        <thead><tr><th>Change ID</th><th>Type</th><th>Phase</th><th>Status</th><th>Summary</th><th>Created</th><th>Action</th></tr></thead>
        <tbody>
        {{range .Jobs}}
          <tr>
            <td><a href="/admin/jobs/{{.ID}}"><code>{{.ID}}</code></a></td>
            <td><code>{{.JobType}}</code></td>
            <td><code>{{.Phase}}</code></td>
            <td>
              {{if or (eq .Status "failed") (eq .Status "rejected")}}<span class="badge danger">{{.Status}}</span>
              {{else if or (eq .Status "committed") (eq .Status "merged")}}<span class="badge ok">{{.Status}}</span>
              {{else if or (eq .Status "awaiting_human") (eq .Status "revision_needed")}}<span class="badge warn">{{.Status}}</span>
              {{else}}<span class="badge">{{.Status}}</span>{{end}}
            </td>
            <td>{{.Summary}}</td>
            <td class="muted">{{.CreatedAt}}</td>
            <td>
              {{if eq .Status "failed"}}
              <form method="post" action="/admin/jobs/{{.ID}}/requeue" class="inline-form" data-confirm="Requeue failed job {{.ID}} back to compile?">
                <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
                <input type="hidden" name="return_to" value="list">
                <button type="submit" class="btn">Requeue</button>
              </form>
              {{else}}—{{end}}
            </td>
          </tr>
        {{end}}
        </tbody>
      </table>
    {{else}}
      <p class="muted">No jobs recorded yet.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("job_detail").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Job {{.Job.ID}} — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <h1>Job <code>{{.Job.ID}}</code></h1>
    <dl class="meta-grid">
      <dt>Type / Phase / Status</dt>
      <dd>
        <code>{{.Job.JobType}}</code> · <code>{{.Job.Phase}}</code> ·
        {{if or (eq .Job.Status "failed") (eq .Job.Status "rejected")}}<span class="badge danger">{{.Job.Status}}</span>
        {{else if or (eq .Job.Status "committed") (eq .Job.Status "merged")}}<span class="badge ok">{{.Job.Status}}</span>
        {{else if or (eq .Job.Status "awaiting_human") (eq .Job.Status "revision_needed")}}<span class="badge warn">{{.Job.Status}}</span>
        {{else}}<span class="badge">{{.Job.Status}}</span>{{end}}
      </dd>
      <dt>Submitted By</dt><dd><code>{{.Job.SubmittedBy}}</code> ({{.Job.Provider}} / {{.Job.AuthMethod}})</dd>
      <dt>Effective Trust</dt><dd><code>{{.Job.TrustLevel}}</code>{{if .Job.ReviewTier}} (Tier {{.Job.ReviewTier}}){{end}}</dd>
      <dt>Attempts / Retries</dt><dd>attempts={{.Job.Attempts}}/{{.Job.MaxAttempts}}, t1_retries={{.Job.T1Retries}}, review_attempts={{.Job.ReviewAttempts}}</dd>
      {{if .Job.Summary}}<dt>Summary</dt><dd>{{.Job.Summary}}</dd>{{end}}
      {{if .Job.ReviewNotes}}<dt>Review Notes</dt><dd>{{.Job.ReviewNotes}}</dd>{{end}}
      {{if .Job.TargetPaths}}<dt>Target Paths</dt><dd>{{range .Job.TargetPaths}}<code>{{.}}</code> {{end}}</dd>{{end}}
      {{if .Job.PRURL}}<dt>Pull Request</dt><dd><a href="{{.Job.PRURL}}" rel="noopener noreferrer">#{{.Job.PRNumber}}</a></dd>{{end}}
      {{if .Job.LastError}}<dt>Last Error</dt><dd><code>{{.Job.LastError}}</code></dd>{{end}}
    </dl>
    {{if eq .Job.Status "failed"}}
    <div class="actions-row">
      <form method="post" action="/admin/jobs/{{.Job.ID}}/requeue" class="inline-form" data-confirm="Requeue this failed job back to compile?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <button type="submit" class="btn primary">Requeue Failed Job</button>
      </form>
    </div>
    {{end}}
  </section>
  <section class="card">
    <h2>Job Event Log</h2>
    {{if .Events}}
      <table class="data-table">
        <thead><tr><th>Timestamp</th><th>Event</th><th>Actor</th><th>Detail</th></tr></thead>
        <tbody>
        {{range .Events}}
          <tr>
            <td class="muted">{{.CreatedAt}}</td>
            <td><code>{{.EventType}}</code></td>
            <td><code>{{.Actor}}</code></td>
            <td>{{.Detail}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    {{else}}
      <p class="muted">No events recorded.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("agents").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Prompts &amp; Skill — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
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
    <div class="guide-header">
      <h2>Agent System Prompt</h2>
      <div class="actions-row">
        <button type="button" class="btn primary" data-copy-target="guide-system-prompt">Copy</button>
      </div>
    </div>
    <p class="muted">Paste into custom instructions, project prompts, or local agent rules.</p>
    <pre class="guide-pre"><code id="guide-system-prompt">{{.SystemPrompt}}</code></pre>
  </section>
  <section class="card">
    <div class="guide-header">
      <h2>Skill File (<code>SKILL.md</code>)</h2>
      <div class="actions-row">
        <button type="button" class="btn primary" data-copy-target="guide-skill-md">Copy</button>
        <a class="btn" href="/agents/skill.md">Download SKILL.md</a>
      </div>
    </div>
    <p class="muted">Save as <code>skills/lectern-wiki/SKILL.md</code> in your agent configuration directory.</p>
    <pre class="guide-pre"><code id="guide-skill-md">{{.SkillMarkdown}}</code></pre>
  </section>
  <section class="card">
    <div class="guide-header">
      <h2>Chat Context Distillation Prompt</h2>
      <div class="actions-row">
        <button type="button" class="btn primary" data-copy-target="guide-distill-prompt">Copy</button>
      </div>
    </div>
    <p class="muted">Run inside an existing chat thread to distill durable knowledge into the wiki.</p>
    <pre class="guide-pre"><code id="guide-distill-prompt">{{.DistillPrompt}}</code></pre>
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize Access — Lectern</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>
</head>
<body>
<main class="container narrow">
  <section class="card">
    <h1>Authorize MCP Connector</h1>
    <p>Signed in as <strong>{{if .OwnerEmail}}{{.OwnerEmail}}{{else}}owner{{end}}</strong></p>
    <dl class="meta-grid">
      <dt>Application</dt><dd>{{.ClientName}}</dd>
      <dt>Client ID</dt><dd><code>{{.ClientID}}</code>{{if .ClientDomain}} (domain: <strong>{{.ClientDomain}}</strong>){{end}}</dd>
      <dt>Effective Trust</dt><dd><code>{{.TrustLevel}}</code></dd>
      <dt>Target Resource</dt><dd><code>{{.Resource}}</code></dd>
      <dt>Redirect URI</dt><dd><code>{{.RedirectURI}}</code></dd>
      <dt>Requested Scopes</dt><dd><code>{{.ScopeString}}</code></dd>
    </dl>
    <form method="post" action="/oauth/consent" class="actions-row">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <input type="hidden" name="consent_token" value="{{.ConsentToken}}">
      <button type="submit" name="decision" value="approve" class="btn primary">Approve</button>
      <button type="submit" name="decision" value="deny" class="btn danger">Deny</button>
    </form>
  </section>
</main>
</body>
</html>`))

	return t
}
