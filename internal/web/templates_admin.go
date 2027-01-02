package web

import "html/template"

func registerAdminTemplates(t *template.Template) {
	template.Must(t.New("jobs").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Worker Queue — Lectern</title>
{{template "head_assets"}}
<script src="/static/app.js" defer></script>
</head>
<body>
{{template "nav" .Nav}}
<main class="container">
  <section class="card">
    <div class="guide-header">
      <h1>Queue &amp; Consolidation</h1>
      {{if .CanConsolidate}}
      <div class="actions-row">
        <form method="post" action="/admin/consolidate" class="inline-form">
          <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
          <button type="submit" class="btn sm primary">Run Incremental Consolidation</button>
        </form>
        <form method="post" action="/admin/consolidate" class="inline-form" data-confirm="Force a full-wiki consolidation scan across all indexed pages?">
          <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
          <input type="hidden" name="force" value="true">
          <button type="submit" class="btn sm">Force Full Scan</button>
        </form>
      </div>
      {{end}}
    </div>

    <div class="subtabs" role="tablist">
      <a class="subtab{{if eq .Tab "jobs"}} active{{end}}" href="/admin/jobs?tab=jobs">Jobs ({{.JobTotal}})</a>
      <a class="subtab{{if eq .Tab "batches"}} active{{end}}" href="/admin/jobs?tab=batches">Consolidation Batches ({{.BatchTotal}})</a>
      <a class="subtab{{if eq .Tab "quarantined"}} active{{end}}" href="/admin/jobs?tab=quarantined">Quarantined ({{.QuarantineTotal}})</a>
    </div>

    {{if eq .Tab "batches"}}
      <form method="get" action="/admin/jobs" class="filter-bar">
        <input type="hidden" name="tab" value="batches">
        <div class="filter-field">
          <label for="batch-status">Status</label>
          <select id="batch-status" name="status">
            <option value="">All statuses</option>
            <option value="running"{{if eq .Status "running"}} selected{{end}}>running</option>
            <option value="completed"{{if eq .Status "completed"}} selected{{end}}>completed</option>
            <option value="completed_with_quarantine"{{if eq .Status "completed_with_quarantine"}} selected{{end}}>completed_with_quarantine</option>
            <option value="partial_failed"{{if eq .Status "partial_failed"}} selected{{end}}>partial_failed</option>
          </select>
        </div>
        <div class="filter-field">
          <label for="batch-per-page">Per page</label>
          <select id="batch-per-page" name="per_page">
            <option value="25"{{if eq .PerPage 25}} selected{{end}}>25</option>
            <option value="50"{{if eq .PerPage 50}} selected{{end}}>50</option>
            <option value="100"{{if eq .PerPage 100}} selected{{end}}>100</option>
          </select>
        </div>
        <button type="submit" class="btn primary">Apply</button>
        <a class="btn" href="/admin/jobs?tab=batches">Reset</a>
      </form>
      {{if .Batches}}
      <div class="table-scroll">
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
      </div>
      {{template "pagination_nav" .Pagination}}
      {{else}}
        <p class="muted">No consolidation batches recorded yet.</p>
      {{end}}

    {{else if eq .Tab "quarantined"}}
      <form method="get" action="/admin/jobs" class="filter-bar">
        <input type="hidden" name="tab" value="quarantined">
        <div class="filter-field grow">
          <label for="q-filter">Search</label>
          <input id="q-filter" type="search" name="q" placeholder="Target key or error..." value="{{.Query}}">
        </div>
        <div class="filter-field">
          <label for="q-per-page">Per page</label>
          <select id="q-per-page" name="per_page">
            <option value="25"{{if eq .PerPage 25}} selected{{end}}>25</option>
            <option value="50"{{if eq .PerPage 50}} selected{{end}}>50</option>
            <option value="100"{{if eq .PerPage 100}} selected{{end}}>100</option>
          </select>
        </div>
        <button type="submit" class="btn primary">Apply</button>
        <a class="btn" href="/admin/jobs?tab=quarantined">Reset</a>
      </form>
      {{if .Quarantined}}
      <div class="table-scroll">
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
                  <button type="submit" class="btn sm">Unquarantine</button>
                </form>
                {{end}}
              </td>
            </tr>
          {{end}}
          </tbody>
        </table>
      </div>
      {{template "pagination_nav" .Pagination}}
      {{else}}
        <p class="muted">No quarantined consolidation targets.</p>
      {{end}}

    {{else}}
      <form method="get" action="/admin/jobs" class="filter-bar">
        <input type="hidden" name="tab" value="jobs">
        <div class="filter-field grow">
          <label for="jobs-q">Search</label>
          <input id="jobs-q" type="search" name="q" placeholder="Change ID, summary, path, submitter, or error..." value="{{.Query}}">
        </div>
        <div class="filter-field">
          <label for="jobs-status">Status</label>
          <select id="jobs-status" name="status">
            <option value="">All statuses</option>
            {{range .Statuses}}<option value="{{.}}"{{if eq $.Status .}} selected{{end}}>{{.}}</option>{{end}}
          </select>
        </div>
        <div class="filter-field">
          <label for="jobs-type">Type</label>
          <select id="jobs-type" name="job_type">
            <option value="">All types</option>
            {{range .JobTypes}}<option value="{{.}}"{{if eq $.JobType .}} selected{{end}}>{{.}}</option>{{end}}
          </select>
        </div>
        <div class="filter-field">
          <label for="jobs-phase">Phase</label>
          <select id="jobs-phase" name="phase">
            <option value="">All phases</option>
            <option value="compile"{{if eq .Phase "compile"}} selected{{end}}>compile</option>
            <option value="review"{{if eq .Phase "review"}} selected{{end}}>review</option>
            <option value="commit_ready"{{if eq .Phase "commit_ready"}} selected{{end}}>commit_ready</option>
          </select>
        </div>
        <div class="filter-field">
          <label for="jobs-per-page">Per page</label>
          <select id="jobs-per-page" name="per_page">
            <option value="25"{{if eq .PerPage 25}} selected{{end}}>25</option>
            <option value="50"{{if eq .PerPage 50}} selected{{end}}>50</option>
            <option value="100"{{if eq .PerPage 100}} selected{{end}}>100</option>
          </select>
        </div>
        <button type="submit" class="btn primary">Apply</button>
        <a class="btn" href="/admin/jobs">Reset</a>
      </form>
      {{if .Jobs}}
      <div class="table-scroll">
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
                  <button type="submit" class="btn sm">Requeue</button>
                </form>
                {{else}}—{{end}}
              </td>
            </tr>
          {{end}}
          </tbody>
        </table>
      </div>
      {{template "pagination_nav" .Pagination}}
      {{else}}
        <p class="muted">No matching jobs found.</p>
      {{end}}
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("job_detail").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Job {{.Job.ID}} — Lectern</title>
{{template "head_assets"}}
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
    <div class="actions-row">
      {{if or (eq .Job.Status "awaiting_human") (eq .Job.Status "revision_needed")}}
      <a class="btn primary" href="/reviews/{{.Job.ID}}">Inspect Review Diff</a>
      {{end}}
      {{if eq .Job.Status "failed"}}
      <form method="post" action="/admin/jobs/{{.Job.ID}}/requeue" class="inline-form" data-confirm="Requeue this failed job back to compile?">
        <input type="hidden" name="csrf_token" value="{{.Nav.CSRFToken}}">
        <button type="submit" class="btn primary">Requeue Failed Job</button>
      </form>
      {{end}}
    </div>
  </section>
  {{if .PayloadBoxes}}
  {{if .Quarantined}}
  <section class="card">
    <div class="alert warn">This job triggered a <strong>T1-SECRET quarantine</strong>. Matched secret lines have been redacted below.</div>
    <details class="quarantine-details">
      <summary>Secret-quarantined job payload (redacted) — expand to inspect</summary>
      {{range .PayloadBoxes}}
        {{template "markdown_viewer" .}}
      {{end}}
    </details>
  </section>
  {{else}}
  {{range .PayloadBoxes}}
  <section class="card">
    {{template "markdown_viewer" .}}
  </section>
  {{end}}
  {{end}}
  {{end}}
  <section class="card">
    <h2>Job Event Log</h2>
    {{if .Events}}
    <div class="table-scroll">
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
    </div>
    {{else}}
      <p class="muted">No events recorded.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("tokens").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Personal Access Tokens — Lectern</title>
{{template "head_assets"}}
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
      <button type="button" class="btn sm" data-copy-target="created-pat">Copy</button>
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
    <div class="guide-header">
      <h2>Registered PATs</h2>
      <span class="muted">{{.Total}} tokens</span>
    </div>
    <form method="get" action="/admin/tokens" class="filter-bar">
      <div class="filter-field grow">
        <label for="tok-q">Search</label>
        <input id="tok-q" type="search" name="q" placeholder="Label, prefix, or scope..." value="{{.Query}}">
      </div>
      <div class="filter-field">
        <label for="tok-status">Status</label>
        <select id="tok-status" name="status">
          <option value="active"{{if eq .Status "active"}} selected{{end}}>active</option>
          <option value="revoked"{{if eq .Status "revoked"}} selected{{end}}>revoked</option>
          <option value="all"{{if eq .Status "all"}} selected{{end}}>all</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="tok-trust">Trust</label>
        <select id="tok-trust" name="trust">
          <option value="">All trust levels</option>
          <option value="owner_trusted"{{if eq .Trust "owner_trusted"}} selected{{end}}>owner_trusted</option>
          <option value="external_untrusted"{{if eq .Trust "external_untrusted"}} selected{{end}}>external_untrusted</option>
        </select>
      </div>
      <button type="submit" class="btn primary">Apply</button>
      <a class="btn" href="/admin/tokens">Reset</a>
    </form>
    {{if .Tokens}}
    <div class="table-scroll">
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
                <button type="submit" class="btn sm danger">Revoke</button>
              </form>
              {{end}}
            </td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{template "pagination_nav" .Pagination}}
    {{else}}
    <p class="muted">No matching tokens found.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))

	template.Must(t.New("clients").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>OAuth 2.1 Clients — Lectern</title>
{{template "head_assets"}}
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
      <button type="button" class="btn sm" data-copy-target="created-client-secret">Copy</button>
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
    <div class="guide-header">
      <h2>OAuth 2.1 Clients (Static / CIMD / DCR)</h2>
      <span class="muted">{{.Total}} clients</span>
    </div>
    <form method="get" action="/admin/clients" class="filter-bar">
      <div class="filter-field grow">
        <label for="cl-q">Search</label>
        <input id="cl-q" type="search" name="q" placeholder="Name, client ID, or redirect URI..." value="{{.Query}}">
      </div>
      <div class="filter-field">
        <label for="cl-status">Status</label>
        <select id="cl-status" name="status">
          <option value="active"{{if eq .Status "active"}} selected{{end}}>active</option>
          <option value="revoked"{{if eq .Status "revoked"}} selected{{end}}>revoked</option>
          <option value="all"{{if eq .Status "all"}} selected{{end}}>all</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="cl-kind">Kind</label>
        <select id="cl-kind" name="kind">
          <option value="">All kinds</option>
          <option value="static"{{if eq .Kind "static"}} selected{{end}}>static</option>
          <option value="cimd"{{if eq .Kind "cimd"}} selected{{end}}>cimd</option>
          <option value="dcr"{{if eq .Kind "dcr"}} selected{{end}}>dcr</option>
        </select>
      </div>
      <div class="filter-field">
        <label for="cl-trust">Trust</label>
        <select id="cl-trust" name="trust">
          <option value="">All trust levels</option>
          <option value="owner_trusted"{{if eq .Trust "owner_trusted"}} selected{{end}}>owner_trusted</option>
          <option value="external_untrusted"{{if eq .Trust "external_untrusted"}} selected{{end}}>external_untrusted</option>
        </select>
      </div>
      <button type="submit" class="btn primary">Apply</button>
      <a class="btn" href="/admin/clients">Reset</a>
    </form>
    {{if .Clients}}
    <div class="table-scroll">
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
                  <button type="submit" class="btn sm">Set Untrusted</button>
                {{else}}
                  <input type="hidden" name="trust_level" value="owner_trusted">
                  <button type="submit" class="btn sm">Elevate Trust</button>
                {{end}}
              </form>
              <form method="post" action="/admin/clients/revoke" class="inline-form" data-confirm="Revoke client and immediately invalidate all live tokens?">
                <input type="hidden" name="csrf_token" value="{{$.Nav.CSRFToken}}">
                <input type="hidden" name="client_id" value="{{.ClientID}}">
                <button type="submit" class="btn sm danger">Revoke</button>
              </form>
              {{end}}
            </td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{template "pagination_nav" .Pagination}}
    {{else}}
    <p class="muted">No matching OAuth clients found.</p>
    {{end}}
  </section>
</main>
</body>
</html>`))
}
