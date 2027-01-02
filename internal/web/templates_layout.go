package web

import "html/template"

func registerLayoutTemplates(t *template.Template) {
	template.Must(t.New("head_assets").Parse(`
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">
<link rel="stylesheet" href="/static/app.css">
<script src="/static/prefs.js"></script>`))

	template.Must(t.New("brand_icon").Parse(`<svg class="brand-icon" width="22" height="22" viewBox="0 0 32 32" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <path class="brand-folio" d="M5.8 8.5 L14.8 12.2 V21.5 L5.8 17.8 Z"/>
  <path class="brand-folio" d="M26.2 8.5 L17.2 12.2 V21.5 L26.2 17.8 Z"/>
  <path class="brand-accent-fill" d="M20.2 11 V16.8 L21.9 15.7 L23.6 16.8 V9.6 Z"/>
  <path class="brand-accent-stroke" d="M5.5 21.5 L16 25.8 L26.5 21.5" fill="none" stroke-width="2.7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`))

	template.Must(t.New("nav").Parse(`
<header class="topbar">
  <nav class="topbar-nav">
    <a class="brand-lockup" href="/">{{template "brand_icon"}}<span>Lectern</span></a>
    <a href="/pages">Pages</a>
    <a href="/raw">Raw</a>
    <a href="/reviews">Reviews{{if gt .OpenReviews 0}} ({{.OpenReviews}}){{end}}</a>
    <a href="/admin/jobs">Queue</a>
    <a href="/admin/tokens">Tokens</a>
    <a href="/admin/clients">OAuth Clients</a>
    <a href="/agents">Agents</a>
  </nav>
  <div class="topbar-nav">
    <form method="get" action="/pages" class="search-inline">
      <input type="search" name="q" placeholder="Search wiki..." value="{{.SearchQuery}}">
      <button type="submit" class="btn sm">Search</button>
    </form>
    <select class="theme-select" data-theme-select aria-label="Color theme" title="Color theme">
      <option value="system">Theme: System</option>
      <option value="light">Theme: Light</option>
      <option value="dark">Theme: Dark</option>
    </select>
    {{if .CSRFToken}}
    <form method="post" action="/auth/logout" class="inline-form">
      <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
      <button type="submit" class="btn sm">Sign out</button>
    </form>
    {{end}}
  </div>
</header>`))

	template.Must(t.New("markdown_viewer").Parse(`
<div class="md-card{{if .Compact}} compact{{end}}" data-md-box>
  <div class="md-toolbar">
    <div class="md-toolbar-title">
      {{if .Title}}<h2>{{.Title}}</h2>{{end}}
      {{if .Subtitle}}<div class="muted">{{.Subtitle}}</div>{{end}}
    </div>
    <div class="md-toolbar-controls">
      <div class="segmented" role="group" aria-label="Markdown view mode">
        <button type="button" class="seg-btn" data-md-switch="formatted" aria-pressed="true">Formatted</button>
        <button type="button" class="seg-btn" data-md-switch="raw" aria-pressed="false">Raw</button>
      </div>
      <button type="button" class="btn sm" data-copy-target="{{.ID}}-raw">Copy</button>
      {{if .ExtraLink}}<a class="btn sm" href="{{.ExtraLink}}">{{.ExtraLabel}}</a>{{end}}
    </div>
  </div>
  <div class="md-pane md-formatted prose" data-md-pane="formatted">{{.Formatted}}</div>
  <pre class="md-pane md-raw" data-md-pane="raw" hidden><code id="{{.ID}}-raw">{{.RawMarkdown}}</code></pre>
</div>`))

	template.Must(t.New("pagination_nav").Parse(`
{{if gt .Total 0}}
<nav class="pagination" aria-label="Pagination">
  <span class="muted">Showing {{.Start}}–{{.End}} of {{.Total}}</span>
  {{if .Links}}
  <div class="pagination-links">
    {{range .Links}}
      {{if .Disabled}}
        <span class="page-pill disabled">{{.Label}}</span>
      {{else if .Current}}
        <span class="page-pill current" aria-current="page">{{.Label}}</span>
      {{else}}
        <a class="page-pill" href="{{.URL}}">{{.Label}}</a>
      {{end}}
    {{end}}
  </div>
  {{end}}
</nav>
{{end}}`))

	template.Must(t.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Sign In — Lectern</title>
{{template "head_assets"}}
</head>
<body>
<main class="container narrow">
  <section class="card">
    <div class="auth-brand"><span class="brand-lockup auth-lockup">{{template "brand_icon"}}<span>Lectern</span></span></div>
    <h1>Wiki Control Plane</h1>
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

	template.Must(t.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<title>Authorize Access — Lectern</title>
{{template "head_assets"}}
</head>
<body>
<main class="container narrow">
  <section class="card">
    <div class="auth-brand"><span class="brand-lockup auth-lockup">{{template "brand_icon"}}<span>Lectern</span></span></div>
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
}
