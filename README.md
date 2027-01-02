<p>
  <img src="internal/web/static/logo.svg" alt="Lectern" height="40">
</p>

**Lectern** is a single-owner, Git-backed LLM wiki exposed over **Streamable HTTP MCP** with an embedded **OAuth 2.1 Authorization Server**, upstream **OpenID Connect (OIDC)** owner sign-in, and a hardened server-rendered Web UI.

All knowledge lives on disk as plain, human-readable CommonMark/GFM Markdown (`.md`) with canonical YAML frontmatter and standard relative links. A single-writer server (`lectern serve`) owns Git worktree transactions, deterministic Tier 1 validation, incremental SQLite FTS5/graph indexing, content-addressed archival blobs, OAuth/PAT authentication, and GitHub Pull Request synchronization, while an isolated worker daemon (`lectern worker`) executes semantic compilation and read-only adversarial review over a scoped TLS 1.3 control plane.

See [docs/architecture.md](docs/architecture.md) for the full topology-independent service specification.

---

## Core Architecture & Security Model

- **Markdown in Git as sole source of truth:** `wiki/`, `raw/`, and `schema/` are standard UTF-8 Markdown files tracked in Git. `index.db` (external-content FTS5 + link/alias/heading graph) is 100% derived and rebuildable via `lectern reindex`; `state.db` (`PRAGMA synchronous = FULL`) persists jobs, audit events, hashed PATs, browser sessions, OAuth clients/grants, and GitHub sync cursors.
- **Four-gate `T1-SECRET` scanning:** Pure-Go deterministic secret detection (`internal/markdown/secrets.go`) emits zero-entropy `[REDACTED]` diagnostics and blocks potential live credentials across `lectern ingest` including textual blobs (Gate 1), synchronous MCP / `POST /api/v1/blobs` pre-flight (Gate 2), `lectern validate` / `ValidateRepo` including referenced textual blobs (Gate 3), and worker `/complete` fail-closed quarantine (`t1_secret_quarantined`, Gate 4). Exemptions are path-only via `secret_ignore_paths` in `schema/policy.yaml`.
- **Provenance-clamped trust & tiered review (`Tier A / B / C`):** Content provenance is decoupled from caller identity (`effective_trust = min(actor_trust, source_trust, source_refs_trust)`). Self-authored `owner_trusted` updates within policy thresholds auto-commit (`Tier A`), while any `external_untrusted` source, knowledge proposal, or external OAuth patch must pass a fresh-context, read-only adversarial `reviewer` (`Tier B`) or escalate to human approval via Web UI, CLI (`lectern review revise|approve|reject`), or GitHub PR (`Tier C`).
- **Isolated zero-credential worker plane:** Workers connect exclusively to `:8081` (TLS 1.3 with `mtime`-based certificate hot reload, source IP allowlist, `LECTERN_WORKER_SECRET`, and per-lease ephemeral `lectern_job_*` tokens) and run agent harnesses inside empty per-job temporary `HOME` sandboxes with 100% read-only `raw/**` framing.
- **Embedded OAuth 2.1 AS + Upstream OIDC + Scoped PATs:**
  - **Remote AI MCP connectors:** RFC 9728 (`/.well-known/oauth-protected-resource`), RFC 8414 (`/.well-known/oauth-authorization-server` with `client_id_metadata_document_supported: true`), post-DNS SSRF-guarded Client ID Metadata Documents (CIMD), toggleable Dynamic Client Registration (default `disabled`), static clients, mandatory PKCE `S256`, RFC 8707 `resource` indicators, RFC 9207 `iss` parameters, `15m` EdDSA/ES256 `at+jwt` access tokens with `jti`/`gid`/`cid` instant revocation, and rotating refresh tokens with family replay revocation.
  - **Owner Web UI:** Upstream OIDC Authorization Code + PKCE login bound via AEAD-sealed `__Host-lectern_oidc_tx` cookies (`sub` + verified `email` allowlist), `goldmark` without `WithUnsafe()`, `bluemonday` sanitization, strict `Content-Security-Policy` (`img-src 'self'`, zero inline JS/CSS), and CSRF + `Sec-Fetch-Site` / `Origin` enforcement on all mutating routes.
  - **Local CLI & headless agents:** Prefix-routed `lectern_pat_*` Personal Access Tokens with explicit scopes (`wiki:read`, `wiki:propose`, `wiki:ingest`, `wiki:admin`) and `trust_level`.

---

## Milestone Status

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **M1: Core Engine & Index** | Repo bootstrap (`schema/`, `raw/`, `wiki/`), canonical YAML frontmatter, CommonMark/GFM link span scanner & `RenamePage`, Tier 1 validator (`T1-PATH`, `T1-FM-SCHEMA`, `T1-SLUG`, `T1-ALIAS-UNIQ`, `T1-HEADING`, `T1-LINKS`, `T1-RAW-BLOB`, `T1-SIZE`, `T1-DELETE`, `T1-SECRET`), external-content FTS5 + incremental `index.db`, deterministic `wiki/index.md` / `wiki/indices/*.md` / `wiki/logs/YYYY-MM.md` generators, 4-step `gitops` transaction engine. | **Complete** |
| **M2: Public MCP, Blobs & Worker Loop** | `state.db` dual pools, scoped PATs, streaming `POST /api/v1/blobs`, `lectern ingest`, stateless Streamable HTTP `/mcp` (9 tools + 3 resources + pending-queue overlay), synchronous `owner_trusted` `wiki_propose_patch` fast path, TLS `:8081` `/internal/jobs/*` control plane (`retry_t1`, `commit_ready`), role-gated `/worker/mcp` (13 tools + worktree overlay), isolated `lectern worker`. | **Complete** |
| **M3: Tier B/C Review & GitHub Sync** | `effective_trust` provenance classifier, verified `T1-DELETE` split/merge deletion tracking, phase-aware `review_queued`/`review_leased` read-only `reviewer`, rebase-conflict `base_commit` advancement, outbound GitHub PR creation & numeric-`user.id`-filtered comment polling (`pr_revision` loop + `Generated-Sync: true` post-merge commit), local Tier C `pr_revision` parity (`POST /api/v1/reviews/{id}/revise`, Web UI form, `lectern review revise`), `lectern review` CLI & `/api/v1/reviews*`. | **Complete** |
| **M4: Web UI, OIDC & Embedded OAuth 2.1** | Upstream OIDC login bridge (`__Host-lectern_oidc_tx` + `__Host-lectern_session`), embedded OAuth 2.1 AS (CIMD SSRF guard, DCR modes, static clients, PKCE `S256`, RFC 8707/9207, `0600` EdDSA/ES256 `15m` `at+jwt` tokens, `RevocationCache` + `oauth_revocation_seq` sync, AEAD-sealed `/oauth/consent`), pre-auth token-bucket rate limiters, hourly `state.db` TTL GC, hardened Web UI, `lectern oauth-client` CLI. | **Complete** |
| **M5: Consolidation & Blob GC** | Deterministic incremental consolidation planner (`consolidation_batches`, 2–4 page micro-jobs, 1-hop contradiction scan), reference-counted `lectern gc-blobs`, per-grant `/mcp` rate limiting, and SQLite `VACUUM INTO` online backup / restore drill tooling. | **Complete** |

---

## CLI Reference & Quickstart

### Subcommands

| Command | Description |
| :--- | :--- |
| `lectern init` | Initialize a canonical Lectern Git repository (`schema/`, `raw/`, `wiki/`). |
| `lectern adopt` | Adopt an existing Lectern Git repository (remote HTTPS/token or local), verify blobs and Tier 1, rebuild `index.db`, and seed `state.db` cursors. |
| `lectern validate` | Run deterministic Tier 1 validation rules across the repository (`--json` supported). |
| `lectern reindex` | Incrementally reconcile or fully rebuild (`--full`) `index.db` from Git. |
| `lectern search` | Query the derived FTS5/BM25 index from the command line (`--type`, `--tag`, `--json`). |
| `lectern rename` | Move a `wiki/` page and atomically rewrite relative Markdown links while preserving `#fragment` anchors. |
| `lectern serve` | Run the `:8080` public plane (`/mcp`, Web UI, OAuth 2.1, OIDC, `/api/v1/*`) and `:8081` TLS 1.3 worker plane. |
| `lectern worker` | Poll `:8081` and execute leased compilation/review jobs inside isolated per-job sandboxes. |
| `lectern ingest` | Stream an optional archival binary to `POST /api/v1/blobs` and enqueue `wiki_submit_source`. |
| `lectern token` | Create, list, or revoke scoped Personal Access Tokens (`create`, `list`, `revoke`). |
| `lectern oauth-client` | Manage pre-registered OAuth 2.1 clients locally (`--state-db`) or via `/api/v1/oauth/clients` (`--server` / `--token`). |
| `lectern review` | List, inspect unified diffs, request worker revisions, approve, or reject `Tier C` human-review changes (`list`, `diff`, `revise`, `approve`, `reject`). |
| `lectern consolidate` | Run incremental consolidation planning or list recent batches (`--force`, `--list`, `--server`). |
| `lectern gc-blobs` | Sweep unreferenced archival blobs older than the grace period (`--grace`, `--dry-run`, `--server`). |
| `lectern backup` | Write and integrity-check an online `VACUUM INTO` SQLite snapshot of `state.db` (`--out`). |

### Example Workflow

```sh
# Build static binary
make build

# Mint an owner PAT and pre-register an OAuth 2.1 client
./bin/lectern token create \
  --state-db ./data/db/state.db \
  --label owner-cli \
  --scopes wiki:read,wiki:propose,wiki:ingest,wiki:admin \
  --trust owner_trusted

./bin/lectern oauth-client add \
  --state-db ./data/db/state.db \
  --client-id local-connector \
  --name "Local MCP Connector" \
  --redirect-uris http://127.0.0.1:54321/callback \
  --confidential

# Start lectern-server (:8080 public + :8081 TLS worker plane)
./bin/lectern serve \
  --data-dir ./data \
  --public-url https://wiki.example.com \
  --oidc-issuer https://accounts.google.com \
  --oidc-client-id "$LECTERN_OIDC_CLIENT_ID" \
  --oidc-client-secret "$LECTERN_OIDC_CLIENT_SECRET" \
  --oidc-allowed-sub "$LECTERN_OIDC_ALLOWED_SUB" \
  --oidc-allowed-email "$LECTERN_OIDC_ALLOWED_EMAIL" \
  --trusted-proxies "127.0.0.1/32" \
  --worker-secret "$LECTERN_WORKER_SECRET" \
  --tls-self-signed

# Ingest a Markdown source + archival PDF attachment
./bin/lectern ingest \
  --server http://127.0.0.1:8080 \
  --token "$LECTERN_PAT" \
  --blob ./paper.pdf \
  --uri "https://example.org/paper.pdf" \
  ./notes.md

# Run an isolated worker
./bin/lectern worker \
  --server https://127.0.0.1:8081 \
  --worker-secret "$LECTERN_WORKER_SECRET" \
  --tls-ca ./data/config/worker-tls.crt \
  --harness-cmd "<agent-cli>"

# Review, request revisions, and approve Tier C changes from the CLI
./bin/lectern review list --server http://127.0.0.1:8080 --token "$LECTERN_PAT"
./bin/lectern review diff --server http://127.0.0.1:8080 --token "$LECTERN_PAT" <change-id>
./bin/lectern review revise --server http://127.0.0.1:8080 --token "$LECTERN_PAT" -m "Tighten summary" <change-id>
./bin/lectern review approve --server http://127.0.0.1:8080 --token "$LECTERN_PAT" <change-id>

# Trigger incremental consolidation, dry-run blob GC, and create a live state.db snapshot
./bin/lectern consolidate --server http://127.0.0.1:8080 --token "$LECTERN_PAT"
./bin/lectern gc-blobs --server http://127.0.0.1:8080 --token "$LECTERN_PAT" --dry-run
./bin/lectern backup --state-db ./data/db/state.db --out ./backups/state.db
```

### Adopting an Existing Lectern Wiki

```sh
# Clone an existing private GitHub Lectern wiki using LECTERN_GITHUB_TOKEN (never written to .git/config),
# import verified archival blobs, run full Tier 1 preflight, rebuild index.db, and seed state.db at HEAD.
LECTERN_GITHUB_TOKEN="$GITHUB_TOKEN" ./bin/lectern adopt \
  --data-dir ./data \
  --from https://github.com/owner/wiki.git \
  --blobs-from ./backup/blobs

# Re-run idempotently against <data-dir>/repo (e.g. after resolving Tier 1 findings)
./bin/lectern adopt --data-dir ./data --in-place
```

---

## Agent Prompts & Skill

Reusable, topology-independent agent instructions are shipped both in the repository and on the authenticated Web UI at `/agents` (with your server's `PublicBaseURL` automatically filled in):

- [skills/lectern-wiki/SKILL.md](skills/lectern-wiki/SKILL.md) — full skill file covering MCP read/write tools, resources, `pending_changes`, provenance rules, and `T1-SECRET` guardrails (downloadable at `/agents/skill.md`).
- [docs/prompts/agent-system-prompt.md](docs/prompts/agent-system-prompt.md) — drop-in system prompt / custom instructions for Gemini Gems, Claude Projects, ChatGPT Custom Instructions, or local agent rules.
- [docs/prompts/chat-distillation-prompt.md](docs/prompts/chat-distillation-prompt.md) — copy-paste prompt to distill durable knowledge from an existing chat thread into the wiki.

---

## Testing & Quality Gates

```sh
make lint           # go vet ./...
make test           # go test -race ./... + >=84% per-package isolated & >=85% module coverage gates
make test-frontend  # node --test tests/frontend/prefs.test.mjs
make check-leaks    # secret, token, and private-network literal scan
make test-e2e       # multi-container Docker E2E suite (M1-M5 lifecycle, worker TLS, OIDC + OAuth 2.1 + Web UI, consolidation, blob GC, backup/restore)
```
