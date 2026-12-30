# Lectern

**Lectern** is a single-owner, Git-backed LLM wiki exposed over Streamable HTTP MCP with embedded OAuth 2.1 authentication.

All knowledge stays on disk as plain, human-readable CommonMark/GFM Markdown (`.md`) with canonical YAML frontmatter and standard relative links. A single-writer server manages Git transactions, deterministic Tier 1 validation, incremental SQLite FTS5/graph indexing, archival blob streaming, and GitHub PR review workflows, while isolated workers handle semantic compilation, adversarial review, and bounded consolidation.

See [docs/architecture.md](docs/architecture.md) for the full topology-independent service specification.

## Current Status (Milestones M1 & M2)

- `internal/schema`: Embedded default `SCHEMA.md` and symlink-safe strict `policy.yaml` loader.
- `internal/markdown`: Canonical YAML frontmatter handling (`wiki/` & `raw/`), unified Unicode NFC `NormAlias()`, AST + excluded-interval masking CommonMark/GFM inline link scanner, full Tier 1 validator (`T1-PATH`, `T1-FM-SCHEMA`, `T1-SLUG`, `T1-ALIAS-UNIQ`, `T1-HEADING`, `T1-LINKS`, `T1-RAW-BLOB`, `T1-SIZE`, `T1-DELETE`), and atomic byte-span `RenamePage`.
- `internal/index`: Pure-Go SQLite (`modernc.org/sqlite`) writer-first WAL bootstrap + `mode=ro` reader pool, external-content `pages_fts` with triggers, `O(|changes|)` `ON CONFLICT DO UPDATE` incremental re-indexing, weighted BM25 search with `snippet()`, and deterministic `wiki/index.md`, `wiki/indices/*.md`, and `wiki/logs/YYYY-MM.md` generators.
- `internal/gitops`: 4-step Git worktree transaction protocol (`job/<id>` commit → mutex-guarded fetch/rebase/validate/generate/amend → remote-first atomic push with `preGenSHA` reset on retry → `merge --ff-only` + incremental reindex), `RebaseConflictError`, `TransientPushError` preserving `commit_ready` worktrees, 3-way merge helper, and `Generated-Sync: true` sync.
- `internal/auth` & `internal/state`: Unified `Principal` & provenance clamping (`effective_trust = min(actor, source, source_refs)`), `synchronous=FULL` `state.db` pools, scoped PATs (`lectern_pat_*`), actor-scoped job idempotency, phase-aware leasing (`max_concurrent_mutators = 1`), `HotReloadCertLoader` TLS 1.3 reloader, and ephemeral per-lease `lectern_job_*` tokens.
- `internal/blobs` & `internal/ingest`: Streaming content-addressed `POST /api/v1/blobs` upload store (with deduplication `mtime` refresh) and `lectern ingest` CLI client.
- `internal/mcp/public`, `internal/mcp/worker`, `internal/server`, `internal/worker`: Stateless Streamable HTTP `/mcp` (9 tools + 3 resources + RFC 9728 metadata + `idx_jobs_status` pending-queue overlay), synchronous `owner_trusted` `wiki_propose_patch` fast path, TLS `:8081` worker control plane (`/internal/jobs/*` with in-place `retry_t1`), role-gated `/worker/mcp` (13 tools with 100% read-only `raw/**` and worktree-overlaid search/graph), and isolated sandboxed `lectern worker`.

## Build & CLI Usage

```sh
go build -o bin/lectern ./cmd/lectern

lectern init --repo ./my-wiki
lectern token create --state-db ./data/db/state.db --label owner --scopes wiki:read,wiki:propose,wiki:ingest --trust owner_trusted
lectern serve --data-dir ./data --worker-secret "$LECTERN_WORKER_SECRET" --tls-self-signed
lectern ingest --server http://127.0.0.1:8080 --token "$LECTERN_PAT" --blob ./paper.pdf --self-authored ./notes.md
lectern worker --server https://127.0.0.1:8081 --worker-secret "$LECTERN_WORKER_SECRET" --tls-ca ./data/config/worker-tls.crt --harness-cmd "<agent-cli>"
```

## Testing & Verification

```sh
make lint
make test
make check-leaks
make test-e2e
```
