# Lectern

**Lectern** is a single-owner, Git-backed LLM wiki designed to be exposed over Streamable HTTP MCP with embedded OAuth 2.1 authentication.

All knowledge stays on disk as plain, human-readable CommonMark/GFM Markdown (`.md`) with canonical YAML frontmatter and standard relative links. A single-writer server manages Git transactions, deterministic Tier 1 validation, incremental SQLite FTS5/graph indexing, and GitHub PR review workflows, while isolated workers handle semantic compilation, adversarial review, and bounded consolidation.

See [docs/architecture.md](docs/architecture.md) for the full topology-independent service specification.

## Current Status (Milestone M1)

This repository currently implements the M1 core engine and CLI:

- `internal/schema`: Embedded default `SCHEMA.md` and strict `policy.yaml` loader.
- `internal/markdown`: Canonical YAML frontmatter handling, unified Unicode NFC `NormAlias()` normalization, mask-based CommonMark/GFM inline link span scanning (including GFM table cells and `#fragment` anchors), full Tier 1 validator (`T1-PATH`, `T1-FM-SCHEMA`, `T1-SLUG`, `T1-ALIAS-UNIQ`, `T1-HEADING`, `T1-LINKS`, `T1-RAW-BLOB`, `T1-SIZE`, `T1-DELETE`), and atomic byte-span `RenamePage`.
- `internal/index`: Pure-Go SQLite (`modernc.org/sqlite`) writer-first bootstrap with WAL + separate `mode=ro` reader pool, external-content `pages_fts` with triggers, `ON CONFLICT DO UPDATE` incremental re-indexing, sanitized tiered BM25 search with `snippet()`, and deterministic `wiki/index.md`, `wiki/indices/*.md`, and `wiki/logs/YYYY-MM.md` generators.
- `internal/gitops`: 4-step Git worktree transaction protocol (commit to `job/<id>` → mutex-guarded fetch/rebase/validate/generate/amend → remote-first push → fast-forward local `main` + reindex), rebase conflict abort with `NewOriginSHA`, transient push failure preservation (`commit_ready`), 3-way merge helper, and post-pull `Generated-Sync: true` index synchronization.
- `cmd/lectern`: CLI binary with `init`, `validate`, `reindex`, `search`, `rename`, and `version`.

## Build & CLI Usage

```sh
go build -o bin/lectern ./cmd/lectern

lectern init --repo ./my-wiki
lectern validate --repo ./my-wiki
lectern reindex --repo ./my-wiki --db ./index.db
lectern search --db ./index.db --json "postgresql mvcc"
lectern rename --repo ./my-wiki wiki/concepts/old.md wiki/hubs/new.md
```

## Testing & Verification

Unit and integration tests with race detection and coverage:

```sh
make lint
make test
make check-leaks
```

End-to-end Docker tests (builds the non-root container image and exercises the full `init → validate → reindex → search → rename → negative validation` lifecycle against mounted host volumes and Git commits):

```sh
make test-e2e
```
