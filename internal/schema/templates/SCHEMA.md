# Lectern Wiki Schema

This document governs the structure, conventions, and editorial invariants of a Lectern Markdown wiki.

## Repository Layout

- `schema/` — Protected control files (`SCHEMA.md`, `policy.yaml`). Human / Tier C PR only.
- `raw/YYYY/MM/<slug>--<hash8>.md` — Immutable source records and proposal inputs. 100% server-materialized; read-only to autonomous workers.
- `wiki/` — Compiled, human-readable CommonMark/GFM Markdown knowledge base:
  - `wiki/index.md` — Server-generated top-level bounded directory. Do not edit manually.
  - `wiki/indices/{entities,concepts,sources,syntheses,hubs}.md` — Server-generated per-type directories. Do not edit manually.
  - `wiki/logs/YYYY-MM.md` — Server-generated monthly activity logs. Do not edit manually.
  - `wiki/entities/` — People, organizations, hosts, tools, projects (`type: entity`).
  - `wiki/concepts/` — Principles, protocols, patterns, frameworks (`type: concept`).
  - `wiki/sources/` — One distilled summary page per `raw/` item (`type: source`).
  - `wiki/syntheses/` — Cross-cutting comparisons and analyses (`type: synthesis`).
  - `wiki/hubs/` — Topic hub pages exempt from the hard line limit (`type: hub`).

## Frontmatter Rules

Every page under `wiki/{entities,concepts,sources,syntheses,hubs}/` uses canonical YAML frontmatter keys in alphabetical order:

```yaml
---
aliases:
  - example-alias
created: 2026-12-30
sources:
  - ../../raw/2026/12/example--a1b2c3d4.md
status: active
summary: "One-sentence summary used in generated indices and search results."
tags:
  - example-tag
title: "Example Page"
type: concept
updated: 2026-12-30
---
```

- `type`: `entity` | `concept` | `source` | `synthesis` | `hub`
- `status`: `active` | `stub` | `deprecated` | `disputed`
- `created`, `updated`: ISO-8601 `YYYY-MM-DD`
- `tags`: sorted, deduplicated lowercase ASCII kebab-case
- `aliases`: sorted, deduplicated; globally unique across all `wiki/` subdirectories after Unicode NFC + lowercase + separator normalization (together with `title` and filename stem)
- `sources`: relative POSIX paths resolving to existing files under `raw/`

## Markdown & Link Conventions

- Exactly one H1 (`# Title`) matching frontmatter `title`; do not skip heading levels (e.g. H2 to H4).
- Filenames use lowercase ASCII kebab-case (`^[a-z0-9][a-z0-9-]*\.md$`).
- Use standard inline relative Markdown links (`[Label](../entities/foo.md)` or angle-bracketed `[Label](<../entities/foo.md>)`).
- Reference-style internal links (`[text][id]` / `[id]: ../entities/foo.md`) are forbidden.
- External image embeds (`![alt](https://...)`) and `javascript:`/`data:`/`vbscript:` URIs are forbidden.
- Links must never traverse outside `wiki/` or `raw/`.
- Broken `raw/` links are rejected; unresolved `wiki/` links ("red links") are allowed with warnings for later consolidation.
- Prefer surgical edits and use `rename` rather than delete+create so inbound relative links (including links inside GFM tables) stay consistent.
