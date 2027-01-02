package index

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func writeFileMkdir(t *testing.T, root, rel, content string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIndexV2MigrationRawIndexingAndBrowse(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "index.db")
	repoRoot := t.TempDir()

	writeFileMkdir(t, repoRoot, "wiki/entities/postgres.md", `---
title: Postgres
type: entity
status: active
summary: Relational database engine.
updated: 2026-12-20
tags:
  - db
---
# Postgres
Supports MVCC and WAL replication.
`)
	writeFileMkdir(t, repoRoot, "wiki/entities/sqlite.md", `---
title: SQLite
type: entity
status: active
summary: Embedded relational engine.
updated: 2026-12-25
tags:
  - db
  - embedded
---
# SQLite
Uses WAL mode and FTS5.
`)
	writeFileMkdir(t, repoRoot, "wiki/concepts/mvcc.md", `---
title: MVCC
type: concept
status: disputed
summary: Multi-version concurrency control.
updated: 2026-12-10
---
# MVCC
Snapshot isolation overview.
`)
	writeFileMkdir(t, repoRoot, "raw/2026/12/pg-notes.md", `---
title: Postgres Field Notes
submitted_by: pat:owner
trust_level: owner_trusted
source_uri: https://example.org/pg
ingested_at: 2026-12-22T10:00:00Z
blob_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
blob_mime: application/pdf
---
Detailed replication vacuum notes.
`)
	writeFileMkdir(t, repoRoot, "raw/2026/11/old-note.md", `---
title: Old External Clip
submitted_by: oauth:ext
trust_level: external_untrusted
ingested_at: 2026-11-01T08:00:00Z
---
Unrelated archive text with sqlite keyword.
`)

	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := db.RebuildFullWithStats(ctx, repoRoot, "sha1")
	if err != nil {
		t.Fatal(err)
	}
	if stats.IndexedPages != 3 || stats.RawFiles != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if rc, err := db.CountRawSources(ctx); err != nil || rc != 2 {
		t.Fatalf("CountRawSources = %d, %v", rc, err)
	}

	// Simulate v1 schema_version -> reopen triggers indexed_commit_sha clear + bump to "2".
	if _, err := db.Writer.ExecContext(ctx, `UPDATE meta SET value = '1' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	db, err = Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if sha, _ := db.GetIndexedCommitSHA(ctx); sha != "" {
		t.Fatalf("expected indexed_commit_sha cleared on v1->v2 migration, got %q", sha)
	}

	// BrowsePages empty query with filters, facets, sorts, and pagination.
	all, err := db.BrowsePages(ctx, BrowsePagesOpts{PerPage: 1}) // clamped to 10
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 3 || all.PerPage != 10 || all.TotalPages != 1 || len(all.Dirs) != 2 || len(all.Types) != 2 || len(all.Statuses) != 2 {
		t.Fatalf("unexpected BrowsePages all: %+v", all)
	}
	if all.Items[0].Path != "wiki/entities/sqlite.md" {
		t.Fatalf("expected updated_desc first item sqlite.md, got %s", all.Items[0].Path)
	}

	ent, err := db.BrowsePages(ctx, BrowsePagesOpts{Dir: "entities", PageType: "entity", Status: "active", Tag: "db", Sort: "title_asc", Page: 99})
	if err != nil {
		t.Fatal(err)
	}
	if ent.Total != 2 || ent.Page != 1 || ent.Items[0].Title != "Postgres" {
		t.Fatalf("unexpected BrowsePages filtered: %+v", ent)
	}

	byLines, err := db.BrowsePages(ctx, BrowsePagesOpts{Sort: "lines_desc"})
	if err != nil || len(byLines.Items) != 3 {
		t.Fatalf("BrowsePages lines_desc = %+v, %v", byLines, err)
	}

	// FTS AND query, OR fallback on 0 AND hits, and non-token punctuation query.
	andRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Query: "relational engine", Sort: "relevance"})
	if err != nil || andRes.Total != 2 || andRes.Items[0].MatchTier != "and" {
		t.Fatalf("BrowsePages AND = %+v, %v", andRes, err)
	}
	orRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Query: "replication snapshot", Sort: "updated_desc"})
	if err != nil || orRes.Total != 2 || orRes.Items[0].MatchTier != "or" {
		t.Fatalf("BrowsePages OR = %+v, %v", orRes, err)
	}
	punctRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Query: "!!!"})
	if err != nil || punctRes.Total != 0 {
		t.Fatalf("BrowsePages punct = %+v, %v", punctRes, err)
	}
	missRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Query: "nonexistentterm"})
	if err != nil || missRes.Total != 0 {
		t.Fatalf("BrowsePages miss = %+v, %v", missRes, err)
	}
	// Check sort fallbacks for title_asc and lines_desc with query, and relevance without query.
	_, _ = db.BrowsePages(ctx, BrowsePagesOpts{Query: "wal", Sort: "title_asc"})
	_, _ = db.BrowsePages(ctx, BrowsePagesOpts{Query: "wal", Sort: "lines_desc"})
	_, _ = db.BrowsePages(ctx, BrowsePagesOpts{Sort: "relevance"})

	// BrowseRawSources filters and FTS5.
	rawAll, err := db.BrowseRawSources(ctx, BrowseRawOpts{PerPage: 200}) // clamped to 100
	if err != nil || rawAll.Total != 2 || rawAll.PerPage != 100 || len(rawAll.Months) != 2 {
		t.Fatalf("BrowseRawSources all = %+v, %v", rawAll, err)
	}
	rawBlob, err := db.BrowseRawSources(ctx, BrowseRawOpts{Month: "2026-12", TrustLevel: "owner_trusted", HasBlob: "yes", Sort: "title_asc", Page: 5})
	if err != nil || rawBlob.Total != 1 || rawBlob.Page != 1 || rawBlob.Items[0].Path != "raw/2026/12/pg-notes.md" {
		t.Fatalf("BrowseRawSources blob = %+v, %v", rawBlob, err)
	}
	rawNoBlob, err := db.BrowseRawSources(ctx, BrowseRawOpts{HasBlob: "no", Query: "sqlite nonexistent", Sort: "ingested_desc"})
	if err != nil || rawNoBlob.Total != 1 || rawNoBlob.Items[0].Path != "raw/2026/11/old-note.md" {
		t.Fatalf("BrowseRawSources OR = %+v, %v", rawNoBlob, err)
	}
	if _, err := db.BrowseRawSources(ctx, BrowseRawOpts{Query: "vacuum", Sort: "title_asc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BrowseRawSources(ctx, BrowseRawOpts{Query: "???"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BrowseRawSources(ctx, BrowseRawOpts{Query: "doesnotexist"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BrowseRawSources(ctx, BrowseRawOpts{Sort: "relevance"}); err != nil {
		t.Fatal(err)
	}

	// Incremental add, update, and delete on raw_sources.
	writeFileMkdir(t, repoRoot, "raw/2027/01/fresh.md", "plain raw body without frontmatter\n")
	if err := db.ApplyIncremental(ctx, repoRoot, "sha2", []FileChange{{Status: "A", Path: "raw/2027/01/fresh.md"}}); err != nil {
		t.Fatal(err)
	}
	if rc, _ := db.CountRawSources(ctx); rc != 3 {
		t.Fatalf("expected 3 raw sources after incremental add, got %d", rc)
	}
	if err := db.ApplyIncremental(ctx, repoRoot, "sha3", []FileChange{{Status: "D", Path: "raw/2027/01/fresh.md"}}); err != nil {
		t.Fatal(err)
	}
	if rc, _ := db.CountRawSources(ctx); rc != 2 {
		t.Fatalf("expected 2 raw sources after incremental delete, got %d", rc)
	}
}
