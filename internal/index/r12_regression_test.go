package index

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chhamilton/lectern/internal/markdown"
)

func TestR12P11_SchemaV1UpgradeAndApplyIncrementalFallback(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "index.db")

	// Create a legacy v1 index.db (without raw_sources / dir) pointing at an older commit SHA.
	rawSQL, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawSQL.ExecContext(ctx, `
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO meta(key, value) VALUES('schema_version', '1'), ('indexed_commit_sha', 'old-sha');
		CREATE TABLE pages (
			id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, page_type TEXT NOT NULL,
			status TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
			created TEXT, updated TEXT, file_sha256 TEXT NOT NULL, line_count INTEGER NOT NULL,
			word_count INTEGER NOT NULL, aliases_text TEXT NOT NULL DEFAULT '',
			tags_text TEXT NOT NULL DEFAULT '', body_text TEXT NOT NULL
		);
		CREATE VIRTUAL TABLE pages_fts USING fts5(title, aliases_text, tags_text, summary, body_text, content='pages', content_rowid='id', tokenize='porter unicode61');
	`)
	_ = rawSQL.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Seed repo with a historical raw source and two wiki pages.
	rawPath := filepath.Join(repo, "raw/2026/12/hist.md")
	_ = os.MkdirAll(filepath.Dir(rawPath), 0o755)
	_ = os.WriteFile(rawPath, []byte("---\ntitle: Historical Raw\nsubmitted_by: owner\ntrust_level: owner_trusted\ningested_at: 2026-12-01T00:00:00Z\n---\nArchive facts.\n"), 0o644)
	writeMD(t, repo, "wiki/concepts/existing.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-01", Sources: []string{},
		Status: "active", Summary: "Old page.", Tags: []string{"hist"}, Title: "Existing", Type: "concept", Updated: "2026-12-01",
	}, "# Existing\n\nAlready in repo.\n")
	writeMD(t, repo, "wiki/concepts/delta.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "active", Summary: "New delta page.", Tags: []string{"new"}, Title: "Delta", Type: "concept", Updated: "2026-12-31",
	}, "# Delta\n\nAdded offline.\n")

	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open v1 index.db failed: %v", err)
	}
	defer db.Close()

	// Offline ApplyIncremental right after migration must fall back to RebuildFull so historical raw_sources are indexed.
	if err := db.ApplyIncremental(ctx, repo, "new-sha", []FileChange{{Status: "A", Path: "wiki/concepts/delta.md"}}); err != nil {
		t.Fatalf("ApplyIncremental after migration failed: %v", err)
	}
	rawRes, err := db.BrowseRawSources(ctx, BrowseRawOpts{Page: 1, PerPage: 25})
	if err != nil {
		t.Fatal(err)
	}
	if rawRes.Total != 1 {
		t.Fatalf("R12-P1-1: expected historical raw_sources backfilled (total=1), got %d", rawRes.Total)
	}
	pgRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Page: 1, PerPage: 25})
	if err != nil {
		t.Fatal(err)
	}
	if pgRes.Total != 2 {
		t.Fatalf("R12-P1-1: expected both wiki pages indexed (total=2), got %d", pgRes.Total)
	}
}

func TestR12P11_SchemaDowngradeFailsClosed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "future.db")
	rawSQL, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawSQL.ExecContext(ctx, `
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO meta(key, value) VALUES('schema_version', '99');
	`)
	_ = rawSQL.Close()
	if err != nil {
		t.Fatal(err)
	}
	if db, err := Open(ctx, dbPath); err == nil {
		_ = db.Close()
		t.Fatal("R12-P1-1: expected Open to fail closed on schema_version='99'")
	}
}

func TestR12P21_SanitizeFTSTokensCapAndPathSearch(t *testing.T) {
	ctx := context.Background()
	var words []string
	for i := 0; i < 100; i++ {
		words = append(words, fmt.Sprintf("word%d", i))
	}
	words = append(words, "word0", "word1") // duplicates
	toks := SanitizeFTSTokens(strings.Join(words, " "))
	if len(toks) > 32 {
		t.Fatalf("R12-P2-1: expected SanitizeFTSTokens capped at <= 32, got %d", len(toks))
	}

	repo := t.TempDir()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	writeMD(t, repo, "wiki/entities/postgres.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-01", Sources: []string{},
		Status: "active", Summary: "Relational database.", Tags: []string{"db"}, Title: "Postgres", Type: "entity", Updated: "2026-12-01",
	}, "# Postgres\n\nACID storage engine.\n")
	rawPath := filepath.Join(repo, "raw/2026/12/pg.md")
	_ = os.MkdirAll(filepath.Dir(rawPath), 0o755)
	_ = os.WriteFile(rawPath, []byte("---\ntitle: PG Note\nsubmitted_by: owner\ntrust_level: owner_trusted\ningested_at: 2026-12-20T00:00:00Z\n---\nACID notes.\n"), 0o644)

	if err := db.RebuildFull(ctx, repo, "sha1"); err != nil {
		t.Fatal(err)
	}
	pRes, err := db.BrowsePages(ctx, BrowsePagesOpts{Query: "wiki/entities/postgres.md", Page: 1, PerPage: 25})
	if err != nil {
		t.Fatal(err)
	}
	if pRes.Total != 1 || pRes.Items[0].Path != "wiki/entities/postgres.md" {
		t.Fatalf("R12-P2-1: expected path search on /pages to match postgres.md, got total=%d items=%+v", pRes.Total, pRes.Items)
	}
	rRes, err := db.BrowseRawSources(ctx, BrowseRawOpts{Query: "raw/2026/12/pg.md", Page: 1, PerPage: 25})
	if err != nil {
		t.Fatal(err)
	}
	if rRes.Total != 1 || rRes.Items[0].Path != "raw/2026/12/pg.md" {
		t.Fatalf("R12-P2-1: expected path search on /raw to match pg.md, got total=%d items=%+v", rRes.Total, rRes.Items)
	}
}

func TestR12P23_DeriveRawMonthBucketAndSchemaV2ToV3Upgrade(t *testing.T) {
	if got := deriveRawMonthBucket("raw/2026/11/a.md", ""); got != "2026-11" {
		t.Fatalf("got %q", got)
	}
	if got := deriveRawMonthBucket("raw/custom/a.md", "2025-07-01T00:00:00Z"); got != "2025-07" {
		t.Fatalf("got %q", got)
	}
	if got := deriveRawMonthBucket("raw/custom/a.md", "bad"); got != "" {
		t.Fatalf("got %q", got)
	}
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v2.db")
	rawSQL, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawSQL.ExecContext(ctx, `
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO meta(key, value) VALUES('schema_version', '2'), ('indexed_commit_sha', 'sha-v2');
		CREATE TABLE pages (
			id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, page_type TEXT NOT NULL,
			status TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
			created TEXT, updated TEXT, file_sha256 TEXT NOT NULL, line_count INTEGER NOT NULL,
			word_count INTEGER NOT NULL, aliases_text TEXT NOT NULL DEFAULT '',
			tags_text TEXT NOT NULL DEFAULT '', body_text TEXT NOT NULL
		);
		INSERT INTO pages(path, page_type, status, title, file_sha256, line_count, word_count, body_text)
		VALUES('wiki/concepts/alpha.md', 'concept', 'active', 'Alpha', 'abc', 1, 1, 'Alpha body');
		CREATE VIRTUAL TABLE pages_fts USING fts5(title, aliases_text, tags_text, summary, body_text, content='pages', content_rowid='id', tokenize='porter unicode61');
	`)
	_ = rawSQL.Close()
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("v2->v3 upgrade failed: %v", err)
	}
	defer db.Close()
	res, err := db.BrowsePages(ctx, BrowsePagesOpts{Dir: "concepts", Query: "wiki/concepts/alpha.md", Page: 1, PerPage: 25})
	if err != nil || res.Total != 1 {
		t.Fatalf("expected backfilled dir + path FTS hit after v2->v3 upgrade, res=%+v err=%v", res, err)
	}
}
