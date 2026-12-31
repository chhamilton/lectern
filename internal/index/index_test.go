package index

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
)

func writeMD(t *testing.T, root, rel string, fm markdown.WikiFrontmatter, body string) {
	t.Helper()
	hdr, err := markdown.CanonicalizeWikiFrontmatter(&fm)
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, append(hdr, []byte(body)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIndexLifecycleFTSAndSearch(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "nested", "index.db")

	// Writer-first bootstrap creates missing file & dir before opening mode=ro reader.
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	// Verify reader pool enforces read-only (query_only / mode=ro).
	if _, err := db.Reader.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('x','y')`); err == nil {
		t.Fatal("expected reader pool to reject writes")
	}

	// Seed repo.
	rawPath := filepath.Join(repo, "raw/2026/12/src--11111111.md")
	_ = os.MkdirAll(filepath.Dir(rawPath), 0o755)
	_ = os.WriteFile(rawPath, []byte("---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: owner_trusted\n---\nSource\n"), 0o644)

	writeMD(t, repo, "wiki/entities/postgresql.md", markdown.WikiFrontmatter{
		Aliases: []string{"postgres", "pg"},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Relational database with MVCC storage.",
		Tags:    []string{"databases", "sql"},
		Title:   "PostgreSQL",
		Type:    "entity",
		Updated: "2026-12-30",
	}, "# PostgreSQL\n\nUses [MVCC](../concepts/mvcc.md#intro) and [MVCC again](../concepts/mvcc.md#intro) plus [Red](../concepts/future.md).\n")

	writeMD(t, repo, "wiki/concepts/mvcc.md", markdown.WikiFrontmatter{
		Aliases: []string{"multi-version"},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Multi-version concurrency control for snapshots.",
		Tags:    []string{"databases"},
		Title:   "MVCC",
		Type:    "concept",
		Updated: "2026-12-30",
	}, "# MVCC\n\nPostgreSQL implements multiversion snapshot isolation with vacuum tuning.\n")

	writeMD(t, repo, "wiki/hubs/orphan.md", markdown.WikiFrontmatter{
		Aliases: []string{},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Isolated hub page.",
		Tags:    []string{"misc"},
		Title:   "Orphan Hub",
		Type:    "hub",
		Updated: "2026-12-30",
	}, "# Orphan Hub\n\nUnlinked page discussing caching and eviction.\n")

	if err := db.RebuildFull(ctx, repo, "sha-1"); err != nil {
		t.Fatalf("RebuildFull failed: %v", err)
	}
	if sha, err := db.GetIndexedCommitSHA(ctx); err != nil || sha != "sha-1" {
		t.Fatalf("GetIndexedCommitSHA = %q, %v", sha, err)
	}

	// Duplicate links to same target/fragment must both be stored via ordinal PK.
	backlinks, err := db.GetBacklinks(ctx, "wiki/concepts/mvcc.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(backlinks) != 2 {
		t.Fatalf("expected 2 duplicate-target backlinks, got %d: %+v", len(backlinks), backlinks)
	}

	// Check alias lookup.
	pgRec, err := db.GetPageByPathOrAlias(ctx, "PG")
	if err != nil || pgRec.Path != "wiki/entities/postgresql.md" {
		t.Fatalf("GetPageByPathOrAlias(PG) = %+v, %v", pgRec, err)
	}
	origID := pgRec.ID

	// Incremental update MUST preserve pages.id (ON CONFLICT DO UPDATE, not INSERT OR REPLACE).
	writeMD(t, repo, "wiki/entities/postgresql.md", markdown.WikiFrontmatter{
		Aliases: []string{"postgres", "pg-db"},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Relational database with updated WAL notes.",
		Tags:    []string{"databases"},
		Title:   "PostgreSQL",
		Type:    "entity",
		Updated: "2026-12-30",
	}, "# PostgreSQL\n\nUpdated body mentioning [MVCC](../concepts/mvcc.md) and [Future](../concepts/future.md).\n")

	// Add the previously unresolved red link target.
	writeMD(t, repo, "wiki/concepts/future.md", markdown.WikiFrontmatter{
		Aliases: []string{},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Now resolved page.",
		Tags:    []string{"databases"},
		Title:   "Future",
		Type:    "concept",
		Updated: "2026-12-30",
	}, "# Future\n\nNow exists.\n")

	if err := db.ApplyIncremental(ctx, repo, "sha-2", []FileChange{
		{Status: "M", Path: "wiki/entities/postgresql.md"},
		{Status: "A", Path: "wiki/concepts/future.md"},
	}); err != nil {
		t.Fatalf("ApplyIncremental failed: %v", err)
	}

	updatedRec, err := db.GetPageByPathOrAlias(ctx, "pg-db")
	if err != nil {
		t.Fatalf("expected updated alias pg-db: %v", err)
	}
	if updatedRec.ID != origID {
		t.Fatalf("pages.id rotated on upsert: got %d, want %d", updatedRec.ID, origID)
	}
	if _, err := db.GetPageByPathOrAlias(ctx, "pg"); err != ErrNotFound {
		t.Fatalf("stale alias 'pg' should have been deleted on upsert, got %v", err)
	}
	if n, err := db.CountUnresolvedRedLinks(ctx); err != nil || n != 0 {
		t.Fatalf("expected 0 unresolved red links after adding future.md, got %d (%v)", n, err)
	}

	// Search: exact, AND with snippet, OR fallback, and FTS5 special-character safety.
	exact, err := db.Search(ctx, SearchOpts{Query: "pg-db", PageType: "entity", Tags: []string{"databases"}, Limit: 5})
	if err != nil || len(exact) != 1 || exact[0].MatchTier != "exact" || exact[0].Score != 1000.0 {
		t.Fatalf("exact search = %+v, %v", exact, err)
	}
	ftsHits, err := db.Search(ctx, SearchOpts{Query: `snapshot: "vacuum" AND NOT * (tuning)^`, Limit: 5})
	if err != nil || len(ftsHits) == 0 || !strings.Contains(ftsHits[0].Snippet, "[vacuum]") || ftsHits[0].Score <= 0 {
		t.Fatalf("sanitized FTS snippet search = %+v, %v", ftsHits, err)
	}
	orHits, err := db.Search(ctx, SearchOpts{Query: "eviction nonexistentword", Limit: 5})
	if err != nil || len(orHits) == 0 || orHits[0].MatchTier != "or" || orHits[0].Score <= 0 {
		t.Fatalf("OR fallback search = %+v, %v", orHits, err)
	}

	// Graph queries: neighbors, orphans, unresolved links.
	neighbors, err := db.GetNeighbors(ctx, "wiki/entities/postgresql.md", 2, "both")
	if err != nil || len(neighbors) < 2 {
		t.Fatalf("GetNeighbors = %+v, %v", neighbors, err)
	}
	orphans, err := db.ListOrphans(ctx)
	if err != nil || len(orphans) != 2 {
		t.Fatalf("ListOrphans = %+v, %v", orphans, err)
	}
	pageCount, err := db.CountPages(ctx)
	if err != nil || pageCount != 4 {
		t.Fatalf("CountPages = %d, %v", pageCount, err)
	}
	redCount, err := db.CountUnresolvedRedLinks(ctx)
	if err != nil || redCount != 0 {
		t.Fatalf("CountUnresolvedRedLinks = %d, %v", redCount, err)
	}
	outLinks, err := db.GetOutgoingLinks(ctx, "wiki/entities/postgresql.md")
	if err != nil || len(outLinks) == 0 {
		t.Fatalf("GetOutgoingLinks = %+v, %v", outLinks, err)
	}

	// Incremental delete MUST trigger pages_ad cleanly on external-content FTS5.
	if err := os.Remove(filepath.Join(repo, "wiki/hubs/orphan.md")); err != nil {
		t.Fatal(err)
	}
	if err := db.ApplyIncremental(ctx, repo, "sha-3", []FileChange{{Status: "D", Path: "wiki/hubs/orphan.md"}}); err != nil {
		t.Fatalf("incremental delete failed: %v", err)
	}
	afterDel, err := db.Search(ctx, SearchOpts{Query: "eviction", Limit: 5})
	if err != nil || len(afterDel) != 0 {
		t.Fatalf("deleted page should vanish from FTS5, got %+v, %v", afterDel, err)
	}
	unresolved, err := db.ListUnresolvedLinks(ctx)
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("ListUnresolvedLinks = %+v, %v", unresolved, err)
	}
}

func TestGenerateIndicesAndMonthlyLog(t *testing.T) {
	repo := t.TempDir()
	rawPath := filepath.Join(repo, "raw/2026/12/src--11111111.md")
	_ = os.MkdirAll(filepath.Dir(rawPath), 0o755)
	_ = os.WriteFile(rawPath, []byte("---\ningested_at: 2026-12-30T00:00:00Z\nsubmitted_by: owner\ntitle: Src\ntrust_level: owner_trusted\n---\nSource\n"), 0o644)
	writeMD(t, repo, "wiki/hubs/db.md", markdown.WikiFrontmatter{
		Aliases: []string{},
		Created: "2026-12-30",
		Sources: []string{"../../raw/2026/12/src--11111111.md"},
		Status:  "active",
		Summary: "Databases | hub.",
		Tags:    []string{"db"},
		Title:   "DB Hub",
		Type:    "hub",
		Updated: "2026-12-30",
	}, "# DB Hub\n\nLink to [Missing](../concepts/missing.md).\n")

	changed, err := GenerateIndices(repo)
	if err != nil {
		t.Fatalf("GenerateIndices failed: %v", err)
	}
	if len(changed) != 6 { // wiki/index.md + 5 category indices (incl. hubs.md)
		t.Fatalf("expected 6 generated files, got %v", changed)
	}
	// Second run is idempotent.
	changed2, err := GenerateIndices(repo)
	if err != nil || len(changed2) != 0 {
		t.Fatalf("expected idempotent 0 changes, got %v (%v)", changed2, err)
	}
	hubsIdx, err := os.ReadFile(filepath.Join(repo, "wiki/indices/hubs.md"))
	if err != nil || !strings.Contains(string(hubsIdx), `Databases \| hub.`) {
		t.Fatalf("expected escaped table cell in hubs.md, got %s (%v)", hubsIdx, err)
	}
	topIdx, err := os.ReadFile(filepath.Join(repo, "wiki/index.md"))
	if err != nil || !strings.Contains(string(topIdx), "Unresolved wiki red links:** 1") {
		t.Fatalf("unexpected top index:\n%s", topIdx)
	}

	ts := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	rel, err := AppendMonthlyLog(repo, LogEntry{
		Timestamp:   ts,
		ChangeID:    "cid-1",
		SubmittedBy: "owner",
		ReviewTier:  "A",
		Summary:     "Initial hub",
		Paths:       []string{"wiki/hubs/db.md"},
	})
	if err != nil || rel != "wiki/logs/2026-12.md" {
		t.Fatalf("AppendMonthlyLog = %q, %v", rel, err)
	}
	if _, err := AppendMonthlyLog(repo, LogEntry{
		Timestamp:   ts,
		ChangeID:    "cid-2",
		SubmittedBy: "owner",
		ReviewTier:  "B",
		Summary:     "Second entry\n# Injected Heading\r\nTrailing",
	}); err != nil {
		t.Fatal(err)
	}
	// Duplicate ChangeID append must be idempotent (no duplicate line).
	if _, err := AppendMonthlyLog(repo, LogEntry{
		Timestamp:   ts,
		ChangeID:    "cid-2",
		SubmittedBy: "owner",
		ReviewTier:  "B",
		Summary:     "Duplicate retry",
	}); err != nil {
		t.Fatal(err)
	}
	logBytes, err := os.ReadFile(filepath.Join(repo, rel))
	if err != nil || !strings.Contains(string(logBytes), "cid-1") || strings.Count(string(logBytes), "cid-2") != 1 {
		t.Fatalf("unexpected monthly log (expected cid-2 once):\n%s", logBytes)
	}
	if strings.Contains(string(logBytes), "\n# Injected Heading") {
		t.Fatalf("multiline summary injected raw markdown heading into monthly log:\n%s", logBytes)
	}
}

func TestIndexEdgeCasesAndErrors(t *testing.T) {
	ctx := context.Background()
	// Opening a directory as DB path fails.
	if _, err := Open(ctx, t.TempDir()); err == nil {
		t.Fatal("expected Open error when path is a directory")
	}

	repo := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "edge.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Empty repo index generation writes empty category placeholders.
	if _, err := GenerateIndices(repo); err != nil {
		t.Fatalf("empty GenerateIndices failed: %v", err)
	}
	if _, err := db.GetIndexedCommitSHA(ctx); err != nil {
		t.Fatal(err)
	}
	if hits, err := db.Search(ctx, SearchOpts{Query: "!!!", Limit: 500}); err != nil || len(hits) != 0 {
		t.Fatalf("expected 0 hits on empty punctuation query, got %+v %v", hits, err)
	}
	if _, err := db.GetPageByPathOrAlias(ctx, "missing"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Incremental skip non-md, raw, generated paths.
	if err := db.ApplyIncremental(ctx, repo, "s1", []FileChange{
		{Status: "A", Path: "README.txt"},
		{Status: "A", Path: "raw/2026/12/x.md"},
		{Status: "M", Path: "wiki/index.md"},
	}); err != nil {
		t.Fatalf("ApplyIncremental skips failed: %v", err)
	}

	// Seed two mutually linked pages (after GenerateIndices exists on disk) to exercise cycle BFS,
	// generated-file skip in RebuildFull, canonical-path lookup, search limit/dedup, and red-link transition on delete.
	writeMD(t, repo, "wiki/entities/a.md", markdown.WikiFrontmatter{
		Aliases: []string{"alphaalias"}, Created: "2026-12-30", Sources: []string{}, Status: "stub",
		Summary: "Alpha sharedterm", Tags: []string{"t1"}, Title: "Alpha", Type: "entity", Updated: "2026-12-30",
	}, "# Alpha\n\nTo [Beta](../concepts/b.md) with alphaalias sharedterm.\n")
	writeMD(t, repo, "wiki/concepts/b.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{}, Status: "stub",
		Summary: "Beta sharedterm", Tags: []string{"t2"}, Title: "Beta", Type: "concept", Updated: "2026-12-30",
	}, "# Beta\n\nBack to [A](../entities/a.md) uniqueorword.\n")
	if _, err := GenerateIndices(repo); err != nil {
		t.Fatal(err)
	}
	if err := db.RebuildFull(ctx, repo, "s2"); err != nil {
		t.Fatal(err)
	}
	if rec, err := db.GetPageByPathOrAlias(ctx, "wiki/entities/a.md"); err != nil || rec.Title != "Alpha" {
		t.Fatalf("canonical path lookup failed: %+v %v", rec, err)
	}
	outN, err := db.GetNeighbors(ctx, "wiki/entities/a.md", 0, "out")
	if err != nil || len(outN) != 1 || outN[0].Direction != "out" {
		t.Fatalf("GetNeighbors out = %+v %v", outN, err)
	}
	inN, err := db.GetNeighbors(ctx, "wiki/concepts/b.md", 5, "in")
	if err != nil || len(inN) != 1 || inN[0].Direction != "in" {
		t.Fatalf("GetNeighbors in = %+v %v", inN, err)
	}
	bothN, err := db.GetNeighbors(ctx, "wiki/entities/a.md", 2, "")
	if err != nil || len(bothN) != 1 {
		t.Fatalf("GetNeighbors cycle default direction = %+v %v", bothN, err)
	}
	// Search limit=1 on exact hit, AND hit, OR fallback, and exact+FTS dedup.
	if h, err := db.Search(ctx, SearchOpts{Query: "alphaalias", Limit: 1}); err != nil || len(h) != 1 || h[0].MatchTier != "exact" {
		t.Fatalf("exact limit=1 = %+v %v", h, err)
	}
	if h, err := db.Search(ctx, SearchOpts{Query: "alphaalias", Limit: 5}); err != nil || len(h) != 1 {
		t.Fatalf("exact+FTS dedup should return 1 hit, got %+v %v", h, err)
	}
	if h, err := db.Search(ctx, SearchOpts{Query: "sharedterm", Limit: 1}); err != nil || len(h) != 1 || h[0].MatchTier != "and" {
		t.Fatalf("AND limit=1 = %+v %v", h, err)
	}
	if h, err := db.Search(ctx, SearchOpts{Query: "sharedterm uniqueorword missingtoken", Limit: 1}); err != nil || len(h) != 1 || h[0].MatchTier != "or" {
		t.Fatalf("OR limit=1 = %+v %v", h, err)
	}
	// Exact match filtered out by tag mismatch and type mismatch.
	hits, err := db.Search(ctx, SearchOpts{Query: "alpha", PageType: "concept", Tags: []string{"t2"}})
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected filtered 0 hits, got %+v %v", hits, err)
	}
	hits2, err := db.Search(ctx, SearchOpts{Query: "alpha", Tags: []string{"t2"}})
	if err != nil || len(hits2) != 0 {
		t.Fatalf("expected tag-filtered 0 hits, got %+v %v", hits2, err)
	}
	// Deleting b.md flips a.md -> b.md link to unresolved red link.
	_ = os.Remove(filepath.Join(repo, "wiki/concepts/b.md"))
	if err := db.ApplyIncremental(ctx, repo, "s2b", []FileChange{{Status: "D", Path: "wiki/concepts/b.md"}}); err != nil {
		t.Fatal(err)
	}
	if red, err := db.ListUnresolvedLinks(ctx); err != nil || len(red) != 1 || red[0].TargetPath != "wiki/concepts/b.md" {
		t.Fatalf("expected 1 unresolved red link after deleting target, got %+v %v", red, err)
	}

	// AppendMonthlyLog with zero timestamp and pre-existing file missing trailing newline.
	logAbs := filepath.Join(repo, "wiki/logs", time.Now().UTC().Format("2006-01")+".md")
	_ = os.MkdirAll(filepath.Dir(logAbs), 0o755)
	_ = os.WriteFile(logAbs, []byte("# Log"), 0o644)
	if _, err := AppendMonthlyLog(repo, LogEntry{ChangeID: "z", SubmittedBy: "owner", ReviewTier: "A", Summary: "No NL"}); err != nil {
		t.Fatal(err)
	}
	// M5-P0-2: Strip ASCII control chars (\x00, \x1b, \x7f, \r, \n) from monthly log entries.
	if _, err := AppendMonthlyLog(repo, LogEntry{ChangeID: "ctrl", SubmittedBy: "owner\x1b", ReviewTier: "A", Summary: "bad\x00line\r\ninjected\x7f"}); err != nil {
		t.Fatal(err)
	}
	logBytes, err := os.ReadFile(logAbs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(logBytes), "\x00\x1b\x7f\r") {
		t.Fatalf("M5-P0-2: control characters survived in monthly log: %q", string(logBytes))
	}

	// M5-P1-2: ListOneHopNeighbors returns >40 neighbors without hitting GetNeighbors' 40-node cap.
	nbRepo := t.TempDir()
	nbDB, err := Open(ctx, filepath.Join(t.TempDir(), "nb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer nbDB.Close()
	writeMD(t, nbRepo, "wiki/entities/popular.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{}, Status: "stub",
		Summary: "Popular entity.", Tags: []string{"g"}, Title: "Popular", Type: "entity", Updated: "2026-12-31",
	}, "# Popular\n\nTarget of 45 backlinks.\n")
	for i := 0; i < 45; i++ {
		slug := "c-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
		writeMD(t, nbRepo, "wiki/concepts/"+slug+".md", markdown.WikiFrontmatter{
			Aliases: []string{}, Created: "2026-12-31", Sources: []string{}, Status: "stub",
			Summary: "Caller.", Tags: []string{"g"}, Title: "Caller " + slug, Type: "concept", Updated: "2026-12-31",
		}, "# Caller\n\nLinks to [Popular](../entities/popular.md).\n")
	}
	if err := nbDB.RebuildFull(ctx, nbRepo, "nb1"); err != nil {
		t.Fatal(err)
	}
	nbMap, err := nbDB.ListOneHopNeighbors(ctx, []string{"wiki/entities/popular.md"})
	if err != nil || len(nbMap["wiki/entities/popular.md"]) != 45 {
		t.Fatalf("M5-P1-2: expected 45 uncapped 1-hop neighbors, got %d (%v)", len(nbMap["wiki/entities/popular.md"]), err)
	}
	if empty, err := nbDB.ListOneHopNeighbors(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty map for nil paths, got %+v (%v)", empty, err)
	}

	// M1-P1-4: Title match outranks body-only match via weighted BM25, and summary-only match highlights via snippet(-1).
	rankRepo := t.TempDir()
	rankDB, err := Open(ctx, filepath.Join(t.TempDir(), "rank.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rankDB.Close()

	writeMD(t, rankRepo, "wiki/concepts/body-hit.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{}, Status: "stub",
		Summary: "General storage architecture notes.", Tags: []string{"db"}, Title: "Storage Architecture", Type: "concept", Updated: "2026-12-30",
	}, "# Storage Architecture\n\nThis long body mentions quasarflux once amid many other storage words.\n")
	writeMD(t, rankRepo, "wiki/concepts/title-hit.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{}, Status: "stub",
		Summary: "Focused overview with summaryonlybeacon.", Tags: []string{"db"}, Title: "Quasarflux Engine", Type: "concept", Updated: "2026-12-30",
	}, "# Quasarflux Engine\n\nCore specification.\n")
	if err := rankDB.RebuildFull(ctx, rankRepo, "r1"); err != nil {
		t.Fatal(err)
	}
	ranked, err := rankDB.Search(ctx, SearchOpts{Query: "quasarflux", Limit: 5})
	if err != nil || len(ranked) != 2 {
		t.Fatalf("ranked search = %+v %v", ranked, err)
	}
	if ranked[0].Path != "wiki/concepts/title-hit.md" || ranked[0].Score <= ranked[1].Score || ranked[1].Score <= 0 {
		t.Fatalf("expected title-hit to outrank body-hit with positive scores, got %+v", ranked)
	}
	sumHits, err := rankDB.Search(ctx, SearchOpts{Query: "summaryonlybeacon", Limit: 5})
	if err != nil || len(sumHits) != 1 || !strings.Contains(sumHits[0].Snippet, "[summaryonlybeacon]") {
		t.Fatalf("expected snippet(-1) to highlight summary-only match, got %+v (%v)", sumHits, err)
	}

	// M1-P0-3: Symlinked .md file rejected by RebuildFull, ApplyIncremental, and GenerateIndices.
	symTarget := filepath.Join(t.TempDir(), "outside.md")
	_ = os.WriteFile(symTarget, []byte("outside\n"), 0o600)
	if serr := os.Symlink(symTarget, filepath.Join(rankRepo, "wiki/concepts/sym.md")); serr == nil {
		if err := rankDB.RebuildFull(ctx, rankRepo, "r2"); err == nil {
			t.Fatal("expected RebuildFull to reject symlink")
		}
		if err := rankDB.ApplyIncremental(ctx, rankRepo, "r2", []FileChange{{Status: "A", Path: "wiki/concepts/sym.md"}}); err == nil {
			t.Fatal("expected ApplyIncremental to reject symlink")
		}
		if _, err := GenerateIndices(rankRepo); err == nil {
			t.Fatal("expected GenerateIndices to reject symlink")
		}
	}

	// BootstrapRepo (commitIfEmpty=false and true), Reconcile (full / up_to_date / incremental / forceFull), CountPages, GetOutgoingLinks.
	bootNoCommit := t.TempDir()
	if _, err := BootstrapRepo(ctx, bootNoCommit, false); err != nil {
		t.Fatalf("BootstrapRepo(false) failed: %v", err)
	}
	bootDir := t.TempDir()
	gitRepo, err := BootstrapRepo(ctx, bootDir, true)
	if err != nil {
		t.Fatalf("BootstrapRepo(true) failed: %v", err)
	}
	// Calling BootstrapRepo a second time is idempotent.
	if _, err := BootstrapRepo(ctx, bootDir, true); err != nil {
		t.Fatalf("BootstrapRepo second call failed: %v", err)
	}
	bootDB, err := Open(ctx, filepath.Join(t.TempDir(), "boot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bootDB.Close()

	mode, _, sha1, err := bootDB.Reconcile(ctx, nil, bootDir, false)
	if err != nil || mode != ReconcileFull || sha1 == "" {
		t.Fatalf("initial Reconcile = %s, %s, %v", mode, sha1, err)
	}
	if mode, _, _, err := bootDB.Reconcile(ctx, gitRepo, bootDir, false); err != nil || mode != ReconcileUpToDate {
		t.Fatalf("up-to-date Reconcile = %s, %v", mode, err)
	}

	writeMD(t, bootDir, "wiki/concepts/c1.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-30", Sources: []string{}, Status: "stub",
		Summary: "Concept 1.", Tags: []string{"t"}, Title: "Concept 1", Type: "concept", Updated: "2026-12-30",
	}, "# Concept 1\n\nLinks to [Missing](../concepts/c2.md).\n")
	if _, err := gitRepo.CommitAll(ctx, bootDir, "add c1"); err != nil {
		t.Fatal(err)
	}
	if mode, cnt, _, err := bootDB.Reconcile(ctx, gitRepo, bootDir, false); err != nil || mode != ReconcileIncremental || cnt != 1 {
		t.Fatalf("incremental Reconcile = %s, cnt=%d, err=%v", mode, cnt, err)
	}
	if mode, _, _, err := bootDB.Reconcile(ctx, gitRepo, bootDir, true); err != nil || mode != ReconcileFull {
		t.Fatalf("forceFull Reconcile = %s, %v", mode, err)
	}
	if total, err := bootDB.CountPages(ctx); err != nil || total != 1 {
		t.Fatalf("CountPages = %d, %v", total, err)
	}
	if all, err := bootDB.ListAllPages(ctx); err != nil || len(all) != 1 || all[0].Path != "wiki/concepts/c1.md" || all[0].FileSHA256 == "" || all[0].LineCount <= 0 {
		t.Fatalf("ListAllPages = %+v, %v", all, err)
	}
	if outEdges, err := bootDB.GetOutgoingLinks(ctx, "wiki/concepts/c1.md"); err != nil || len(outEdges) != 1 || outEdges[0].Resolved {
		t.Fatalf("GetOutgoingLinks = %+v, %v", outEdges, err)
	}
}

func TestM3P03_MalformedMarkdownFaultToleranceInGenerateAndIndex(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	for _, d := range []string{"wiki/concepts", "wiki/entities", "wiki/sources", "wiki/syntheses", "wiki/hubs", "wiki/indices"} {
		_ = os.MkdirAll(filepath.Join(repo, d), 0o755)
	}
	writeMD(t, repo, "wiki/concepts/valid.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-12-31", Sources: []string{},
		Status: "stub", Summary: "Valid surviving concept.", Tags: []string{"ok"}, Title: "Valid Concept", Type: "concept", Updated: "2026-12-31",
	}, "# Valid Concept\n\nSearchable valid content.\n")
	// Malformed YAML frontmatter merged externally onto main via GitHub PR.
	_ = os.WriteFile(filepath.Join(repo, "wiki/concepts/broken.md"), []byte("---\ntitle: [unclosed\n---\n# Broken\n"), 0o644)

	if _, err := GenerateIndices(repo); err != nil {
		t.Fatalf("M3-P0-3 GenerateIndices should skip malformed page on main instead of failing: %v", err)
	}

	db, err := Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.RebuildFull(ctx, repo, "sha-1"); err != nil {
		t.Fatalf("M3-P0-3 RebuildFull should skip malformed page instead of crash-looping startup: %v", err)
	}
	if err := db.ApplyIncremental(ctx, repo, "sha-2", []FileChange{{Status: "M", Path: "wiki/concepts/broken.md"}}); err != nil {
		t.Fatalf("M3-P0-3 ApplyIncremental should skip malformed page and advance SHA: %v", err)
	}
	var gotSHA string
	_ = db.Reader.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'indexed_commit_sha'`).Scan(&gotSHA)
	if gotSHA != "sha-2" {
		t.Fatalf("expected indexed_commit_sha=sha-2, got %q", gotSHA)
	}
	hits, err := db.Search(ctx, SearchOpts{Query: "Searchable valid", Limit: 5})
	if err != nil || len(hits) != 1 || hits[0].Path != "wiki/concepts/valid.md" {
		t.Fatalf("expected valid.md indexed cleanly alongside broken.md, got %+v (%v)", hits, err)
	}
}

func TestBootstrapRepoNonMutatingAndCheckIndicesAndRebuildStats(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()

	// Create an existing repo with custom policy.yaml (only entities + notes) and NO schema/SCHEMA.md.
	if err := os.MkdirAll(filepath.Join(repoDir, "schema"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "wiki", "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "raw", "2026", "01"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPolicy := "approved_wiki_dirs:\n  - entities\n  - notes\nmax_page_lines_warn: 350\nmax_page_lines_hard: 800\nsize_exempt_types:\n  - hub\ntier_a_max_pages_modified: 10\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"
	if err := os.WriteFile(filepath.Join(repoDir, "schema", "policy.yaml"), []byte(customPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	writeMD(t, repoDir, "wiki/entities/item.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Item summary.", Tags: []string{"item"}, Title: "Item", Type: "entity", Updated: "2026-01-01",
	}, "# Item\n\nBody.\n")
	if err := os.WriteFile(filepath.Join(repoDir, "wiki", "entities", "bad.md"), []byte("---\ntitle: [unclosed\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "raw", "2026", "01", "src.md"), []byte("---\ntitle: Src\nsubmitted_by: pat:owner\ntrust_level: owner_trusted\ningested_at: 2026-01-01T00:00:00Z\n---\n\nRaw body.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := gitops.NewRepo(repoDir)
	if err := r.InitRepo(ctx); err != nil {
		t.Fatal(err)
	}
	sha, err := r.CommitAll(ctx, repoDir, "seed custom repo")
	if err != nil {
		t.Fatal(err)
	}

	// BootstrapRepo must NOT create missing default schema/SCHEMA.md or default wiki/concepts dir.
	bootRepo, err := BootstrapRepoWithBranch(ctx, repoDir, "main", true)
	if err != nil {
		t.Fatalf("BootstrapRepoWithBranch failed: %v", err)
	}
	if status, serr := bootRepo.StatusPorcelain(ctx, repoDir); serr != nil || status != "" {
		t.Fatalf("expected clean working tree after BootstrapRepo on existing repo, got %q (err=%v)", status, serr)
	}
	if _, err := os.Lstat(filepath.Join(repoDir, "schema", "SCHEMA.md")); !os.IsNotExist(err) {
		t.Fatalf("expected schema/SCHEMA.md not created on existing repo, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(repoDir, "wiki", "concepts")); !os.IsNotExist(err) {
		t.Fatalf("expected wiki/concepts not created on custom policy repo, err=%v", err)
	}

	// CheckGeneratedIndices detects missing indices without mutating disk (custom policy [entities, notes] -> 3 files).
	stale, err := CheckGeneratedIndices(repoDir)
	if err != nil || len(stale) != 3 {
		t.Fatalf("CheckGeneratedIndices missing = %v, err=%v", stale, err)
	}
	if status, _ := bootRepo.StatusPorcelain(ctx, repoDir); status != "" {
		t.Fatalf("CheckGeneratedIndices mutated disk: %q", status)
	}
	if _, err := GenerateIndices(repoDir); err != nil {
		t.Fatal(err)
	}
	if stale, err := CheckGeneratedIndices(repoDir); err != nil || len(stale) != 0 {
		t.Fatalf("expected 0 stale after GenerateIndices, got %v (err=%v)", stale, err)
	}
	// Mutate wiki/index.md -> detected as stale.
	if err := os.WriteFile(filepath.Join(repoDir, "wiki", "index.md"), []byte("# stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if stale, err := CheckGeneratedIndices(repoDir); err != nil || len(stale) != 1 || stale[0] != "wiki/index.md" {
		t.Fatalf("expected [wiki/index.md] stale, got %v (err=%v)", stale, err)
	}

	// RebuildFullWithStats counts indexed, raw, and skipped pages accurately.
	db, err := Open(ctx, filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stats, err := db.RebuildFullWithStats(ctx, repoDir, sha)
	if err != nil {
		t.Fatal(err)
	}
	if stats.IndexedPages != 1 || stats.RawFiles != 1 || stats.SkippedPages != 1 {
		t.Fatalf("unexpected RebuildStats: %+v", stats)
	}
}

func TestV9Audit_P01_SymlinkDirsBlockedInGenerateCheckAndLog(t *testing.T) {
	outside := t.TempDir()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "wiki"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "wiki", "indices")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "wiki", "logs")); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckGeneratedIndices(repo); err == nil {
		t.Fatal("ADOPT-P0-1: expected CheckGeneratedIndices to reject symlinked wiki/indices dir")
	}
	if _, err := GenerateIndices(repo); err == nil {
		t.Fatal("ADOPT-P0-1: expected GenerateIndices to reject symlinked wiki/indices dir")
	}
	if _, err := AppendMonthlyLog(repo, LogEntry{Timestamp: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), ChangeID: "c1", SubmittedBy: "pat:o", ReviewTier: "A", Summary: "s"}); err == nil {
		t.Fatal("ADOPT-P0-1: expected AppendMonthlyLog to reject symlinked wiki/logs dir")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatalf("ADOPT-P0-1: symlink escape wrote files into outside dir: %v", entries)
	}
}

func TestV9Audit_P03_CustomApprovedWikiDirsIndicesAndOrphanCleanup(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "schema"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "wiki", "indices"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPolicy := "approved_wiki_dirs:\n  - entities\n  - notes\nmax_page_lines_warn: 350\nmax_page_lines_hard: 800\nsize_exempt_types:\n  - hub\ntier_a_max_pages_modified: 10\ntier_a_max_deletion_ratio: 0.2\ntier_c_deletion_ratio: 0.3\n"
	if err := os.WriteFile(filepath.Join(repo, "schema", "policy.yaml"), []byte(customPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	writeMD(t, repo, "wiki/entities/a.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Entity A.", Tags: []string{"a"}, Title: "Entity A", Type: "entity", Updated: "2026-01-01",
	}, "# Entity A\n\nSee [Note B](../notes/b.md).\n")
	writeMD(t, repo, "wiki/notes/b.md", markdown.WikiFrontmatter{
		Aliases: []string{}, Created: "2026-01-01", Sources: []string{},
		Status: "stub", Summary: "Note B.", Tags: []string{"b"}, Title: "Note B", Type: "concept", Updated: "2026-01-01",
	}, "# Note B\n\nCustom dir page.\n")
	if err := os.WriteFile(filepath.Join(repo, "wiki", "indices", "syntheses.md"), []byte("# orphan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	computed, err := ComputeIndices(repo)
	if err != nil {
		t.Fatalf("ComputeIndices failed: %v", err)
	}
	if len(computed) != 3 {
		t.Fatalf("ADOPT-P0-3: expected exactly 3 index files (index, entities, notes), got %d", len(computed))
	}
	if _, ok := computed["wiki/indices/notes.md"]; !ok {
		t.Fatal("ADOPT-P0-3: missing wiki/indices/notes.md")
	}
	if _, ok := computed["wiki/indices/syntheses.md"]; ok {
		t.Fatal("ADOPT-P0-3: unexpected wiki/indices/syntheses.md for excluded dir")
	}
	top := string(computed["wiki/index.md"])
	if !strings.Contains(top, "**Total pages:** 2") || !strings.Contains(top, "**Unresolved wiki red links:** 0") {
		t.Fatalf("ADOPT-P0-3: unexpected wiki/index.md counts:\n%s", top)
	}

	stale, err := CheckGeneratedIndices(repo)
	if err != nil {
		t.Fatal(err)
	}
	foundOrphan := false
	for _, s := range stale {
		if s == "wiki/indices/syntheses.md" {
			foundOrphan = true
		}
	}
	if !foundOrphan {
		t.Fatalf("ADOPT-P0-3: expected CheckGeneratedIndices to flag orphaned syntheses.md, got %v", stale)
	}

	if _, err := GenerateIndices(repo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(repo, "wiki", "indices", "syntheses.md")); !os.IsNotExist(err) {
		t.Fatalf("ADOPT-P0-3: expected GenerateIndices to remove orphaned syntheses.md, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, "wiki", "indices", "notes.md")); err != nil {
		t.Fatalf("ADOPT-P0-3: expected GenerateIndices to create notes.md, err=%v", err)
	}
}
