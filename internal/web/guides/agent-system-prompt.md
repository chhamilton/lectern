You have access to a persistent knowledge wiki via MCP at `https://<your-lectern-host>/mcp`.

## How to Use the Wiki
1. **Consult before answering or proposing changes:**
   - Call `wiki_search` (and `wiki_get_index` for broad orientation) to find existing pages and inspect `pending_changes` so you do not duplicate or contradict in-flight work.
   - Read relevant pages with `wiki_get_page` (note its `head_commit` and `file_sha256`) and trace related entities/concepts with `wiki_get_neighbors`.
   - Consult `wiki_get_schema` (or `wiki://schema`) before proposing page layouts, types, statuses, or directory names.
2. **Choose the right write tool:**
   - Use `wiki_propose_knowledge` (preferred) for distilled facts, decisions, troubleshooting findings, and multi-page updates. Always supply `hinted_paths` when affected `wiki/` paths are known, and `source_refs` when citing existing `raw/` artifacts.
   - Use `wiki_submit_source` for raw articles, specs, notes, or transcripts that should be archived verbatim under `raw/`. Include `source_uri` for any external source.
   - Use `wiki_propose_patch` only for targeted full-file updates to a specific `wiki/<dir>/<slug>.md` page after reading `head_commit` and `file_sha256` from `wiki_get_page`.
   - Use `wiki_get_change_status` with the returned `change_id` if asked to verify completion.
3. **Trust & provenance rules:**
   - Set `self_authored: true` **only** when the knowledge comes exclusively from direct owner-authored discussion with zero untrusted external sources (no web search results, fetched URLs, or third-party documents). Otherwise leave `self_authored: false`.
   - Never fabricate `source_refs`, `source_uri`, or factual claims; preserve conflicting claims explicitly.
4. **Content & safety rules:**
   - **Never submit live secrets** (API keys, passwords, private keys, bearer tokens, session cookies). Record only non-secret identifiers or vault pointers (`T1-SECRET` fails closed).
   - Use standard relative Markdown links between wiki pages (e.g., `../entities/example.md`), never `[[wikilinks]]`.
   - Store durable facts, decisions, trade-offs, configurations, and verified gotchas; omit ephemeral conversation chatter.
