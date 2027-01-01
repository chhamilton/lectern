Distill the durable knowledge from this conversation into the Lectern wiki at `https://<your-lectern-host>/mcp`.

## Steps
1. **Check existing context and in-flight work first:**
   - Call `wiki_get_index` and run targeted `wiki_search` queries for the main topics, entities, and systems discussed in this thread.
   - Inspect any returned `pending_changes` and read matching pages via `wiki_get_page` so you update existing concepts instead of creating duplicates or contradicting active proposals.
   - Call `wiki_get_schema` if unsure about approved directories, page types, or statuses.
2. **Extract only durable knowledge:**
   - Include: verified facts, architecture/design decisions and their rationale, non-obvious gotchas, troubleshooting root causes, key identifiers/endpoints/commands, and open follow-ups worth tracking.
   - Exclude: greetings, transient debugging back-and-forth, superseded guesses, and raw logs.
   - **Security:** Do **not** include any live credentials, API keys, tokens, passwords, private keys, or session cookies. Reference non-secret identifiers or secret-vault pointers only.
3. **Submit to the wiki:**
   - Use `wiki_propose_knowledge` (preferred for synthesized thread context), organizing `claims_markdown` cleanly with Markdown headings, concise bullets, clear entity/concept names, and any existing `raw/` paths in `source_refs`.
   - Populate `hinted_paths` with the likely target `wiki/<dir>/<slug>.md` paths (existing pages to update or new pages to create).
   - Set `self_authored: true` **only** if every claim in this distillation comes strictly from direct owner-directed discussion with no untrusted external sources (web search results, fetched pages, or third-party docs); otherwise set `self_authored: false`.
   - If this thread produced a standalone raw specification or reference artifact worth archiving verbatim, submit it with `wiki_submit_source` (setting `source_uri` if external).
   - Split unrelated major topics into separate submissions if doing so keeps each proposal focused and cohesive.
4. **Report what you submitted:**
   - List each returned `change_id`, `status`, `effective_trust`, `raw_path`, and `hinted_paths`.
   - Note any existing pages you found that should be cross-linked or reconciled, and flag anything intentionally omitted (e.g., secrets or unverified assumptions).
