//go:build e2e

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/worker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mock-oidc" {
		if err := runMockOIDC(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "mock-oidc error: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := runHarness(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e-harness error: %v\n", err)
		os.Exit(1)
	}
}

func runHarness() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Verify sandbox isolation: /data must not exist inside the isolated worker container.
	if _, err := os.Stat("/data/repo"); err == nil {
		return fmt.Errorf("isolation breach: /data/repo is visible inside worker container")
	}
	home := os.Getenv("HOME")
	if !strings.Contains(home, "lectern-sandbox-") {
		return fmt.Errorf("expected isolated per-job HOME, got %q", home)
	}

	mcpURL := os.Getenv("LECTERN_MCP_URL")
	jobToken := os.Getenv("LECTERN_JOB_TOKEN")
	caFile := os.Getenv("LECTERN_TLS_CA")
	role := os.Getenv("LECTERN_ROLE")
	turn := os.Getenv("LECTERN_ATTEMPT_TURN")
	outFile := os.Getenv("LECTERN_OUTPUT_JSON")

	tlsClient, err := worker.NewTLSClient(caFile)
	if err != nil {
		return err
	}
	authed := &http.Client{
		Timeout:   15 * time.Second,
		Transport: auth.NewBearerTransport(tlsClient.Transport, jobToken),
	}
	cl := mcp.NewClient(&mcp.Implementation{Name: "lectern-e2e-harness", Version: "0.2.0"}, nil)
	sess, err := cl.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             mcpURL,
		HTTPClient:           authed,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		return fmt.Errorf("connect worker MCP %s: %w", mcpURL, err)
	}
	defer func() { _ = sess.Close() }()

	jobRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "worktree_get_job", Arguments: map[string]any{}})
	if err != nil {
		return err
	}
	rawJSON, _ := json.Marshal(jobRes.StructuredContent)
	var jobInfo struct {
		Payload map[string]any `json:"payload"`
	}
	_ = json.Unmarshal(rawJSON, &jobInfo)
	notes, _ := jobInfo.Payload["notes"].(string)
	title, _ := jobInfo.Payload["title"].(string)

	if role == "reviewer" {
		diffRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "worktree_diff", Arguments: map[string]any{}})
		if err != nil {
			return err
		}
		// Inspect payload raw_path and any raw/ files referenced in modified wiki pages via read_raw_source.
		toRead := make(map[string]struct{})
		if rp, ok := jobInfo.Payload["raw_path"].(string); ok && strings.HasPrefix(rp, "raw/") {
			toRead[rp] = struct{}{}
		}
		diffJSON, _ := json.Marshal(diffRes.StructuredContent)
		var diffMeta struct {
			ModifiedPaths []string `json:"modified_paths"`
		}
		_ = json.Unmarshal(diffJSON, &diffMeta)
		for _, mp := range diffMeta.ModifiedPaths {
			if !strings.HasPrefix(mp, "wiki/") || !strings.HasSuffix(mp, ".md") {
				continue
			}
			fRes, ferr := sess.CallTool(ctx, &mcp.CallToolParams{Name: "worktree_read_file", Arguments: map[string]any{"path": mp}})
			if ferr != nil || fRes == nil || fRes.IsError {
				continue
			}
			fJSON, _ := json.Marshal(fRes.StructuredContent)
			var fOut struct {
				Content string `json:"content"`
			}
			_ = json.Unmarshal(fJSON, &fOut)
			for _, ref := range markdown.ResolveWikiRawRefs(mp, []byte(fOut.Content)) {
				toRead[ref] = struct{}{}
			}
		}
		for rp := range toRead {
			rRes, rerr := sess.CallTool(ctx, &mcp.CallToolParams{Name: "read_raw_source", Arguments: map[string]any{"path": rp}})
			if rerr != nil || (rRes != nil && rRes.IsError) {
				return fmt.Errorf("reviewer read_raw_source(%s) failed: err=%v msg=%s", rp, rerr, toolErrText(rRes))
			}
		}
		// Verify reviewer cannot mutate worktree.
		res, merr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "worktree_write_file",
			Arguments: map[string]any{"path": "wiki/concepts/evil.md", "content": "nope"},
		})
		if merr == nil && (res == nil || !res.IsError) {
			return fmt.Errorf("reviewer mutating tool was not rejected")
		}
		if strings.Contains(notes, "ESCALATE_TIER_C") {
			return os.WriteFile(outFile, []byte(`{"verdict":"escalate_human","findings":[{"severity":"blocker","path":"wiki/sources/untrusted-claim.md","issue":"External claim requires owner sign-off"}],"summary":"Escalated external source to Tier C"}`), 0o600)
		}
		return os.WriteFile(outFile, []byte(`{"verdict":"approve","summary":"E2E Tier B review passed"}`), 0o600)
	}

	if role == "consolidator" {
		rawMutRes, rawMutErr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "worktree_write_file",
			Arguments: map[string]any{"path": "raw/forbidden-consolidate.md", "content": "overwrite attempt"},
		})
		if rawMutErr == nil && (rawMutRes == nil || !rawMutRes.IsError) {
			return fmt.Errorf("expected consolidator worktree_write_file on raw/ to be rejected")
		}
		healthRes, herr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "search_index",
			Arguments: map[string]any{"query": "orphan", "include_repo_health": true},
		})
		if herr != nil || (healthRes != nil && healthRes.IsError) {
			return fmt.Errorf("consolidator search_index(include_repo_health=true) failed: err=%v msg=%s", herr, toolErrText(healthRes))
		}
		readRes, rerr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "worktree_read_file",
			Arguments: map[string]any{"path": "wiki/hubs/overview.md"},
		})
		if rerr != nil || (readRes != nil && readRes.IsError) {
			return fmt.Errorf("consolidator worktree_read_file failed: err=%v msg=%s", rerr, toolErrText(readRes))
		}
		editRes, eerr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "worktree_edit_file",
			Arguments: map[string]any{
				"path":     "wiki/hubs/overview.md",
				"old_text": "Central hub page.",
				"new_text": "Central hub linking [Orphan Note](../concepts/orphan-note.md).",
			},
		})
		if eerr != nil || (editRes != nil && editRes.IsError) {
			return fmt.Errorf("consolidator worktree_edit_file failed: err=%v msg=%s", eerr, toolErrText(editRes))
		}
		valRes, verr := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "worktree_validate",
			Arguments: map[string]any{},
		})
		if verr != nil || (valRes != nil && valRes.IsError) {
			return fmt.Errorf("consolidator worktree_validate failed: err=%v msg=%s", verr, toolErrText(valRes))
		}
		return os.WriteFile(outFile, []byte(`{"summary":"linked orphan page into overview hub"}`), 0o600)
	}

	rawPath, _ := jobInfo.Payload["raw_path"].(string)
	if rawPath == "" {
		return fmt.Errorf("missing raw_path in job payload: %s", rawJSON)
	}
	if _, leaked := jobInfo.Payload["raw_markdown"]; leaked {
		return fmt.Errorf("M2-P0-1 violation: worktree_get_job leaked unframed raw_markdown")
	}

	if title == "Untrusted Claim" {
		hdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
			Aliases: []string{"untrusted-e2e"},
			Created: "2026-12-31",
			Sources: []string{"../../" + rawPath},
			Status:  "active",
			Summary: "External untrusted claim compiled for Tier B/C review.",
			Tags:    []string{"external"},
			Title:   "Untrusted Claim",
			Type:    "source",
			Updated: "2026-12-31",
		})
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "worktree_write_file",
			Arguments: map[string]any{
				"path":    "wiki/sources/untrusted-claim.md",
				"content": string(hdr) + "# Untrusted Claim\n\nExternal source summary.\n",
			},
		})
		if err != nil || res.IsError {
			return fmt.Errorf("write untrusted-claim.md failed: err=%v res=%+v", err, res)
		}
		return os.WriteFile(outFile, []byte(`{"summary":"compile untrusted claim"}`), 0o600)
	}

	// Verify worktree_read_file rejects raw/** (M2-P0-1), read_raw_source frames raw/, and raw/** is 100% read-only.
	rawUnframedRes, rawUnframedErr := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "worktree_read_file",
		Arguments: map[string]any{"path": rawPath},
	})
	if rawUnframedErr == nil && (rawUnframedRes == nil || !rawUnframedRes.IsError) {
		return fmt.Errorf("M2-P0-1 violation: expected worktree_read_file on raw/ to be rejected")
	}
	if _, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "read_raw_source", Arguments: map[string]any{"path": rawPath}}); err != nil {
		return err
	}
	rawMutRes, rawMutErr := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "worktree_write_file",
		Arguments: map[string]any{"path": rawPath, "content": "overwrite attempt"},
	})
	if rawMutErr == nil && (rawMutRes == nil || !rawMutRes.IsError) {
		return fmt.Errorf("expected worktree_write_file on raw/ to be rejected")
	}

	targetPage := "wiki/sources/distributed-snapshots.md"
	if turn == "0" {
		// Turn 0: intentionally emit skipped heading H1 -> H4 so server returns in-place retry_t1!
		hdr, _ := markdown.CanonicalizeWikiFrontmatter(&markdown.WikiFrontmatter{
			Aliases: []string{"chandy-lamport"},
			Created: "2026-12-30",
			Sources: []string{"../../" + rawPath},
			Status:  "active",
			Summary: "Chandy-Lamport distributed snapshot algorithm.",
			Tags:    []string{"distributed"},
			Title:   "Distributed Snapshots",
			Type:    "source",
			Updated: "2026-12-30",
		})
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "worktree_write_file",
			Arguments: map[string]any{
				"path":    targetPage,
				"content": string(hdr) + "# Distributed Snapshots\n\n#### Marker Rule\n\nRecords consistent global state across FIFO channels.\n",
			},
		})
		if err != nil || res.IsError {
			return fmt.Errorf("turn 0 write failed: err=%v res=%+v", err, res)
		}
		return os.WriteFile(outFile, []byte(`{"summary":"initial draft"}`), 0o600)
	}

	// Turn 1 (in-place retry_t1): repair skipped heading via worktree_edit_file & add tag via worktree_update_frontmatter.
	resEdit, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "worktree_edit_file",
		Arguments: map[string]any{
			"path":     targetPage,
			"old_text": "#### Marker Rule",
			"new_text": "## Marker Rule",
		},
	})
	if err != nil || resEdit.IsError {
		return fmt.Errorf("turn 1 edit failed: err=%v res=%+v", err, resEdit)
	}
	resFM, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "worktree_update_frontmatter",
		Arguments: map[string]any{
			"path":     targetPage,
			"add_tags": []string{"algorithms"},
		},
	})
	if err != nil || resFM.IsError {
		return fmt.Errorf("turn 1 update_frontmatter failed: err=%v res=%+v", err, resFM)
	}
	resVal, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "worktree_validate",
		Arguments: map[string]any{},
	})
	if err != nil || resVal.IsError {
		return fmt.Errorf("turn 1 validate failed: err=%v res=%+v", err, resVal)
	}
	return os.WriteFile(outFile, []byte(`{"summary":"compile distributed snapshots source"}`), 0o600)
}

func toolErrText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "; ")
}
