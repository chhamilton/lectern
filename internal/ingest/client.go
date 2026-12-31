package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/blobs"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Options configures a CLI source ingestion submission against a running Lectern server.
type Options struct {
	ServerURL      string // e.g. "http://127.0.0.1:8080" or "https://wiki.example.com"
	BearerToken    string // lectern_pat_* with wiki:ingest scope
	MarkdownPath   string // local UTF-8 Markdown or plain text source file
	BlobPath       string // optional archival binary attachment streamed to POST /api/v1/blobs
	BlobMime       string // optional explicit MIME type for BlobPath
	Title          string // defaults to Markdown filename stem
	SourceURI      string
	SelfAuthored   bool
	Notes          string
	IdempotencyKey string
	HTTPClient     *http.Client
}

// Result summarizes the completed blob upload (if any) and queued source compilation job.
type Result struct {
	ChangeID         string `json:"change_id"`
	Status           string `json:"status"`
	EffectiveTrust   string `json:"effective_trust"`
	RawPath          string `json:"raw_path"`
	BlobSHA256       string `json:"blob_sha256,omitempty"`
	BlobBytes        int64  `json:"blob_bytes,omitempty"`
	BlobDeduplicated bool   `json:"blob_deduplicated,omitempty"`
	Deduplicated     bool   `json:"deduplicated,omitempty"`
}

// Run reads MarkdownPath locally, streams optional BlobPath to POST /api/v1/blobs,
// and invokes wiki_submit_source over Streamable HTTP MCP (/mcp).
func Run(ctx context.Context, opts Options) (*Result, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	token := strings.TrimSpace(opts.BearerToken)
	if token == "" {
		return nil, errors.New("bearer token is required")
	}
	if strings.TrimSpace(opts.MarkdownPath) == "" {
		return nil, errors.New("markdown/text file path is required")
	}

	mdBytes, err := markdown.ReadRegularFile(opts.MarkdownPath, opts.MarkdownPath)
	if err != nil {
		return nil, err
	}
	title := strings.TrimSpace(opts.Title)
	if title == "" {
		base := filepath.Base(opts.MarkdownPath)
		title = strings.TrimSuffix(base, filepath.Ext(base))
	}

	// Gate 1: Block potential live secrets locally before uploading archival blobs or calling MCP.
	var secretDiags []markdown.Diagnostic
	for _, fld := range []struct {
		name string
		data []byte
	}{
		{"title", []byte(title)},
		{"source_uri", []byte(opts.SourceURI)},
		{"notes", []byte(opts.Notes)},
		{filepath.Base(opts.MarkdownPath), mdBytes},
	} {
		if len(fld.data) > 0 {
			secretDiags = append(secretDiags, markdown.ScanSecrets(fld.name, fld.data)...)
		}
	}
	if len(secretDiags) > 0 {
		parts := make([]string, 0, len(secretDiags))
		for _, d := range secretDiags {
			parts = append(parts, fmt.Sprintf("[%s] %s: %s", d.RuleID, d.Path, d.Message))
		}
		return nil, fmt.Errorf("T1-SECRET pre-upload check failed: %s", strings.Join(parts, "; "))
	}

	baseClient := opts.HTTPClient
	if baseClient == nil {
		baseClient = &http.Client{}
	}

	var out Result
	var blobMime string

	// 1. Optional streaming archival binary upload to POST /api/v1/blobs.
	if strings.TrimSpace(opts.BlobPath) != "" {
		fi, serr := os.Lstat(opts.BlobPath)
		if serr != nil {
			return nil, fmt.Errorf("stat blob %s: %w", opts.BlobPath, serr)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("blob %s must be a regular non-symlink file", opts.BlobPath)
		}
		blobMime = strings.TrimSpace(opts.BlobMime)
		if blobMime == "" {
			blobMime = detectMimeFromExt(opts.BlobPath)
		}
		// Gate 1: Scan textual archival blobs locally before uploading.
		if bDiags, berr := markdown.ScanTextualBlobFile(filepath.Base(opts.BlobPath), opts.BlobPath, blobMime, blobs.DefaultMaxBlobBytes); berr != nil {
			return nil, berr
		} else if len(bDiags) > 0 {
			parts := make([]string, 0, len(bDiags))
			for _, d := range bDiags {
				parts = append(parts, fmt.Sprintf("[%s] %s: %s", d.RuleID, d.Path, d.Message))
			}
			return nil, fmt.Errorf("T1-SECRET pre-upload check failed: %s", strings.Join(parts, "; "))
		}

		putRes, localHash, uerr := streamUploadBlob(ctx, baseClient, serverURL+"/api/v1/blobs", token, opts.BlobPath, blobMime)
		if uerr != nil {
			return nil, uerr
		}
		if putRes.BlobSHA256 != localHash {
			return nil, fmt.Errorf("blob sha256 mismatch: server=%s local=%s", putRes.BlobSHA256, localHash)
		}
		out.BlobSHA256 = putRes.BlobSHA256
		out.BlobBytes = putRes.Bytes
		out.BlobDeduplicated = putRes.Deduplicated
		blobMime = putRes.Mime
	}

	// 2. Submit UTF-8 source text via Streamable HTTP MCP (/mcp -> wiki_submit_source).
	authedClient := &http.Client{
		Timeout:   baseClient.Timeout,
		Transport: auth.NewBearerTransport(baseClient.Transport, token),
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{
		Name:    "lectern-ingest-cli",
		Version: "0.2.0",
	}, nil)
	sess, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             serverURL + "/mcp",
		HTTPClient:           authedClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect MCP %s/mcp: %w", serverURL, err)
	}
	defer func() { _ = sess.Close() }()

	callRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "wiki_submit_source",
		Arguments: public.SubmitSourceInput{
			Title:           title,
			ContentMarkdown: string(mdBytes),
			SourceURI:       opts.SourceURI,
			BlobSHA256:      out.BlobSHA256,
			BlobMime:        blobMime,
			SelfAuthored:    opts.SelfAuthored,
			Notes:           opts.Notes,
			IdempotencyKey:  opts.IdempotencyKey,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("call wiki_submit_source: %w", err)
	}
	if callRes.IsError {
		return nil, fmt.Errorf("wiki_submit_source error: %s", extractToolErrorText(callRes))
	}

	var enq public.EnqueueOutput
	if err := decodeCallToolOutput(callRes, &enq); err != nil {
		return nil, err
	}
	out.ChangeID = enq.ChangeID
	out.Status = enq.Status
	out.EffectiveTrust = enq.EffectiveTrust
	out.RawPath = enq.RawPath
	out.Deduplicated = enq.Deduplicated
	return &out, nil
}

func streamUploadBlob(ctx context.Context, client *http.Client, url, token, path, contentType string) (*blobs.PutResult, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	tee := io.TeeReader(f, hasher)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, tee)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("upload blob: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, "", fmt.Errorf("upload blob failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var res blobs.PutResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, "", err
	}
	return &res, hex.EncodeToString(hasher.Sum(nil)), nil
}

func detectMimeFromExt(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".pdf":
		return "application/pdf"
	case ".md", ".markdown":
		return "text/markdown"
	case ".txt":
		return "text/plain"
	case ".html", ".htm":
		return "text/html"
	case ".csv":
		return "text/csv"
	case ".json":
		return "application/json"
	case ".epub":
		return "application/epub+zip"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	}
	if m := mime.TypeByExtension(ext); m != "" {
		return m
	}
	return "application/octet-stream"
}

func extractToolErrorText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
			parts = append(parts, tc.Text)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "; ")
	}
	return "tool call failed"
}

func decodeCallToolOutput(res *mcp.CallToolResult, dst any) error {
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, dst)
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok && tc.Text != "" {
			return json.Unmarshal([]byte(tc.Text), dst)
		}
	}
	return errors.New("empty MCP tool response")
}
