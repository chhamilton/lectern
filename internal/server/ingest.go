package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
)

// SubmitSource validates source inputs, prepares deterministic server-materialized raw/ bytes,
// computes effective_trust = min(Principal.TrustLevel, SourceTrust), and enqueues ingest_source.
func (c *Coordinator) SubmitSource(ctx context.Context, p *auth.Principal, in public.SubmitSourceInput) (*public.EnqueueOutput, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return nil, errors.New("title is required")
	}
	content := strings.TrimSpace(in.ContentMarkdown)
	if content == "" {
		return nil, errors.New("content_markdown is required and must be non-empty")
	}
	if !utf8.ValidString(in.ContentMarkdown) || !utf8.ValidString(title) {
		return nil, errors.New("content_markdown and title must be valid UTF-8")
	}
	if len(in.ContentMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("content_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}

	blobSHA := strings.ToLower(strings.TrimSpace(in.BlobSHA256))
	blobMime := strings.TrimSpace(in.BlobMime)
	if blobSHA != "" {
		if c.BlobStore == nil || !c.BlobStore.Has(blobSHA) {
			return nil, fmt.Errorf("referenced blob_sha256 %q does not exist; upload via POST /api/v1/blobs first", blobSHA)
		}
		if blobMime == "" {
			blobMime = "application/octet-stream"
		}
	} else if blobMime != "" {
		return nil, errors.New("blob_mime cannot be set without blob_sha256")
	}

	effectiveTrust := auth.ComputeEffectiveSourceTrust(p.TrustLevel, in.SourceURI, in.SelfAuthored)
	now := c.nowUTC()
	hash8 := markdown.SHA256Hex([]byte(title + "\n" + strings.TrimSpace(in.SourceURI) + "\n" + in.ContentMarkdown))[:8]
	slug := slugify(title, "source")
	rawPath := fmt.Sprintf("raw/%s/%s--%s.md", now.Format("2006/01"), slug, hash8)

	rawHdr, err := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		BlobMime:    blobMime,
		BlobSHA256:  blobSHA,
		IngestedAt:  now.Format(time.RFC3339),
		SourceURI:   strings.TrimSpace(in.SourceURI),
		SubmittedBy: p.ActorID,
		Title:       title,
		TrustLevel:  effectiveTrust,
	})
	if err != nil {
		return nil, err
	}
	rawBody := strings.TrimRight(in.ContentMarkdown, "\n") + "\n"
	rawFull := string(rawHdr) + rawBody
	rawSHA := markdown.SHA256Hex([]byte(rawFull))

	payload := StoredJobPayload{
		Title:       title,
		RawPath:     rawPath,
		RawMarkdown: rawFull,
		RawSHA256:   rawSHA,
		SourceURI:   strings.TrimSpace(in.SourceURI),
		BlobSHA256:  blobSHA,
		BlobMime:    blobMime,
		Notes:       strings.TrimSpace(in.Notes),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	headSHA, _ := c.Repo.HeadSHA(ctx)
	targetSourcePage := "wiki/sources/" + slug + ".md"
	job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: in.IdempotencyKey,
		JobType:        state.JobTypeIngestSource,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     effectiveTrust,
		Summary:        title,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    []string{rawPath, targetSourcePage},
		BaseCommit:     headSHA,
		EscalateTierB:  effectiveTrust != auth.TrustOwnerTrusted,
	})
	if err != nil {
		return nil, err
	}
	if !dedup {
		c.notifyJobAvailable()
	}
	outRaw := rawPath
	if dedup {
		if prev := extractRawPathFromJob(job.PayloadJSON); prev != "" {
			outRaw = prev
		}
	}
	return &public.EnqueueOutput{
		ChangeID:       job.ID,
		Status:         job.Status,
		EffectiveTrust: job.TrustLevel,
		RawPath:        outRaw,
		Deduplicated:   dedup,
	}, nil
}

// ProposeKnowledge validates claims and source_refs, clamps effective_trust across all referenced
// raw/ sources, prepares deterministic raw/YYYY/MM/proposal-<slug>--<hash8>.md bytes, and enqueues propose_knowledge.
func (c *Coordinator) ProposeKnowledge(ctx context.Context, p *auth.Principal, in public.ProposeKnowledgeInput) (*public.EnqueueOutput, error) {
	summary := strings.TrimSpace(in.Summary)
	if summary == "" {
		return nil, errors.New("summary is required")
	}
	if strings.TrimSpace(in.ClaimsMarkdown) == "" {
		return nil, errors.New("claims_markdown is required and must be non-empty")
	}
	if !utf8.ValidString(in.ClaimsMarkdown) || !utf8.ValidString(summary) {
		return nil, errors.New("claims_markdown and summary must be valid UTF-8")
	}
	if len(in.ClaimsMarkdown) > c.MaxInlineSourceBytes {
		return nil, fmt.Errorf("claims_markdown exceeds %d byte limit", c.MaxInlineSourceBytes)
	}

	var refTrusts []string
	var cleanRefs []string
	for _, ref := range in.SourceRefs {
		clean := markdown.CleanCanonicalPath(ref)
		if !strings.HasPrefix(clean, "raw/") {
			return nil, fmt.Errorf("source_refs entry %q must resolve under raw/", ref)
		}
		abs := filepath.Join(c.RepoRoot, filepath.FromSlash(clean))
		data, err := markdown.ReadRegularFile(abs, clean)
		if err != nil {
			return nil, fmt.Errorf("source_refs entry %q not found: %w", clean, err)
		}
		refTrust := auth.TrustExternalUntrusted
		if fmRaw, _, _, serr := markdown.SplitFrontmatter(data); serr == nil {
			if rfm, derr := markdown.DecodeRawFrontmatter(fmRaw); derr == nil && auth.IsValidTrustLevel(rfm.TrustLevel) {
				refTrust = rfm.TrustLevel
			}
		}
		refTrusts = append(refTrusts, refTrust)
		cleanRefs = append(cleanRefs, clean)
	}

	effectiveTrust := auth.ComputeEffectiveSourceTrust(p.TrustLevel, "", in.SelfAuthored, refTrusts...)
	now := c.nowUTC()
	hash8 := markdown.SHA256Hex([]byte(summary + "\n" + in.ClaimsMarkdown))[:8]
	slug := slugify(summary, "proposal")
	rawPath := fmt.Sprintf("raw/%s/proposal-%s--%s.md", now.Format("2006/01"), slug, hash8)

	rawHdr, err := markdown.CanonicalizeRawFrontmatter(&markdown.RawFrontmatter{
		IngestedAt:  now.Format(time.RFC3339),
		SubmittedBy: p.ActorID,
		Title:       summary,
		TrustLevel:  effectiveTrust,
	})
	if err != nil {
		return nil, err
	}
	rawFull := string(rawHdr) + strings.TrimRight(in.ClaimsMarkdown, "\n") + "\n"
	rawSHA := markdown.SHA256Hex([]byte(rawFull))

	var targets []string
	targets = append(targets, rawPath)
	var cleanHints []string
	for _, hp := range in.HintedPaths {
		ch := markdown.CleanCanonicalPath(hp)
		if strings.HasPrefix(ch, "wiki/") {
			cleanHints = append(cleanHints, ch)
			targets = append(targets, ch)
		}
	}

	payload := StoredJobPayload{
		Summary:     summary,
		RawPath:     rawPath,
		RawMarkdown: rawFull,
		RawSHA256:   rawSHA,
		SourceRefs:  cleanRefs,
		HintedPaths: cleanHints,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	headSHA, _ := c.Repo.HeadSHA(ctx)
	job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: in.IdempotencyKey,
		JobType:        state.JobTypeProposeKnowledge,
		SubmittedBy:    p.ActorID,
		Provider:       p.Provider,
		AuthMethod:     p.AuthMethod,
		TrustLevel:     effectiveTrust,
		Summary:        summary,
		PayloadJSON:    string(payloadBytes),
		TargetPaths:    targets,
		BaseCommit:     headSHA,
		EscalateTierB:  effectiveTrust != auth.TrustOwnerTrusted,
	})
	if err != nil {
		return nil, err
	}
	if !dedup {
		c.notifyJobAvailable()
	}
	outRaw := rawPath
	if dedup {
		if prev := extractRawPathFromJob(job.PayloadJSON); prev != "" {
			outRaw = prev
		}
	}
	return &public.EnqueueOutput{
		ChangeID:       job.ID,
		Status:         job.Status,
		EffectiveTrust: job.TrustLevel,
		RawPath:        outRaw,
		Deduplicated:   dedup,
	}, nil
}
