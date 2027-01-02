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
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/mcp/public"
	"github.com/chhamilton/lectern/internal/state"
)

// Metadata byte bounds enforced on untrusted caller-supplied ingestion/patch fields (R11-P0-1).
const (
	MaxSourceNotesBytes = 4096
	MaxSourceURIBytes   = 2048
	MaxPatchReasonBytes = 512
)

// SubmitSource validates source inputs, prepares deterministic server-materialized raw/ bytes,
// computes effective_trust = min(Principal.TrustLevel, SourceTrust), and enqueues ingest_source.
func (c *Coordinator) SubmitSource(ctx context.Context, p *auth.Principal, in public.SubmitSourceInput) (*public.EnqueueOutput, error) {
	title, err := validateInlineSubmission("title", in.Title, "content_markdown", in.ContentMarkdown, c.MaxInlineSourceBytes)
	if err != nil {
		return nil, err
	}
	if !utf8.ValidString(in.SourceURI) {
		return nil, errors.New("source_uri must be valid UTF-8")
	}
	sourceURI := gitops.SanitizeCommitLine(in.SourceURI)
	if len(sourceURI) > MaxSourceURIBytes {
		return nil, fmt.Errorf("source_uri exceeds %d byte limit", MaxSourceURIBytes)
	}
	if !utf8.ValidString(in.Notes) {
		return nil, errors.New("notes must be valid UTF-8")
	}
	notes := strings.TrimSpace(in.Notes)
	if len(notes) > MaxSourceNotesBytes {
		return nil, fmt.Errorf("notes exceeds %d byte limit", MaxSourceNotesBytes)
	}
	if secDiags := checkPreflightSecrets("wiki_submit_source", p.ActorID, p.Provider, p.AuthMethod, title,
		preflightField{"title", title},
		preflightField{"source_uri", sourceURI},
		preflightField{"notes", notes},
		preflightField{"content_markdown", in.ContentMarkdown},
	); len(secDiags) > 0 {
		return nil, fmt.Errorf("T1-SECRET preflight failed: %s", formatTier1Errors(secDiags))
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

	effectiveTrust := auth.ComputeEffectiveSourceTrust(p.TrustLevel, sourceURI, in.SelfAuthored)
	now := c.nowUTC()
	hash8 := markdown.SHA256Hex([]byte(title + "\n" + sourceURI + "\n" + in.ContentMarkdown))[:8]
	slug := slugify(title, "source")
	rawPath := fmt.Sprintf("raw/%s/%s--%s.md", now.Format("2006/01"), slug, hash8)

	return c.enqueueRawArtifactJob(ctx, p, state.JobTypeIngestSource, in.IdempotencyKey, title, effectiveTrust, rawPath, in.ContentMarkdown,
		&markdown.RawFrontmatter{
			BlobMime:    blobMime,
			BlobSHA256:  blobSHA,
			IngestedAt:  now.Format(time.RFC3339),
			SourceURI:   sourceURI,
			SubmittedBy: p.ActorID,
			Title:       title,
			TrustLevel:  effectiveTrust,
		},
		[]string{rawPath, "wiki/sources/" + slug + ".md"},
		func(pl *StoredJobPayload) {
			pl.Title = title
			pl.SourceURI = sourceURI
			pl.BlobSHA256 = blobSHA
			pl.BlobMime = blobMime
			pl.Notes = notes
		},
	)
}

// ProposeKnowledge validates claims and source_refs, clamps effective_trust across all referenced
// raw/ sources, prepares deterministic raw/YYYY/MM/proposal-<slug>--<hash8>.md bytes, and enqueues propose_knowledge.
func (c *Coordinator) ProposeKnowledge(ctx context.Context, p *auth.Principal, in public.ProposeKnowledgeInput) (*public.EnqueueOutput, error) {
	summary, err := validateInlineSubmission("summary", in.Summary, "claims_markdown", in.ClaimsMarkdown, c.MaxInlineSourceBytes)
	if err != nil {
		return nil, err
	}
	if secDiags := checkPreflightSecrets("wiki_propose_knowledge", p.ActorID, p.Provider, p.AuthMethod, summary,
		preflightField{"summary", summary},
		preflightField{"claims_markdown", in.ClaimsMarkdown},
	); len(secDiags) > 0 {
		return nil, fmt.Errorf("T1-SECRET preflight failed: %s", formatTier1Errors(secDiags))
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

	targets := []string{rawPath}
	var cleanHints []string
	for _, hp := range in.HintedPaths {
		ch := markdown.CleanCanonicalPath(hp)
		if strings.HasPrefix(ch, "wiki/") {
			cleanHints = append(cleanHints, ch)
			targets = append(targets, ch)
		}
	}

	return c.enqueueRawArtifactJob(ctx, p, state.JobTypeProposeKnowledge, in.IdempotencyKey, summary, effectiveTrust, rawPath, in.ClaimsMarkdown,
		&markdown.RawFrontmatter{
			IngestedAt:  now.Format(time.RFC3339),
			SubmittedBy: p.ActorID,
			Title:       summary,
			TrustLevel:  effectiveTrust,
		},
		targets,
		func(pl *StoredJobPayload) {
			pl.Summary = summary
			pl.SourceRefs = cleanRefs
			pl.HintedPaths = cleanHints
		},
	)
}

func validateInlineSubmission(headName, headVal, bodyName, bodyVal string, maxBytes int) (string, error) {
	trimmedHead := gitops.SanitizeCommitLine(headVal)
	if trimmedHead == "" {
		return "", fmt.Errorf("%s is required", headName)
	}
	if strings.TrimSpace(bodyVal) == "" {
		return "", fmt.Errorf("%s is required and must be non-empty", bodyName)
	}
	if !utf8.ValidString(bodyVal) || !utf8.ValidString(trimmedHead) {
		return "", fmt.Errorf("%s and %s must be valid UTF-8", bodyName, headName)
	}
	if len(bodyVal) > maxBytes {
		return "", fmt.Errorf("%s exceeds %d byte limit", bodyName, maxBytes)
	}
	return trimmedHead, nil
}

func (c *Coordinator) enqueueRawArtifactJob(
	ctx context.Context,
	p *auth.Principal,
	jobType, idemKey, summary, effectiveTrust, rawPath, bodyMarkdown string,
	fm *markdown.RawFrontmatter,
	targets []string,
	populate func(*StoredJobPayload),
) (*public.EnqueueOutput, error) {
	rawHdr, err := markdown.CanonicalizeRawFrontmatter(fm)
	if err != nil {
		return nil, err
	}
	rawFull := string(rawHdr) + strings.TrimRight(bodyMarkdown, "\n") + "\n"

	payload := StoredJobPayload{
		RawPath:     rawPath,
		RawMarkdown: rawFull,
		RawSHA256:   markdown.SHA256Hex([]byte(rawFull)),
	}
	if populate != nil {
		populate(&payload)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	headSHA, _ := c.Repo.HeadSHA(ctx)
	job, dedup, err := c.StateDB.EnqueueJob(ctx, state.EnqueueJobOpts{
		IdempotencyKey: idemKey,
		JobType:        jobType,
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
