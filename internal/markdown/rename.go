package markdown

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chhamilton/lectern/internal/schema"
)

// RenameResult summarizes files modified by RenamePage.
type RenameResult struct {
	OldPath       string   `json:"old_path"`
	NewPath       string   `json:"new_path"`
	UpdatedFiles  []string `json:"updated_files"`
	RewrittenRefs int      `json:"rewritten_refs"`
}

type spanReplacement struct {
	start int
	end   int
	value string
}

// RenamePage atomically moves oldCanonicalPath to newCanonicalPath inside repoRoot,
// rewrites outbound relative links and frontmatter sources inside the moved file,
// and performs reverse-order byte-span rewrites of all inbound inline links (including
// GFM table cells and #fragment anchors) across every non-generated wiki/ file.
func RenamePage(repoRoot, oldCanonicalPath, newCanonicalPath string, policy *schema.Policy) (*RenameResult, error) {
	if policy == nil {
		policy = schema.DefaultPolicy()
	}
	oldRel := path.Clean(strings.TrimPrefix(oldCanonicalPath, "/"))
	newRel := path.Clean(strings.TrimPrefix(newCanonicalPath, "/"))

	if msg := checkWorkerWritePath(oldRel, policy); msg != "" {
		return nil, fmt.Errorf("invalid source path %q: %s", oldRel, msg)
	}
	if msg := checkWorkerWritePath(newRel, policy); msg != "" {
		return nil, fmt.Errorf("invalid destination path %q: %s", newRel, msg)
	}
	if diags := validateSlugAndDir(newRel, policy); len(diags) > 0 {
		return nil, fmt.Errorf("invalid destination %q: %s", newRel, diags[0].Message)
	}
	if oldRel == newRel {
		return nil, fmt.Errorf("source and destination paths are identical: %q", oldRel)
	}

	oldAbs := filepath.Join(repoRoot, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(repoRoot, filepath.FromSlash(newRel))

	origBytes, err := os.ReadFile(oldAbs)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", oldRel, err)
	}
	if _, err := os.Stat(newAbs); err == nil {
		return nil, fmt.Errorf("destination %s already exists", newRel)
	}

	// Rewrite outbound links and sources inside the moved file.
	movedBytes, outboundCount, err := rewriteMovedFile(oldRel, newRel, origBytes)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(newAbs), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(newAbs), err)
	}
	if err := os.WriteFile(newAbs, movedBytes, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", newRel, err)
	}
	if err := os.Remove(oldAbs); err != nil {
		return nil, fmt.Errorf("remove %s: %w", oldRel, err)
	}

	result := &RenameResult{
		OldPath:       oldRel,
		NewPath:       newRel,
		UpdatedFiles:  []string{newRel},
		RewrittenRefs: outboundCount,
	}

	// Scan every non-generated wiki/ file in the worktree (overlaying uncommitted edits)
	// and rewrite inbound inline link destinations targeting oldRel.
	wikiFiles, _, err := walkRepoFiles(repoRoot)
	if err != nil {
		return nil, err
	}
	for _, rel := range sortedKeys(wikiFiles) {
		if rel == newRel || IsGeneratedPath(rel) {
			continue
		}
		abs := wikiFiles[rel]
		data, rerr := os.ReadFile(abs)
		if rerr != nil {
			return nil, rerr
		}
		_, body, bodyOffset, serr := SplitFrontmatter(data)
		if serr != nil {
			continue
		}
		links, _ := ScanInlineLinks(body, bodyOffset)
		var reps []spanReplacement
		for _, sp := range links {
			res, lerr := ClassifyAndResolveLink(rel, sp.RawDest)
			if lerr != nil || res.Kind != LinkKindWiki || res.CanonicalPath != oldRel {
				continue
			}
			newDest := RelativeLinkPath(rel, newRel, res.Fragment)
			reps = append(reps, spanReplacement{
				start: sp.DestStart,
				end:   sp.DestEnd,
				value: newDest,
			})
		}
		if len(reps) == 0 {
			continue
		}
		updated := applyReplacements(data, reps)
		if werr := os.WriteFile(abs, updated, 0o644); werr != nil {
			return nil, fmt.Errorf("update inbound links in %s: %w", rel, werr)
		}
		result.UpdatedFiles = append(result.UpdatedFiles, rel)
		result.RewrittenRefs += len(reps)
	}

	slices.Sort(result.UpdatedFiles)
	return result, nil
}

func rewriteMovedFile(oldRel, newRel string, data []byte) ([]byte, int, error) {
	fmRaw, body, bodyOffset, err := SplitFrontmatter(data)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", oldRel, err)
	}
	fm, _, err := DecodeWikiFrontmatter(fmRaw)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", oldRel, err)
	}

	rewritten := 0
	// Recompute relative sources: entries if directory depth changed.
	if len(fm.Sources) > 0 {
		newSources := make([]string, len(fm.Sources))
		for i, s := range fm.Sources {
			res, lerr := ClassifyAndResolveLink(oldRel, s)
			if lerr == nil && res.Kind == LinkKindRaw {
				recomputed := RelativeLinkPath(newRel, res.CanonicalPath, res.Fragment)
				if recomputed != s {
					rewritten++
				}
				newSources[i] = recomputed
			} else {
				newSources[i] = s
			}
		}
		fm.Sources = newSources
	}

	// Rewrite outbound relative links inside body relative to newRel (preserving prose & fragments).
	links, _ := ScanInlineLinks(body, bodyOffset)
	var bodyReps []spanReplacement
	for _, sp := range links {
		res, lerr := ClassifyAndResolveLink(oldRel, sp.RawDest)
		if lerr != nil || (res.Kind != LinkKindWiki && res.Kind != LinkKindRaw) {
			continue
		}
		target := res.CanonicalPath
		if res.Kind == LinkKindWiki && target == oldRel {
			target = newRel
		}
		newDest := RelativeLinkPath(newRel, target, res.Fragment)
		if newDest != sp.RawDest {
			bodyReps = append(bodyReps, spanReplacement{
				start: sp.DestStart - bodyOffset,
				end:   sp.DestEnd - bodyOffset,
				value: newDest,
			})
			rewritten++
		}
	}
	newBody := applyReplacements(body, bodyReps)

	// Only re-serialize frontmatter if sources changed (preserves exact formatting otherwise).
	var newHeader []byte
	if path.Dir(oldRel) != path.Dir(newRel) && len(fm.Sources) > 0 {
		newHeader, err = CanonicalizeWikiFrontmatter(fm)
		if err != nil {
			return nil, 0, err
		}
	} else {
		newHeader = data[:bodyOffset]
	}

	out := make([]byte, 0, len(newHeader)+len(newBody))
	out = append(out, newHeader...)
	out = append(out, newBody...)
	return out, rewritten, nil
}

func applyReplacements(src []byte, reps []spanReplacement) []byte {
	if len(reps) == 0 {
		return src
	}
	// Apply in strictly descending byte offset order so earlier offsets stay valid.
	slices.SortFunc(reps, func(a, b spanReplacement) int {
		return b.start - a.start
	})
	out := make([]byte, len(src))
	copy(out, src)
	for _, r := range reps {
		buf := make([]byte, 0, len(out)-(r.end-r.start)+len(r.value))
		buf = append(buf, out[:r.start]...)
		buf = append(buf, r.value...)
		buf = append(buf, out[r.end:]...)
		out = buf
	}
	return out
}
