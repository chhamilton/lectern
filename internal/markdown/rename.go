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

	oldInfo, err := os.Lstat(oldAbs)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", oldRel, err)
	}
	if oldInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", oldRel)
	}
	origBytes, err := os.ReadFile(oldAbs)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", oldRel, err)
	}
	if _, err := os.Lstat(newAbs); err == nil {
		return nil, fmt.Errorf("destination %s already exists", newRel)
	}

	// Rewrite outbound links, frontmatter type (on cross-dir moves), and sources inside the moved file.
	movedBytes, outboundCount, err := rewriteMovedFile(oldRel, newRel, origBytes)
	if err != nil {
		return nil, err
	}

	// Scan every non-generated wiki/ file in the worktree first so symlinks or parse/read failures
	// abort cleanly before mutating any file on disk.
	wikiFiles, _, symlinks, err := walkRepoFiles(repoRoot)
	if err != nil {
		return nil, err
	}
	if len(symlinks) > 0 {
		return nil, fmt.Errorf("T1-PATH: symbolic link forbidden: %s", symlinks[0])
	}

	type pendingWrite struct {
		rel  string
		abs  string
		data []byte
		refs int
	}
	var inboundWrites []pendingWrite

	for _, rel := range sortedKeys(wikiFiles) {
		if rel == oldRel || rel == newRel || IsGeneratedPath(rel) {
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
		inboundWrites = append(inboundWrites, pendingWrite{
			rel:  rel,
			abs:  abs,
			data: applyReplacements(data, reps),
			refs: len(reps),
		})
	}

	if err := os.MkdirAll(filepath.Dir(newAbs), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(newAbs), err)
	}
	if err := writeFileAtomic(newAbs, movedBytes); err != nil {
		return nil, fmt.Errorf("write %s: %w", newRel, err)
	}

	result := &RenameResult{
		OldPath:       oldRel,
		NewPath:       newRel,
		UpdatedFiles:  []string{newRel},
		RewrittenRefs: outboundCount,
	}

	for _, pw := range inboundWrites {
		if err := writeFileAtomic(pw.abs, pw.data); err != nil {
			return nil, fmt.Errorf("update inbound links in %s: %w", pw.rel, err)
		}
		result.UpdatedFiles = append(result.UpdatedFiles, pw.rel)
		result.RewrittenRefs += pw.refs
	}

	// Remove oldAbs last after newAbs and all inbound link rewrites are atomically committed on disk.
	if err := os.Remove(oldAbs); err != nil {
		return nil, fmt.Errorf("remove %s: %w", oldRel, err)
	}

	slices.Sort(result.UpdatedFiles)
	return result, nil
}

func writeFileAtomic(targetAbs string, data []byte) error {
	dir := filepath.Dir(targetAbs)
	tmp, err := os.CreateTemp(dir, ".lectern-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetAbs); err != nil {
		return err
	}
	cleanup = false
	return nil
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
	rewriteFM := false

	// Align frontmatter type when moving across standard wiki/<dir>/ subdirectories.
	if parts := strings.Split(newRel, "/"); len(parts) == 3 {
		if wantType, ok := DirToPageType(parts[1]); ok && fm.Type != wantType {
			fm.Type = wantType
			rewriteFM = true
		}
	}

	// Recompute relative sources: entries if directory depth changed.
	if len(fm.Sources) > 0 {
		newSources := make([]string, len(fm.Sources))
		for i, s := range fm.Sources {
			res, lerr := ClassifyAndResolveLink(oldRel, s)
			if lerr == nil && res.Kind == LinkKindRaw {
				recomputed := RelativeLinkPath(newRel, res.CanonicalPath, res.Fragment)
				if recomputed != s {
					rewritten++
					rewriteFM = true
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

	// Only re-serialize frontmatter if type or sources changed (preserves exact formatting on same-dir moves).
	var newHeader []byte
	if rewriteFM {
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
