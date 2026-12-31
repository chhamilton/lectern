package consolidate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/gitops"
	"github.com/chhamilton/lectern/internal/index"
	"github.com/chhamilton/lectern/internal/markdown"
	"github.com/chhamilton/lectern/internal/schema"
	"github.com/chhamilton/lectern/internal/state"
)

// Consolidation planner identity and bounding constants.
const (
	PlannerActor                = "consolidation-planner"
	PlannerProvider             = "internal:consolidate"
	DefaultMaxBatchRetries      = 3
	DefaultMaxJobsPerBatch      = 32
	MaxContradictionClusterSize = 4
	MaxRedlinksPerJob           = 5
	MaxOrphansPerJob            = 4
)

// Config configures the deterministic incremental consolidation planner.
type Config struct {
	RepoRoot        string
	Repo            *gitops.Repo
	IndexDB         *index.DB
	StateDB         *state.DB
	MaxBatchRetries int
	MaxJobsPerBatch int
	OnJobsEnqueued  func()
	Now             func() time.Time
}

// PlanResult describes the outcome of one Planner.Run execution.
type PlanResult struct {
	Batch             *state.ConsolidationBatch `json:"batch,omitempty"`
	Status            string                    `json:"status"` // "enqueued" | "running" | "noop"
	BaseSHA           string                    `json:"base_sha"`
	TargetSHA         string                    `json:"target_sha"`
	ChangedPages      []string                  `json:"changed_pages,omitempty"`
	ScopePages        []string                  `json:"scope_pages,omitempty"`
	SpawnedJobIDs     []string                  `json:"spawned_job_ids,omitempty"`
	DeduplicatedCount int                       `json:"deduplicated_count"`
	QuarantinedKeys   []string                  `json:"quarantined_keys,omitempty"`
	Truncated         bool                      `json:"truncated,omitempty"`
	AdvancedCursorTo  string                    `json:"advanced_cursor_to,omitempty"`
}

type candidateJob struct {
	JobType       string
	Key           string
	Summary       string
	TargetPaths   []string
	PayloadJSON   string
	TrustLevel    string
	EscalateTierB bool
}

// Planner computes bounded 2–4 page consolidation micro-jobs over incremental git diffs
// plus 1-hop graph neighbors without invoking any LLM inside lectern-server.
type Planner struct {
	cfg Config
	mu  sync.Mutex
}

// NewPlanner validates config and initializes a deterministic consolidation Planner.
func NewPlanner(cfg Config) (*Planner, error) {
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		return nil, errors.New("consolidation planner requires RepoRoot")
	}
	if cfg.IndexDB == nil {
		return nil, errors.New("consolidation planner requires IndexDB")
	}
	if cfg.StateDB == nil {
		return nil, errors.New("consolidation planner requires StateDB")
	}
	if cfg.Repo == nil {
		cfg.Repo = gitops.NewRepo(cfg.RepoRoot)
	}
	if cfg.MaxBatchRetries <= 0 {
		cfg.MaxBatchRetries = DefaultMaxBatchRetries
	}
	if cfg.MaxJobsPerBatch <= 0 {
		cfg.MaxJobsPerBatch = DefaultMaxJobsPerBatch
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Planner{cfg: cfg}, nil
}

// EvaluateRunningBatches checks the active consolidation batch (if any) and finalizes it
// once all linked jobs are terminal or handed off to a tracked Tier C PR ('awaiting_human').
func (p *Planner) EvaluateRunningBatches(ctx context.Context) (*state.ConsolidationBatch, []string, bool, error) {
	running, err := p.cfg.StateDB.GetRunningConsolidationBatch(ctx)
	if err != nil || running == nil {
		return nil, nil, false, err
	}
	return p.cfg.StateDB.FinalizeConsolidationBatch(ctx, running.ID, p.cfg.MaxBatchRetries)
}

// Run executes one deterministic incremental consolidation planning pass.
// When force is false and last_consolidation_sha == HEAD, it returns status="noop".
func (p *Planner) Run(ctx context.Context, force bool) (*PlanResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if batch, _, _, err := p.EvaluateRunningBatches(ctx); err != nil {
		return nil, err
	} else if batch != nil && batch.Status == state.ConsolidationBatchRunning {
		return &PlanResult{
			Batch:     batch,
			Status:    "running",
			BaseSHA:   batch.BaseSHA,
			TargetSHA: batch.TargetSHA,
		}, nil
	}

	// Ensure index.db matches HEAD before planning so newly committed pages are never skipped
	// behind an advancing last_consolidation_sha (M5-P0-4).
	if _, _, _, err := p.cfg.IndexDB.Reconcile(ctx, p.cfg.Repo, p.cfg.RepoRoot, false); err != nil {
		return nil, err
	}

	headSHA, err := p.cfg.Repo.HeadSHA(ctx)
	if err != nil {
		return nil, err
	}
	baseSHA, err := p.cfg.StateDB.GetSyncState(ctx, state.SyncKeyLastConsolidationSHA)
	if err != nil {
		return nil, err
	}
	if baseSHA == headSHA && !force {
		return &PlanResult{
			Status:    "noop",
			BaseSHA:   baseSHA,
			TargetSHA: headSHA,
		}, nil
	}

	allPages, err := p.cfg.IndexDB.ListAllPages(ctx)
	if err != nil {
		return nil, err
	}
	pageMap := make(map[string]index.PageRecord, len(allPages))
	for _, pg := range allPages {
		pageMap[pg.Path] = pg
	}

	changedPages, extraScope, err := p.resolveChangedPages(ctx, baseSHA, headSHA, force, allPages, pageMap)
	if err != nil {
		return nil, err
	}

	scopeSet, neighborMap, err := p.buildOneHopScope(ctx, changedPages, extraScope, pageMap)
	if err != nil {
		return nil, err
	}
	scopePages := sortedKeys(scopeSet)

	pol := schema.LoadRepoPolicyOrDefault(p.cfg.RepoRoot)
	candidates, err := p.buildCandidates(ctx, changedPages, scopePages, scopeSet, neighborMap, pageMap, pol)
	if err != nil {
		return nil, err
	}

	res := &PlanResult{
		Status:       "noop",
		BaseSHA:      baseSHA,
		TargetSHA:    headSHA,
		ChangedPages: changedPages,
		ScopePages:   scopePages,
	}

	var actionable []candidateJob
	for _, cand := range candidates {
		isQ, qerr := p.cfg.StateDB.IsConsolidationTargetQuarantined(ctx, cand.Key)
		if qerr != nil {
			return nil, qerr
		}
		if isQ {
			res.QuarantinedKeys = append(res.QuarantinedKeys, cand.Key)
			continue
		}
		existing, lerr := p.cfg.StateDB.LookupIdempotentJob(ctx, PlannerActor, PlannerProvider, cand.Key)
		if lerr != nil {
			return nil, lerr
		}
		if existing != nil && existing.Status != state.StatusFailed {
			res.DeduplicatedCount++
			continue
		}
		actionable = append(actionable, cand)
	}

	if len(actionable) == 0 {
		if baseSHA != headSHA {
			if err := p.cfg.StateDB.SetSyncState(ctx, state.SyncKeyLastConsolidationSHA, headSHA); err != nil {
				return nil, err
			}
			res.AdvancedCursorTo = headSHA
		}
		return res, nil
	}

	maxJobs := p.cfg.MaxJobsPerBatch
	if maxJobs <= 0 {
		maxJobs = DefaultMaxJobsPerBatch
	}
	if len(actionable) > maxJobs {
		actionable = actionable[:maxJobs]
		res.Truncated = true
	}

	batch, err := p.cfg.StateDB.CreateConsolidationBatchWithCursor(ctx, baseSHA, headSHA, !res.Truncated)
	if err != nil {
		return nil, err
	}
	res.Batch = batch
	res.Status = "enqueued"

	for _, cand := range actionable {
		trust := cand.TrustLevel
		if trust == "" {
			trust = auth.TrustOwnerTrusted
		}
		jobRec, dup, isQ, uerr := p.cfg.StateDB.UpsertConsolidationJob(ctx, state.EnqueueJobOpts{
			IdempotencyKey: cand.Key,
			BatchID:        batch.ID,
			JobType:        cand.JobType,
			SubmittedBy:    PlannerActor,
			Provider:       PlannerProvider,
			AuthMethod:     "internal",
			TrustLevel:     trust,
			EscalateTierB:  cand.EscalateTierB,
			Summary:        cand.Summary,
			PayloadJSON:    cand.PayloadJSON,
			TargetPaths:    cand.TargetPaths,
			BaseCommit:     headSHA,
			MaxAttempts:    1,
		})
		if uerr != nil {
			return nil, uerr
		}
		if isQ {
			res.QuarantinedKeys = append(res.QuarantinedKeys, cand.Key)
			continue
		}
		if dup {
			res.DeduplicatedCount++
			continue
		}
		if jobRec != nil {
			res.SpawnedJobIDs = append(res.SpawnedJobIDs, jobRec.ID)
		}
	}

	if len(res.SpawnedJobIDs) == 0 {
		if fin, qKeys, adv, ferr := p.cfg.StateDB.FinalizeConsolidationBatch(ctx, batch.ID, p.cfg.MaxBatchRetries); ferr == nil {
			res.Batch = fin
			res.QuarantinedKeys = append(res.QuarantinedKeys, qKeys...)
			if adv {
				res.AdvancedCursorTo = headSHA
			}
		}
		res.Status = "noop"
		return res, nil
	}

	if p.cfg.OnJobsEnqueued != nil {
		p.cfg.OnJobsEnqueued()
	}
	return res, nil
}

func (p *Planner) resolveChangedPages(
	ctx context.Context,
	baseSHA, headSHA string,
	force bool,
	allPages []index.PageRecord,
	pageMap map[string]index.PageRecord,
) (changed []string, extraScope []string, err error) {
	if baseSHA == "" || force || !p.cfg.Repo.IsAncestor(ctx, baseSHA, headSHA) {
		out := make([]string, 0, len(allPages))
		for _, pg := range allPages {
			if isWikiContentPath(pg.Path) {
				out = append(out, pg.Path)
			}
		}
		slices.Sort(out)
		return out, nil, nil
	}

	entries, err := p.cfg.Repo.DiffNameStatusExcluding(ctx, baseSHA, headSHA, []string{
		"Submitted-By: " + PlannerActor,
		"Generated-Sync: true",
	})
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]struct{})
	extraSet := make(map[string]struct{})
	var out []string
	for _, ent := range entries {
		if !isWikiContentPath(ent.Path) {
			continue
		}
		// M5-P1-1: Deleted targets turn existing backlinks into unresolved red links.
		if ent.Status == "D" {
			bls, berr := p.cfg.IndexDB.GetBacklinks(ctx, ent.Path)
			if berr == nil {
				for _, bl := range bls {
					if _, ok := pageMap[bl.SourcePath]; ok {
						extraSet[bl.SourcePath] = struct{}{}
					}
				}
			}
			continue
		}
		// M5-P1-1: Modified pages may remove outbound links, turning prior targets into orphans.
		if ent.Status == "M" {
			if oldBytes, rerr := p.cfg.Repo.ReadBlobAtCommit(ctx, baseSHA, ent.Path); rerr == nil {
				_, body, bodyOffset, serr := markdown.SplitFrontmatter(oldBytes)
				if serr != nil {
					body = oldBytes
					bodyOffset = 0
				}
				spans, _ := markdown.ScanInlineLinks(body, bodyOffset)
				for _, sp := range spans {
					if res, lerr := markdown.ClassifyAndResolveLink(ent.Path, sp.RawDest); lerr == nil && res.Kind == markdown.LinkKindWiki {
						if _, ok := pageMap[res.CanonicalPath]; ok {
							extraSet[res.CanonicalPath] = struct{}{}
						}
					}
				}
			}
		}
		if _, ok := pageMap[ent.Path]; !ok {
			continue
		}
		if _, dup := seen[ent.Path]; dup {
			continue
		}
		seen[ent.Path] = struct{}{}
		out = append(out, ent.Path)
	}
	slices.Sort(out)
	return out, sortedKeys(extraSet), nil
}

func (p *Planner) buildOneHopScope(
	ctx context.Context,
	changedPages, extraScope []string,
	pageMap map[string]index.PageRecord,
) (map[string]struct{}, map[string][]string, error) {
	scope := make(map[string]struct{}, len(changedPages)+len(extraScope))
	for _, cp := range changedPages {
		scope[cp] = struct{}{}
	}
	for _, ep := range extraScope {
		if _, ok := pageMap[ep]; ok {
			scope[ep] = struct{}{}
		}
	}
	// M5-P1-2: Uncapped set-based 1-hop neighbor query instead of 40-node UI GetNeighbors BFS.
	rawNeighbors, err := p.cfg.IndexDB.ListOneHopNeighbors(ctx, changedPages)
	if err != nil {
		return nil, nil, err
	}
	neighbors := make(map[string][]string, len(changedPages))
	for _, cp := range changedPages {
		var list []string
		for _, np := range rawNeighbors[cp] {
			if _, ok := pageMap[np]; !ok || np == cp {
				continue
			}
			list = append(list, np)
			scope[np] = struct{}{}
		}
		slices.Sort(list)
		neighbors[cp] = list
	}
	return scope, neighbors, nil
}

func (p *Planner) buildCandidates(
	ctx context.Context,
	changedPages, scopePages []string,
	scopeSet map[string]struct{},
	neighborMap map[string][]string,
	pageMap map[string]index.PageRecord,
	pol *schema.Policy,
) ([]candidateJob, error) {
	var out []candidateJob

	// 1. consolidate_split: one micro-job per page exceeding MaxPageLinesWarn (default 350).
	for _, pgPath := range scopePages {
		pg := pageMap[pgPath]
		if pg.LineCount > pol.MaxPageLinesWarn && !pol.IsSizeExemptType(pg.PageType) {
			summary := fmt.Sprintf("Split oversized page %s (%d lines > %d)", pg.Path, pg.LineCount, pol.MaxPageLinesWarn)
			notes := fmt.Sprintf("Page %s has %d lines (soft split threshold %d). Decompose into focused sub-pages preserving all sources: entries and rewriting inbound/outbound links.", pg.Path, pg.LineCount, pol.MaxPageLinesWarn)
			payload, _ := json.Marshal(map[string]any{
				"summary":      summary,
				"hinted_paths": []string{pg.Path},
				"notes":        notes,
			})
			trust, escB := p.computeCandidateTrust([]string{pg.Path})
			out = append(out, candidateJob{
				JobType:       state.JobTypeConsolidateSplit,
				Key:           fmt.Sprintf("%s:%s:%s", state.JobTypeConsolidateSplit, pg.Path, pg.FileSHA256),
				Summary:       summary,
				TargetPaths:   []string{pg.Path},
				PayloadJSON:   string(payload),
				TrustLevel:    trust,
				EscalateTierB: escB,
			})
		}
	}

	// 2. consolidate_contradictions: bounded 2–4 page non-hub clusters over changed pages + 1-hop neighbors.
	//    Skip hub directory pages (M5-P1-2) and 2-page sub-pairs covered by a larger cluster.
	var rawClusters [][]string
	seenClusters := make(map[string]struct{})
	for _, cp := range changedPages {
		if pageMap[cp].PageType == "hub" {
			continue
		}
		var nbrs []string
		for _, np := range neighborMap[cp] {
			if pageMap[np].PageType == "hub" {
				continue
			}
			nbrs = append(nbrs, np)
		}
		if len(nbrs) == 0 {
			continue
		}
		for _, chunk := range chunkStrings(nbrs, MaxContradictionClusterSize-1) {
			cluster := append([]string{cp}, chunk...)
			slices.Sort(cluster)
			sig := strings.Join(cluster, ",")
			if _, dup := seenClusters[sig]; dup {
				continue
			}
			seenClusters[sig] = struct{}{}
			rawClusters = append(rawClusters, cluster)
		}
	}
	slices.SortFunc(rawClusters, func(a, b []string) int {
		if len(a) != len(b) {
			return len(b) - len(a) // larger clusters first so subsets are pruned
		}
		return strings.Compare(strings.Join(a, ","), strings.Join(b, ","))
	})
	var keptClusters [][]string
	for _, cl := range rawClusters {
		if isSubsetOfAny(cl, keptClusters) {
			continue
		}
		keptClusters = append(keptClusters, cl)
	}
	for _, cluster := range keptClusters {
		sig := strings.Join(cluster, ",")
		shas := make([]string, len(cluster))
		for i, pt := range cluster {
			shas[i] = pageMap[pt].FileSHA256
		}
		summary := fmt.Sprintf("Check contradictions across %d linked pages", len(cluster))
		notes := fmt.Sprintf("Audit these %d pages for conflicting claims against cited raw/ sources: %s. Annotate unresolved conflicts with status: disputed and citations rather than deleting claims.", len(cluster), sig)
		payload, _ := json.Marshal(map[string]any{
			"summary":      summary,
			"hinted_paths": cluster,
			"notes":        notes,
		})
		trust, escB := p.computeCandidateTrust(cluster)
		out = append(out, candidateJob{
			JobType:       state.JobTypeConsolidateContradictions,
			Key:           fmt.Sprintf("%s:%s:%s", state.JobTypeConsolidateContradictions, sig, strings.Join(shas, ",")),
			Summary:       summary,
			TargetPaths:   cluster,
			PayloadJSON:   string(payload),
			TrustLevel:    trust,
			EscalateTierB: escB,
		})
	}

	// 3. consolidate_redlinks: batches of up to 5 related unresolved wiki/ red links.
	unresolved, err := p.cfg.IndexDB.ListUnresolvedLinks(ctx)
	if err != nil {
		return nil, err
	}
	redSourcesByDir := make(map[string]map[string]map[string]struct{})
	for _, edge := range unresolved {
		if _, inScope := scopeSet[edge.SourcePath]; !inScope {
			continue
		}
		dir := path.Dir(edge.TargetPath)
		if redSourcesByDir[dir] == nil {
			redSourcesByDir[dir] = make(map[string]map[string]struct{})
		}
		if redSourcesByDir[dir][edge.TargetPath] == nil {
			redSourcesByDir[dir][edge.TargetPath] = make(map[string]struct{})
		}
		redSourcesByDir[dir][edge.TargetPath][edge.SourcePath] = struct{}{}
	}
	for _, dir := range sortedMapKeys(redSourcesByDir) {
		targetMap := redSourcesByDir[dir]
		targets := sortedMapKeys(targetMap)
		for _, batchTargets := range chunkStrings(targets, MaxRedlinksPerJob) {
			srcSet := make(map[string]struct{})
			for _, tgt := range batchTargets {
				for src := range targetMap[tgt] {
					srcSet[src] = struct{}{}
				}
			}
			srcPaths := sortedKeys(srcSet)
			srcSHAs := make([]string, len(srcPaths))
			for i, sp := range srcPaths {
				srcSHAs[i] = pageMap[sp].FileSHA256
			}
			summary := fmt.Sprintf("Resolve %d red links under %s/", len(batchTargets), dir)
			notes := fmt.Sprintf("Unresolved wiki targets: %s. Cited from: %s. Create concise stub pages where supported by raw/ sources or fix broken links.", strings.Join(batchTargets, ", "), strings.Join(srcPaths, ", "))
			payload, _ := json.Marshal(map[string]any{
				"summary":      summary,
				"hinted_paths": batchTargets,
				"notes":        notes,
			})
			trust, escB := p.computeCandidateTrust(srcPaths)
			out = append(out, candidateJob{
				JobType:       state.JobTypeConsolidateRedlinks,
				Key:           fmt.Sprintf("%s:%s:%s", state.JobTypeConsolidateRedlinks, strings.Join(batchTargets, ","), strings.Join(srcSHAs, ",")),
				Summary:       summary,
				TargetPaths:   batchTargets,
				PayloadJSON:   string(payload),
				TrustLevel:    trust,
				EscalateTierB: escB,
			})
		}
	}

	// 4. consolidate_orphans: batches of up to 4 non-hub orphan pages (0 inbound links).
	orphans, err := p.cfg.IndexDB.ListOrphans(ctx)
	if err != nil {
		return nil, err
	}
	var scopeOrphans []index.PageRecord
	for _, og := range orphans {
		if _, inScope := scopeSet[og.Path]; !inScope {
			continue
		}
		if og.PageType == "hub" {
			continue
		}
		scopeOrphans = append(scopeOrphans, og)
	}
	for i := 0; i < len(scopeOrphans); i += MaxOrphansPerJob {
		end := min(i+MaxOrphansPerJob, len(scopeOrphans))
		chunk := scopeOrphans[i:end]
		paths := make([]string, len(chunk))
		shas := make([]string, len(chunk))
		for j, og := range chunk {
			paths[j] = og.Path
			shas[j] = og.FileSHA256
		}
		summary := fmt.Sprintf("Link %d orphan pages into wiki graph", len(paths))
		notes := fmt.Sprintf("Orphan pages with 0 inbound links: %s. Cross-link from relevant hubs or related entity/concept pages.", strings.Join(paths, ", "))
		payload, _ := json.Marshal(map[string]any{
			"summary":      summary,
			"hinted_paths": paths,
			"notes":        notes,
		})
		trust, escB := p.computeCandidateTrust(paths)
		out = append(out, candidateJob{
			JobType:       state.JobTypeConsolidateOrphans,
			Key:           fmt.Sprintf("%s:%s:%s", state.JobTypeConsolidateOrphans, strings.Join(paths, ","), strings.Join(shas, ",")),
			Summary:       summary,
			TargetPaths:   paths,
			PayloadJSON:   string(payload),
			TrustLevel:    trust,
			EscalateTierB: escB,
		})
	}

	return out, nil
}

// computeCandidateTrust clamps a consolidation micro-job to external_untrusted + Tier B escalation
// whenever any scoped wiki page cites a non-owner_trusted (or unreadable) raw/ source (M5-P0-1).
func (p *Planner) computeCandidateTrust(wikiPaths []string) (trustLevel string, escalateTierB bool) {
	for _, wp := range wikiPaths {
		absWiki := filepath.Join(p.cfg.RepoRoot, filepath.FromSlash(wp))
		data, err := markdown.ReadRegularFile(absWiki, wp)
		if err != nil {
			continue
		}
		for _, rawRel := range markdown.ResolveWikiRawRefs(wp, data) {
			rawAbs := filepath.Join(p.cfg.RepoRoot, filepath.FromSlash(rawRel))
			rawBytes, rerr := markdown.ReadRegularFile(rawAbs, rawRel)
			if rerr != nil {
				return auth.TrustExternalUntrusted, true
			}
			fmBytes, _, _, serr := markdown.SplitFrontmatter(rawBytes)
			if serr != nil || len(fmBytes) == 0 {
				return auth.TrustExternalUntrusted, true
			}
			rfm, derr := markdown.DecodeRawFrontmatter(fmBytes)
			if derr != nil || rfm == nil || rfm.TrustLevel != auth.TrustOwnerTrusted {
				return auth.TrustExternalUntrusted, true
			}
		}
	}
	return auth.TrustOwnerTrusted, false
}

func isWikiContentPath(p string) bool {
	if !strings.HasPrefix(p, "wiki/") || !strings.HasSuffix(p, ".md") {
		return false
	}
	if p == "wiki/index.md" || strings.HasPrefix(p, "wiki/indices/") || strings.HasPrefix(p, "wiki/logs/") {
		return false
	}
	return true
}

func isSubsetOfAny(sub []string, supersets [][]string) bool {
	for _, sup := range supersets {
		if len(sup) < len(sub) {
			continue
		}
		allPresent := true
		for _, s := range sub {
			if !slices.Contains(sup, s) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return true
		}
	}
	return false
}

func chunkStrings(in []string, size int) [][]string {
	var out [][]string
	for i := 0; i < len(in); i += size {
		out = append(out, in[i:min(i+size, len(in))])
	}
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
